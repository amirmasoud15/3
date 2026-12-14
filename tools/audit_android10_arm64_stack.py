#!/usr/bin/env python3
"""Read-only forensic bootloop & pre-flash compatibility auditor for the Android 10 ARM64 stack.

Audits the assembled release images (`boot`, `system`, `vendor`) alongside `odm` and `product`
without touching block devices or flashing:
  1. Extracts ELF64/SELinux assets and executes `/system/bin/secilc` (via `qemu-aarch64-static`
     inside an isolated root with `/apex` empty, mirroring `init selinux_setup`) against
     `plat_sepolicy.cil` + `mapping/<ver>.cil` + `vendor`/`odm`/`product` `.cil` files.
  2. Parses `/vendor/etc/fstab.amlogic` and flags `/metadata`, `/data`, `/cache`, `avb`, `verify`,
     and `encryptable` mismatches against `patch_android10_arm64_dump.py` & `first_stage_init.c`.
  3. Replays Android 10 `property_load_boot_defaults()` precedence (`/system/etc/prop.default` ->
     `/system/build.prop` -> `/vendor/{default,build}.prop` -> `/odm/*` -> `/product/build.prop`)
     to catch ABI / `ro.zygote` / `ro.vndk.version` overrides.
  4. Audits all `.rc` scripts across boot ramdisk, `system`, `vendor`, `odm`, and `product`:
     `apex-setup.rc` / `vndk.rc` / `apexd.rc` interactions, `insmod` targets vs `.ko` set,
     duplicate or critical services, missing service binaries, and ELF32/ELF64/DT_NEEDED.
  5. Optionally runs `/system/bin/checkvintf` (if present in `system`) and summarizes VINTF.

Never modifies source images or touches `/dev/...`.
"""
import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_android10_arm64_ramdisk_boot as rboot  # noqa: E402
import build_vendor_arm64 as vbuild  # noqa: E402

KEY_PROPS = (
    'ro.zygote',
    'ro.vndk.version',
    'ro.vendor.vndk.version',
    'ro.product.cpu.abi',
    'ro.product.cpu.abi2',
    'ro.product.cpu.abilist',
    'ro.product.cpu.abilist32',
    'ro.product.cpu.abilist64',
    'ro.vendor.product.cpu.abi',
    'ro.vendor.product.cpu.abilist',
    'ro.vendor.product.cpu.abilist32',
    'ro.vendor.product.cpu.abilist64',
    'ro.build.system_root_image',
    'ro.apex.updatable',
    'ro.treble.enabled',
    'ro.adb.secure',
    'ro.secure',
    'ro.debuggable',
    'persist.sys.usb.config',
    'ro.hardware',
    'ro.board.platform',
    'ro.product.first_api_level',
    'ro.crypto.volume.filenames_mode',
    'ro.control_privapp_permissions',
    'ro.build.version.sdk',
    'ro.build.version.release',
)


def _debugfs_bin():
    return shutil.which('debugfs') or '/sbin/debugfs'


def _run_debugfs(image, cmd):
    return subprocess.run(
        [_debugfs_bin(), '-R', cmd, str(image)],
        capture_output=True, check=False, timeout=60,
    )


def _is_ext4_root_nested(image):
    """Return True when system.img stores Android root inside /system (non-SAR vs SAR check)."""
    res = _run_debugfs(image, 'stat /system/bin/init')
    return res.returncode == 0 and b'Type: regular' in res.stdout


def img_stat_kind(image, internal_path):
    """Return 'regular', 'directory', 'symlink', or None for a path inside an ext4 image."""
    res = _run_debugfs(image, f'stat {internal_path}')
    if res.returncode != 0:
        return None
    txt = res.stdout.decode('utf-8', errors='replace')
    if 'Type: regular' in txt:
        return 'regular'
    if 'Type: directory' in txt:
        return 'directory'
    if 'Type: symlink' in txt:
        return 'symlink'
    return None


def img_read(image, internal_path, limit=16 * 1024 * 1024):
    """Read regular file bytes (or symlink target) from an ext4 image via debugfs."""
    kind = img_stat_kind(image, internal_path)
    if kind is None:
        return None
    if kind == 'symlink':
        res = _run_debugfs(image, f'stat {internal_path}')
        m = re.search(r'Fast link dest:\s*"([^"]+)"', res.stdout.decode('utf-8', errors='replace'))
        if m:
            return m.group(1).encode('utf-8')
    with tempfile.TemporaryFile() as out:
        res = subprocess.run(
            [_debugfs_bin(), '-R', f'cat {internal_path}', str(image)],
            stdout=out, stderr=subprocess.DEVNULL, check=False, timeout=60,
        )
        if res.returncode != 0:
            return None
        out.seek(0)
        data = out.read(limit + 1)
        if len(data) > limit:
            raise ValueError(f'File exceeds {limit} bytes: {internal_path}')
        return data


def img_ls(image, internal_dir):
    """List [(name, type_char)] in an ext4 directory via debugfs ls -p."""
    res = _run_debugfs(image, f'ls -p {internal_dir}')
    if res.returncode != 0:
        return []
    items = []
    for line in res.stdout.decode('utf-8', errors='replace').splitlines():
        parts = line.strip('/').split('/')
        if len(parts) < 5:
            continue
        mode_oct, name = parts[1], parts[4]
        if name in ('.', '..', ''):
            continue
        if mode_oct.startswith('04'):
            kind = 'dir'
        elif mode_oct.startswith('12'):
            kind = 'symlink'
        else:
            kind = 'file'
        items.append((name, kind))
    return sorted(items)


def img_walk(image, base_dir='/', max_depth=5):
    """Recursively list paths under base_dir inside an ext4 image."""
    results = []
    stack = [(base_dir.rstrip('/') or '/', 0)]
    while stack:
        cur, depth = stack.pop()
        for name, kind in img_ls(image, cur):
            full = f'/{name}' if cur == '/' else f'{cur}/{name}'
            results.append((full, kind))
            if kind == 'dir' and depth < max_depth:
                stack.append((full, depth + 1))
    return sorted(results)


def unpack_boot_image(boot_path):
    """Parse Android boot v1 header, kernel Image header, and ramdisk CPIO entries."""
    raw = Path(boot_path).read_bytes()
    parts = rboot.unpack_stock_boot_header_and_sections(raw)
    kernel_blob = raw[parts['page_size']:parts['page_size'] + parts['kernel_size']]
    is_compressed = kernel_blob[:2] == b'\x1f\x8b'
    kernel_raw = gzip.decompress(kernel_blob) if is_compressed else kernel_blob
    k_info = {}
    if len(kernel_raw) >= 64 and kernel_raw[56:60] == b'ARM\x64':
        text_off, img_size, flags = struct.unpack_from('<QQQ', kernel_raw, 8)
        k_info = {
            'magic': 'ARM64',
            'compressed': is_compressed,
            'compressed_bytes': len(kernel_blob),
            'uncompressed_bytes': len(kernel_raw),
            'text_offset': hex(text_off),
            'image_size': hex(img_size),
            'image_size_bytes': img_size,
            'end_phys_addr': hex(parts['kernel_addr'] + img_size),
            'flags': hex(flags),
            'efi_mz_header': kernel_raw[:2] == b'MZ',
        }
    entries = rboot.parse_cpio_newc(parts['ramdisk_cpio'])
    by_name = {e['name']: e for e in entries}
    return {
        'kernel_addr': hex(parts['kernel_addr']),
        'ramdisk_addr': hex(parts['ramdisk_addr']),
        'second_addr': hex(parts['second_addr']),
        'cmdline': parts['cmdline'],
        'kernel_info': k_info,
        'ramdisk_entries': by_name,
    }


def parse_fstab_text(text):
    """Parse Android fstab entries preserving comments/order for diagnostics."""
    entries = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        if len(fields) < 5:
            entries.append({'line': lineno, 'raw': line, 'malformed': True})
            continue
        entries.append({
            'line': lineno,
            'blk_device': fields[0],
            'mount_point': fields[1],
            'fs_type': fields[2],
            'mnt_flags': fields[3].split(','),
            'fs_mgr_flags': fields[4].split(','),
            'raw': line,
        })
    return entries


def parse_prop_bytes(data):
    out = {}
    if not data:
        return out
    for line in data.decode('utf-8', errors='replace').splitlines():
        s = line.strip()
        if not s or s.startswith('#') or '=' not in line:
            continue
        k, v = line.split('=', 1)
        out[k.strip()] = v.strip()
    return out


def compute_property_precedence(images, system_prefix=''):
    """Replay LineageOS/init property_load_boot_defaults() order across system/vendor/odm/product."""
    # SelinuxGetVendorAndroidVersion() -> check vendor plat_sepolicy_vers.txt
    vers_raw = img_read(images['vendor'], '/etc/selinux/plat_sepolicy_vers.txt')
    vendor_vers = vers_raw.decode('utf-8', errors='replace').strip() if vers_raw else ''
    vendor_api = 29 if vendor_vers.startswith('29') else (28 if vendor_vers.startswith('28') else 27)

    sources = [
        ('system/etc/prop.default', img_read(images['system'], f'{system_prefix}/etc/prop.default')),
        ('system/build.prop', img_read(images['system'], f'{system_prefix}/build.prop')),
        ('vendor/default.prop', img_read(images['vendor'], '/default.prop')),
        ('vendor/build.prop', img_read(images['vendor'], '/build.prop')),
    ]
    if images.get('odm'):
        if vendor_api >= 29:
            sources.append(('odm/etc/build.prop', img_read(images['odm'], '/etc/build.prop')))
        else:
            sources.append(('odm/default.prop', img_read(images['odm'], '/default.prop')))
            sources.append(('odm/build.prop', img_read(images['odm'], '/build.prop')))
            sources.append(('odm/etc/build.prop', img_read(images['odm'], '/etc/build.prop')))
    if images.get('product'):
        sources.append(('product/build.prop', img_read(images['product'], '/build.prop')))
    # Also check /product/build.prop inside system if present
    sys_prod_prop = img_read(images['system'], f'{system_prefix}/product/build.prop')
    if sys_prod_prop:
        sources.append(('system/product/build.prop', sys_prod_prop))

    merged = {}
    history = {k: [] for k in KEY_PROPS}
    present_sources = []
    for label, data in sources:
        if data is None:
            continue
        present_sources.append(label)
        parsed = parse_prop_bytes(data)
        for k, v in parsed.items():
            merged[k] = v
            if k in history:
                history[k].append({'source': label, 'value': v})

    key_final = {k: merged.get(k) for k in KEY_PROPS}
    return {
        'vendor_sepolicy_version': vendor_vers,
        'sources_loaded': present_sources,
        'final_key_props': key_final,
        'overrides': {k: v for k, v in history.items() if v},
    }


def parse_rc_file(path_label, text):
    """Lightweight Android .rc parser capturing imports, triggers/actions, services, and insmods."""
    imports = []
    actions = []
    services = []
    insmods = []
    execs = []
    mounts = []
    umounts = []
    setprops = []

    cur_section = None
    cur_svc = None

    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith('#'):
            continue
        parts = stripped.split()
        kw = parts[0]

        if kw == 'import' and len(parts) >= 2:
            imports.append({'line': lineno, 'target': parts[1]})
            cur_section = None
            cur_svc = None
            continue
        if kw == 'on' and len(parts) >= 2:
            cur_section = ('action', ' '.join(parts[1:]))
            cur_svc = None
            actions.append({'trigger': ' '.join(parts[1:]), 'line': lineno, 'commands': []})
            continue
        if kw == 'service' and len(parts) >= 3:
            cur_svc = {
                'name': parts[1],
                'exec': parts[2],
                'args': parts[3:],
                'line': lineno,
                'source': path_label,
                'critical': False,
                'oneshot': False,
                'disabled': False,
                'seclabel': None,
                'reboot_on_failure': None,
                'class': [],
            }
            services.append(cur_svc)
            cur_section = ('service', parts[1])
            continue

        if cur_section and cur_section[0] == 'service' and cur_svc is not None:
            if kw == 'critical':
                cur_svc['critical'] = True
            elif kw == 'oneshot':
                cur_svc['oneshot'] = True
            elif kw == 'disabled':
                cur_svc['disabled'] = True
            elif kw == 'seclabel' and len(parts) >= 2:
                cur_svc['seclabel'] = parts[1]
            elif kw == 'reboot_on_failure' and len(parts) >= 2:
                cur_svc['reboot_on_failure'] = ' '.join(parts[1:])
            elif kw == 'class':
                cur_svc['class'].extend(parts[1:])
        elif cur_section and cur_section[0] == 'action' and actions:
            actions[-1]['commands'].append({'line': lineno, 'cmd': stripped})
            if kw == 'insmod' and len(parts) >= 2:
                insmods.append({'line': lineno, 'trigger': actions[-1]['trigger'], 'path': parts[1]})
            elif kw in ('exec', 'exec_start', 'exec_background'):
                execs.append({'line': lineno, 'trigger': actions[-1]['trigger'], 'cmd': stripped})
            elif kw == 'mount' and len(parts) >= 4:
                mounts.append({'line': lineno, 'trigger': actions[-1]['trigger'], 'cmd': stripped})
            elif kw == 'umount' or 'umount' in stripped:
                umounts.append({'line': lineno, 'trigger': actions[-1]['trigger'], 'cmd': stripped})
            elif kw == 'setprop' and len(parts) >= 3:
                setprops.append({'line': lineno, 'trigger': actions[-1]['trigger'], 'key': parts[1], 'val': ' '.join(parts[2:])})

    return {
        'path': path_label,
        'imports': imports,
        'actions': actions,
        'services': services,
        'insmods': insmods,
        'execs': execs,
        'mounts': mounts,
        'umounts': umounts,
        'setprops': setprops,
    }


def run_secilc_probe(images, system_prefix='', work_dir=None, extra_checks=True):
    """Extract system/vendor/odm/product SELinux files & run real /system/bin/secilc via qemu-aarch64."""
    qemu = shutil.which('qemu-aarch64-static') or shutil.which('qemu-aarch64')
    if work_dir is None:
        td_obj = tempfile.TemporaryDirectory(prefix='secilc-probe-')
        sysroot = Path(td_obj.name)
    else:
        td_obj = None
        sysroot = Path(work_dir)
        sysroot.mkdir(parents=True, exist_ok=True)

    try:
        # Mirror Android /system, /vendor, /odm, /product, /dev layout with /apex EMPTY (selinux_setup!)
        for d in ('system/bin', 'system/bin/bootstrap', 'system/lib64', 'system/lib64/bootstrap',
                  'system/etc/selinux/mapping', 'vendor/etc/selinux', 'odm/etc/selinux',
                  'product/etc/selinux/mapping', 'apex', 'dev', 'proc', 'sys/fs/selinux', 'tmp'):
            (sysroot / d).mkdir(parents=True, exist_ok=True)
        (sysroot / 'bin').symlink_to('system/bin')
        (sysroot / 'etc').symlink_to('system/etc')

        # Collect SELinux files
        sys_sel = img_walk(images['system'], f'{system_prefix}/etc/selinux', max_depth=3)
        ven_sel = img_walk(images['vendor'], '/etc/selinux', max_depth=3)
        odm_sel = img_walk(images['odm'], '/etc/selinux', max_depth=3) if images.get('odm') else []
        prod_sel = img_walk(images['product'], '/etc/selinux', max_depth=3) if images.get('product') else []

        def extract_tree(img, prefix, items, dest_sub):
            extracted = []
            for p, kind in items:
                if kind != 'file':
                    continue
                rel = p[len(prefix):].lstrip('/') if prefix else p.lstrip('/')
                data = img_read(img, p)
                if data is None:
                    continue
                dst = sysroot / dest_sub / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(data)
                extracted.append('/' + dest_sub + '/' + rel)
            return extracted

        sys_sel_files = extract_tree(images['system'], system_prefix, sys_sel, 'system')
        ven_sel_files = extract_tree(images['vendor'], '', ven_sel, 'vendor')
        odm_sel_files = extract_tree(images['odm'], '', odm_sel, 'odm') if images.get('odm') else []
        prod_sel_files = extract_tree(images['product'], '', prod_sel, 'product') if images.get('product') else []

        # Extract /system/etc/ld.config* so Bionic linker64 resolves exact Android 10 linker namespaces
        for name, kind in img_ls(images['system'], f'{system_prefix}/etc'):
            if kind == 'file' and name.startswith('ld.config'):
                ld_data = img_read(images['system'], f'{system_prefix}/etc/{name}')
                if ld_data is not None:
                    (sysroot / 'system/etc' / name).write_bytes(ld_data)

        # Extract /system/bin/{secilc,init,apexd,checkvintf} and all linker/shared libs needed under empty /apex
        bins_to_check = ['secilc', 'init', 'apexd', 'checkvintf', 'linker64', 'bootstrap/linker64']
        bin_elf_info = {}
        for b in bins_to_check:
            src_p = f'{system_prefix}/bin/{b}'
            kind = img_stat_kind(images['system'], src_p)
            if kind is None:
                continue
            dst = sysroot / 'system' / 'bin' / b
            dst.parent.mkdir(parents=True, exist_ok=True)
            data = img_read(images['system'], src_p, limit=32 * 1024 * 1024)
            if data is None:
                continue
            if kind == 'symlink':
                target = data.decode('utf-8', errors='replace')
                if dst.exists() or dst.is_symlink():
                    dst.unlink()
                dst.symlink_to(target)
                bin_elf_info[f'/system/bin/{b}'] = {'symlink_target': target}
                continue
            dst.write_bytes(data)
            os.chmod(dst, 0o755)
            info = rboot.parse_elf_summary(data)
            full_info = vbuild.parse_elf_full(dst) if info else None
            interp = None
            if data[:4] == b'\x7fELF' and info and info['has_interp']:
                e_phoff, = struct.unpack_from('<Q', data, 32)
                e_phentsize, e_phnum = struct.unpack_from('<HH', data, 54)
                for idx in range(e_phnum):
                    pt, _, p_off, _, _, p_filesz, _, _ = struct.unpack_from('<IIQQQQQQ', data, e_phoff + idx * e_phentsize)
                    if pt == 3 and p_off + p_filesz <= len(data):
                        interp = data[p_off:p_off + p_filesz].split(b'\x00', 1)[0].decode('utf-8', errors='replace')
            bin_elf_info[f'/system/bin/{b}'] = {
                'size': len(data),
                'interp': interp,
                'needed': full_info['needed'] if full_info else [],
            }

        # Extract ALL /system/lib64 and /system/lib64/bootstrap .so files (preserving symlinks)
        lib_extracted = {'lib64': 0, 'lib64/bootstrap': 0}
        for sub, key in ((f'{system_prefix}/lib64', 'lib64'), (f'{system_prefix}/lib64/bootstrap', 'lib64/bootstrap')):
            dst_dir = sysroot / 'system' / ('lib64/bootstrap' if 'bootstrap' in sub else 'lib64')
            for name, kind in img_ls(images['system'], sub):
                if kind not in ('file', 'symlink') or '.so' not in name:
                    continue
                data = img_read(images['system'], f'{sub}/{name}', limit=32 * 1024 * 1024)
                if data is None:
                    continue
                dst_f = dst_dir / name
                if dst_f.exists() or dst_f.is_symlink():
                    dst_f.unlink()
                if kind == 'symlink':
                    dst_f.symlink_to(data.decode('utf-8', errors='replace'))
                else:
                    dst_f.write_bytes(data)
                    os.chmod(dst_f, 0o644)
                    lib_extracted[key] += 1

        # Determine exact LoadSplitPolicy() arguments (mirroring LineageOS/init/selinux.cpp)
        plat_vers = (sysroot / 'vendor/etc/selinux/plat_sepolicy_vers.txt').read_text(errors='replace').strip() \
            if (sysroot / 'vendor/etc/selinux/plat_sepolicy_vers.txt').is_file() else ''
        plat_cil = '/system/etc/selinux/plat_sepolicy.cil'
        mapping_cil = f'/system/etc/selinux/mapping/{plat_vers}.cil'

        cil_args = [plat_cil, '-m', '-M', 'true', '-G', '-N', '-c', '30', mapping_cil]
        if (sysroot / 'product/etc/selinux/product_sepolicy.cil').is_file():
            cil_args.append('/product/etc/selinux/product_sepolicy.cil')
        if (sysroot / f'product/etc/selinux/mapping/{plat_vers}.cil').is_file():
            cil_args.append(f'/product/etc/selinux/mapping/{plat_vers}.cil')

        if (sysroot / 'vendor/etc/selinux/vendor_sepolicy.cil').is_file():
            if (sysroot / 'vendor/etc/selinux/plat_pub_versioned.cil').is_file():
                cil_args.append('/vendor/etc/selinux/plat_pub_versioned.cil')
            cil_args.append('/vendor/etc/selinux/vendor_sepolicy.cil')
        elif (sysroot / 'vendor/etc/selinux/nonplat_sepolicy.cil').is_file():
            cil_args.append('/vendor/etc/selinux/nonplat_sepolicy.cil')

        if (sysroot / 'odm/etc/selinux/odm_sepolicy.cil').is_file():
            cil_args.append('/odm/etc/selinux/odm_sepolicy.cil')

        cil_args.extend(['-o', '/tmp/compiled_sepolicy', '-f', '/dev/null'])

        # Check precompiled_sepolicy status & FindPrecompiledSplitPolicy() hash match
        precompiled_check = {}
        plat_sha = (sysroot / 'system/etc/selinux/plat_sepolicy_and_mapping.sha256').read_text(errors='replace').strip() \
            if (sysroot / 'system/etc/selinux/plat_sepolicy_and_mapping.sha256').is_file() else None
        prod_sha = (sysroot / 'product/etc/selinux/product_sepolicy_and_mapping.sha256').read_text(errors='replace').strip() \
            if (sysroot / 'product/etc/selinux/product_sepolicy_and_mapping.sha256').is_file() else None
        for p in ('/vendor/etc/selinux/precompiled_sepolicy', '/odm/etc/selinux/precompiled_sepolicy'):
            local_p = sysroot / p.lstrip('/')
            if local_p.is_file():
                p_plat = sysroot / (p.lstrip('/') + '.plat_sepolicy_and_mapping.sha256')
                p_prod = sysroot / (p.lstrip('/') + '.product_sepolicy_and_mapping.sha256')
                p_plat_v = p_plat.read_text(errors='replace').strip() if p_plat.is_file() else None
                p_prod_v = p_prod.read_text(errors='replace').strip() if p_prod.is_file() else None
                precompiled_check[p] = {
                    'present': True,
                    'plat_match': bool(plat_sha and plat_sha == p_plat_v),
                    'prod_match': bool(prod_sha and prod_sha == p_prod_v),
                }

        # Run real /system/bin/secilc via qemu-aarch64-static (prefer chroot + /proc with sudo when available)
        secilc_res = {'executed': False}
        secilc_host = sysroot / 'system/bin/secilc'
        if qemu and (secilc_host.is_file() or secilc_host.is_symlink()):
            (sysroot / 'dev/null').write_bytes(b'')
            (sysroot / 'sys/fs/selinux/null').write_bytes(b'')
            use_chroot = False
            proc_mounted = False
            if os.environ.get('GITHUB_ACTIONS') == 'true' and shutil.which('sudo'):
                qemu_dst = sysroot / 'qemu-aarch64-static'
                shutil.copy2(qemu, qemu_dst)
                os.chmod(qemu_dst, 0o755)
                mnt_res = subprocess.run(
                    ['sudo', 'mount', '-t', 'proc', 'proc', str(sysroot / 'proc')],
                    capture_output=True, text=True, check=False, timeout=30,
                )
                proc_mounted = (mnt_res.returncode == 0)
                use_chroot = True

            try:
                def _exec_in_root(bin_path, argv):
                    if use_chroot:
                        cmd_c = ['sudo', 'chroot', str(sysroot), '/qemu-aarch64-static', bin_path] + argv
                        return subprocess.run(cmd_c, capture_output=True, text=True, check=False, timeout=120)
                    fixed_cmd = [qemu, '-L', str(sysroot), str(sysroot / bin_path.lstrip('/'))] + [
                        (str(sysroot / a.lstrip('/')) if a.startswith('/') else a) for a in argv
                    ]
                    return subprocess.run(fixed_cmd, capture_output=True, text=True, check=False, timeout=120)

                def _exec_secilc():
                    return _exec_in_root('/system/bin/secilc', cil_args)

                proc = _exec_secilc()
                out_bin = sysroot / 'tmp/compiled_sepolicy'
                secilc_res = {
                    'executed': True,
                    'mode': ('chroot-proc-qemu-empty-apex' if proc_mounted else 'chroot-qemu-empty-apex')
                    if use_chroot else 'qemu-aarch64-empty-apex',
                    'proc_mounted': proc_mounted,
                    'returncode': proc.returncode,
                    'stdout': proc.stdout[:8000],
                    'stderr': proc.stderr[:16000],
                    'compiled_bytes': out_bin.stat().st_size if out_bin.is_file() else 0,
                }
                # Probe /system/bin/apexd --help linking under empty /apex too
                apexd_probe = _exec_in_root('/system/bin/apexd', ['--help'])
                secilc_res['apexd_help_rc'] = apexd_probe.returncode
                secilc_res['apexd_help_stderr'] = apexd_probe.stderr[:1000]

                # Fallback check: populate /apex/com.android.runtime from com.android.runtime.release & retry
                if proc.returncode != 0:
                    for rt_name in ('com.android.runtime.release', 'com.android.runtime'):
                        rt_base = f'{system_prefix}/apex/{rt_name}'
                        if img_stat_kind(images['system'], rt_base) == 'directory':
                            for ap_path, ap_kind in img_walk(images['system'], rt_base, max_depth=3):
                                if ap_kind not in ('file', 'symlink'):
                                    continue
                                rel = ap_path[len(rt_base):].lstrip('/')
                                ap_data = img_read(images['system'], ap_path, limit=32 * 1024 * 1024)
                                if ap_data is None:
                                    continue
                                dst_ap = sysroot / 'apex/com.android.runtime' / rel
                                dst_ap.parent.mkdir(parents=True, exist_ok=True)
                                if ap_kind == 'symlink':
                                    if dst_ap.exists() or dst_ap.is_symlink():
                                        dst_ap.unlink()
                                    dst_ap.symlink_to(ap_data.decode('utf-8', errors='replace'))
                                else:
                                    dst_ap.write_bytes(ap_data)
                                    os.chmod(dst_ap, 0o755 if '/bin/' in ap_path else 0o644)
                            break
                    proc2 = _exec_secilc()
                    secilc_res['retry_with_apex_bionic'] = {
                        'returncode': proc2.returncode,
                        'stdout': proc2.stdout[:8000],
                        'stderr': proc2.stderr[:16000],
                        'compiled_bytes': out_bin.stat().st_size if out_bin.is_file() else 0,
                    }
            finally:
                if proc_mounted:
                    subprocess.run(['sudo', 'umount', '-lf', str(sysroot / 'proc')],
                                   capture_output=True, check=False, timeout=30)

        # Also run host secilc if installed as independent cross-check
        host_secilc = shutil.which('secilc')
        if host_secilc:
            host_cmd = [host_secilc]
            for a in cil_args:
                if a == '/tmp/compiled_sepolicy':
                    host_cmd.append(str(sysroot / 'tmp/host_compiled_sepolicy'))
                elif a == '/dev/null':
                    host_cmd.append('/dev/null')
                elif a.startswith('/'):
                    host_cmd.append(str(sysroot / a.lstrip('/')))
                else:
                    host_cmd.append(a)
            hp = subprocess.run(host_cmd, capture_output=True, text=True, check=False, timeout=120)
            secilc_res['host_secilc'] = {
                'returncode': hp.returncode,
                'stdout': hp.stdout[:8000],
                'stderr': hp.stderr[:16000],
            }

        return {
            'plat_sepolicy_vers': plat_vers,
            'system_selinux_files': sys_sel_files,
            'vendor_selinux_files': ven_sel_files,
            'odm_selinux_files': odm_sel_files,
            'product_selinux_files': prod_sel_files,
            'precompiled_found': precompiled_check,
            'cil_args': cil_args,
            'system_bin_elf_info': bin_elf_info,
            'extracted_lib64_counts': lib_extracted,
            'secilc_result': secilc_res,
        }
    finally:
        if td_obj is not None:
            td_obj.cleanup()


def audit_rc_and_services(images, boot_info, system_prefix=''):
    """Collect and analyze all .rc scripts across ramdisk, system, vendor, odm, and product."""
    parsed_rcs = []

    # 1. Boot ramdisk RCs
    for name, entry in sorted(boot_info['ramdisk_entries'].items()):
        if name.endswith('.rc') and stat.S_ISREG(entry['mode']):
            parsed_rcs.append(parse_rc_file(f'ramdisk:/{name}', entry['data'].decode('utf-8', errors='replace')))

    # 2. Partition RCs
    scan_specs = [
        ('system', images['system'], f'{system_prefix}/etc/init'),
        ('system', images['system'], f'{system_prefix}/phh'),
        ('vendor', images['vendor'], '/etc/init'),
    ]
    if images.get('odm'):
        scan_specs.append(('odm', images['odm'], '/etc/init'))
    if images.get('product'):
        scan_specs.append(('product', images['product'], '/etc/init'))

    for part_name, img, root_dir in scan_specs:
        for path, kind in img_walk(img, root_dir, max_depth=3):
            if kind != 'file' or not path.endswith('.rc'):
                continue
            data = img_read(img, path)
            if data is None:
                continue
            rel = path[len(system_prefix):] if (part_name == 'system' and system_prefix) else path
            label = f'{part_name}:/{part_name}{rel}'
            parsed_rcs.append(parse_rc_file(label, data.decode('utf-8', errors='replace')))

    # Inspect key RC bodies verbatim (bounded) for root-cause inspection
    interesting = {}
    for rc in parsed_rcs:
        p = rc['path']
        if any(k in p for k in ('ramdisk:/init', 'init.amlogic', 'apex-setup.rc', 'apexd.rc', 'vndk.rc',
                                'init.gsi.rc', 'init.legacy-gsi.rc', 'adbd.rc', 'su.rc', 'vold.rc',
                                'composer', 'vndservicemanager', 'systemcontrol', 'tee', 'droidvold',
                                'remotecfg', 'wifi_preload', 'bcmdl', 'odm:', 'product:')):
            interesting[p] = {
                'imports': rc['imports'],
                'insmods': rc['insmods'],
                'mounts': rc['mounts'],
                'umounts': rc['umounts'],
                'execs': rc['execs'],
                'setprops': rc['setprops'],
                'services': rc['services'],
            }

    # Verify every insmod & service exec path against ramdisk + partitions
    vendor_kos = {name for name, kind in img_ls(images['vendor'], '/lib/modules') if name.endswith('.ko')}
    ramdisk_files = set(boot_info['ramdisk_entries'])

    missing_insmods = []
    for rc in parsed_rcs:
        for ins in rc['insmods']:
            mp = ins['path']
            found = False
            if mp.startswith('/vendor/lib/modules/'):
                found = PurePosixPath(mp).name in vendor_kos
            elif mp.startswith('/lib/modules/'):
                found = mp.lstrip('/') in ramdisk_files
            else:
                # e.g. /boot/aml_nftl_dev.ko
                found = mp.lstrip('/') in ramdisk_files
            if not found:
                missing_insmods.append({'rc': rc['path'], **ins})

    service_names = {}
    duplicate_services = []
    missing_service_bins = []
    elf32_services = []
    critical_services = []

    for rc in parsed_rcs:
        for svc in rc['services']:
            name = svc['name']
            if name in service_names:
                duplicate_services.append({'name': name, 'first': service_names[name], 'dup': rc['path']})
            else:
                service_names[name] = rc['path']
            if svc['critical'] or svc['reboot_on_failure']:
                critical_services.append(svc)

            ex = svc['exec']
            data = None
            if ex.startswith('/system/'):
                data = img_read(images['system'], f"{system_prefix}/{ex.removeprefix('/system/')}")
            elif ex.startswith('/vendor/'):
                data = img_read(images['vendor'], f"/{ex.removeprefix('/vendor/')}")
            elif ex.startswith('/odm/') and images.get('odm'):
                data = img_read(images['odm'], f"/{ex.removeprefix('/odm/')}")
            elif ex.startswith('/product/') and images.get('product'):
                data = img_read(images['product'], f"/{ex.removeprefix('/product/')}")
            elif ex.lstrip('/') in ramdisk_files:
                data = boot_info['ramdisk_entries'][ex.lstrip('/')]['data']

            if data is None:
                missing_service_bins.append({'service': name, 'exec': ex, 'rc': rc['path']})
            elif data.startswith(b'\x7fELF'):
                ei = rboot.parse_elf_summary(data)
                if ei and ei['bits'] == 32:
                    elf32_services.append({'service': name, 'exec': ex, 'rc': rc['path']})

    return {
        'total_rc_files': len(parsed_rcs),
        'rc_paths': [r['path'] for r in parsed_rcs],
        'interesting_rcs': interesting,
        'missing_insmods': missing_insmods,
        'duplicate_services': duplicate_services,
        'missing_service_bins': missing_service_bins,
        'elf32_services': elf32_services,
        'critical_services': critical_services,
    }


def audit_stack(boot_path, system_path, vendor_path, odm_path=None, product_path=None, run_secilc=True):
    """Run complete forensic audit across boot, system, vendor, odm, and product."""
    images = {
        'system': Path(system_path),
        'vendor': Path(vendor_path),
        'odm': Path(odm_path) if odm_path else None,
        'product': Path(product_path) if product_path else None,
    }
    sys_prefix = '/system' if _is_ext4_root_nested(images['system']) else ''
    boot_info = unpack_boot_image(boot_path)

    fstab_raw = img_read(images['vendor'], '/etc/fstab.amlogic')
    fstab_text = fstab_raw.decode('utf-8', errors='replace') if fstab_raw else ''
    fstab_entries = parse_fstab_text(fstab_text)

    # Check odm & product inventories + key scripts
    odm_files = [p for p, _ in img_walk(images['odm'], '/', max_depth=4)] if images['odm'] else []
    product_files = [p for p, _ in img_walk(images['product'], '/', max_depth=3)] if images['product'] else []

    props = compute_property_precedence(images, sys_prefix)
    rcs = audit_rc_and_services(images, boot_info, sys_prefix)
    selinux = run_secilc_probe(images, sys_prefix) if run_secilc else {'executed': False}

    # Grab key raw texts from system & vendor for human diagnosis
    raw_snippets = {}
    for label, img, path in (
        ('vendor:/etc/fstab.amlogic', images['vendor'], '/etc/fstab.amlogic'),
        ('vendor:/etc/init/hw/init.amlogic.rc', images['vendor'], '/etc/init/hw/init.amlogic.rc'),
        ('vendor:/etc/init/hw/init.amlogic.board.rc', images['vendor'], '/etc/init/hw/init.amlogic.board.rc'),
        ('vendor:/etc/init/hw/init.amlogic.usb.rc', images['vendor'], '/etc/init/hw/init.amlogic.usb.rc'),
        ('vendor:/etc/init/android.hardware.graphics.composer@2.2-service.rc', images['vendor'], '/etc/init/android.hardware.graphics.composer@2.2-service.rc'),
        ('vendor:/etc/init/android.hardware.graphics.allocator@2.0-service.rc', images['vendor'], '/etc/init/android.hardware.graphics.allocator@2.0-service.rc'),
        ('system:/etc/init/apex-setup.rc', images['system'], f'{sys_prefix}/etc/init/apex-setup.rc'),
        ('system:/etc/init/apexd.rc', images['system'], f'{sys_prefix}/etc/init/apexd.rc'),
        ('system:/etc/init/vndk.rc', images['system'], f'{sys_prefix}/etc/init/vndk.rc'),
        ('system:/etc/init/init.gsi.rc', images['system'], f'{sys_prefix}/etc/init/init.gsi.rc'),
        ('system:/etc/init/init.legacy-gsi.rc', images['system'], f'{sys_prefix}/etc/init/init.legacy-gsi.rc'),
        ('system:/etc/init/vold.rc', images['system'], f'{sys_prefix}/etc/init/vold.rc'),
        ('system:/etc/init/adbd.rc', images['system'], f'{sys_prefix}/etc/init/adbd.rc'),
        ('system:/etc/init/su.rc', images['system'], f'{sys_prefix}/etc/init/su.rc'),
        ('system:/bin/vndk-detect', images['system'], f'{sys_prefix}/bin/vndk-detect'),
        ('odm:/etc/build.prop', images['odm'], '/etc/build.prop'),
        ('odm:/build.prop', images['odm'], '/build.prop'),
        ('product:/build.prop', images['product'], '/build.prop'),
    ):
        if img is None:
            continue
        data = img_read(img, path)
        if data is not None:
            raw_snippets[label] = data.decode('utf-8', errors='replace')[:12000]

    # Synthesize prioritized findings list
    findings = []
    k_info = boot_info.get('kernel_info', {})
    if k_info.get('compressed') and (k_info.get('uncompressed_bytes') or 0) > 32 * 1024 * 1024:
        findings.append({
            'severity': 'FATAL',
            'stage': 'uboot_bootm_gunzip',
            'summary': f"Compressed Image.gz decompresses to {k_info['uncompressed_bytes']} bytes (> 32 MiB; risks CONFIG_SYS_BOOTM_LEN/MALLOC overrun -> do_reset())",
            'detail': f"image_size={k_info.get('image_size')}, compressed={k_info.get('compressed_bytes')}",
        })
    elif k_info.get('compressed') and (k_info.get('uncompressed_bytes') or 0) > 26 * 1024 * 1024:
        findings.append({
            'severity': 'MEDIUM',
            'stage': 'uboot_bootm_gunzip',
            'summary': f"Compressed Image.gz decompresses to {k_info['uncompressed_bytes']} bytes (> 26 MiB; larger than stock arm64-pie 25.3 MiB)",
            'detail': f"image_size={k_info.get('image_size')}, compressed={k_info.get('compressed_bytes')}",
        })
    if k_info.get('efi_mz_header'):
        findings.append({
            'severity': 'HIGH',
            'stage': 'early_kernel_head',
            'summary': 'Kernel Image built with CONFIG_EFI=y (MZ header + arm64_dmi_init); disable EFI/DMI for Amlogic bootm',
            'detail': 'head.S code0 injects MZ signature',
        })
    rd_names = set(boot_info['ramdisk_entries'])
    missing_rd_dirs = [d for d in ('apex', 'debug_ramdisk') if d not in rd_names]
    if missing_rd_dirs:
        findings.append({
            'severity': 'FATAL',
            'stage': 'second_stage_SetupMountNamespaces',
            'summary': f"Ramdisk missing {missing_rd_dirs} directories (without mkdir_p before mount tmpfs, MakePrivate('/apex') -> PLOG(FATAL))",
            'detail': 'Check first_stage_init.c mkdir_p + ramdisk CPIO entries',
        })
    sec_res = selinux.get('secilc_result', {})
    if sec_res.get('executed') and sec_res.get('returncode') != 0:
        findings.append({
            'severity': 'FATAL',
            'stage': 'selinux_setup',
            'summary': f"secilc exited with rc={sec_res['returncode']} -> init calls InitFatalReboot('bootloader')",
            'detail': sec_res.get('stderr', '')[:2000],
        })

    meta_entries = [e for e in fstab_entries if e.get('mount_point') == '/metadata']
    if meta_entries:
        me = meta_entries[0]
        if 'formattable' not in me['fs_mgr_flags'] and 'nofail' not in me['fs_mgr_flags']:
            findings.append({
                'severity': 'FATAL',
                'stage': 'on_fs_mount_all',
                'summary': 'vendor fstab.amlogic mounts /metadata WITHOUT formattable/nofail while patch_android10_arm64_dump.py zeroed metadata!',
                'detail': me['raw'],
            })
    else:
        findings.append({
            'severity': 'HIGH',
            'stage': 'on_post_fs',
            'summary': '/metadata is NOT in vendor fstab.amlogic -> rootfs remount ro precedes mkdir /metadata/{vold,apex} (EROFS)',
            'detail': 'Check apexd behavior when /metadata/apex is missing/read-only',
        })

    if props['final_key_props'].get('ro.zygote') != 'zygote64_32':
        findings.append({
            'severity': 'FATAL',
            'stage': 'property_load_boot_defaults',
            'summary': f"Final ro.zygote={props['final_key_props'].get('ro.zygote')!r} (overridden after vendor!)",
            'detail': str(props['overrides'].get('ro.zygote')),
        })

    if rcs['missing_insmods']:
        findings.append({
            'severity': 'MEDIUM',
            'stage': 'init_insmod',
            'summary': f"{len(rcs['missing_insmods'])} insmod commands point to absent .ko files",
            'detail': str(rcs['missing_insmods'][:10]),
        })

    if rcs['missing_service_bins']:
        findings.append({
            'severity': 'MEDIUM',
            'stage': 'init_services',
            'summary': f"{len(rcs['missing_service_bins'])} .rc services point to missing binaries",
            'detail': str(rcs['missing_service_bins'][:10]),
        })

    return {
        'scope': 'Read-only forensic Android 10 ARM64 stack audit',
        'system_layout': 'SAR (/system nested)' if sys_prefix else 'non-SAR (A-only)',
        'boot': {
            'kernel_addr': boot_info['kernel_addr'],
            'cmdline': boot_info['cmdline'],
            'kernel_info': boot_info['kernel_info'],
            'ramdisk_entry_count': len(boot_info['ramdisk_entries']),
            'ramdisk_rcs': sorted(n for n in boot_info['ramdisk_entries'] if n.endswith('.rc')),
        },
        'fstab_amlogic': fstab_entries,
        'odm_files': odm_files[:200],
        'product_files': product_files[:200],
        'properties': props,
        'selinux': selinux,
        'rc_audit': {
            'total_rc_files': rcs['total_rc_files'],
            'rc_paths': rcs['rc_paths'],
            'missing_insmods': rcs['missing_insmods'],
            'duplicate_services': rcs['duplicate_services'],
            'missing_service_bins': rcs['missing_service_bins'],
            'elf32_services': rcs['elf32_services'],
            'critical_services': rcs['critical_services'],
        },
        'findings': findings,
        'raw_snippets': raw_snippets,
    }


def emit_notice_chunks(report, max_chunks=8, chunk_bytes=2100):
    """Emit compact sanitized summary + zlib+base64 chunks via GitHub Actions ::notice."""
    budget = max_chunks * chunk_bytes
    compact = dict(report)

    def _pack(obj):
        r = json.dumps(obj, separators=(',', ':'), sort_keys=True).encode('utf-8')
        return r, zlib.compress(r, 9)

    raw, packed = _pack(compact)
    if len(packed) > budget:
        compact['rc_audit'] = dict(compact['rc_audit'], rc_paths=[])
        compact['odm_files'] = compact['odm_files'][:60]
        compact['product_files'] = compact['product_files'][:60]
        raw, packed = _pack(compact)
    if len(packed) > budget:
        keep = (
            'vendor:/etc/fstab.amlogic',
            'vendor:/etc/init/hw/init.amlogic.rc',
            'vendor:/etc/init/hw/init.amlogic.board.rc',
            'system:/etc/init/apex-setup.rc',
            'system:/etc/init/apexd.rc',
            'system:/etc/init/vndk.rc',
            'product:/build.prop',
        )
        compact['raw_snippets'] = {k: v[:2000] for k, v in compact['raw_snippets'].items() if k in keep}
        raw, packed = _pack(compact)
    if len(packed) > budget:
        compact['raw_snippets'] = {
            k: v[:1000] for k, v in compact['raw_snippets'].items()
            if k in ('vendor:/etc/fstab.amlogic', 'product:/build.prop', 'system:/etc/init/apex-setup.rc', 'system:/etc/init/apexd.rc')
        }
        compact['rc_audit'] = dict(compact['rc_audit'], critical_services=[])
        raw, packed = _pack(compact)
    if len(packed) > budget:
        compact['raw_snippets'] = {}
        compact['selinux'] = {
            k: compact['selinux'].get(k) for k in (
                'plat_sepolicy_vers', 'cil_args', 'system_bin_elf_info',
                'secilc_result', 'precompiled_found', 'odm_selinux_files', 'product_selinux_files',
            )
        }
        raw, packed = _pack(compact)
    if len(packed) > budget:
        compact = {
            'findings': report['findings'],
            'fstab_amlogic': report['fstab_amlogic'],
            'properties': report['properties'],
            'odm_files': report['odm_files'][:60],
            'product_files': report['product_files'][:60],
            'odm_selinux_files': report['selinux'].get('odm_selinux_files'),
            'product_selinux_files': report['selinux'].get('product_selinux_files'),
            'precompiled_found': report['selinux'].get('precompiled_found'),
            'cil_args': report['selinux'].get('cil_args'),
            'selinux_result': report['selinux'].get('secilc_result'),
            'system_bin_elf_info': report['selinux'].get('system_bin_elf_info'),
            'missing_insmods': report['rc_audit'].get('missing_insmods'),
            'missing_service_bins': report['rc_audit'].get('missing_service_bins'),
            'duplicate_services': report['rc_audit'].get('duplicate_services'),
        }
        raw, packed = _pack(compact)

    chunks = [packed[i:i + chunk_bytes] for i in range(0, len(packed), chunk_bytes)]
    if len(chunks) > max_chunks:
        raise ValueError(f'Notice payload still exceeds {max_chunks} chunks ({len(packed)} bytes)')
    digest = hashlib.sha256(raw).hexdigest()
    for i, data in enumerate(chunks):
        item = {
            'encoding': 'zlib+base64',
            'part': i,
            'parts': len(chunks),
            'sha256': digest,
            'data': base64.b64encode(data).decode('ascii'),
        }
        print('::notice title=ARM64 Bootloop Audit Chunk::' + json.dumps(item, separators=(',', ':')), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--boot', type=Path, required=True)
    parser.add_argument('--system', type=Path, required=True)
    parser.add_argument('--vendor', type=Path, required=True)
    parser.add_argument('--odm', type=Path)
    parser.add_argument('--product', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--no-secilc', action='store_true')
    parser.add_argument('--emit-notices', action='store_true')
    args = parser.parse_args()

    report = audit_stack(
        boot_path=args.boot,
        system_path=args.system,
        vendor_path=args.vendor,
        odm_path=args.odm,
        product_path=args.product,
        run_secilc=not args.no_secilc,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')

    if args.emit_notices:
        sec_rc = report['selinux'].get('secilc_result', {}).get('returncode')
        sec_err = report['selinux'].get('secilc_result', {}).get('stderr', '').replace('\n', ' | ')[:600]
        head_msg = (
            f"findings={len(report['findings'])} "
            f"secilc_rc={sec_rc} "
            f"ro.zygote={report['properties']['final_key_props'].get('ro.zygote')} "
            f"ro.vndk={report['properties']['final_key_props'].get('ro.vndk.version')} "
            f"fstab_mounts={[e.get('mount_point') for e in report['fstab_amlogic'] if 'mount_point' in e]} "
            f"secilc_err={sec_err}"
        )
        print('::notice title=ARM64 Bootloop Summary::' + head_msg.replace('%', '%25'), flush=True)
        emit_notice_chunks(report)

    print(json.dumps({'findings': report['findings'], 'selinux_rc': report['selinux'].get('secilc_result', {}).get('returncode')}, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
