#!/usr/bin/env python3
"""Derive an experimental 320 MiB ARM64 Android 10 vendor.img from stock Pie vendor.img.

Supports two auditable modes:
  - dual-abi (default, zygote64_32): installs 39 ELF64 4.9.113 kernel modules (replacing all
    32-bit .ko modules), native ELF64 graphics/mapper/allocator/gralloc/Mali-450 r8p0/power/
    light/memtrack/ir/configstore/ge2d HALs, and Khadas 64-bit prebuilts while retaining
    stock :32 binderized closed-source HAL services.
  - strict-arm64 (zygote64): installs only ELF64 artifacts and strips all ELF32 binaries/libs
    and orphaned 32-bit .rc/VINTF entries (zero ELF32 across the entire partition).

Outputs:
  - vendor-ARM64-EXPERIMENTAL.img(.xz) [or -STRICT] (exact 320 MiB = 335,544,320 bytes)
  - vendor-arm64-audit.json (complete ELF32/ELF64, DT_NEEDED, module, and VINTF audit)

Never flashes or touches block devices. All outputs carry ready_for_flash=false, device_tested=false.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_ddbr_arm64_boot_from_git as ddbr_arm64  # noqa: E402

VENDOR_PARTITION_BYTES = 335544320  # 320 MiB
EM_ARM = 40
EM_AARCH64 = 183

# Stock 64-bit VNDK / LLNDK / System shared libs guaranteed present in aosp10-v222 /system/lib64
DEFAULT_Q_SYSTEM_LIB64 = {
    'libc.so', 'libdl.so', 'libm.so', 'liblog.so', 'libz.so', 'libsync.so',
    'libEGL.so', 'libGLESv1_CM.so', 'libGLESv2.so', 'libGLESv3.so',
    'libnativewindow.so', 'libvndksupport.so', 'libmediandk.so', 'libcgrouprc.so',
    'libc++.so', 'libcutils.so', 'libutils.so', 'libbase.so', 'libhardware.so',
    'libhidlbase.so', 'libhidltransport.so', 'libhwbinder.so', 'libion.so',
    'libbinder.so', 'libui.so', 'libgui.so', 'libsqlite.so', 'libutilscallstack.so',
    'libbacktrace.so', 'libunwindstack.so', 'liblzma.so', 'libjsoncpp.so',
    'libprocessgroup.so', 'libaudioutils.so', 'libaudioroute.so',
    'libstagefright_foundation.so', 'libhardware_legacy.so',
    'android.hardware.graphics.common@1.0.so', 'android.hardware.graphics.common@1.1.so',
    'android.hardware.graphics.common@1.2.so',
    'android.hardware.graphics.mapper@2.0.so', 'android.hardware.graphics.mapper@2.1.so',
    'android.hardware.graphics.allocator@2.0.so',
    'android.hardware.memtrack@1.0.so', 'android.hardware.power@1.0.so',
    'android.hardware.light@2.0.so', 'android.hardware.ir@1.0.so',
    'android.hardware.configstore@1.0.so', 'android.hardware.configstore@1.1.so',
}

REQUIRED_ARM64_HAL_PATHS = (
    'lib64/egl/libGLES_mali.so',
    'lib64/libamgralloc_ext.so',
    'lib64/hw/gralloc.amlogic.so',
    'lib64/hw/android.hardware.graphics.mapper@2.0-impl-2.1.so',
    'lib64/hw/android.hardware.graphics.allocator@2.0-impl.so',
    'bin/hw/android.hardware.graphics.allocator@2.0-service',
)


def parse_elf_full(path):
    """Pure-Python ELF32/ELF64 header + DT_NEEDED + DT_SONAME parser."""
    data = Path(path).read_bytes()
    if len(data) < 64 or data[:4] != b'\x7fELF':
        return None
    ei_class = data[4]
    ei_data = data[5]
    if ei_data != 1:
        return {'bits': 0, 'e_type': 0, 'e_machine': 0, 'soname': None, 'needed': [], 'size': len(data)}

    if ei_class == 1:
        bits = 32
        e_type, e_machine = struct.unpack_from('<HH', data, 16)
        e_phoff, e_shoff = struct.unpack_from('<II', data, 28)
        e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from('<HHHH', data, 42)
        sh_fmt = '<10I'
        sh_size_expected = 40
    elif ei_class == 2:
        bits = 64
        e_type, e_machine = struct.unpack_from('<HH', data, 16)
        e_phoff, e_shoff = struct.unpack_from('<QQ', data, 32)
        e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from('<HHHH', data, 54)
        sh_fmt = '<IIQQQQIIQQ'
        sh_size_expected = 64
    else:
        return None

    sections = []
    if e_shoff and e_shentsize >= sh_size_expected:
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if off + sh_size_expected > len(data):
                break
            fields = struct.unpack_from(sh_fmt, data, off)
            sections.append({
                'sh_type': fields[1],
                'sh_offset': fields[4],
                'sh_size': fields[5],
                'sh_link': fields[6],
                'sh_entsize': fields[9],
            })

    soname = None
    needed = []
    # SHT_DYNAMIC = 6
    for sec in sections:
        if sec['sh_type'] == 6 and sec['sh_link'] < len(sections):
            strtab = sections[sec['sh_link']]
            str_bytes = data[strtab['sh_offset']:strtab['sh_offset'] + strtab['sh_size']]
            entsize = sec['sh_entsize'] or (8 if bits == 32 else 16)
            dyn_off = sec['sh_offset']
            dyn_end = min(len(data), dyn_off + sec['sh_size'])
            fmt = '<iI' if bits == 32 else '<qQ'
            step = 8 if bits == 32 else 16
            pos = dyn_off
            while pos + step <= dyn_end:
                d_tag, d_val = struct.unpack_from(fmt, data, pos)
                pos += max(step, entsize)
                if d_tag == 0:
                    break
                if d_tag in (1, 14):  # DT_NEEDED=1, DT_SONAME=14
                    if d_val < len(str_bytes):
                        end = str_bytes.find(b'\x00', d_val)
                        val = (str_bytes[d_val:end] if end != -1 else str_bytes[d_val:]).decode('utf-8', errors='replace')
                        if d_tag == 1:
                            needed.append(val)
                        else:
                            soname = val
    return {
        'bits': bits,
        'e_type': e_type,
        'e_machine': e_machine,
        'soname': soname,
        'needed': needed,
        'size': len(data),
    }


def upsert_props(text, updates):
    """Update or append key=value properties in build.prop / default.prop text."""
    lines = text.splitlines()
    seen = set()
    out = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith('#') or '=' not in line:
            out.append(line)
            continue
        k = line.split('=', 1)[0].strip()
        if k in updates:
            if k not in seen:
                out.append(f'{k}={updates[k]}')
                seen.add(k)
        else:
            out.append(line)
    for k, v in updates.items():
        if k not in seen:
            out.append(f'{k}={v}')
    return '\n'.join(out) + '\n'


def update_vendor_props(vendor_root, mode):
    """Ensure Android 10 zygote64_32 (or zygote64), Mali EGL, and CPU ABI props match mode."""
    if mode == 'dual-abi':
        updates = {
            'ro.zygote': 'zygote64_32',
            'ro.product.cpu.abilist': 'arm64-v8a,armeabi-v7a,armeabi',
            'ro.product.cpu.abilist64': 'arm64-v8a',
            'ro.product.cpu.abilist32': 'armeabi-v7a,armeabi',
            'ro.vendor.product.cpu.abilist': 'arm64-v8a,armeabi-v7a,armeabi',
            'ro.vendor.product.cpu.abilist64': 'arm64-v8a',
            'ro.vendor.product.cpu.abilist32': 'armeabi-v7a,armeabi',
            'ro.hardware.egl': 'mali',
            'ro.vendor.graphics.egl': 'mali',
            'ro.opengles.version': '131072',
            'ro.vendor.build.abi': 'arm64-v8a',
        }
    else:
        updates = {
            'ro.zygote': 'zygote64',
            'ro.product.cpu.abilist': 'arm64-v8a',
            'ro.product.cpu.abilist64': 'arm64-v8a',
            'ro.product.cpu.abilist32': '',
            'ro.vendor.product.cpu.abilist': 'arm64-v8a',
            'ro.vendor.product.cpu.abilist64': 'arm64-v8a',
            'ro.vendor.product.cpu.abilist32': '',
            'ro.hardware.egl': 'mali',
            'ro.vendor.graphics.egl': 'mali',
            'ro.opengles.version': '131072',
            'ro.vendor.build.abi': 'arm64-v8a',
        }

    for rel in ('build.prop', 'default.prop'):
        p = vendor_root / rel
        existing = p.read_text(encoding='utf-8', errors='replace') if p.exists() else ''
        p.write_text(upsert_props(existing, updates), encoding='utf-8')


def install_arm64_kernel_modules(vendor_root, deliverables_dir):
    """Replace all stock 32-bit .ko modules with 39 stripped ELF64 4.9.113 .ko modules."""
    mod_dir = vendor_root / 'lib' / 'modules'
    mod_dir.mkdir(parents=True, exist_ok=True)
    for old in list(mod_dir.glob('*.ko')):
        old.unlink()

    with tempfile.TemporaryDirectory() as tmp:
        loaded = ddbr_arm64.load_and_verify_arm64_deliverables(deliverables_dir, Path(tmp))
        ko_files = sorted((Path(tmp) / 'modules').glob('*.ko'))
        installed = []
        for ko in ko_files:
            dst = mod_dir / ko.name
            shutil.copy2(ko, dst)
            os.chmod(dst, 0o644)
            installed.append(ko.name)

    # Write clean modules.dep and modules.alias for installed modules
    (mod_dir / 'modules.dep').write_text(
        ''.join(f'/vendor/lib/modules/{name}:\n' for name in installed),
        encoding='utf-8',
    )
    (mod_dir / 'modules.alias').write_text('# Generated for 4.9.113 ARM64 GXLX2\n', encoding='utf-8')

    # Ensure lib64/modules symlink -> ../lib/modules exists for any 64-bit lookup
    lib64_dir = vendor_root / 'lib64'
    lib64_dir.mkdir(parents=True, exist_ok=True)
    lib64_mods = lib64_dir / 'modules'
    if lib64_mods.is_symlink() or lib64_mods.exists():
        if lib64_mods.is_dir() and not lib64_mods.is_symlink():
            shutil.rmtree(lib64_mods)
        else:
            lib64_mods.unlink()
    lib64_mods.symlink_to('../lib/modules')
    return installed


def update_amlogic_module_rcs(vendor_root, installed_modules):
    """Reconcile /vendor/etc/init/hw/*.rc insmod paths with installed ELF64 .ko set."""
    installed_set = set(installed_modules)
    hw_rc_dir = vendor_root / 'etc' / 'init' / 'hw'
    if not hw_rc_dir.is_dir():
        return []
    touched = []
    for rc in sorted(hw_rc_dir.glob('*.rc')):
        lines = rc.read_text(encoding='utf-8', errors='replace').splitlines(keepends=True)
        new_lines = []
        changed = False
        for line in lines:
            m = re.search(r'^\s*insmod\s+/vendor/lib/(?:modules/)?([^\s]+\.ko)', line)
            if m and m.group(1) not in installed_set:
                new_lines.append(f'# [arm64-4.9.113 absent] {line}')
                changed = True
            else:
                new_lines.append(line)
        if changed:
            rc.write_text(''.join(new_lines), encoding='utf-8')
            touched.append(rc.name)
    return touched


def apply_strict_arm64_pruning(vendor_root, replaced_overlay_rels=()):
    """Strip all ELF32 binaries/shared libraries from vendor_root (for strict-arm64 mode)."""
    removed_elf32 = []
    removed_services = set()
    replaced_set = set(replaced_overlay_rels)

    for p in sorted(vendor_root.rglob('*')):
        if p.is_symlink() or not p.is_file():
            continue
        rel = p.relative_to(vendor_root).as_posix()
        if rel.startswith('lib/modules/'):
            continue
        info = parse_elf_full(p)
        if info and info['bits'] == 32:
            if rel.startswith('bin/') and rel not in replaced_set:
                removed_services.add('/vendor/' + rel)
            p.unlink()
            removed_elf32.append(rel)

    # Also prune orphaned .rc files referencing removed ELF32 service binaries
    # (never prune .rc files whose service binary is being replaced by an ELF64 overlay!)
    init_dir = vendor_root / 'etc' / 'init'
    disabled_rcs = []
    if init_dir.is_dir() and removed_services:
        for rc in sorted(init_dir.glob('*.rc')):
            text = rc.read_text(encoding='utf-8', errors='replace')
            if any(svc in text for svc in removed_services):
                rc.unlink()
                disabled_rcs.append(rc.name)

    # Prune VINTF manifest entries that lack a 64-bit impl/service in strict-arm64
    manifest = vendor_root / 'etc' / 'vintf' / 'manifest.xml'
    pruned_hals = []
    if manifest.is_file():
        kept_prefixes = (
            'android.hardware.graphics.mapper',
            'android.hardware.graphics.allocator',
            'android.hardware.memtrack',
            'android.hardware.power',
            'android.hardware.light',
            'android.hardware.ir',
            'android.hardware.configstore',
        )
        try:
            tree = ET.parse(manifest)
            root = tree.getroot()
            for hal in list(root.findall('hal')):
                name_el = hal.find('name')
                name = name_el.text.strip() if name_el is not None and name_el.text else ''
                if name and not name.startswith(kept_prefixes):
                    pruned_hals.append(name)
                    root.remove(hal)
            tree.write(manifest, encoding='utf-8', xml_declaration=True)
        except ET.ParseError:
            pass

    return {
        'removed_elf32_files': removed_elf32,
        'disabled_init_rcs': disabled_rcs,
        'pruned_vintf_hals': pruned_hals,
    }


def extract_system_lib64_set(system_image_path):
    """Extract real /system/lib64 + vndk-28/29 + bootstrap/bionic library names from system.img via debugfs."""
    if system_image_path is None:
        return set(DEFAULT_Q_SYSTEM_LIB64)
    debugfs_bin = shutil.which('debugfs') or '/sbin/debugfs'
    libs = set()
    subdirs = (
        'lib64',
        'lib64/bootstrap',
        'lib64/vndk-29',
        'lib64/vndk-sp-29',
        'lib64/vndk-28',
        'lib64/vndk-sp-28',
        'apex/com.android.runtime.release/lib64/bionic',
        'apex/com.android.runtime/lib64/bionic',
    )
    for prefix in ('', '/system'):
        for sub in subdirs:
            subdir = f'{prefix}/{sub}'
            res = subprocess.run(
                [debugfs_bin, '-R', f'ls -p {subdir}', str(system_image_path)],
                capture_output=True, text=True, check=False,
            )
            if res.returncode != 0:
                continue
            for line in res.stdout.splitlines():
                parts = line.strip('/').split('/')
                if len(parts) >= 5 and not parts[1].startswith('04'):
                    name = parts[4]
                    if name.endswith('.so'):
                        libs.add(name)
    if not libs:
        raise ValueError(f'No 64-bit shared libraries discovered in {system_image_path}')
    return libs


def audit_vendor_tree(vendor_root, mode, system_lib64_set):
    """Walk final vendor_root and audit every ELF32/ELF64, .ko module, and DT_NEEDED."""
    elf32_files = []
    elf64_files = []
    ko_elf32 = []
    ko_elf64 = []
    vendor_lib64_sonames = set()

    parsed = {}
    for p in sorted(vendor_root.rglob('*')):
        if p.is_symlink() or not p.is_file():
            continue
        rel = p.relative_to(vendor_root).as_posix()
        info = parse_elf_full(p)
        if not info:
            continue
        parsed[rel] = info
        if rel.startswith('lib/modules/') and rel.endswith('.ko'):
            if info['bits'] == 64 and info['e_machine'] == EM_AARCH64:
                ko_elf64.append(rel)
            else:
                ko_elf32.append(rel)
            continue

        entry = {
            'path': rel,
            'e_machine': info['e_machine'],
            'size_bytes': info['size'],
            'needed': info['needed'],
        }
        if info['bits'] == 32:
            elf32_files.append(entry)
        elif info['bits'] == 64:
            elf64_files.append(entry)
            if rel.startswith('lib64/'):
                vendor_lib64_sonames.add(info['soname'] or Path(rel).name)

    available_64 = system_lib64_set | vendor_lib64_sonames
    missing_dt_needed = {}
    for entry in elf64_files:
        missing = [lib for lib in entry['needed'] if lib not in available_64]
        if missing:
            missing_dt_needed[entry['path']] = missing

    missing_required_hals = [
        rel for rel in REQUIRED_ARM64_HAL_PATHS if not (vendor_root / rel).is_file()
    ]

    if ko_elf32:
        raise ValueError(f'32-bit .ko modules forbidden in ARM64 vendor: {ko_elf32}')
    if mode == 'strict-arm64' and elf32_files:
        raise ValueError(f'strict-arm64 mode forbids ELF32 files, found {len(elf32_files)}')
    if missing_dt_needed:
        raise ValueError(f'Unresolved ELF64 DT_NEEDED libraries: {missing_dt_needed}')

    return {
        'mode': mode,
        'elf64_count': len(elf64_files),
        'elf32_count': len(elf32_files),
        'ko_elf64_count': len(ko_elf64),
        'ko_elf32_count': len(ko_elf32),
        'missing_required_arm64_hals': missing_required_hals,
        'missing_dt_needed_elf64': missing_dt_needed,
        'elf64_files': elf64_files,
        'elf32_paths': [e['path'] for e in elf32_files],
        'ko_elf64_paths': ko_elf64,
    }


SPHAL_REL_PATHS = {
    'lib64/egl/libGLES_mali.so',
    'lib64/libamgralloc_ext.so',
    'lib64/hw/gralloc.amlogic.so',
    'lib64/hw/gralloc.default.so',
    'lib64/hw/android.hardware.graphics.mapper@2.0-impl-2.1.so',
}

EXEC_SELINUX_LABELS = {
    'bin/hw/android.hardware.graphics.allocator@2.0-service': 'u:object_r:hal_graphics_allocator_default_exec:s0',
    'bin/hw/android.hardware.configstore@1.1-service': 'u:object_r:hal_configstore_default_exec:s0',
    'bin/hw/android.hardware.memtrack@1.0-service': 'u:object_r:hal_memtrack_default_exec:s0',
    'bin/hw/android.hardware.power@1.0-service': 'u:object_r:hal_power_default_exec:s0',
    'bin/hw/android.hardware.light@2.0-service': 'u:object_r:hal_light_default_exec:s0',
    'bin/hw/android.hardware.ir@1.0-service': 'u:object_r:hal_ir_default_exec:s0',
}


def apply_selinux_labels(vendor_root, rel_paths):
    """Apply Android 10 SELinux security.selinux xattrs to newly added vendor files when supported."""
    labeled = 0
    for rel in rel_paths:
        target = vendor_root / rel
        if not target.exists():
            continue
        if rel in SPHAL_REL_PATHS:
            ctx = 'u:object_r:same_process_hal_file:s0'
        elif rel in EXEC_SELINUX_LABELS:
            ctx = EXEC_SELINUX_LABELS[rel]
        else:
            ctx = 'u:object_r:vendor_file:s0'
        try:
            os.setxattr(target, 'security.selinux', ctx.encode('ascii') + b'\x00')
            labeled += 1
        except OSError:
            pass
    # Also label newly created directories cleanly
    for drel in ('lib64', 'lib64/hw', 'lib64/egl', 'bin/hw'):
        dp = vendor_root / drel
        if dp.is_dir():
            try:
                os.setxattr(dp, 'security.selinux', b'u:object_r:vendor_file:s0\x00')
            except OSError:
                pass
    return labeled


def apply_overlay(vendor_root, hal_overlay_dir):
    if hal_overlay_dir is None:
        return []
    hal_overlay_dir = Path(hal_overlay_dir)
    if not hal_overlay_dir.is_dir():
        raise FileNotFoundError(f'HAL overlay directory not found: {hal_overlay_dir}')
    copied = []
    for src in sorted(hal_overlay_dir.rglob('*')):
        if not src.is_file():
            continue
        rel = src.relative_to(hal_overlay_dir)
        dst = vendor_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        if rel.parts[0] == 'bin':
            os.chmod(dst, 0o755)
        else:
            os.chmod(dst, 0o644)
        copied.append(rel.as_posix())
    return copied


def apply_optional_overlay_if_space(
    vendor_root,
    optional_overlay_dir,
    reserve_bytes=4 * 1024 * 1024,
    system_lib64_set=None,
):
    """Copy compatible optional 64-bit media/stagefright prebuilts only if vendor ext4 has >= reserve_bytes left."""
    if optional_overlay_dir is None:
        return {'applied': [], 'skipped_reason': 'not_provided', 'skipped_unresolved_dt_needed': {}}
    optional_overlay_dir = Path(optional_overlay_dir)
    if not optional_overlay_dir.is_dir():
        return {'applied': [], 'skipped_reason': 'dir_missing', 'skipped_unresolved_dt_needed': {}}

    opt_files = sorted(p for p in optional_overlay_dir.rglob('*') if p.is_file())
    if not opt_files:
        return {'applied': [], 'skipped_reason': 'empty', 'skipped_unresolved_dt_needed': {}}

    skipped_dt = {}
    selected = list(opt_files)
    if system_lib64_set is not None:
        vendor_lib64 = set()
        for p in (vendor_root / 'lib64').rglob('*.so') if (vendor_root / 'lib64').is_dir() else ():
            if p.is_symlink() or not p.is_file():
                continue
            info = parse_elf_full(p)
            if info and info['bits'] == 64:
                vendor_lib64.add(info['soname'] or p.name)
        parsed_opt = {}
        for p in opt_files:
            info = parse_elf_full(p)
            parsed_opt[p] = info
        accepted = []
        remaining = list(opt_files)
        avail = set(system_lib64_set) | vendor_lib64
        while True:
            progressed = False
            next_remaining = []
            for p in remaining:
                info = parsed_opt[p]
                if not info or info['bits'] != 64:
                    accepted.append(p)
                    progressed = True
                else:
                    missing = [lib for lib in info['needed'] if lib not in avail]
                    if not missing:
                        accepted.append(p)
                        avail.add(info['soname'] or p.name)
                        progressed = True
                    else:
                        next_remaining.append(p)
            remaining = next_remaining
            if not progressed:
                break
        for p in remaining:
            info = parsed_opt[p]
            rel = p.relative_to(optional_overlay_dir).as_posix()
            skipped_dt[rel] = [lib for lib in info['needed'] if lib not in avail]
        selected = sorted(accepted)

    needed_bytes = sum(p.stat().st_size for p in selected)
    if needed_bytes == 0:
        return {
            'applied': [],
            'skipped_reason': 'no_compatible_files' if skipped_dt else 'empty',
            'skipped_unresolved_dt_needed': skipped_dt,
        }

    st = os.statvfs(vendor_root)
    free_bytes = st.f_bavail * st.f_frsize
    if free_bytes < needed_bytes + reserve_bytes:
        return {
            'applied': [],
            'skipped_reason': 'insufficient_ext4_headroom',
            'free_bytes': free_bytes,
            'needed_bytes': needed_bytes,
            'skipped_unresolved_dt_needed': skipped_dt,
        }

    copied = []
    for src in selected:
        rel = src.relative_to(optional_overlay_dir)
        dst = vendor_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        os.chmod(dst, 0o755 if rel.parts[0] == 'bin' else 0o644)
        copied.append(rel.as_posix())

    return {
        'applied': copied,
        'skipped_reason': None,
        'free_bytes_before': free_bytes,
        'needed_bytes': needed_bytes,
        'skipped_unresolved_dt_needed': skipped_dt,
    }


def pack_ext4_from_working_image(stock_vendor_path, out_img_path, mutator_fn):
    """Copy stock vendor.img (exact 320 MiB), mount via loop on Linux CI, apply mutator, verify e2fsck."""
    shutil.copy2(stock_vendor_path, out_img_path)
    actual = out_img_path.stat().st_size
    if actual != VENDOR_PARTITION_BYTES:
        raise ValueError(f'Unexpected stock vendor size {actual} != {VENDOR_PARTITION_BYTES}')

    subprocess.run(['e2fsck', '-pf', str(out_img_path)], check=False)
    with tempfile.TemporaryDirectory() as mnt_dir:
        subprocess.run(['mount', '-o', 'loop,rw', str(out_img_path), mnt_dir], check=True)
        try:
            result = mutator_fn(Path(mnt_dir))
        finally:
            subprocess.run(['sync'], check=False)
            subprocess.run(['umount', mnt_dir], check=True)

    subprocess.run(['e2fsck', '-fn', str(out_img_path)], check=True)
    return result


def build_vendor_arm64(
    stock_vendor_path,
    deliverables_dir,
    output_dir,
    mode='dual-abi',
    hal_overlay_dir=None,
    optional_media_overlay=None,
    system_image_path=None,
    synthetic_vendor_dir=None,
):
    if mode not in ('dual-abi', 'strict-arm64'):
        raise ValueError(f'Unsupported vendor mode: {mode}')

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    system_lib64_set = extract_system_lib64_set(system_image_path)

    suffix = '' if mode == 'dual-abi' else '-STRICT'
    out_img_name = f'vendor-ARM64{suffix}-EXPERIMENTAL.img'
    out_img = output_dir / out_img_name

    def mutate(vendor_root):
        # Step 1: Delete 32-bit .ko modules & install 39 stripped ELF64 .ko modules first to reclaim space
        installed_kos = install_arm64_kernel_modules(vendor_root, deliverables_dir)
        touched_rcs = update_amlogic_module_rcs(vendor_root, installed_kos)
        # Step 2: In strict-arm64 mode, remove ELF32 files while preserving .rc files for replaced ELF64 services
        overlay_rels = set(EXEC_SELINUX_LABELS)
        if hal_overlay_dir is not None and Path(hal_overlay_dir).is_dir():
            ovl_base = Path(hal_overlay_dir)
            overlay_rels.update(
                p.relative_to(ovl_base).as_posix() for p in ovl_base.rglob('*') if p.is_file()
            )
        pruned = apply_strict_arm64_pruning(vendor_root, overlay_rels) if mode == 'strict-arm64' else {}
        # Step 3: Install core 64-bit HAL overlay + Mali-450 r8p0
        copied_hals = apply_overlay(vendor_root, hal_overlay_dir)
        # Step 4: Install optional 64-bit media/stagefright prebuilts if free space and DT_NEEDED permit
        opt_result = apply_optional_overlay_if_space(
            vendor_root, optional_media_overlay, system_lib64_set=system_lib64_set,
        )
        update_vendor_props(vendor_root, mode)
        ko_rel_paths = [f'lib/modules/{name}' for name in installed_kos]
        labeled = apply_selinux_labels(vendor_root, copied_hals + opt_result['applied'] + ko_rel_paths)
        st = os.statvfs(vendor_root)
        free_after_bytes = st.f_bavail * st.f_frsize
        audit = audit_vendor_tree(vendor_root, mode, system_lib64_set)
        return {
            'copied_hal_overlay_files': copied_hals,
            'optional_media_overlay': opt_result,
            'installed_ko_count': len(installed_kos),
            'updated_amlogic_rcs': touched_rcs,
            'strict_pruning': pruned,
            'selinux_xattrs_applied': labeled,
            'free_bytes_after': free_after_bytes,
            'audit': audit,
        }

    if synthetic_vendor_dir is not None:
        stage_dir = Path(output_dir) / f'_synthetic_vendor_{mode}'
        if stage_dir.exists():
            shutil.rmtree(stage_dir)
        shutil.copytree(synthetic_vendor_dir, stage_dir)
        details = mutate(stage_dir)
        # Emit deterministic sparse-padded synthetic raw image placeholder for test sizing assertions
        out_img.write_bytes(b'EXT4SYNTHETIC' + b'\x00' * (1024 * 64))
    else:
        details = pack_ext4_from_working_image(Path(stock_vendor_path), out_img, mutate)
        if details['audit']['missing_required_arm64_hals']:
            raise ValueError(
                'Missing required ARM64 HALs in derived vendor: '
                + str(details['audit']['missing_required_arm64_hals'])
            )

    img_bytes = out_img.stat().st_size
    xz_path = output_dir / f'{out_img_name}.xz'
    if synthetic_vendor_dir is None:
        subprocess.run(['xz', '-T0', '-6', '-k', '-f', str(out_img)], check=True)
        img_sha = hashlib.sha256()
        with out_img.open('rb') as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                img_sha.update(chunk)
        img_sha_hex = img_sha.hexdigest()
        xz_sha = hashlib.sha256()
        with xz_path.open('rb') as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                xz_sha.update(chunk)
        xz_sha_hex = xz_sha.hexdigest()
        xz_bytes = xz_path.stat().st_size
    else:
        img_sha_hex = hashlib.sha256(out_img.read_bytes()).hexdigest()
        xz_sha_hex = None
        xz_bytes = 0

    report = {
        'stage': 'android10-arm64-vendor',
        'vendor_mode': mode,
        'output_image': out_img.name,
        'output_image_bytes': img_bytes,
        'partition_budget_bytes': VENDOR_PARTITION_BYTES,
        'fits_320mib_partition': img_bytes <= VENDOR_PARTITION_BYTES,
        'output_image_sha256': img_sha_hex,
        'output_xz': xz_path.name if xz_sha_hex else None,
        'output_xz_bytes': xz_bytes,
        'output_xz_sha256': xz_sha_hex,
        'details': details,
        'ready_for_flash': False,
        'device_tested': False,
    }
    audit_path = output_dir / (
        'vendor-arm64-audit.json' if mode == 'dual-abi' else 'vendor-arm64-strict-audit.json'
    )
    audit_path.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    return report


def audit_overlays_against_system(
    hal_overlay_dir,
    optional_media_overlay=None,
    system_image_path=None,
    output_dir=None,
):
    """Audit core ELF64 HALs and optional media prebuilts against real system.img without requiring vendor.img."""
    system_lib64_set = extract_system_lib64_set(system_image_path)
    with tempfile.TemporaryDirectory() as td:
        stage_root = Path(td)
        copied_core = apply_overlay(stage_root, hal_overlay_dir)
        core_audit = audit_vendor_tree(stage_root, 'overlay-only', system_lib64_set)
        if core_audit['missing_required_arm64_hals']:
            raise ValueError(
                'Missing required ARM64 HALs in overlay: '
                + str(core_audit['missing_required_arm64_hals'])
            )
        opt_res = apply_optional_overlay_if_space(
            stage_root,
            optional_media_overlay,
            reserve_bytes=0,
            system_lib64_set=system_lib64_set,
        )
        final_audit = audit_vendor_tree(stage_root, 'overlay-with-optional', system_lib64_set)

    report = {
        'stage': 'android10-arm64-hal-system-audit',
        'system_lib64_count': len(system_lib64_set),
        'core_overlay_files': copied_core,
        'core_elf64_count': core_audit['elf64_count'],
        'core_missing_dt_needed': core_audit['missing_dt_needed_elf64'],
        'core_elf64_needed': {
            e['path']: e['needed'] for e in core_audit['elf64_files']
        },
        'optional_media_accepted': opt_res['applied'],
        'optional_media_skipped_dt_needed': opt_res.get('skipped_unresolved_dt_needed', {}),
        'optional_media_skipped_reason': opt_res.get('skipped_reason'),
        'final_missing_dt_needed': final_audit['missing_dt_needed_elf64'],
        'ready_for_flash': False,
        'device_tested': False,
    }
    if output_dir is not None:
        out_path = Path(output_dir) / 'hal-system-audit.json'
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-vendor', type=Path)
    parser.add_argument('--synthetic-vendor-dir', type=Path)
    parser.add_argument('--deliverables-dir', type=Path, default=ddbr_arm64.DEFAULT_DELIVERABLES)
    parser.add_argument('--hal-overlay-dir', type=Path)
    parser.add_argument('--optional-media-overlay', type=Path)
    parser.add_argument('--system', type=Path)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--vendor-mode', choices=('dual-abi', 'strict-arm64'), default='dual-abi')
    parser.add_argument('--audit-overlays-only', action='store_true')
    args = parser.parse_args()

    if args.audit_overlays_only:
        if args.hal_overlay_dir is None:
            parser.error('--audit-overlays-only requires --hal-overlay-dir')
        report = audit_overlays_against_system(
            hal_overlay_dir=args.hal_overlay_dir,
            optional_media_overlay=args.optional_media_overlay,
            system_image_path=args.system,
            output_dir=args.output_dir,
        )
        print(json.dumps(report, indent=2))
        return 0

    if args.stock_vendor is None and args.synthetic_vendor_dir is None:
        parser.error('Provide either --stock-vendor or --synthetic-vendor-dir')

    report = build_vendor_arm64(
        stock_vendor_path=args.stock_vendor,
        deliverables_dir=args.deliverables_dir,
        output_dir=args.output_dir,
        mode=args.vendor_mode,
        hal_overlay_dir=args.hal_overlay_dir,
        optional_media_overlay=args.optional_media_overlay,
        system_image_path=args.system,
        synthetic_vendor_dir=args.synthetic_vendor_dir,
    )
    print(json.dumps(report, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
