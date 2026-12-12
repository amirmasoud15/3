#!/usr/bin/env python3
"""Build a 100% 64-bit Android 10 ARM64 ramdisk (static ELF64 /init + Q RC + 39 ELF64 .ko modules)
and pack a 16 MiB DDBR-compatible experimental boot.img (`boot-ARM64-android10-EXPERIMENTAL.img`).

Zero external pip dependencies (Python 3.9+ stdlib only). Never touches /dev/... or flashes devices.
Output remains `ready_for_flash=false` / `device_tested=false` until validated on hardware.
"""
import argparse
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

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import align_arm32_ramdisk_boot as align_common  # noqa: E402
import build_ddbr_arm64_boot_from_git as ddbr_arm64  # noqa: E402
import patch_emmc_boot_dump as emmc_patch  # noqa: E402
import repartition_emmc_dump as repart  # noqa: E402
import stock_arm64_kernel as arm64_k  # noqa: E402
from reconcile_android10_ramdisk import reconcile as reconcile_q_rc  # noqa: E402

STOCK_BOOT_SHA256 = '90e23cfff387d53c78fde95276c24d87a0b6baef3de97cc2241ca37336c13a47'
STOCK_BOOT_SIZE = 16777216
EXPANDED_BOOT_SIZE = 30 * 1024 * 1024  # 31457280 bytes
BOOT_SIZE = EXPANDED_BOOT_SIZE
EM_ARM = 40
EM_AARCH64 = 183
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3

UEVENTD_AMLOGIC_ADDITIONS = [
    '/dev/mali*               0666   system     graphics',
    '/dev/ion                 0666   system     graphics',
    '/dev/ge2d                0666   system     graphics',
    '/dev/amvideo*            0666   system     media',
    '/dev/v4l*                0660   system     camera',
    '/dev/dvb*                0660   media      system',
    '/dev/cec                 0660   system     system',
]

AMLOGIC_FSTAB_FALLBACK = """# Amlogic GXLX2 (p291) Android 10 fallback fstab
/dev/block/system         /system      ext4    ro,barrier=1,inode_readahead_blks=8    wait
/dev/block/vendor         /vendor      ext4    ro,barrier=1,inode_readahead_blks=8    wait
/dev/block/odm            /odm         ext4    ro,barrier=1,inode_readahead_blks=8    wait,nofail
/dev/block/product        /product     ext4    ro,barrier=1,inode_readahead_blks=8    wait,nofail
/dev/block/cache          /cache       ext4    noatime,nosuid,nodev,barrier=1         wait,check
/dev/block/metadata       /metadata    ext4    noatime,nosuid,nodev,barrier=1         wait,check
/dev/block/data           /data        ext4    noatime,nosuid,nodev,barrier=1         wait,check
"""


def parse_elf_summary(data):
    """Pure-Python ELF32/ELF64 summary (no pyelftools required)."""
    if len(data) < 64 or data[:4] != b'\x7fELF':
        return None
    ei_class = data[4]
    ei_data = data[5]
    if ei_data != 1:
        raise ValueError(f'Unsupported ELF endianness: {ei_data}')
    if ei_class == 1:
        e_type, e_machine = struct.unpack_from('<HH', data, 16)
        e_phoff, = struct.unpack_from('<I', data, 28)
        e_phentsize, e_phnum = struct.unpack_from('<HH', data, 42)
        bits = 32
    elif ei_class == 2:
        e_type, e_machine = struct.unpack_from('<HH', data, 16)
        e_phoff, = struct.unpack_from('<Q', data, 32)
        e_phentsize, e_phnum = struct.unpack_from('<HH', data, 54)
        bits = 64
    else:
        raise ValueError(f'Unsupported ELF class: {ei_class}')

    ph_types = []
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        if off + 4 > len(data):
            break
        p_type, = struct.unpack_from('<I', data, off)
        ph_types.append(p_type)

    return {
        'bits': bits,
        'e_type': e_type,
        'e_machine': e_machine,
        'has_interp': PT_INTERP in ph_types,
        'has_dynamic': PT_DYNAMIC in ph_types,
        'ph_count': len(ph_types),
    }


def verify_static_arm64_init(init_bytes):
    """Strictly verify /init is a static ELF64 AArch64 executable with zero PT_INTERP/PT_DYNAMIC."""
    info = parse_elf_summary(init_bytes)
    if info is None:
        raise ValueError('/init is not an ELF binary')
    if info['bits'] != 64 or info['e_machine'] != EM_AARCH64:
        raise ValueError(
            f"/init must be ELF64 EM_AARCH64 (183), got ELF{info['bits']} e_machine={info['e_machine']}"
        )
    if info['has_interp']:
        raise ValueError('/init must be statically linked (PT_INTERP is forbidden in stage-1 /init)')
    if info['has_dynamic']:
        raise ValueError('/init must be statically linked (PT_DYNAMIC is forbidden in stage-1 /init)')
    return info


def parse_cpio_newc(raw):
    """Parse SVR4 newc CPIO archive into ordered list of entry dicts."""
    entries = []
    offset = 0
    while raw[offset:offset + 6] in (b'070701', b'070702'):
        header = raw[offset:offset + 110]
        if len(header) != 110:
            raise ValueError('Truncated CPIO header')
        vals = [int(header[6 + i * 8:14 + i * 8], 16) for i in range(13)]
        ino, mode, uid, gid, nlink, mtime, filesize, devmajor, devminor, rdevmajor, rdevminor, namesize, check = vals
        if not 1 <= namesize <= 4096 or offset + 110 + namesize > len(raw):
            raise ValueError('Invalid CPIO namesize')
        name = raw[offset + 110:offset + 110 + namesize - 1].decode('ascii').removeprefix('./')
        start = (offset + 110 + namesize + 3) & ~3
        if start + filesize > len(raw):
            raise ValueError('Invalid CPIO filesize')
        if name == 'TRAILER!!!':
            return entries
        if name.startswith('/') or '..' in PurePosixPath(name).parts:
            raise ValueError(f'Unsafe CPIO entry path: {name!r}')
        entries.append({
            'name': name,
            'mode': mode,
            'uid': uid,
            'gid': gid,
            'mtime': mtime,
            'data': raw[start:start + filesize],
        })
        offset = (start + filesize + 3) & ~3
    raise ValueError('Missing CPIO TRAILER!!!')


def build_cpio_newc(entries):
    """Serialize entry dicts into deterministic SVR4 newc CPIO bytes."""
    out = bytearray()
    ino = 1000
    for entry in entries:
        name = entry['name'].lstrip('/')
        if not name:
            continue
        name_bytes = name.encode('ascii') + b'\x00'
        data = entry['data']
        mode = entry['mode']
        uid = entry.get('uid', 0)
        gid = entry.get('gid', 0)
        nlink = 2 if stat.S_ISDIR(mode) else 1
        filesize = 0 if stat.S_ISDIR(mode) else len(data)
        hdr = (
            '070701'
            f'{ino:08x}{mode:08x}{uid:08x}{gid:08x}{nlink:08x}{0:08x}'
            f'{filesize:08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(name_bytes):08x}{0:08x}'
        ).encode('ascii')
        out.extend(hdr)
        out.extend(name_bytes)
        while len(out) & 3:
            out.append(0)
        if filesize:
            out.extend(data)
            while len(out) & 3:
                out.append(0)
        ino += 1

    trailer_name = b'TRAILER!!!\x00'
    hdr = (
        '070701'
        f'{0:08x}{0:08x}{0:08x}{0:08x}{1:08x}{0:08x}'
        f'{0:08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(trailer_name):08x}{0:08x}'
    ).encode('ascii')
    out.extend(hdr)
    out.extend(trailer_name)
    while len(out) & 3:
        out.append(0)
    return bytes(out)


def reconcile_q_root_init_rc(q_init_rc_bytes):
    """Adapt Android 10 rootdir/init.rc cleanly for A-only non-SAR + Amlogic."""
    text = q_init_rc_bytes.decode('utf-8')
    lines = text.splitlines(keepends=True)
    out = []
    removed_zygote_import = False
    has_system_ueventd = False
    for line in lines:
        stripped = line.strip()
        if stripped == 'import /init.${ro.zygote}.rc':
            removed_zygote_import = True
            continue
        if stripped.startswith('service ueventd /system/bin/ueventd'):
            has_system_ueventd = True
        out.append(line)
    if not removed_zygote_import:
        raise ValueError('Expected Android 10 rootdir/init.rc to contain import /init.${ro.zygote}.rc')
    if not has_system_ueventd:
        raise ValueError('Expected Android 10 rootdir/init.rc to define service ueventd /system/bin/ueventd')
    return ''.join(out).encode('utf-8')


def update_ueventd_rc(stock_ueventd_bytes):
    """Preserve stock ueventd.rc and ensure Mali/ION/GE2D/VPU device node permissions are present."""
    text = stock_ueventd_bytes.decode('utf-8', errors='replace')
    existing = {line.split()[0] for line in text.splitlines() if line.strip() and not line.lstrip().startswith('#')}
    additions = [rule for rule in UEVENTD_AMLOGIC_ADDITIONS if rule.split()[0] not in existing]
    if additions:
        if not text.endswith('\n'):
            text += '\n'
        text += '\n# Added for 64-bit Mali-450 r8p0 & Amlogic media/VPU nodes\n'
        text += '\n'.join(additions) + '\n'
    return text.encode('utf-8')


def unpack_stock_boot_header_and_sections(stock_boot_bytes):
    if len(stock_boot_bytes) < 2048 or stock_boot_bytes[:8] != b'ANDROID!':
        raise ValueError('Invalid ANDROID! boot header')
    fields = struct.unpack_from('<9I', stock_boot_bytes, 8)
    ks, ka, rs, ra, ss, sa, tags, page, version = fields
    if page != 2048 or version != 1:
        raise ValueError(f'Unexpected stock boot page={page} version={version}')
    cmdline = stock_boot_bytes[64:576].split(b'\x00', 1)[0].decode('ascii', errors='replace')
    os_ver, hdr_size = struct.unpack_from('<2I', stock_boot_bytes, 576 + 1024)
    k_off = page
    r_off = k_off + ((ks + page - 1) // page) * page
    s_off = r_off + ((rs + page - 1) // page) * page
    ramdisk_gz = stock_boot_bytes[r_off:r_off + rs]
    second = stock_boot_bytes[s_off:s_off + ss]
    ramdisk_cpio = gzip.decompress(ramdisk_gz)
    return {
        'kernel_size': ks,
        'kernel_addr': ka,
        'ramdisk_size': rs,
        'ramdisk_addr': ra,
        'second_size': ss,
        'second_addr': sa,
        'tags_addr': tags,
        'page_size': page,
        'header_version': version,
        'os_version': os_ver,
        'header_size': hdr_size,
        'cmdline': cmdline,
        'ramdisk_cpio': ramdisk_cpio,
        'second': second,
        'raw_header_template': stock_boot_bytes[:page],
    }


def pack_arm64_boot_image(
    template_header,
    kernel_payload,
    ramdisk_gz,
    second_dtb,
    page_size=2048,
    boot_size=EXPANDED_BOOT_SIZE,
    kernel_format='raw',
):
    """Pack raw ARM64 Image (or legacy Image.gz) + 64-bit ramdisk.gz + multidtb into DDBR boot.img."""
    raw_image, k_meta = arm64_k.unpack_arm64_kernel_payload(kernel_payload)
    if kernel_format == 'raw':
        if k_meta['compressed']:
            kernel_blob = raw_image
        else:
            kernel_blob = kernel_payload
    elif kernel_format in ('gz', 'gzip', 'image_gz'):
        if not k_meta['compressed']:
            raise ValueError(f'kernel_format={kernel_format!r} requires gzipped Image.gz input')
        kernel_blob = kernel_payload
    else:
        raise ValueError(f'Unsupported kernel_format={kernel_format!r}')

    if len(template_header) != page_size or template_header[:8] != b'ANDROID!':
        raise ValueError('Invalid header template')

    hdr = bytearray(template_header)
    header_version = struct.unpack_from('<I', hdr, 40)[0]
    struct.pack_into('<I', hdr, 8, len(kernel_blob))
    struct.pack_into('<I', hdr, 16, len(ramdisk_gz))
    struct.pack_into('<I', hdr, 24, len(second_dtb))

    # Recompute Android boot v1 SHA-1 ID digest (offset 576, 20 bytes padded to 32 bytes)
    digest = hashlib.sha1()
    for blob in (kernel_blob, ramdisk_gz, second_dtb):
        digest.update(blob)
        digest.update(struct.pack('<I', len(blob)))
    if header_version >= 1:
        digest.update(struct.pack('<I', 0))
    hdr[576:576 + 32] = digest.digest().ljust(32, b'\x00')

    def pad(blob):
        rem = len(blob) % page_size
        return blob + (b'\x00' * (page_size - rem) if rem else b'')

    packed = bytes(hdr) + pad(kernel_blob) + pad(ramdisk_gz) + pad(second_dtb)
    if len(packed) > boot_size:
        raise ValueError(f'Packed boot payload exceeds {boot_size} byte limit: {len(packed)} > {boot_size}')
    return packed + b'\x00' * (boot_size - len(packed)), len(packed)


def read_system_q_files(system_image=None, system_rc_dir=None):
    """Read Android 10 system RC and binary ELF metadata from slim system.img or local test dir."""
    required_rcs = (
        '/etc/init/apex-setup.rc',
        '/etc/init/init.treble-environ.rc',
        '/etc/init/zygote/init.zygote64_32.rc',
    )
    required_bins = (
        ('/bin/init', 64, EM_AARCH64),
        ('/bin/app_process64', 64, EM_AARCH64),
        ('/bin/app_process32', 32, EM_ARM),
        ('/bin/bootstrap/linker64', 64, EM_AARCH64),
    )

    if system_rc_dir is not None:
        base = Path(system_rc_dir)
        rcs = {p: (base / p.lstrip('/')).read_bytes() for p in required_rcs}
        bins = {}
        for p, bits, mach in required_bins:
            fpath = base / p.lstrip('/')
            if fpath.is_file():
                info = parse_elf_summary(fpath.read_bytes())
                if not info or info['bits'] != bits or info['e_machine'] != mach:
                    raise ValueError(f'System binary ABI mismatch: {p}')
                bins[p] = info
        uev_path = base / 'bin' / 'ueventd'
        if uev_path.is_symlink():
            target = os.readlink(uev_path)
            if PurePosixPath(target).name != 'init' or '/bin/init' not in bins:
                raise ValueError(f'Unexpected /bin/ueventd symlink target: {target!r}')
            bins['/bin/ueventd'] = {'symlink_target': target, 'resolved_elf': bins['/bin/init']}
        elif uev_path.is_file():
            info = parse_elf_summary(uev_path.read_bytes())
            if not info or info['bits'] != 64 or info['e_machine'] != EM_AARCH64:
                raise ValueError('System binary ABI mismatch: /bin/ueventd')
            bins['/bin/ueventd'] = info
        return rcs, bins

    from firmware_intake import read_metadata
    rcs = {p: read_metadata(system_image, p) for p in required_rcs}
    bins = {}
    for p, bits, mach in required_bins:
        info = parse_elf_summary(read_metadata(system_image, p))
        if not info or info['bits'] != bits or info['e_machine'] != mach:
            raise ValueError(f'System binary ABI mismatch: {p}')
        bins[p] = info

    debugfs_bin = shutil.which('debugfs') or '/sbin/debugfs'
    stat_res = subprocess.run(
        [debugfs_bin, '-R', 'stat /bin/ueventd', str(system_image)],
        capture_output=True, text=True, check=False,
    )
    if stat_res.returncode != 0:
        raise ValueError('Missing /bin/ueventd in system image')
    if 'Type: symlink' in stat_res.stdout:
        m = re.search(r'Fast link dest:\s*"([^"]+)"', stat_res.stdout)
        target = m.group(1) if m else read_metadata(system_image, '/bin/ueventd').decode('utf-8', errors='replace').strip('\x00\n')
        if PurePosixPath(target).name != 'init':
            raise ValueError(f'Unexpected /bin/ueventd symlink target: {target!r}')
        bins['/bin/ueventd'] = {'symlink_target': target, 'resolved_elf': bins['/bin/init']}
    else:
        info = parse_elf_summary(read_metadata(system_image, '/bin/ueventd'))
        if not info or info['bits'] != 64 or info['e_machine'] != EM_AARCH64:
            raise ValueError('System binary ABI mismatch: /bin/ueventd')
        bins['/bin/ueventd'] = info
    return rcs, bins


def build_arm64_android10_ramdisk_and_boot(
    stock_boot_path,
    first_stage_init_path,
    q_init_rc_path,
    deliverables_dir,
    output_dir,
    system_image_path=None,
    system_rc_dir=None,
    allow_synthetic=False,
    include_ramdisk_modules=False,
    boot_size=EXPANDED_BOOT_SIZE,
    kernel_format='raw',
    dtb_boot_mib=None,
    dtb_system_mib=None,
):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    stock_boot_bytes = Path(stock_boot_path).read_bytes()
    stock_sha = hashlib.sha256(stock_boot_bytes).hexdigest()
    if not allow_synthetic and stock_sha != STOCK_BOOT_SHA256:
        raise ValueError(f'Stock boot SHA-256 mismatch: {stock_sha}')

    init_bytes = Path(first_stage_init_path).read_bytes()
    init_elf = verify_static_arm64_init(init_bytes)
    q_init_rc_bytes = Path(q_init_rc_path).read_bytes()

    if system_image_path is None and system_rc_dir is None:
        raise ValueError('Either --system or --system-rc-dir must be provided')
    sys_rcs, sys_bins = read_system_q_files(system_image_path, system_rc_dir)

    boot_parts = unpack_stock_boot_header_and_sections(stock_boot_bytes)
    stock_entries = parse_cpio_newc(boot_parts['ramdisk_cpio'])
    by_name = {e['name']: e for e in stock_entries}

    # Patch `second` multi-DTB `/partitions` sizes when targeting expanded eMMC partitions (e.g. 30M boot / 2.5G system)
    second_dtb = boot_parts['second']
    dtb_patch_info = None
    explicit_dtb = dtb_boot_mib is not None or dtb_system_mib is not None
    eff_boot_mib = dtb_boot_mib if dtb_boot_mib is not None else (30 if boot_size == EXPANDED_BOOT_SIZE else None)
    eff_sys_mib = dtb_system_mib if dtb_system_mib is not None else (2560 if boot_size == EXPANDED_BOOT_SIZE else None)
    if eff_boot_mib is not None or eff_sys_mib is not None:
        target_sizes = {}
        if eff_boot_mib is not None:
            target_sizes['boot'] = int(eff_boot_mib) * 1024 * 1024
        if eff_sys_mib is not None:
            target_sizes['system'] = int(eff_sys_mib) * 1024 * 1024
        try:
            second_dtb, dtb_patch_info = repart.patch_dtb_container(second_dtb, target_sizes)
        except ValueError:
            if explicit_dtb or not allow_synthetic:
                raise
            dtb_patch_info = {'skipped_synthetic_stub': True}

    # Reconcile init.environ.rc (remove Pie BOOTCLASSPATH/SYSTEMSERVERCLASSPATH) and validate Q RC files
    reconciled_env = reconcile_q_rc(
        by_name['init.rc']['data'],
        by_name['init.environ.rc']['data'],
        sys_rcs['/etc/init/apex-setup.rc'],
        sys_rcs['/etc/init/init.treble-environ.rc'],
        sys_rcs['/etc/init/zygote/init.zygote64_32.rc'],
    )
    q_root_rc_bytes = reconcile_q_root_init_rc(q_init_rc_bytes)
    updated_ueventd_rc = update_ueventd_rc(by_name['ueventd.rc']['data'])

    # Load and verify 4.9.113 ARM64 deliverables (kernel Image.gz + 39 stripped ELF64 .ko modules)
    with tempfile.TemporaryDirectory() as tmp_unpack:
        unpack_path = Path(tmp_unpack)
        loaded = ddbr_arm64.load_and_verify_arm64_deliverables(deliverables_dir, unpack_path)
        kernel_gz = loaded['image_gz_bytes']
        mod_files = sorted((unpack_path / 'modules').glob('*.ko'))

        # Assemble clean 64-bit Android 10 ramdisk CPIO entries
        new_entries = []
        seen = set()
        drop_entries = {'sbin/charger', 'init.zygote32.rc', 'init.recovery.amlogic.rc'}
        for entry in stock_entries:
            name = entry['name']
            if name in drop_entries:
                continue
            item = dict(entry)
            if name == 'init':
                item['data'] = init_bytes
                item['mode'] = 0o100750
            elif name == 'init.rc':
                item['data'] = q_root_rc_bytes
                item['mode'] = 0o100750
            elif name == 'init.environ.rc':
                item['data'] = reconciled_env['init.environ.rc']
                item['mode'] = 0o100750
            elif name == 'ueventd.rc':
                item['data'] = updated_ueventd_rc
                item['mode'] = 0o100644
            elif name == 'sbin/ueventd':
                item['data'] = b'/system/bin/ueventd'
                item['mode'] = 0o120750
            elif name == 'sbin/watchdogd':
                item['data'] = b'../init'
                item['mode'] = 0o120750
            new_entries.append(item)
            seen.add(name)

        # Ensure /fstab.amlogic fallback exists in ramdisk root
        if 'fstab.amlogic' not in seen:
            new_entries.append({
                'name': 'fstab.amlogic',
                'mode': 0o100644,
                'uid': 0,
                'gid': 0,
                'data': AMLOGIC_FSTAB_FALLBACK.encode('utf-8'),
            })
            seen.add('fstab.amlogic')

        # Ensure Android 10 stage-1 / mount-namespace directories exist in ramdisk rootfs
        required_android10_dirs = (
            'apex',
            'debug_ramdisk',
            'config',
            'mnt',
            'mnt/vendor',
            'mnt/product',
            'mnt/runtime',
            'mnt/runtime/default',
            'mnt/runtime/read',
            'mnt/runtime/write',
            'mnt/runtime/full',
            'mnt/runtime/full/self',
            'lib',
            'lib/modules',
        )
        ensured_dirs = []
        for d in required_android10_dirs:
            if d not in seen:
                new_entries.append({'name': d, 'mode': 0o040755, 'uid': 0, 'gid': 0, 'data': b''})
                seen.add(d)
                ensured_dirs.append(d)

        # Stage ELF64 .ko modules in ramdisk ONLY when explicitly requested; by default all
        # modules load from vendor.img:/lib/modules/, saving ~3.4 MiB gz / ~5.8 MiB RAM.
        staged_ko_count = 0
        if include_ramdisk_modules:
            for mod_path in mod_files:
                rel = f'lib/modules/{mod_path.name}'
                if rel in seen:
                    new_entries = [e for e in new_entries if e['name'] != rel]
                new_entries.append({
                    'name': rel,
                    'mode': 0o100644,
                    'uid': 0,
                    'gid': 0,
                    'data': mod_path.read_bytes(),
                })
                seen.add(rel)
                staged_ko_count += 1

    # Strict ELF audit on EVERY single entry inside the 64-bit ramdisk
    elf32_files = []
    elf64_files = []
    for entry in new_entries:
        if stat.S_ISREG(entry['mode']) and entry['data'].startswith(b'\x7fELF'):
            info = parse_elf_summary(entry['data'])
            if info['bits'] == 32:
                elf32_files.append(entry['name'])
            elif info['bits'] == 64:
                elf64_files.append({'name': entry['name'], 'e_machine': info['e_machine'], 'bytes': len(entry['data'])})

    if elf32_files:
        raise ValueError(f'32-bit ELF binaries forbidden in 64-bit ramdisk: {elf32_files}')
    if not any(x['name'] == 'init' for x in elf64_files):
        raise ValueError('Missing ELF64 /init in assembled ramdisk')

    ramdisk_cpio = build_cpio_newc(new_entries)
    ramdisk_gz = gzip.compress(ramdisk_cpio, compresslevel=9, mtime=0)
    raw_kernel, _ = arm64_k.unpack_arm64_kernel_payload(kernel_gz)
    packed_kernel = raw_kernel if kernel_format == 'raw' else kernel_gz
    boot_img, used_bytes = pack_arm64_boot_image(
        boot_parts['raw_header_template'],
        packed_kernel,
        ramdisk_gz,
        second_dtb,
        page_size=boot_parts['page_size'],
        boot_size=boot_size,
        kernel_format=kernel_format,
    )

    ramdisk_out = output_dir / 'ramdisk-ARM64-android10.cpio.gz'
    boot_out = output_dir / 'boot-ARM64-android10-EXPERIMENTAL.img'
    report_out = output_dir / 'boot-arm64-android10-report.json'
    ramdisk_out.write_bytes(ramdisk_gz)
    boot_out.write_bytes(boot_img)

    report = {
        'stage': 'android10-arm64-ramdisk-and-boot',
        'architecture': 'arm64',
        'kernel_version': '4.9.113',
        'stock_boot_sha256': stock_sha,
        'first_stage_init': {
            'path': '/init',
            'sha256': hashlib.sha256(init_bytes).hexdigest(),
            'size_bytes': len(init_bytes),
            'elf': init_elf,
        },
        'ramdisk': {
            'file': ramdisk_out.name,
            'sha256': hashlib.sha256(ramdisk_gz).hexdigest(),
            'gzip_bytes': len(ramdisk_gz),
            'cpio_bytes': len(ramdisk_cpio),
            'entry_count': len(new_entries),
            'elf32_count': len(elf32_files),
            'elf64_count': len(elf64_files),
            'include_ramdisk_modules': bool(include_ramdisk_modules),
            'staged_ko_count': staged_ko_count,
            'ensured_android10_dirs': ensured_dirs,
            'dropped_legacy_entries': sorted(drop_entries),
            'reconciled_rc_files': ['init.rc', 'init.environ.rc', 'ueventd.rc', 'fstab.amlogic'],
        },
        'boot_image': {
            'file': boot_out.name,
            'sha256': hashlib.sha256(boot_img).hexdigest(),
            'total_bytes': len(boot_img),
            'used_padded_bytes': used_bytes,
            'spare_bytes': boot_size - used_bytes,
            'kernel_format': 'raw-Image' if kernel_format == 'raw' else 'Image.gz',
            'kernel_bytes': len(packed_kernel),
            'kernel_gz_bytes': len(kernel_gz),
            'second_multidtb_bytes': len(second_dtb),
            'second_dtb_patched': dtb_patch_info,
            'cmdline': boot_parts['cmdline'],
        },
        'system_binaries_verified': sys_bins,
        'ready_for_flash': False,
        'device_tested': False,
    }
    report_out.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-boot', type=Path, required=True)
    parser.add_argument('--first-stage-init', type=Path, required=True)
    parser.add_argument('--q-init-rc', type=Path, required=True)
    parser.add_argument('--deliverables-dir', type=Path, default=ddbr_arm64.DEFAULT_DELIVERABLES)
    parser.add_argument('--system', type=Path)
    parser.add_argument('--system-rc-dir', type=Path)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--allow-synthetic', action='store_true')
    parser.add_argument('--include-ramdisk-modules', action='store_true',
                        help='Also embed all ELF64 .ko modules under /lib/modules in ramdisk (default: false; load from /vendor/lib/modules)')
    parser.add_argument('--boot-size', type=int, default=EXPANDED_BOOT_SIZE,
                        help=f'Output boot partition image size in bytes (default: {EXPANDED_BOOT_SIZE} = 30 MiB)')
    parser.add_argument('--kernel-format', choices=('raw', 'gz'), default='raw',
                        help='Pack raw uncompressed Image (IH_COMP_NONE, default) or legacy Image.gz')
    parser.add_argument('--dtb-boot-mib', type=int, help='Override /partitions/boot/size MiB in second multi-DTB')
    parser.add_argument('--dtb-system-mib', type=int, help='Override /partitions/system/size MiB in second multi-DTB')
    args = parser.parse_args()

    report = build_arm64_android10_ramdisk_and_boot(
        stock_boot_path=args.stock_boot,
        first_stage_init_path=args.first_stage_init,
        q_init_rc_path=args.q_init_rc,
        deliverables_dir=args.deliverables_dir,
        output_dir=args.output_dir,
        system_image_path=args.system,
        system_rc_dir=args.system_rc_dir,
        allow_synthetic=args.allow_synthetic,
        include_ramdisk_modules=args.include_ramdisk_modules,
        boot_size=args.boot_size,
        kernel_format=args.kernel_format,
        dtb_boot_mib=args.dtb_boot_mib,
        dtb_system_mib=args.dtb_system_mib,
    )
    print(json.dumps(report, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
