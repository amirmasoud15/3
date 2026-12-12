#!/usr/bin/env python3
"""Safely patch a stock /ddbr/BACKUP-arm-64-emmc.img(.gz) into a NEW experimental Android 10 ARM64 dump.

Python 3.9+ and Linux e2fsprogs (`debugfs`, `mke2fs`, `tune2fs`, `e2fsck`) required.
Never touches block devices (`/dev/...`), never modifies the original backup, and never flashes.
Replaces ONLY: `boot` (16 MiB), `system` (1536 MiB), `vendor` (320 MiB), fresh sparse `cache` & `data`,
and zeroes `metadata` + the first 2048 bytes of `misc`. All protected partitions (`bootloader`, `env`,
`logo`, `recovery`, `dtbo`, `vbmeta`, `tee`, `odm`, `product`, `reserved`, `rsv`, `cri_data`, `param`)
are preserved byte-for-byte and verified via full gzip round-trip SHA-256 readback.

Default invocation runs preflight verification only; creating output requires BOTH:
  --build-untested --reset-data-and-cache
"""
import argparse
import contextlib
import gzip
import hashlib
import json
import lzma
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.request
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_android10_arm64_ramdisk_boot as rboot  # noqa: E402
from make_lineage_dump import data_policy, digest_range, fresh_ext4, open_regular, preserved_ranges, tool  # noqa: E402
import stock_arm64_kernel as arm64_k  # noqa: E402

CHUNK = 4 * 1024 * 1024
VERSION = 'android10-arm64-dump-patcher-1.1'
PINNED_SLIM_SYSTEM_SHA256 = '50235314a67f6aa2a77500a61b59c73f31f18edc9af7656503912147013ba046'
TRUSTED_RELEASE_PREFIX = 'https://github.com/amirmasoud15/3/releases/download/'
TRUSTED_RELEASES_API = 'https://api.github.com/repos/amirmasoud15/3/releases?per_page=25'
TRUSTED_DOWNLOAD_HOSTS = ('github.com', 'release-assets.githubusercontent.com', 'objects.githubusercontent.com')

PROTECTED_STOCK_MD5 = {
    'bootloader': (4194304, 'd2eb57658e48cf68ec822723c8f162ec'),
    'logo': (8388608, 'a762f17eee3e55b07919e4e6d5fe2748'),
    'dtbo': (8388608, '40e234792c60859200f85ac1b3e72c6e'),
    'recovery': (25165824, 'c7578649bed1ff44f7111e25ff54358d'),
    'vbmeta': (2097152, 'b2d1236c286a3c0704224fe4105eca49'),
}


def load_layout(layout_path=None):
    path = Path(layout_path) if layout_path else (ROOT / 'config' / 'stock-emmc-layout.json')
    return json.loads(path.read_text(encoding='utf-8'))


def sha256_file(path):
    with open_regular(path) as stream:
        return digest_range(stream, 0, os.fstat(stream.fileno()).st_size)


@contextlib.contextmanager
def decoded(source):
    source.seek(0)
    magic = source.read(2)
    source.seek(0)
    if magic == b'\x1f\x8b':
        with gzip.GzipFile(fileobj=source, mode='rb') as stream:
            yield stream
    else:
        yield source


def mpt_check(data, layout, total):
    if total != layout['backup_bytes'] or len(data) < 24 or data[:4] != b'MPT\0':
        raise ValueError('Wrong backup length or missing Amlogic MPT magic')
    version = data[4:16].split(b'\0', 1)[0].decode('ascii')
    count, checksum = struct.unpack_from('<II', data, 16)
    if version != layout['mpt_version'] or count != len(layout['partitions']) or not 1 <= count <= 32:
        raise ValueError('Unsupported or mismatched MPT version/partition count')
    if len(data) != 24 + count * 40:
        raise ValueError('Truncated MPT table')
    raw = data[24:]
    words = struct.unpack('<' + 'I' * (len(raw) // 4), raw)
    actual = (sum(words[:10]) * count if version == '01.00.00' else sum(words)) & 0xffffffff
    if actual != checksum:
        raise ValueError('MPT checksum mismatch')
    entries = []
    for i in range(count):
        name, size, offset, flags = struct.unpack_from('<16sQQI', raw, i * 40)
        entries.append({
            'name': name.split(b'\0', 1)[0].decode('ascii'),
            'offset_bytes': offset,
            'size_bytes': size,
            'flags': flags,
        })
    if entries != layout['partitions']:
        raise ValueError('Partition table layout differs from expected stock MPT; repartitioning is forbidden')
    return {p['name']: p for p in entries}


def update_ranges(chunk, offset, ranges, hashes):
    for i, (start, size) in enumerate(ranges):
        lo = max(start, offset)
        hi = min(start + size, offset + len(chunk))
        if lo < hi:
            hashes[i].update(chunk[lo - offset:hi - offset])


def planned_regions(layout):
    p = {v['name']: v for v in layout['partitions']}
    changed = [(p[n]['offset_bytes'], p[n]['size_bytes']) for n in ('boot', 'system', 'vendor', 'cache', 'metadata', 'data')]
    changed.append((p['misc']['offset_bytes'], 2048))
    return sorted(changed), preserved_ranges(layout['backup_bytes'], changed)


def inspect_backup_input(source, layout, protected_md5s=None, allow_modified_protected=False):
    parts = {p['name']: p for p in layout['partitions']}
    prot = PROTECTED_STOCK_MD5 if protected_md5s is None else protected_md5s
    keys = sorted(prot)
    prot_ranges = [(parts[k]['offset_bytes'], parts[k]['size_bytes']) for k in keys]
    prot_hashes = [hashlib.md5() for _ in keys]
    _, kept = planned_regions(layout)
    kept_hashes = [hashlib.sha256() for _ in kept]

    mpt = b''
    mpt_start = layout['mpt_offset']
    mpt_size = 24 + len(parts) * 40
    total = 0
    whole = hashlib.sha256()

    with decoded(source) as stream:
        while True:
            chunk = stream.read(CHUNK)
            if not chunk:
                break
            if total + len(chunk) > layout['backup_bytes']:
                raise ValueError('Decoded backup exceeds exact layout size')
            whole.update(chunk)
            update_ranges(chunk, total, prot_ranges, prot_hashes)
            update_ranges(chunk, total, kept, kept_hashes)
            lo = max(mpt_start, total)
            hi = min(mpt_start + mpt_size, total + len(chunk))
            if lo < hi:
                mpt += chunk[lo - total:hi - total]
            total += len(chunk)

    mpt_check(mpt, layout, total)
    protected_check = {}
    for key, h in zip(keys, prot_hashes):
        exp_size, exp_md5 = prot[key]
        if exp_size != parts[key]['size_bytes']:
            raise ValueError(f'Layout size mismatch on protected partition {key}')
        actual_md5 = h.hexdigest()
        matched = (actual_md5 == exp_md5)
        protected_check[key] = {'expected_md5': exp_md5, 'actual_md5': actual_md5, 'matched': matched}
        if not matched and not allow_modified_protected:
            raise ValueError(
                f'Protected partition {key} MD5 mismatch ({actual_md5} != {exp_md5}); '
                'pass --allow-modified-protected to proceed while keeping it untouched'
            )

    return {
        'raw_bytes': total,
        'raw_sha256': whole.hexdigest(),
        'protected_partitions': protected_check,
        'preserved_ranges': [
            {'offset_bytes': o, 'size_bytes': n, 'sha256': h.hexdigest()}
            for (o, n), h in zip(kept, kept_hashes)
        ],
    }


def unpack_image_maybe_xz(source_path, dest_path, expected_size, allow_xz=True):
    with open_regular(source_path) as inp:
        magic = inp.read(6)
        inp.seek(0)
        if allow_xz and magic == b'\xfd7zXZ\x00':
            decomp = lzma.LZMADecompressor(memlimit=512 * 1024 ** 2)
            count = 0
            with dest_path.open('xb') as out:
                while not decomp.eof:
                    buf = inp.read(1024 * 1024) if decomp.needs_input else b''
                    if not buf and decomp.needs_input:
                        raise ValueError(f'Truncated XZ stream: {source_path}')
                    while True:
                        chunk = decomp.decompress(buf, max_length=CHUNK)
                        buf = b''
                        count += len(chunk)
                        if count > expected_size:
                            raise ValueError(f'Expanded {source_path.name} exceeds {expected_size} bytes')
                        if chunk:
                            out.write(chunk)
                        if decomp.eof or decomp.needs_input:
                            break
                if decomp.unused_data or inp.read(1):
                    raise ValueError(f'Trailing bytes after XZ stream: {source_path}')
            if count != expected_size:
                raise ValueError(f'Expanded {source_path.name} size {count} != expected {expected_size}')
        else:
            actual = os.fstat(inp.fileno()).st_size
            if actual != expected_size:
                raise ValueError(f'{source_path.name} size {actual} != expected {expected_size}')
            with dest_path.open('xb') as out:
                shutil.copyfileobj(inp, out, CHUNK)


def verify_arm64_boot_image(boot_path, expected_size):
    data = Path(boot_path).read_bytes()
    if len(data) != expected_size:
        raise ValueError(f'boot.img size {len(data)} != expected {expected_size}')
    parts = rboot.unpack_stock_boot_header_and_sections(data)
    k_off = parts['page_size']
    kernel_gz = data[k_off:k_off + parts['kernel_size']]
    arm64_k.verify_arm64_image_gz(kernel_gz)

    entries = rboot.parse_cpio_newc(parts['ramdisk_cpio'])
    by_name = {e['name']: e for e in entries}
    if 'init' not in by_name:
        raise ValueError('boot.img ramdisk missing /init')
    init_elf = rboot.verify_static_arm64_init(by_name['init']['data'])

    elf32 = []
    ko_count = 0
    for e in entries:
        if e['name'].endswith('.ko'):
            ko_count += 1
        if e['data'].startswith(b'\x7fELF'):
            info = rboot.parse_elf_summary(e['data'])
            if info and info['bits'] == 32:
                elf32.append(e['name'])
    if elf32:
        raise ValueError(f'boot.img ramdisk contains forbidden 32-bit ELFs: {elf32}')
    return {
        'sha256': hashlib.sha256(data).hexdigest(),
        'kernel_gz_bytes': len(kernel_gz),
        'ramdisk_entry_count': len(entries),
        'ramdisk_ko_count': ko_count,
        'init_elf': init_elf,
    }


def _debugfs_cat(image_path, internal_path):
    debugfs_bin = shutil.which('debugfs') or '/sbin/debugfs'
    res = subprocess.run([debugfs_bin, '-R', f'cat {internal_path}', str(image_path)],
                         capture_output=True, check=False)
    if res.returncode != 0:
        return b''
    return res.stdout


def verify_arm64_system_image(system_path, allow_custom_system=False):
    sys_sha = sha256_file(system_path)
    if not allow_custom_system and sys_sha != PINNED_SLIM_SYSTEM_SHA256:
        raise ValueError(
            f'system.img SHA-256 {sys_sha} != pinned {PINNED_SLIM_SYSTEM_SHA256}; '
            'pass --allow-custom-system if using a custom Android 10 ARM64 system.img'
        )
    e2fsck_bin = shutil.which('e2fsck') or '/sbin/e2fsck'
    subprocess.run([e2fsck_bin, '-fn', str(system_path)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    app64 = _debugfs_cat(system_path, '/bin/app_process64')
    if not app64:
        app64 = _debugfs_cat(system_path, '/system/bin/app_process64')
    info = rboot.parse_elf_summary(app64)
    if not info or info['bits'] != 64 or info['e_machine'] != rboot.EM_AARCH64:
        raise ValueError('system.img missing 64-bit AArch64 app_process64')
    return {'sha256': sys_sha, 'app_process64': info}


def verify_arm64_vendor_image(vendor_path):
    v_sha = sha256_file(vendor_path)
    e2fsck_bin = shutil.which('e2fsck') or '/sbin/e2fsck'
    subprocess.run([e2fsck_bin, '-fn', str(vendor_path)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    for req_elf64 in (
        '/lib64/egl/libGLES_mali.so',
        '/lib64/hw/gralloc.amlogic.so',
        '/lib64/libamgralloc_ext.so',
        '/lib/modules/mali.ko',
    ):
        blob = _debugfs_cat(vendor_path, req_elf64)
        info = rboot.parse_elf_summary(blob)
        if not info or info['bits'] != 64 or info['e_machine'] != rboot.EM_AARCH64:
            raise ValueError(f'vendor.img missing or non-ELF64 required artifact: {req_elf64}')

    fstab_bytes = _debugfs_cat(vendor_path, '/etc/fstab.amlogic')
    if not fstab_bytes:
        raise ValueError('vendor.img missing /etc/fstab.amlogic')
    policy = data_policy(fstab_bytes)
    return {'sha256': v_sha, 'filesystem_policy': policy}


def segments(total, replacements):
    pos = 0
    result = []
    for start, size, path in sorted(replacements, key=lambda x: x[0]):
        if start < pos or size <= 0 or start + size > total:
            raise ValueError('Overlapping or out-of-range partition replacement')
        if start > pos:
            result.append((pos, start - pos, 'keep', None))
        result.append((start, size, 'zero' if path is None else 'file', path))
        pos = start + size
    if pos < total:
        result.append((pos, total - pos, 'keep', None))
    return result


def stream_build(source, output, plan, expected_input_sha):
    in_hash = hashlib.sha256()
    out_hash = hashlib.sha256()
    region_hashes = []
    count = 0
    with decoded(source) as inp, output.open('xb') as fh, \
            gzip.GzipFile(filename='', fileobj=fh, mode='wb', compresslevel=1, mtime=0) as out:
        for offset, size, kind, path in plan:
            h = hashlib.sha256()
            left = size
            with (open_regular(path) if kind == 'file' else contextlib.nullcontext()) as rep:
                if kind == 'file' and os.fstat(rep.fileno()).st_size != size:
                    raise ValueError(f'Replacement partition length mismatch at offset {offset}')
                while left:
                    n = min(CHUNK, left)
                    old = inp.read(n)
                    if len(old) != n:
                        raise ValueError('Backup input truncated while streaming')
                    in_hash.update(old)
                    data = old if kind == 'keep' else (bytes(n) if kind == 'zero' else rep.read(n))
                    if len(data) != n:
                        raise ValueError(f'Truncated replacement read for {kind} at offset {offset}')
                    out.write(data)
                    h.update(data)
                    out_hash.update(data)
                    left -= n
                    count += n
            region_hashes.append({'offset_bytes': offset, 'size_bytes': size, 'kind': kind, 'sha256': h.hexdigest()})
        if inp.read(1):
            raise ValueError('Backup input has unexpected trailing bytes')
        if in_hash.hexdigest() != expected_input_sha:
            raise ValueError('Input backup changed during construction; aborting')
    return {'raw_sha256': out_hash.hexdigest(), 'raw_bytes': count, 'regions': region_hashes}


def verify_output(path, built, preserved):
    total = 0
    whole = hashlib.sha256()
    ranges = [(r['offset_bytes'], r['size_bytes']) for r in preserved]
    keep_hashes = [hashlib.sha256() for _ in ranges]
    with gzip.open(path, 'rb') as fh:
        for region in built['regions']:
            h = hashlib.sha256()
            left = region['size_bytes']
            while left:
                b = fh.read(min(CHUNK, left))
                if not b:
                    raise ValueError('Output gzip truncated during verification')
                update_ranges(b, total, ranges, keep_hashes)
                whole.update(b)
                h.update(b)
                total += len(b)
                left -= len(b)
            if h.hexdigest() != region['sha256']:
                raise ValueError('Output region roundtrip SHA-256 mismatch')
        if fh.read(1) or total != built['raw_bytes'] or whole.hexdigest() != built['raw_sha256']:
            raise ValueError('Output whole-dump roundtrip verification failed')
    if any(h.hexdigest() != r['sha256'] for h, r in zip(keep_hashes, preserved)):
        raise ValueError('Preserved protected backup regions were altered')


def resolve_latest_arm64_release_tag():
    req = urllib.request.Request(
        TRUSTED_RELEASES_API,
        headers={'User-Agent': 'Android10ARM64LocalPatcher/1.1', 'Accept': 'application/vnd.github+json'},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        if urlparse(resp.geturl()).hostname != 'api.github.com':
            raise ValueError('Unexpected redirect when querying GitHub Releases API')
        releases = json.loads(resp.read(2 * 1024 * 1024).decode('utf-8'))
    for rel in releases:
        tag = str(rel.get('tag_name', ''))
        if tag.startswith('android10-arm64-exp-') and not rel.get('draft'):
            asset_names = {a.get('name') for a in rel.get('assets', [])}
            if 'android10-arm64-release-manifest.json' in asset_names:
                return tag
    raise ValueError('No published android10-arm64-exp-* Release with manifest found yet')


def download_verified_asset(url, dest_path, expected_bytes=None, expected_sha256=None, max_bytes=2 * 1024 ** 3):
    if not str(url).startswith(TRUSTED_RELEASE_PREFIX):
        raise ValueError(f'Untrusted release URL rejected: {url}')
    dest_path = Path(dest_path)
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    if (
        expected_bytes is not None
        and expected_sha256 is not None
        and dest_path.is_file()
        and not dest_path.is_symlink()
        and dest_path.stat().st_size == expected_bytes
        and sha256_file(dest_path) == expected_sha256
    ):
        return dest_path

    partial = dest_path.with_name(dest_path.name + '.partial')
    partial.unlink(missing_ok=True)
    req = urllib.request.Request(url, headers={'User-Agent': 'Android10ARM64LocalPatcher/1.1'})
    limit = expected_bytes if expected_bytes is not None else max_bytes
    count = 0
    digest = hashlib.sha256()
    try:
        with urllib.request.urlopen(req, timeout=180) as resp, partial.open('xb') as out:
            if urlparse(resp.geturl()).hostname not in TRUSTED_DOWNLOAD_HOSTS:
                raise ValueError(f'Unexpected redirect host: {urlparse(resp.geturl()).hostname}')
            while True:
                buf = resp.read(CHUNK)
                if not buf:
                    break
                count += len(buf)
                if count > limit:
                    raise ValueError(f'Downloaded asset exceeds exact byte limit ({limit}): {dest_path.name}')
                out.write(buf)
                digest.update(buf)
        if expected_bytes is not None and count != expected_bytes:
            raise ValueError(f'Downloaded size mismatch for {dest_path.name}: {count} != {expected_bytes}')
        if expected_sha256 is not None and digest.hexdigest() != expected_sha256:
            raise ValueError(f'Downloaded SHA-256 mismatch for {dest_path.name}')
        partial.replace(dest_path)
    except Exception:
        partial.unlink(missing_ok=True)
        raise
    return dest_path


def acquire_release_inputs(release_tag=None, release_manifest=None, vendor_variant='dual-abi', cache_dir=None):
    if release_manifest is not None:
        manifest = json.loads(Path(release_manifest).read_text(encoding='utf-8'))
        tag = str(manifest.get('release_tag', 'local-manifest'))
    else:
        tag = resolve_latest_arm64_release_tag() if release_tag == 'latest' else str(release_tag)
        if cache_dir is None:
            raise ValueError('cache_dir is required when downloading release assets')
        manifest_url = f'{TRUSTED_RELEASE_PREFIX}{tag}/android10-arm64-release-manifest.json'
        manifest_path = Path(cache_dir) / 'android10-arm64-release-manifest.json'
        download_verified_asset(manifest_url, manifest_path, max_bytes=1024 * 1024)
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))

    if manifest.get('schema_version') != 1 or 'assets' not in manifest:
        raise ValueError('Invalid android10-arm64-release-manifest.json schema')

    assets = manifest['assets']
    vendor_key = 'vendor_dual_abi' if vendor_variant == 'dual-abi' else 'vendor_strict_arm64'
    for key in ('boot', 'system', vendor_key):
        if key not in assets:
            raise ValueError(f'Release manifest missing required asset entry: {key}')

    if cache_dir is None:
        raise ValueError('cache_dir is required')
    cache_dir = Path(cache_dir)
    paths = {}
    for role, key in (('boot', 'boot'), ('system', 'system'), ('vendor', vendor_key)):
        spec = assets[key]
        paths[role] = download_verified_asset(
            spec['download_url'],
            cache_dir / spec['filename'],
            expected_bytes=int(spec['archive_bytes']),
            expected_sha256=str(spec['archive_sha256']),
        )
    return paths['boot'], paths['system'], paths['vendor'], manifest


def run_patcher(
    input_path,
    output_dir,
    boot_path=None,
    system_path=None,
    vendor_path=None,
    layout=None,
    build_untested=False,
    reset_data_and_cache=False,
    allow_custom_system=False,
    allow_modified_protected=False,
    protected_md5s=None,
    skip_fs_space_check=False,
    release_tag=None,
    release_manifest=None,
    vendor_variant='dual-abi',
    cache_dir=None,
):
    for cmd in ('debugfs', 'mke2fs', 'tune2fs', 'e2fsck'):
        if not (shutil.which(cmd) or Path('/sbin/' + cmd).is_file()):
            raise ValueError(f'Missing required Linux e2fsprogs tool: {cmd}')
    if build_untested and not reset_data_and_cache:
        raise ValueError('Building Android 10 ARM64 dump requires BOTH --build-untested and --reset-data-and-cache')
    if layout is None:
        layout = load_layout()

    parts = {p['name']: p for p in layout['partitions']}
    with open_regular(input_path) as source:
        initial = os.fstat(source.fileno())
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=False, exist_ok=False)
        report = {
            'version': VERSION,
            'status': 'preflight-started',
            'ready_for_flash': False,
            'device_tested': False,
            'source_backup_modified': False,
        }
        report_path = output_dir / 'REPORT.json'
        pending = output_dir / 'android10-arm64-UNTESTED.img.gz.partial'

        try:
            with tempfile.TemporaryDirectory(prefix='work-', dir=output_dir) as tmp:
                work = Path(tmp)
                if not skip_fs_space_check and shutil.disk_usage(work).free < 6 * 1024 ** 3:
                    raise ValueError('At least 6 GiB free space required on output filesystem')

                manifest = None
                if boot_path is None or system_path is None or vendor_path is None:
                    if not release_tag and not release_manifest:
                        raise ValueError('Provide --boot/--system/--vendor OR --release-tag / --release-manifest')
                    dl_dir = Path(cache_dir) if cache_dir is not None else (work / 'release_cache')
                    dl_boot, dl_sys, dl_ven, manifest = acquire_release_inputs(
                        release_tag=release_tag,
                        release_manifest=release_manifest,
                        vendor_variant=vendor_variant,
                        cache_dir=dl_dir,
                    )
                    boot_path = boot_path or dl_boot
                    system_path = system_path or dl_sys
                    vendor_path = vendor_path or dl_ven
                    report['release'] = {
                        'tag': manifest.get('release_tag'),
                        'vendor_variant': vendor_variant,
                    }

                report['input'] = inspect_backup_input(
                    source, layout,
                    protected_md5s=protected_md5s,
                    allow_modified_protected=allow_modified_protected,
                )

                boot_img = work / 'boot.img'
                unpack_image_maybe_xz(boot_path, boot_img, parts['boot']['size_bytes'], allow_xz=True)
                report['boot'] = verify_arm64_boot_image(boot_img, parts['boot']['size_bytes'])

                system_img = work / 'system.img'
                unpack_image_maybe_xz(system_path, system_img, parts['system']['size_bytes'], allow_xz=True)
                report['system'] = verify_arm64_system_image(system_img, allow_custom_system=allow_custom_system)

                vendor_img = work / 'vendor.img'
                unpack_image_maybe_xz(vendor_path, vendor_img, parts['vendor']['size_bytes'], allow_xz=True)
                report['vendor'] = verify_arm64_vendor_image(vendor_img)

                if manifest is not None:
                    v_key = 'vendor_dual_abi' if vendor_variant == 'dual-abi' else 'vendor_strict_arm64'
                    if report['boot']['sha256'] != manifest['assets']['boot']['raw_sha256']:
                        raise ValueError('Unpacked boot.img SHA-256 differs from release manifest')
                    if report['system']['sha256'] != manifest['assets']['system']['raw_sha256']:
                        raise ValueError('Unpacked system.img SHA-256 differs from release manifest')
                    if report['vendor']['sha256'] != manifest['assets'][v_key]['raw_sha256']:
                        raise ValueError('Unpacked vendor.img SHA-256 differs from release manifest')

                if not build_untested:
                    report['status'] = 'preflight-passed-no-dump-created'
                    return report

                old_path = os.environ.get('PATH', '')
                os.environ['PATH'] = '/sbin:/usr/sbin:' + old_path
                try:
                    policy = report['vendor']['filesystem_policy']
                    fresh_filesystems = {}
                    replacements = [
                        (parts['boot']['offset_bytes'], parts['boot']['size_bytes'], boot_img),
                        (parts['system']['offset_bytes'], parts['system']['size_bytes'], system_img),
                        (parts['vendor']['offset_bytes'], parts['vendor']['size_bytes'], vendor_img),
                        (parts['metadata']['offset_bytes'], parts['metadata']['size_bytes'], None),
                        (parts['misc']['offset_bytes'], 2048, None),
                    ]
                    for name in ('data', 'cache'):
                        img_p = work / f'{name}.img'
                        pol = policy[f'/{name}']
                        fresh_filesystems[name] = fresh_ext4(
                            img_p,
                            parts[name]['size_bytes'],
                            pol['optional_crypto_footer_bytes'],
                            name,
                            reserved_bytes=pol['reserved_size_bytes'],
                        )
                        replacements.append((parts[name]['offset_bytes'], parts[name]['size_bytes'], img_p))
                finally:
                    os.environ['PATH'] = old_path

                report['fresh_filesystems'] = fresh_filesystems
                plan = segments(layout['backup_bytes'], replacements)
                built = stream_build(source, pending, plan, report['input']['raw_sha256'])
                verify_output(pending, built, report['input']['preserved_ranges'])

                now = os.fstat(source.fileno())
                if (now.st_ino, now.st_size, now.st_mtime_ns, now.st_ctime_ns) != (
                    initial.st_ino, initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns
                ):
                    raise ValueError('Original backup changed during construction')

                final = output_dir / 'android10-arm64-UNTESTED.img.gz'
                gz_sha = sha256_file(pending)
                pending.rename(final)
                (output_dir / 'SHA256SUMS').write_text(f'{gz_sha}  {final.name}\n', encoding='utf-8')
                report.update({
                    'status': 'experimental-android10-arm64-dump-created',
                    'output': built,
                    'output_file': final.name,
                    'gzip_sha256': gz_sha,
                    'unchanged_regions_verified': True,
                    'full_gzip_roundtrip_verified': True,
                    'changed_partitions': ['boot', 'system', 'vendor', 'data', 'cache', 'metadata', 'misc[0:2048]'],
                    'preserved_partitions': [
                        'bootloader', 'reserved', 'env', 'logo', 'recovery', 'dtbo',
                        'cri_data', 'param', 'rsv', 'vbmeta', 'tee', 'odm', 'product',
                    ],
                })
                return report
        except Exception as exc:
            pending.unlink(missing_ok=True)
            report.update({'status': 'FAILED-no-published-dump', 'error_type': type(exc).__name__, 'reason': str(exc)[:1200]})
            raise
        finally:
            report_path.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input', type=Path, required=True, help='Original /ddbr/BACKUP-arm-64-emmc.img(.gz), NEVER /dev/...')
    p.add_argument('--output', type=Path, required=True, help='New output directory (must not already exist)')
    p.add_argument('--boot', type=Path, help='Path to boot-ARM64-android10-EXPERIMENTAL.img (optional with --release-tag)')
    p.add_argument('--system', type=Path, help='Path to Android 10 ARM64 system.img or .img.xz (optional with --release-tag)')
    p.add_argument('--vendor', type=Path, help='Path to vendor-ARM64[-STRICT]-EXPERIMENTAL.img or .img.xz (optional with --release-tag)')
    p.add_argument('--release-tag', help='Published Release tag (e.g. android10-arm64-exp-... or "latest") to download assets automatically')
    p.add_argument('--release-manifest', type=Path, help='Optional local android10-arm64-release-manifest.json')
    p.add_argument('--vendor-variant', choices=('dual-abi', 'strict-arm64'), default='dual-abi', help='Which released vendor variant to download')
    p.add_argument('--cache-dir', type=Path, help='Optional persistent cache directory for downloaded Release images')
    p.add_argument('--layout', type=Path, help='Optional custom stock-emmc-layout.json')
    p.add_argument('--build-untested', action='store_true', help='Actually build patched .img.gz (otherwise preflight only)')
    p.add_argument('--reset-data-and-cache', action='store_true', help='Required together with --build-untested')
    p.add_argument('--allow-custom-system', action='store_true', help='Allow non-pinned Android 10 ARM64 system.img SHA-256')
    p.add_argument('--allow-modified-protected', action='store_true', help='Proceed if input logo/recovery/etc differ from stock MD5 while preserving them')
    args = p.parse_args()
    try:
        rep = run_patcher(
            input_path=args.input,
            output_dir=args.output,
            boot_path=args.boot,
            system_path=args.system,
            vendor_path=args.vendor,
            layout=load_layout(args.layout) if args.layout else None,
            build_untested=args.build_untested,
            reset_data_and_cache=args.reset_data_and_cache,
            allow_custom_system=args.allow_custom_system,
            allow_modified_protected=args.allow_modified_protected,
            release_tag=args.release_tag,
            release_manifest=args.release_manifest,
            vendor_variant=args.vendor_variant,
            cache_dir=args.cache_dir,
        )
        print(json.dumps({'status': rep['status'], 'ready_for_flash': False, 'device_tested': False}, indent=2))
        return 0
    except (ValueError, OSError, EOFError, lzma.LZMAError, subprocess.SubprocessError) as exc:
        p.exit(1, f'Stopped: {exc}\nNo flash operation exists.\n')


if __name__ == '__main__':
    sys.exit(main())
