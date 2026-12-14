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
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import urllib.request
from urllib.parse import urlparse
import zlib

ROOT = Path(__file__).resolve().parents[1]

CHUNK = 4 * 1024 * 1024
VERSION = 'android10-arm64-dump-patcher-1.2-standalone'
PINNED_SLIM_SYSTEM_SHA256 = '50235314a67f6aa2a77500a61b59c73f31f18edc9af7656503912147013ba046'
TRUSTED_RELEASE_PREFIX = 'https://github.com/amirmasoud15/3/releases/download/'
TRUSTED_RELEASES_API = 'https://api.github.com/repos/amirmasoud15/3/releases?per_page=25'
TRUSTED_DOWNLOAD_HOSTS = ('github.com', 'release-assets.githubusercontent.com', 'objects.githubusercontent.com')

EM_AARCH64 = 183
PT_DYNAMIC = 2
PT_INTERP = 3
ARM64_IMAGE_MAGIC = b'ARM\x64'
EXPECTED_ARM64_TEXT_OFFSET = 0x01080000

EMBEDDED_STOCK_EMMC_LAYOUT = {
    'backup_bytes': 15634268160,
    'mpt_offset': 37748736,
    'mpt_version': '01.00.00',
    'partition_count': 20,
    'partitions': [
        {'name': 'bootloader', 'offset_bytes': 0, 'size_bytes': 4194304, 'flags': 0},
        {'name': 'reserved', 'offset_bytes': 37748736, 'size_bytes': 67108864, 'flags': 0},
        {'name': 'cache', 'offset_bytes': 113246208, 'size_bytes': 1174405120, 'flags': 2},
        {'name': 'env', 'offset_bytes': 1296039936, 'size_bytes': 8388608, 'flags': 0},
        {'name': 'logo', 'offset_bytes': 1312817152, 'size_bytes': 8388608, 'flags': 1},
        {'name': 'recovery', 'offset_bytes': 1329594368, 'size_bytes': 25165824, 'flags': 1},
        {'name': 'misc', 'offset_bytes': 1363148800, 'size_bytes': 8388608, 'flags': 1},
        {'name': 'dtbo', 'offset_bytes': 1379926016, 'size_bytes': 8388608, 'flags': 1},
        {'name': 'cri_data', 'offset_bytes': 1396703232, 'size_bytes': 8388608, 'flags': 2},
        {'name': 'param', 'offset_bytes': 1413480448, 'size_bytes': 16777216, 'flags': 2},
        {'name': 'boot', 'offset_bytes': 1438646272, 'size_bytes': 16777216, 'flags': 1},
        {'name': 'rsv', 'offset_bytes': 1463812096, 'size_bytes': 16777216, 'flags': 1},
        {'name': 'metadata', 'offset_bytes': 1488977920, 'size_bytes': 16777216, 'flags': 1},
        {'name': 'vbmeta', 'offset_bytes': 1514143744, 'size_bytes': 2097152, 'flags': 1},
        {'name': 'tee', 'offset_bytes': 1524629504, 'size_bytes': 33554432, 'flags': 1},
        {'name': 'vendor', 'offset_bytes': 1566572544, 'size_bytes': 335544320, 'flags': 1},
        {'name': 'odm', 'offset_bytes': 1910505472, 'size_bytes': 134217728, 'flags': 1},
        {'name': 'system', 'offset_bytes': 2053111808, 'size_bytes': 1610612736, 'flags': 1},
        {'name': 'product', 'offset_bytes': 3672113152, 'size_bytes': 134217728, 'flags': 1},
        {'name': 'data', 'offset_bytes': 3814719488, 'size_bytes': 11819548672, 'flags': 4},
    ],
}

EMBEDDED_EXPANDED_EMMC_LAYOUT_30M_2_5G = {
    'backup_bytes': 15634268160,
    'mpt_offset': 37748736,
    'mpt_version': '01.00.00',
    'partition_count': 20,
    'partitions': [
        {'name': 'bootloader', 'offset_bytes': 0, 'size_bytes': 4194304, 'flags': 0},
        {'name': 'reserved', 'offset_bytes': 37748736, 'size_bytes': 67108864, 'flags': 0},
        {'name': 'cache', 'offset_bytes': 113246208, 'size_bytes': 1174405120, 'flags': 2},
        {'name': 'env', 'offset_bytes': 1296039936, 'size_bytes': 8388608, 'flags': 0},
        {'name': 'logo', 'offset_bytes': 1312817152, 'size_bytes': 8388608, 'flags': 1},
        {'name': 'recovery', 'offset_bytes': 1329594368, 'size_bytes': 25165824, 'flags': 1},
        {'name': 'misc', 'offset_bytes': 1363148800, 'size_bytes': 8388608, 'flags': 1},
        {'name': 'dtbo', 'offset_bytes': 1379926016, 'size_bytes': 8388608, 'flags': 1},
        {'name': 'cri_data', 'offset_bytes': 1396703232, 'size_bytes': 8388608, 'flags': 2},
        {'name': 'param', 'offset_bytes': 1413480448, 'size_bytes': 16777216, 'flags': 2},
        {'name': 'boot', 'offset_bytes': 1438646272, 'size_bytes': 31457280, 'flags': 1},
        {'name': 'rsv', 'offset_bytes': 1478492160, 'size_bytes': 16777216, 'flags': 1},
        {'name': 'metadata', 'offset_bytes': 1503657984, 'size_bytes': 16777216, 'flags': 1},
        {'name': 'vbmeta', 'offset_bytes': 1528823808, 'size_bytes': 2097152, 'flags': 1},
        {'name': 'tee', 'offset_bytes': 1539309568, 'size_bytes': 33554432, 'flags': 1},
        {'name': 'vendor', 'offset_bytes': 1581252608, 'size_bytes': 335544320, 'flags': 1},
        {'name': 'odm', 'offset_bytes': 1925185536, 'size_bytes': 134217728, 'flags': 1},
        {'name': 'system', 'offset_bytes': 2067791872, 'size_bytes': 2684354560, 'flags': 1},
        {'name': 'product', 'offset_bytes': 4760535040, 'size_bytes': 134217728, 'flags': 1},
        {'name': 'data', 'offset_bytes': 4903141376, 'size_bytes': 10731126784, 'flags': 4},
    ],
}

PROTECTED_STOCK_MD5 = {
    'bootloader': (4194304, 'd2eb57658e48cf68ec822723c8f162ec'),
    'logo': (8388608, 'a762f17eee3e55b07919e4e6d5fe2748'),
    'dtbo': (8388608, '40e234792c60859200f85ac1b3e72c6e'),
    'recovery': (25165824, 'c7578649bed1ff44f7111e25ff54358d'),
    'vbmeta': (2097152, 'b2d1236c286a3c0704224fe4105eca49'),
}


def open_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError('Input must be a regular file, never a disk/block device')
    return os.fdopen(fd, 'rb')


def digest_range(stream, offset, size, algorithm='sha256'):
    digest = hashlib.new(algorithm)
    stream.seek(offset)
    while size:
        data = stream.read(min(CHUNK, size))
        if not data:
            raise ValueError('Truncated input')
        digest.update(data)
        size -= len(data)
    return digest.hexdigest()


def tool(args, timeout=600):
    result = subprocess.run(
        args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout, env=dict(os.environ, LC_ALL='C'), check=False,
    )
    if result.returncode:
        raise ValueError('Host tool failed: ' + args[0] + '; no flashable image is released')
    return result.stdout


def parse_reserved_size(value):
    match = re.fullmatch(r'([0-9]{1,20})([kKmMgG]?)', value)
    if not match:
        raise ValueError('Invalid reservedsize: expected nonnegative decimal bytes or K/M/G')
    size = int(match[1]) * (1024 ** {'': 0, 'K': 1, 'M': 2, 'G': 3}[match[2].upper()])
    if size > 2**64 - 1:
        raise ValueError('reservedsize exceeds unsigned 64-bit size')
    return size


def reserved_block_count(filesystem_blocks, requested_bytes):
    if type(requested_bytes) is not int or not 0 <= requested_bytes <= 2**64 - 1:
        raise ValueError('Invalid reserved-size policy')
    return min(requested_bytes // 4096, filesystem_blocks // 50)


def data_policy(text):
    entries = {}
    for line in text.decode('utf-8', errors='strict').splitlines():
        fields = line.split('#', 1)[0].split()
        if len(fields) < 5 or fields[1] not in ('/data', '/cache'):
            continue
        mount = fields[1]
        if mount in entries or fields[2] != 'ext4':
            raise ValueError('Ambiguous or unsupported userdata/cache filesystem policy')
        flags = fields[4].split(',')
        footer = False
        length_reservation = False
        reserved_bytes = None
        for flag in flags:
            key, _, value = flag.partition('=')
            if key in (
                'forceencrypt', 'forcefdeorfbe', 'fileencryption', 'metadata_encryption',
                'keydirectory', 'avb', 'verify', 'verifyatboot', 'logical', 'formattable_with_metadata',
            ):
                raise ValueError('Encryption/verification/storage policy needs review; refusing a guessed userdata image')
            if key == 'encryptable':
                if value != 'footer':
                    raise ValueError('Only optional encryptable=footer is supported')
                footer = True
            if key == 'length':
                if value != '-16384':
                    raise ValueError('Unsupported explicit filesystem length')
                length_reservation = True
            if key == 'reservedsize':
                if reserved_bytes is not None:
                    raise ValueError('Duplicate reservedsize policy')
                reserved_bytes = parse_reserved_size(value)
        if length_reservation and not footer:
            raise ValueError('A footer length without optional encryptable=footer needs review')
        entries[mount] = {
            'filesystem': 'ext4',
            'optional_crypto_footer_bytes': 16384 if footer else 0,
            'reserved_size_bytes': reserved_bytes,
        }
    if set(entries) != {'/data', '/cache'}:
        raise ValueError('Both /data and /cache ext4 entries are required in stock vendor fstab')
    return entries


def preserved_ranges(end, changed):
    cursor = 0
    result = []
    for offset, size in sorted(changed):
        if offset < cursor or offset + size > end:
            raise ValueError('Invalid replacement range')
        if offset > cursor:
            result.append((cursor, offset - cursor))
        cursor = offset + size
    if cursor < end:
        result.append((cursor, end - cursor))
    return result


def fresh_ext4(path, size, footer, label, reserved_bytes=None):
    filesystem_size = (size - footer) // 4096 * 4096
    if filesystem_size < 32 * 1024**2:
        raise ValueError('Fresh filesystem size is too small')
    blocks = filesystem_size // 4096
    reserved = reserved_block_count(blocks, reserved_bytes) if reserved_bytes is not None else 0
    with path.open('xb') as output:
        output.truncate(size)
    features = 'none,has_journal,ext_attr,resize_inode,dir_index,filetype,extent,sparse_super,large_file,uninit_bg,dir_nlink,extra_isize'
    tool(['mke2fs', '-q', '-t', 'ext4', '-b', '4096', '-I', '256', '-m', '0', '-L', label,
          '-O', features, '-E', 'lazy_itable_init=0,lazy_journal_init=0', '-F', str(path), str(filesystem_size // 4096)])
    if reserved_bytes is not None:
        tool(['tune2fs', '-r', str(reserved), '-g', '1065', str(path)])
    with path.open('rb') as stream:
        stream.seek(1024)
        sb = stream.read(1024)
    if (
        len(sb) != 1024 or sb[56:58] != b'\x53\xef'
        or struct.unpack_from('<I', sb, 4)[0] != blocks
        or struct.unpack_from('<I', sb, 8)[0] != reserved
        or (reserved_bytes is not None and struct.unpack_from('<H', sb, 82)[0] != 1065)
    ):
        raise ValueError('Fresh ext4 reservation/superblock verification failed')
    tool(['e2fsck', '-fn', str(path)])
    return {
        'filesystem_bytes': filesystem_size,
        'optional_crypto_footer_bytes': footer,
        'reserved_size_requested_bytes': reserved_bytes,
        'reserved_blocks': reserved,
        'reserved_bytes_effective': reserved * 4096,
        'reserved_gid': struct.unpack_from('<H', sb, 82)[0],
    }


def _inflate_gzip(data, limit):
    obj = zlib.decompressobj(31)
    result = obj.decompress(data, limit + 1)
    if len(result) > limit or not obj.eof:
        raise ValueError('Truncated or oversized gzip stream')
    return result


def _parse_elf_summary(data):
    if len(data) < 64 or data[:4] != b'\x7fELF':
        return None
    ei_class, ei_data = data[4], data[5]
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
        ph_types.append(struct.unpack_from('<I', data, off)[0])
    return {
        'bits': bits,
        'e_type': e_type,
        'e_machine': e_machine,
        'has_interp': PT_INTERP in ph_types,
        'has_dynamic': PT_DYNAMIC in ph_types,
        'ph_count': len(ph_types),
    }


def _verify_static_arm64_init(init_bytes):
    info = _parse_elf_summary(init_bytes)
    if info is None:
        raise ValueError('/init is not an ELF binary')
    if info['bits'] != 64 or info['e_machine'] != EM_AARCH64:
        raise ValueError(f"/init must be ELF64 EM_AARCH64 (183), got ELF{info['bits']} e_machine={info['e_machine']}")
    if info['has_interp']:
        raise ValueError('/init must be statically linked (PT_INTERP is forbidden in stage-1 /init)')
    if info['has_dynamic']:
        raise ValueError('/init must be statically linked (PT_DYNAMIC is forbidden in stage-1 /init)')
    return info


def _verify_arm64_kernel_payload(kernel_bytes, expected_text_offset=EXPECTED_ARM64_TEXT_OFFSET):
    if len(kernel_bytes) >= 2 and kernel_bytes[:2] == b'\x1f\x8b':
        raw_image = _inflate_gzip(kernel_bytes, 96 * 1024**2)
        compressed = True
    else:
        raw_image = kernel_bytes
        compressed = False
    if len(raw_image) < 64 or raw_image[56:60] != ARM64_IMAGE_MAGIC:
        raise ValueError('Not a valid ARM64 Linux Image (missing ARMd magic at offset 56; no uImage wrapper)')
    text_offset, image_size, flags = struct.unpack_from('<QQQ', raw_image, 8)
    if expected_text_offset is not None and text_offset != expected_text_offset:
        raise ValueError(f'Unexpected ARM64 TEXT_OFFSET: {text_offset:#x}, expected {expected_text_offset:#x}')
    return {
        'compressed': compressed,
        'text_offset': text_offset,
        'image_size': image_size,
        'flags': flags,
        'actual_bytes': len(raw_image),
        'packed_bytes': len(kernel_bytes),
    }


def _verify_arm64_image_gz(image_gz_bytes, expected_text_offset=EXPECTED_ARM64_TEXT_OFFSET):
    if len(image_gz_bytes) < 18 or image_gz_bytes[:2] != b'\x1f\x8b':
        raise ValueError('ARM64 Image.gz must begin with raw gzip header 0x1f 0x8b (no uImage wrapper)')
    return _verify_arm64_kernel_payload(image_gz_bytes, expected_text_offset=expected_text_offset)


def _unpack_boot_header_and_sections(boot_bytes):
    if len(boot_bytes) < 2048 or boot_bytes[:8] != b'ANDROID!':
        raise ValueError('Invalid ANDROID! boot header')
    ks, _, rs, _, ss, _, _, page, version = struct.unpack_from('<9I', boot_bytes, 8)
    if page != 2048 or version != 1:
        raise ValueError(f'Unexpected stock boot page={page} version={version}')
    k_off = page
    r_off = k_off + ((ks + page - 1) // page) * page
    ramdisk_cpio = gzip.decompress(boot_bytes[r_off:r_off + rs])
    return {'kernel_size': ks, 'page_size': page, 'ramdisk_cpio': ramdisk_cpio}


def _parse_cpio_newc(raw):
    entries = []
    offset = 0
    while raw[offset:offset + 6] in (b'070701', b'070702'):
        header = raw[offset:offset + 110]
        if len(header) != 110:
            raise ValueError('Truncated CPIO header')
        vals = [int(header[6 + i * 8:14 + i * 8], 16) for i in range(13)]
        mode, filesize, namesize = vals[1], vals[6], vals[11]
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
        entries.append({'name': name, 'mode': mode, 'data': raw[start:start + filesize]})
        offset = (start + filesize + 3) & ~3
    raise ValueError('Missing CPIO TRAILER!!!')


def load_layout(layout_path=None):
    if layout_path:
        return json.loads(Path(layout_path).read_text(encoding='utf-8'))
    repo_layout = ROOT / 'config' / 'stock-emmc-layout.json'
    if repo_layout.is_file():
        return json.loads(repo_layout.read_text(encoding='utf-8'))
    return json.loads(json.dumps(EMBEDDED_STOCK_EMMC_LAYOUT))


def load_expanded_layout():
    repo_layout = ROOT / 'config' / 'expanded-emmc-layout-30m-2.5g.json'
    if repo_layout.is_file():
        return json.loads(repo_layout.read_text(encoding='utf-8'))
    return json.loads(json.dumps(EMBEDDED_EXPANDED_EMMC_LAYOUT_30M_2_5G))


def detect_layout_from_dump(source):
    """Detect whether input eMMC dump uses stock (16M/1.5G) or expanded (30M/2.5G) MPT layout."""
    stock_layout = load_layout()
    expanded_layout = load_expanded_layout()
    mpt_off = stock_layout['mpt_offset']
    mpt_len = 24 + len(stock_layout['partitions']) * 40
    source.seek(0)
    with decoded(source) as stream:
        rem = mpt_off
        while rem:
            b = stream.read(min(CHUNK, rem))
            if not b:
                raise ValueError('Input dump truncated before MPT offset')
            rem -= len(b)
        mpt_bytes = b''
        while len(mpt_bytes) < mpt_len:
            b = stream.read(mpt_len - len(mpt_bytes))
            if not b:
                raise ValueError('Input dump truncated inside MPT')
            mpt_bytes += b
    source.seek(0)
    for candidate in (stock_layout, expanded_layout):
        try:
            mpt_check(mpt_bytes, candidate, candidate['backup_bytes'])
            return candidate
        except ValueError:
            continue
    raise ValueError('Input MPT matches neither stock (16M/1536M) nor expanded (30M/2560M) layout; pass --layout')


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


def unpack_image_maybe_xz(source_path, dest_path, expected_size, allow_xz=True, allowed_unpadded_sizes=None):
    allowed = {expected_size}
    if allowed_unpadded_sizes:
        allowed.update(int(x) for x in allowed_unpadded_sizes if int(x) <= expected_size)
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
                if count not in allowed:
                    raise ValueError(f'Expanded {source_path.name} size {count} != expected {expected_size}')
                if count < expected_size:
                    rem = expected_size - count
                    zero = b'\x00' * min(CHUNK, rem)
                    while rem:
                        n = min(CHUNK, rem)
                        out.write(zero[:n])
                        rem -= n
            return count
        else:
            actual = os.fstat(inp.fileno()).st_size
            if actual not in allowed:
                raise ValueError(f'{source_path.name} size {actual} != expected {expected_size}')
            with dest_path.open('xb') as out:
                shutil.copyfileobj(inp, out, CHUNK)
                if actual < expected_size:
                    rem = expected_size - actual
                    zero = b'\x00' * min(CHUNK, rem)
                    while rem:
                        n = min(CHUNK, rem)
                        out.write(zero[:n])
                        rem -= n
            return actual


def verify_arm64_boot_image(boot_path, expected_size):
    data = Path(boot_path).read_bytes()
    if len(data) != expected_size:
        raise ValueError(f'boot.img size {len(data)} != expected {expected_size}')
    parts = _unpack_boot_header_and_sections(data)
    k_off = parts['page_size']
    kernel_payload = data[k_off:k_off + parts['kernel_size']]
    kernel_info = _verify_arm64_kernel_payload(kernel_payload)

    entries = _parse_cpio_newc(parts['ramdisk_cpio'])
    by_name = {e['name']: e for e in entries}
    if 'init' not in by_name:
        raise ValueError('boot.img ramdisk missing /init')
    init_elf = _verify_static_arm64_init(by_name['init']['data'])

    elf32 = []
    ko_count = 0
    for e in entries:
        if e['name'].endswith('.ko'):
            ko_count += 1
        if e['data'].startswith(b'\x7fELF'):
            info = _parse_elf_summary(e['data'])
            if info and info['bits'] == 32:
                elf32.append(e['name'])
    if elf32:
        raise ValueError(f'boot.img ramdisk contains forbidden 32-bit ELFs: {elf32}')
    return {
        'sha256': hashlib.sha256(data).hexdigest(),
        'kernel_gz_bytes': len(kernel_payload),
        'kernel_payload_bytes': len(kernel_payload),
        'kernel_compressed': kernel_info['compressed'],
        'kernel_raw_bytes': kernel_info['actual_bytes'],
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


def verify_arm64_system_image(system_path, allow_custom_system=False, unpadded_bytes=None):
    sys_sha = sha256_file(system_path)
    unpadded_sha = sys_sha
    if unpadded_bytes is not None and unpadded_bytes != os.stat(system_path).st_size:
        with open_regular(system_path) as s_in:
            unpadded_sha = digest_range(s_in, 0, unpadded_bytes)
    if not allow_custom_system and unpadded_sha != PINNED_SLIM_SYSTEM_SHA256:
        raise ValueError(
            f'system.img SHA-256 {unpadded_sha} != pinned {PINNED_SLIM_SYSTEM_SHA256}; '
            'pass --allow-custom-system if using a custom Android 10 ARM64 system.img'
        )
    e2fsck_bin = shutil.which('e2fsck') or '/sbin/e2fsck'
    subprocess.run([e2fsck_bin, '-fn', str(system_path)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    app64 = _debugfs_cat(system_path, '/bin/app_process64')
    if not app64:
        app64 = _debugfs_cat(system_path, '/system/bin/app_process64')
    info = _parse_elf_summary(app64)
    if not info or info['bits'] != 64 or info['e_machine'] != EM_AARCH64:
        raise ValueError('system.img missing 64-bit AArch64 app_process64')
    return {
        'sha256': sys_sha,
        'unpadded_sha256': unpadded_sha,
        'unpadded_bytes': unpadded_bytes or os.stat(system_path).st_size,
        'app_process64': info,
    }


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
        info = _parse_elf_summary(blob)
        if not info or info['bits'] != 64 or info['e_machine'] != EM_AARCH64:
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

    with open_regular(input_path) as source:
        if layout is None:
            layout = detect_layout_from_dump(source)
        parts = {p['name']: p for p in layout['partitions']}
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
                sys_unpadded = unpack_image_maybe_xz(
                    system_path,
                    system_img,
                    parts['system']['size_bytes'],
                    allow_xz=True,
                    allowed_unpadded_sizes=(1610612736,),
                )
                report['system'] = verify_arm64_system_image(
                    system_img,
                    allow_custom_system=allow_custom_system,
                    unpadded_bytes=sys_unpadded,
                )

                vendor_img = work / 'vendor.img'
                unpack_image_maybe_xz(vendor_path, vendor_img, parts['vendor']['size_bytes'], allow_xz=True)
                report['vendor'] = verify_arm64_vendor_image(vendor_img)

                if manifest is not None:
                    v_key = 'vendor_dual_abi' if vendor_variant == 'dual-abi' else 'vendor_strict_arm64'
                    if report['boot']['sha256'] != manifest['assets']['boot']['raw_sha256']:
                        raise ValueError('Unpacked boot.img SHA-256 differs from release manifest')
                    if report['system']['unpadded_sha256'] != manifest['assets']['system']['raw_sha256']:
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
