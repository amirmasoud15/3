#!/usr/bin/env python3
"""Experimentally rewrite an Amlogic S905L3b eMMC backup (.img or .img.gz).

NOT READY TO FLASH: the output has not been tested on the device. In particular,
compare the backup's bootloader and device-specific data with the current eMMC
before any future restoration. This program does not write to a block device.

Default target partition resize:
  - boot:   16 MiB -> 30 MiB (31,457,280 bytes)
  - system: 1536 MiB (1.5 GiB) -> 2560 MiB (2.5 GiB = 2,684,354,560 bytes)
  - data:   11272 MiB -> 10234 MiB (10,731,126,784 bytes)
  - rsv..odm shift +14 MiB; product & data shift +1038 MiB; bootloader..param stay fixed.

Attempts to update the following three partition-table representations together;
whether U-Boot accepts them on the actual device remains untested:
  1. MPT (`01.00.00`) at `reserved + 0x0`
  2. Both `aml_dtb_rsv` copies (`A~D\\0` footer + checksum + timestamp+1) at
     `reserved + 0x400000` and `reserved + 0x440000` (while keeping keybox `0x4000..0x3fffff`
     and the rest of `reserved` 100% untouched byte-for-byte!)
  3. `boot.img` `second` multi-DTB (`/partitions/boot/size` & `/partitions/system/size`),
     and by default unpacks gzipped ARM64 `Image.gz` -> raw uncompressed `Image`.
     Bootloader compatibility is not established; factory ARM32 uImage is kept unchanged.

Never modifies the original input dump, never opens `/dev/...`, dry-run preflight by default
(requires BOTH `--repartition-untested` and `--reset-data-and-cache` to write output), and
performs full end-to-end gzip readback SHA-256 + DTB/MPT/ext4 verification of all partitions.
"""
import argparse
import contextlib
import gzip
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile

VERSION = 'amlogic-emmc-repartitioner-1.0'
CHUNK = 4 * 1024 * 1024
PROGRESS_ENABLED = False
_PROGRESS_LAST = {}

def progress(stage, done, total):
    """Report actual per-stage byte progress; this is not an overall ETA."""
    if not PROGRESS_ENABLED or total <= 0:
        return
    percent = min(100, max(0, done * 100 // total))
    if percent != _PROGRESS_LAST.get(stage):
        _PROGRESS_LAST[stage] = percent
        print(f"{stage}: {percent}% ({done:,} / {total:,} bytes)", file=sys.stderr, flush=True)

def progress_note(message):
    if PROGRESS_ENABLED:
        print(message, file=sys.stderr, flush=True)
SECTOR_SIZE = 512
DEFAULT_BOOT_MIB = 30
DEFAULT_SYSTEM_MIB = 2560
MIB = 1024 * 1024
GAP_BYTES = 8 * MIB
BOOT_GAP_BYTES = 32 * MIB

EXPECTED_ARM64_TEXT_OFFSET = 0x01080000
ARM64_IMAGE_MAGIC = b'ARM\x64'
UIMAGE_MAGIC = b'\x27\x05\x19\x56'
FDT_MAGIC = 0xD00DFEED
AML_MULTI_DTB_MAGIC = b'AML_'
AML_DTB_RSV_MAGIC = 0x00447E41  # 'A~D\0'
AML_DTB_COPY_OFFSET = 0x400000  # 4 MiB inside `reserved`
AML_DTB_COPY_SIZE = 0x40000     # 256 KiB per copy (2 copies)

PINNED_SLIM_SYSTEM_SHA256 = '50235314a67f6aa2a77500a61b59c73f31f18edc9af7656503912147013ba046'

PROTECTED_STOCK_MD5 = {
    'bootloader': (4194304, 'd2eb57658e48cf68ec822723c8f162ec'),
    'logo': (8388608, 'a762f17eee3e55b07919e4e6d5fe2748'),
    'dtbo': (8388608, '40e234792c60859200f85ac1b3e72c6e'),
    'recovery': (25165824, 'c7578649bed1ff44f7111e25ff54358d'),
    'vbmeta': (2097152, 'b2d1236c286a3c0704224fe4105eca49'),
}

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

# Fixed partitions after `boot` that simply shift forward byte-for-byte
MOVED_BYTE_EXACT_PARTITIONS = ('rsv', 'vbmeta', 'tee', 'odm', 'product')


def open_regular(path):
    path = Path(path)
    if str(path).startswith('/dev/') or '/dev/' in str(path.resolve()):
        raise ValueError(f'Refusing block/device path: {path}')
    if path.is_symlink():
        raise ValueError(f'Refusing symlink path: {path}')
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise ValueError(f'Not a regular file: {path}')
    return os.fdopen(fd, 'rb')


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


def sha256_file(path):
    h = hashlib.sha256()
    with open_regular(path) as fh:
        total = os.fstat(fh.fileno()).st_size
        done = 0
        stage = f"Hashing {Path(path).name}"
        progress(stage, 0, total)
        while True:
            buf = fh.read(CHUNK)
            if not buf:
                break
            h.update(buf)
            done += len(buf)
            progress(stage, done, total)
    return h.hexdigest()


def load_base_layout(layout_path=None):
    if layout_path:
        return json.loads(Path(layout_path).read_text(encoding='utf-8'))
    repo_layout = Path(__file__).resolve().parents[1] / 'config' / 'stock-emmc-layout.json'
    if repo_layout.is_file():
        return json.loads(repo_layout.read_text(encoding='utf-8'))
    return json.loads(json.dumps(EMBEDDED_STOCK_EMMC_LAYOUT))


def compute_resized_layout(base_layout, boot_mib=DEFAULT_BOOT_MIB, system_mib=DEFAULT_SYSTEM_MIB,
                           min_data_bytes=1024 * MIB, gap_bytes=None, boot_gap_bytes=None):
    """Compute exact Amlogic MPT layout from `base_layout` using `_calculate_offset` rules."""
    if boot_mib < 16 or boot_mib > 256:
        raise ValueError(f'Unsupported boot_mib={boot_mib} (expected 16..256 MiB)')
    if system_mib < 256 or system_mib > 10240:
        raise ValueError(f'Unsupported system_mib={system_mib} (expected 256..10240 MiB)')

    parts_in = base_layout['partitions']
    names = [p['name'] for p in parts_in]
    if 'boot' not in names or 'system' not in names or names[-1] != 'data':
        raise ValueError('Layout must contain boot, system, and trailing data partition')

    if boot_gap_bytes is None:
        boot_gap_bytes = parts_in[1]['offset_bytes'] - (parts_in[0]['offset_bytes'] + parts_in[0]['size_bytes'])
    if gap_bytes is None:
        gap_bytes = parts_in[2]['offset_bytes'] - (parts_in[1]['offset_bytes'] + parts_in[1]['size_bytes'])

    total = base_layout['backup_bytes']
    boot_bytes = boot_mib * MIB
    system_bytes = system_mib * MIB

    out_parts = []
    off = 0
    for idx, p in enumerate(parts_in):
        sz = p['size_bytes']
        if p['name'] == 'boot':
            sz = boot_bytes
        elif p['name'] == 'system':
            sz = system_bytes
        elif idx == len(parts_in) - 1:
            if off + min_data_bytes > total:
                raise ValueError(
                    f'Not enough eMMC space for boot={boot_mib}MiB + system={system_mib}MiB '
                    f'(remaining data={total - off} < min {min_data_bytes})'
                )
            sz = total - off
        if off + sz > total:
            raise ValueError(f'Partition {p["name"]} overflows backup_bytes ({off + sz} > {total})')
        out_parts.append({
            'name': p['name'],
            'offset_bytes': off,
            'size_bytes': sz,
            'flags': p['flags'],
        })
        off += sz + (boot_gap_bytes if idx == 0 else gap_bytes)

    return {
        'backup_bytes': total,
        'mpt_offset': base_layout['mpt_offset'],
        'mpt_version': base_layout['mpt_version'],
        'partition_count': len(out_parts),
        'partitions': out_parts,
        'gap_bytes': gap_bytes,
        'boot_gap_bytes': boot_gap_bytes,
    }


def parse_mpt_bytes(data, total_bytes, expected_version='01.00.00'):
    if len(data) < 24 or data[:4] != b'MPT\0':
        raise ValueError('Missing Amlogic MPT\\0 magic')
    version = data[4:16].split(b'\0', 1)[0].decode('ascii', errors='replace')
    count, checksum = struct.unpack_from('<II', data, 16)
    if expected_version and version != expected_version:
        raise ValueError(f'Unsupported MPT version {version!r}; expected {expected_version!r}')
    if not 1 <= count <= 32 or len(data) < 24 + count * 40:
        raise ValueError(f'Invalid or truncated MPT (count={count}, len={len(data)})')
    raw = data[24:24 + count * 40]
    words = struct.unpack('<' + 'I' * (len(raw) // 4), raw)
    actual = (sum(words[:10]) * count if version == '01.00.00' else sum(words)) & 0xFFFFFFFF
    if actual != checksum:
        raise ValueError(f'MPT checksum mismatch: actual={actual:#x} stored={checksum:#x}')

    entries = []
    for i in range(count):
        name_b, size, offset, flags = struct.unpack_from('<16sQQI', raw, i * 40)
        name = name_b.split(b'\0', 1)[0].decode('ascii')
        if offset + size > total_bytes:
            raise ValueError(f'MPT partition {name} overflows total_bytes ({offset + size} > {total_bytes})')
        entries.append({'name': name, 'offset_bytes': offset, 'size_bytes': size, 'flags': flags})
    return {'version': version, 'count': count, 'checksum': checksum, 'partitions': entries}


def build_mpt_bytes(layout):
    version = layout['mpt_version']
    parts = layout['partitions']
    count = len(parts)
    if not 1 <= count <= 32:
        raise ValueError(f'Unsupported MPT partition count: {count}')
    records = bytearray()
    for p in parts:
        name_b = p['name'].encode('ascii')
        if len(name_b) >= 16:
            raise ValueError(f'Partition name too long for Amlogic MPT: {p["name"]!r}')
        records.extend(struct.pack('<16sQQI4x', name_b, p['size_bytes'], p['offset_bytes'], p['flags']))
    words = struct.unpack('<' + 'I' * (len(records) // 4), records)
    checksum = (sum(words[:10]) * count if version == '01.00.00' else sum(words)) & 0xFFFFFFFF
    return b'MPT\0' + version.encode('ascii').ljust(12, b'\0') + struct.pack('<II', count, checksum) + bytes(records)


def _walk_and_patch_single_fdt(dtb_bytes, new_sizes_by_name):
    """Verify & patch `/partitions/<name>/size` (8-byte big-endian u64) inside one FDT blob."""
    if len(dtb_bytes) < 40:
        raise ValueError('Truncated FDT')
    magic, totalsize, off_struct, off_strings, off_mem_rsv = struct.unpack_from('>5I', dtb_bytes, 0)
    if magic != FDT_MAGIC or totalsize > len(dtb_bytes):
        raise ValueError(f'Invalid FDT header (magic={magic:#x}, totalsize={totalsize}, buf={len(dtb_bytes)})')

    out = bytearray(dtb_bytes)
    p = off_struct
    node_stack = []
    cur_part_props = None
    part_records = []

    while p < totalsize:
        tok, = struct.unpack_from('>I', out, p)
        p += 4
        if tok == 1:  # FDT_BEGIN_NODE
            end = out.index(b'\x00', p)
            name = out[p:end].decode('ascii', errors='replace')
            p = (end + 4) & ~3
            node_stack.append(name)
            if len(node_stack) == 3 and node_stack[0] == '' and node_stack[1] == 'partitions':
                cur_part_props = {'node': name}
        elif tok == 2:  # FDT_END_NODE
            if len(node_stack) == 3 and cur_part_props is not None:
                part_records.append(cur_part_props)
                cur_part_props = None
            if node_stack:
                node_stack.pop()
        elif tok == 3:  # FDT_PROP
            plen, nameoff = struct.unpack_from('>II', out, p)
            p += 8
            val_off = p
            val = bytes(out[p:p + plen])
            p = (p + plen + 3) & ~3
            if len(node_stack) == 3 and cur_part_props is not None:
                pname = bytes(out[off_strings + nameoff:]).split(b'\x00', 1)[0].decode('ascii', errors='replace')
                if pname == 'pname':
                    cur_part_props['pname'] = val.split(b'\x00', 1)[0].decode('ascii', errors='replace')
                elif pname == 'size':
                    cur_part_props['size_off'] = val_off
                    cur_part_props['size_len'] = plen
                    cur_part_props['old_size'] = struct.unpack('>Q', val)[0] if plen == 8 else None
                elif pname == 'phandle' and plen == 4:
                    cur_part_props['phandle'] = struct.unpack('>I', val)[0]
                elif pname == 'mask' and plen == 4:
                    cur_part_props['mask'] = struct.unpack('>I', val)[0]
        elif tok == 4:  # FDT_NOP
            continue
        elif tok == 9:  # FDT_END
            break
        else:
            raise ValueError(f'Unknown FDT token {tok:#x} at {p - 4:#x}')

    if not part_records:
        raise ValueError('FDT has no /partitions child nodes')

    patched = {}
    found_names = {}
    for rec in part_records:
        part_name = rec.get('pname') or rec['node']
        found_names[part_name] = rec
        if part_name in new_sizes_by_name:
            if rec.get('size_len') != 8 or 'size_off' not in rec:
                raise ValueError(f'DTB /partitions/{part_name} missing 8-byte size property')
            struct.pack_into('>Q', out, rec['size_off'], new_sizes_by_name[part_name])
            patched[part_name] = {
                'old_bytes': rec['old_size'],
                'new_bytes': new_sizes_by_name[part_name],
            }

    missing = sorted(set(new_sizes_by_name) - set(patched))
    if missing:
        raise ValueError(f'DTB /partitions missing target nodes: {missing}')

    return bytes(out), patched, found_names


def patch_dtb_container(container_bytes, new_sizes_by_name):
    """Patch `/partitions/<name>/size` across a single FDT or Amlogic `AML_` multi-DTB (v1/v2)."""
    if len(container_bytes) < 16:
        raise ValueError('Truncated DTB container')
    if container_bytes[:2] == b'\x1f\x8b':
        raw = gzip.decompress(container_bytes)
        patched_raw, info = patch_dtb_container(raw, new_sizes_by_name)
        info['was_gzipped'] = True
        # Repack gzip with deterministic mtime=0
        import io
        buf = io.BytesIO()
        with gzip.GzipFile(filename='', mode='wb', fileobj=buf, compresslevel=9, mtime=0) as gz:
            gz.write(patched_raw)
        return buf.getvalue(), info

    magic4 = container_bytes[:4]
    if magic4 == AML_MULTI_DTB_MAGIC:
        ver, count = struct.unpack_from('<II', container_bytes, 4)
        if ver == 1:
            tok_sz = 4
        elif ver == 2:
            tok_sz = 16
        else:
            raise ValueError(f'Unsupported AML_ multi-DTB version {ver}')
        entry_sz = 3 * tok_sz + 8
        if count == 0 or 12 + count * entry_sz > len(container_bytes):
            raise ValueError(f'Invalid AML_ multi-DTB count={count}')

        out = bytearray(container_bytes)
        dtb_reports = []
        for idx in range(count):
            e_off = 12 + idx * entry_sz
            names = [
                out[e_off + i * tok_sz:e_off + (i + 1) * tok_sz].split(b'\x00', 1)[0].decode('ascii', 'replace').strip()
                for i in range(3)
            ]
            dtb_off, dtb_sz = struct.unpack_from('<II', out, e_off + 3 * tok_sz)
            if dtb_off + dtb_sz > len(out):
                raise ValueError(f'AML_ DTB[{idx}] overflows container ({dtb_off + dtb_sz} > {len(out)})')
            patched_dtb, patched_map, _ = _walk_and_patch_single_fdt(bytes(out[dtb_off:dtb_off + dtb_sz]), new_sizes_by_name)
            if len(patched_dtb) != dtb_sz:
                raise AssertionError('In-place FDT patch must preserve byte length')
            out[dtb_off:dtb_off + dtb_sz] = patched_dtb
            dtb_reports.append({'index': idx, 'tokens': names, 'offset': dtb_off, 'size': dtb_sz, 'patched': patched_map})
        return bytes(out), {'format': f'AML_v{ver}', 'dtb_count': count, 'dtbs': dtb_reports, 'was_gzipped': False}

    if struct.unpack_from('>I', container_bytes, 0)[0] == FDT_MAGIC:
        totalsize = struct.unpack_from('>I', container_bytes, 4)[0]
        patched_dtb, patched_map, _ = _walk_and_patch_single_fdt(container_bytes[:totalsize], new_sizes_by_name)
        return patched_dtb + container_bytes[totalsize:], {
            'format': 'FDT',
            'dtb_count': 1,
            'dtbs': [{'index': 0, 'offset': 0, 'size': totalsize, 'patched': patched_map}],
            'was_gzipped': False,
        }

    raise ValueError(f'Unrecognized DTB container header {magic4!r} (expected AML_ or 0xd00dfeed)')


def _calc_aml_dtb_rsv_checksum(buf256k):
    if len(buf256k) != AML_DTB_COPY_SIZE:
        raise ValueError(f'aml_dtb_rsv copy must be {AML_DTB_COPY_SIZE} bytes, got {len(buf256k)}')
    words = struct.unpack_from('<' + 'I' * ((AML_DTB_COPY_SIZE - 4) // 4), buf256k, 0)
    return sum(words) & 0xFFFFFFFF


def _stamp_after(a, b):
    # Matches khadas/u-boot: ((int)(b) - (int)(a) < 0) in signed 32-bit modular arithmetic
    diff = (b - a) & 0xFFFFFFFF
    return diff >= 0x80000000


def update_reserved_partition(old_reserved, new_layout, new_sizes_by_name, dtb_offset=AML_DTB_COPY_OFFSET):
    """Update `MPT` at +0 and both `aml_dtb_rsv` copies at +0x400000/+0x440000, preserving keys/rest."""
    out = bytearray(old_reserved)
    new_mpt = build_mpt_bytes(new_layout)
    out[:len(new_mpt)] = new_mpt

    dtb_report = {'updated': False, 'reason': 'reserved partition smaller than 0x480000'}
    if len(out) >= dtb_offset + 2 * AML_DTB_COPY_SIZE:
        copies = [bytes(out[dtb_offset:dtb_offset + AML_DTB_COPY_SIZE]),
                  bytes(out[dtb_offset + AML_DTB_COPY_SIZE:dtb_offset + 2 * AML_DTB_COPY_SIZE])]
        valid_copies = []
        for idx, cpy in enumerate(copies):
            magic, ver, ts, csum = struct.unpack_from('<4I', cpy, AML_DTB_COPY_SIZE - 16)
            if magic == AML_DTB_RSV_MAGIC and csum == _calc_aml_dtb_rsv_checksum(cpy):
                valid_copies.append((idx, ts, cpy))

        if valid_copies:
            if len(valid_copies) == 2 and _stamp_after(valid_copies[1][1], valid_copies[0][1]):
                chosen_idx, chosen_ts, chosen_cpy = valid_copies[1]
            else:
                chosen_idx, chosen_ts, chosen_cpy = valid_copies[0]
            max_ts = max(ts for _, ts, _ in valid_copies)
            old_ts = chosen_ts
        else:
            # Unfootered raw AML_ / FDT fallback if copy 0 carries valid DTB header
            chosen_idx = 0
            chosen_cpy = copies[0]
            old_ts = 0
            max_ts = 0

        data_cap = AML_DTB_COPY_SIZE - 16
        raw_area = chosen_cpy[:data_cap]
        if raw_area[:4] == AML_MULTI_DTB_MAGIC:
            ver, cnt = struct.unpack_from('<II', raw_area, 4)
            entry_sz = 3 * (4 if ver == 1 else 16) + 8
            end_dtb = max(
                struct.unpack_from('<II', raw_area, 12 + i * entry_sz + 3 * (4 if ver == 1 else 16))[0]
                + struct.unpack_from('<II', raw_area, 12 + i * entry_sz + 3 * (4 if ver == 1 else 16))[1]
                for i in range(cnt)
            )
            dtb_slice = raw_area[:end_dtb]
        elif struct.unpack_from('>I', raw_area, 0)[0] == FDT_MAGIC:
            totalsize = struct.unpack_from('>I', raw_area, 4)[0]
            dtb_slice = raw_area[:totalsize]
        else:
            raise ValueError(
                f'Unsupported/encrypted reserved+0x{dtb_offset:x} DTB magic={raw_area[:8].hex()}; '
                'cannot safely update U-Boot aml_dtb partition table'
            )

        patched_dtb_blob, dtb_info = patch_dtb_container(dtb_slice, new_sizes_by_name)
        if len(patched_dtb_blob) > data_cap:
            raise ValueError(f'Patched reserved DTB ({len(patched_dtb_blob)} B) exceeds {data_cap} B slot')

        new_cpy = bytearray(AML_DTB_COPY_SIZE)
        new_cpy[:len(patched_dtb_blob)] = patched_dtb_blob
        new_ts = (max_ts + 1) & 0xFFFFFFFF
        struct.pack_into('<3I', new_cpy, data_cap, AML_DTB_RSV_MAGIC, 1, new_ts)
        new_csum = _calc_aml_dtb_rsv_checksum(bytes(new_cpy))
        struct.pack_into('<I', new_cpy, AML_DTB_COPY_SIZE - 4, new_csum)

        out[dtb_offset:dtb_offset + AML_DTB_COPY_SIZE] = new_cpy
        out[dtb_offset + AML_DTB_COPY_SIZE:dtb_offset + 2 * AML_DTB_COPY_SIZE] = new_cpy
        dtb_report = {
            'updated': True,
            'source_copy_index': chosen_idx,
            'old_timestamp': old_ts,
            'new_timestamp': new_ts,
            'new_checksum': f'{new_csum:#010x}',
            'container': dtb_info,
        }

    return bytes(out), {'mpt_bytes': len(new_mpt), 'aml_dtb': dtb_report}


def verify_reserved_partition_after_write(reserved_bytes, expected_layout, expected_sizes_by_name, dtb_offset=AML_DTB_COPY_OFFSET):
    mpt = parse_mpt_bytes(reserved_bytes[:24 + len(expected_layout['partitions']) * 40],
                          expected_layout['backup_bytes'],
                          expected_layout['mpt_version'])
    if mpt['partitions'] != expected_layout['partitions']:
        raise ValueError('Readback MPT does not match expected resized partition layout')

    if len(reserved_bytes) >= dtb_offset + 2 * AML_DTB_COPY_SIZE:
        for idx, off in enumerate((dtb_offset, dtb_offset + AML_DTB_COPY_SIZE)):
            cpy = reserved_bytes[off:off + AML_DTB_COPY_SIZE]
            magic, ver, _ts, csum = struct.unpack_from('<4I', cpy, AML_DTB_COPY_SIZE - 16)
            if magic != AML_DTB_RSV_MAGIC or ver != 1 or csum != _calc_aml_dtb_rsv_checksum(cpy):
                raise ValueError(f'Readback aml_dtb copy {idx} footer/checksum invalid')
            # Verify DTB partition sizes match expected_sizes_by_name
            _, info = patch_dtb_container(cpy[:AML_DTB_COPY_SIZE - 16], expected_sizes_by_name)
            for dtb_entry in info['dtbs']:
                for name, exp in expected_sizes_by_name.items():
                    if dtb_entry['patched'][name]['old_bytes'] != exp:
                        raise ValueError(f'Readback aml_dtb[{idx}] {name} size mismatch')


def repack_boot_for_repartition(boot_bytes, new_boot_size, new_sizes_by_name, decompress_kernel=True):
    """Update `boot.img` `second` DTB partition sizes, unpack ARM64 Image.gz -> raw Image, and pad to new_boot_size."""
    if len(boot_bytes) < 2048 or boot_bytes[:8] != b'ANDROID!':
        raise ValueError('Invalid ANDROID! boot image')
    ks, ka, rs, ra, ss, sa, tags, page, version, osver = struct.unpack_from('<10I', boot_bytes, 8)
    if page != 2048 or version != 1 or not ks or not rs or not ss:
        raise ValueError(f'Unsupported boot header (page={page}, version={version}, ks={ks}, rs={rs}, ss={ss})')

    align = lambda n: ((n + page - 1) // page) * page
    k_off = page
    r_off = k_off + align(ks)
    s_off = r_off + align(rs)
    if s_off + align(ss) > len(boot_bytes):
        raise ValueError('Truncated boot image sections')

    kernel = boot_bytes[k_off:k_off + ks]
    ramdisk = boot_bytes[r_off:r_off + rs]
    second = boot_bytes[s_off:s_off + ss]

    kernel_action = 'kept-as-is'
    if decompress_kernel and kernel[:2] == b'\x1f\x8b':
        with gzip.GzipFile(fileobj=io.BytesIO(kernel), mode='rb') as gz:
            raw_k = gz.read(96 * 1024 * 1024 + 1)
        if len(raw_k) > 96 * 1024 * 1024:
            raise ValueError('Decompressed boot kernel exceeds 96 MiB safety bound')
        if len(raw_k) >= 64 and raw_k[56:60] == ARM64_IMAGE_MAGIC:
            text_off, = struct.unpack_from('<Q', raw_k, 8)
            if text_off != EXPECTED_ARM64_TEXT_OFFSET:
                raise ValueError(f'Unexpected ARM64 TEXT_OFFSET {text_off:#x}; expected {EXPECTED_ARM64_TEXT_OFFSET:#x}')
            kernel = raw_k
            kernel_action = 'decompressed-arm64-Image-gz-to-raw-Image'
        else:
            kernel_action = 'kept-gzip-non-arm64'
    elif len(kernel) >= 64 and kernel[56:60] == ARM64_IMAGE_MAGIC:
        kernel_action = 'already-raw-arm64-Image'
    elif kernel[:4] == UIMAGE_MAGIC:
        kernel_action = 'kept-arm32-uImage'

    patched_second, dtb_info = patch_dtb_container(second, new_sizes_by_name)

    def pad(blob):
        rem = len(blob) % page
        return blob + (b'\x00' * (page - rem) if rem else b'')

    used = page + len(pad(kernel)) + len(pad(ramdisk)) + len(pad(patched_second))
    if used > new_boot_size:
        raise ValueError(
            f'Repacked boot payload ({used} bytes) exceeds new boot partition size ({new_boot_size} bytes)'
        )

    hdr = bytearray(boot_bytes[:page])
    struct.pack_into('<I', hdr, 8, len(kernel))
    struct.pack_into('<I', hdr, 16, len(ramdisk))
    struct.pack_into('<I', hdr, 24, len(patched_second))
    digest = hashlib.sha1()
    for part in (kernel, ramdisk, patched_second):
        digest.update(part)
        digest.update(struct.pack('<I', len(part)))
    if version >= 1:
        digest.update(struct.pack('<I', 0))
    hdr[576:576 + 32] = digest.digest().ljust(32, b'\x00')

    out_boot = bytes(hdr) + pad(kernel) + pad(ramdisk) + pad(patched_second) + b'\x00' * (new_boot_size - used)
    return out_boot, {
        'sha256': hashlib.sha256(out_boot).hexdigest(),
        'total_bytes': len(out_boot),
        'used_padded_bytes': used,
        'spare_bytes': new_boot_size - used,
        'kernel_bytes': len(kernel),
        'ramdisk_bytes': len(ramdisk),
        'second_bytes': len(patched_second),
        'kernel_action': kernel_action,
        'second_dtb': dtb_info,
    }


def _find_e2fs_tool(name):
    p = shutil.which(name) or ('/sbin/' + name)
    if not Path(p).is_file():
        raise ValueError(f'Missing required Linux e2fsprogs tool: {name}')
    return p


def _parse_fstab_policy(vendor_img_path):
    debugfs_bin = _find_e2fs_tool('debugfs')
    res = subprocess.run(
        [debugfs_bin, '-R', 'cat etc/fstab.amlogic', str(vendor_img_path)],
        capture_output=True, check=False,
    )
    text = res.stdout.decode('utf-8', errors='replace') if res.returncode == 0 else ''
    policy = {
        '/data': {'optional_crypto_footer_bytes': 16384, 'reserved_size_bytes': 0, 'from_fstab': False},
        '/cache': {'optional_crypto_footer_bytes': 0, 'reserved_size_bytes': 0, 'from_fstab': False},
    }
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith('#'):
            continue
        cols = s.split()
        if len(cols) < 5:
            continue
        mnt, fsflags = cols[1], cols[4]
        if mnt in ('/data', '/cache'):
            footer = 16384 if ('encryptable=footer' in fsflags or 'forceencrypt=footer' in fsflags) else 0
            rsv = 0
            m = re.search(r'reservedsize=(\d+)([kKmMgG]?)', fsflags)
            if m:
                n = int(m.group(1))
                unit = m.group(2).lower()
                mult = {'': 1, 'k': 1024, 'm': 1024**2, 'g': 1024**3}[unit]
                rsv = n * mult
            elif mnt == '/data':
                rsv = footer
            policy[mnt] = {'optional_crypto_footer_bytes': footer, 'reserved_size_bytes': rsv, 'from_fstab': True}
    return policy


def _fresh_ext4(path, part_bytes, footer_bytes, label, reserved_bytes=0):
    mke2fs_bin = _find_e2fs_tool('mke2fs')
    e2fsck_bin = _find_e2fs_tool('e2fsck')
    usable = part_bytes - max(footer_bytes, reserved_bytes)
    blocks = usable // 4096
    with open(path, 'wb') as fh:
        fh.truncate(part_bytes)
    cmd = [mke2fs_bin, '-q', '-t', 'ext4', '-b', '4096', '-L', label, '-m', '0', '-F', str(path), str(blocks)]
    subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run([e2fsck_bin, '-fn', str(path)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return {
        'partition_bytes': part_bytes,
        'usable_bytes': blocks * 4096,
        'blocks_4k': blocks,
        'reserved_tail_bytes': part_bytes - blocks * 4096,
        'sha256': sha256_file(path),
    }


def _unpack_raw_or_xz(src_path, dst_path, exact_size=None, max_size=None, allow_pad_to=None):
    with open_regular(src_path) as inp:
        magic = inp.read(6)
        inp.seek(0)
        count = 0
        if magic == b'\xfd7zXZ\x00':
            decomp = lzma.LZMADecompressor(memlimit=512 * MIB)
            with dst_path.open('xb') as out:
                while not decomp.eof:
                    buf = inp.read(1024 * 1024) if decomp.needs_input else b''
                    if not buf and decomp.needs_input:
                        raise ValueError(f'Truncated XZ stream: {src_path}')
                    while True:
                        chunk = decomp.decompress(buf, max_length=CHUNK)
                        buf = b''
                        count += len(chunk)
                        limit = exact_size if exact_size is not None else max_size
                        if limit is not None and count > limit:
                            raise ValueError(f'Expanded {src_path.name} exceeds {limit} bytes')
                        if chunk:
                            out.write(chunk)
                        if decomp.eof or decomp.needs_input:
                            break
                if decomp.unused_data or inp.read(1):
                    raise ValueError(f'Trailing bytes after XZ stream: {src_path}')
        else:
            count = os.fstat(inp.fileno()).st_size
            limit = exact_size if exact_size is not None else max_size
            if limit is not None and count > limit:
                raise ValueError(f'{src_path.name} ({count} bytes) exceeds limit ({limit} bytes)')
            with dst_path.open('xb') as out:
                shutil.copyfileobj(inp, out, CHUNK)

    if exact_size is not None and count != exact_size:
        raise ValueError(f'{src_path.name} size {count} != expected {exact_size}')
    if allow_pad_to is not None:
        if count > allow_pad_to:
            raise ValueError(f'{src_path.name} ({count} B) > target partition ({allow_pad_to} B)')
        if count < allow_pad_to:
            with dst_path.open('r+b') as fh:
                fh.truncate(allow_pad_to)
    return count


def _verify_ext4_if_present(img_path, label):
    with open(img_path, 'rb') as fh:
        fh.seek(1024 + 0x38)
        magic = fh.read(2)
    if magic == b'\x53\xef':
        e2fsck_bin = _find_e2fs_tool('e2fsck')
        subprocess.run([e2fsck_bin, '-fn', str(img_path)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return True
    return False


def _expand_system_ext4(sys_path, target_size):
    e2fsck_bin = _find_e2fs_tool('e2fsck')
    resize2fs_bin = _find_e2fs_tool('resize2fs')
    with open(sys_path, 'r+b') as fh:
        fh.truncate(target_size)
    subprocess.run([e2fsck_bin, '-fy', str(sys_path)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run([resize2fs_bin, str(sys_path)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run([e2fsck_bin, '-fn', str(sys_path)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def _stream_build(source, dest_partial, plan, expected_in_sha):
    in_hash = hashlib.sha256()
    out_hash = hashlib.sha256()
    seg_hashes = []
    pos = 0
    total_bytes = sum(segment[2] for segment in plan)
    progress('Writing dump', 0, total_bytes)
    with decoded(source) as inp, gzip.open(dest_partial, 'wb', compresslevel=1) as out:
        for seg in plan:
            kind, start, size, payload = seg
            if start != pos:
                raise AssertionError(f'Non-contiguous write plan at {pos} != {start}')
            h = hashlib.sha256()
            if kind == 'copy':
                left = size
                while left:
                    b = inp.read(min(CHUNK, left))
                    if not b:
                        raise ValueError('Input dump ended early during copy')
                    in_hash.update(b)
                    out.write(b)
                    out_hash.update(b)
                    h.update(b)
                    pos += len(b)
                    progress('Writing dump', pos, total_bytes)
                    left -= len(b)
            elif kind == 'zero':
                left = size
                z = b'\x00' * min(CHUNK, left)
                while left:
                    n = min(CHUNK, left)
                    in_b = inp.read(n)
                    if len(in_b) != n:
                        raise ValueError('Input dump ended early during zero-fill')
                    in_hash.update(in_b)
                    buf = z if n == len(z) else b'\x00' * n
                    out.write(buf)
                    out_hash.update(buf)
                    h.update(buf)
                    pos += n
                    progress('Writing dump', pos, total_bytes)
                    left -= n
            elif kind == 'file':
                left = size
                with open(payload, 'rb') as pf:
                    while left:
                        n = min(CHUNK, left)
                        in_b = inp.read(n)
                        if len(in_b) != n:
                            raise ValueError('Input dump ended early during file replace')
                        in_hash.update(in_b)
                        out_b = pf.read(n)
                        if len(out_b) != n:
                            raise ValueError(f'Payload {payload} ended early ({len(out_b)} != {n})')
                        out.write(out_b)
                        out_hash.update(out_b)
                        h.update(out_b)
                        pos += n
                        progress('Writing dump', pos, total_bytes)
                        left -= n
                    if pf.read(1):
                        raise ValueError(f'Payload {payload} has trailing bytes')
            else:
                raise AssertionError(f'Unknown segment kind {kind}')
            seg_hashes.append({'kind': kind, 'offset_bytes': start, 'size_bytes': size, 'sha256': h.hexdigest()})
        if inp.read(1):
            raise ValueError('Input dump had trailing bytes')
    if in_hash.hexdigest() != expected_in_sha:
        raise ValueError('Input backup changed during build')
    return {'raw_bytes': pos, 'raw_sha256': out_hash.hexdigest(), 'segments': seg_hashes}


def _build_write_plan(total_bytes, replacements):
    repls = sorted(replacements, key=lambda x: x[0])
    plan = []
    pos = 0
    for off, sz, payload in repls:
        if off < pos or off + sz > total_bytes:
            raise ValueError(f'Overlapping/invalid write segment off={off} sz={sz} pos={pos}')
        if off > pos:
            plan.append(('copy', pos, off - pos, None))
        plan.append(('zero' if payload is None else 'file', off, sz, payload))
        pos = off + sz
    if pos < total_bytes:
        plan.append(('copy', pos, total_bytes - pos, None))
    return plan


def _resolve_output_targets(output_arg):
    out = Path(output_arg)
    if out.name.endswith('.img.gz'):
        if out.exists() or out.is_symlink():
            raise FileExistsError(f'Output file already exists: {out}')
        out.parent.mkdir(parents=True, exist_ok=True)
        return {
            'work_parent': out.parent,
            'partial': out.with_name(out.name + '.partial'),
            'final': out,
            'sha_file': out.with_name(out.name + '.sha256'),
            'report_file': out.with_name(out.name + '.report.json'),
        }
    if out.exists() or out.is_symlink():
        raise FileExistsError(f'Output directory already exists: {out}')
    out.mkdir(parents=False, exist_ok=False)
    final = out / 'android10-arm64-repartitioned-UNTESTED.img.gz'
    return {
        'work_parent': out,
        'partial': out / (final.name + '.partial'),
        'final': final,
        'sha_file': out / 'SHA256SUMS',
        'report_file': out / 'REPORT.json',
    }


def _verify_output_roundtrip(out_gz, built, new_layout, expected_part_shas, expected_sizes_by_name):
    new_parts = {p['name']: p for p in new_layout['partitions']}
    part_ranges = sorted((p['offset_bytes'], p['size_bytes'], p['name']) for p in new_layout['partitions'])
    part_hashes = {name: hashlib.sha256() for _, _, name in part_ranges}
    rsv_part = new_parts['reserved']
    rsv_buf = bytearray()

    total = 0
    whole = hashlib.sha256()
    progress('Verifying dump', 0, built['raw_bytes'])
    with gzip.open(out_gz, 'rb') as fh:
        for seg in built['segments']:
            h = hashlib.sha256()
            left = seg['size_bytes']
            while left:
                b = fh.read(min(CHUNK, left))
                if not b:
                    raise ValueError('Output gzip truncated during Pass 3 verification')
                whole.update(b)
                h.update(b)
                for p_off, p_sz, p_name in part_ranges:
                    lo = max(p_off, total)
                    hi = min(p_off + p_sz, total + len(b))
                    if lo < hi:
                        part_hashes[p_name].update(b[lo - total:hi - total])
                lo = max(rsv_part['offset_bytes'], total)
                hi = min(rsv_part['offset_bytes'] + rsv_part['size_bytes'], total + len(b))
                if lo < hi:
                    rsv_buf.extend(b[lo - total:hi - total])
                total += len(b)
                progress('Verifying dump', total, built['raw_bytes'])
                left -= len(b)
            if h.hexdigest() != seg['sha256']:
                raise ValueError(f'Pass 3 segment hash mismatch at offset {seg["offset_bytes"]}')
        if fh.read(1) or total != built['raw_bytes'] or whole.hexdigest() != built['raw_sha256']:
            raise ValueError('Pass 3 whole-image roundtrip mismatch')

    verify_reserved_partition_after_write(bytes(rsv_buf), new_layout, expected_sizes_by_name)
    for name, exp_sha in expected_part_shas.items():
        actual_sha = part_hashes[name].hexdigest()
        if actual_sha != exp_sha:
            raise ValueError(f'Pass 3 partition {name} readback SHA-256 mismatch ({actual_sha} != {exp_sha})')
    return {name: part_hashes[name].hexdigest() for name in part_hashes}


def repartition_dump(
    input_path,
    output_path=None,
    boot_mib=DEFAULT_BOOT_MIB,
    system_mib=DEFAULT_SYSTEM_MIB,
    boot_path=None,
    vendor_path=None,
    system_path=None,
    decompress_boot_kernel=True,
    expand_system_fs=False,
    repartition_untested=False,
    reset_data_and_cache=False,
    allow_modified_protected=False,
    base_layout=None,
    min_data_bytes=1024 * MIB,
    skip_fs_space_check=False,
):
    for tool in ('debugfs', 'mke2fs', 'e2fsck'):
        _find_e2fs_tool(tool)
    if expand_system_fs:
        _find_e2fs_tool('resize2fs')
    if repartition_untested and not reset_data_and_cache:
        raise ValueError('Writing a repartitioned dump requires BOTH --repartition-untested and --reset-data-and-cache')
    if base_layout is None:
        base_layout = load_base_layout()

    targets = _resolve_output_targets(output_path) if repartition_untested else None
    work_parent = targets['work_parent'] if targets else None

    report = {
        'version': VERSION,
        'status': 'preflight-started',
        'ready_for_flash': False,
        'device_tested': False,
        'source_backup_modified': False,
        'target_boot_mib': boot_mib,
        'target_system_mib': system_mib,
    }

    with open_regular(input_path) as source:
        initial = os.fstat(source.fileno())
        try:
            with tempfile.TemporaryDirectory(prefix='repart-', dir=work_parent) as tmp:
                work = Path(tmp)
                if repartition_untested and not skip_fs_space_check and shutil.disk_usage(work).free < 5 * 1024**3:
                    raise ValueError('At least 5 GiB free space required on output filesystem')

                # Pass 1: inspect input dump, read MPT, reserved, boot, vendor/system (if not overridden), moved parts
                in_total = 0
                in_whole = hashlib.sha256()
                mpt_off = base_layout['mpt_offset']
                mpt_peek = bytearray()

                # Read first up-to-end stream ONCE, buffering partitions needed before Pass 2
                # Wait: we need MPT first to know offsets! Notice mpt_offset is at 36 MiB, well BEFORE boot (1372M)!
                # So while streaming Pass 1, capture mpt_peek around 36M -> parse MPT mid-stream -> capture moved partitions!
                in_parts = None
                base_parts = {p['name']: p for p in base_layout['partitions']}
                capture_files = {}
                capture_paths = {}
                capture_ranges = []
                prot_keys = sorted(k for k in PROTECTED_STOCK_MD5 if k in base_parts)
                prot_hashes = {k: hashlib.md5() for k in prot_keys}
                fixed_unchanged_names = [
                    p['name'] for p in base_layout['partitions']
                    if p['name'] not in ('reserved', 'cache', 'misc')
                    and p['offset_bytes'] < base_parts['boot']['offset_bytes']
                ]
                fixed_hashes = {nm: hashlib.sha256() for nm in fixed_unchanged_names}
                misc_part = base_parts['misc']
                misc_wipe_len = min(2048, misc_part['size_bytes'])
                misc_expected_hash = hashlib.sha256()

                rsv_off = base_layout['partitions'][1]['offset_bytes']
                rsv_sz = base_layout['partitions'][1]['size_bytes']
                mpt_peek_len = min(rsv_sz, 24 + 32 * 40)
                rsv_path = work / 'old_reserved.bin'
                rsv_fh = rsv_path.open('wb')

                progress('Scanning source', 0, base_layout['backup_bytes'])
                with decoded(source) as stream:
                    while True:
                        chunk = stream.read(CHUNK)
                        if not chunk:
                            break
                        if in_total + len(chunk) > base_layout['backup_bytes']:
                            raise ValueError('Input dump exceeds expected backup_bytes')
                        in_whole.update(chunk)

                        for k, h in prot_hashes.items():
                            kp = base_parts[k]
                            lo = max(kp['offset_bytes'], in_total)
                            hi = min(kp['offset_bytes'] + kp['size_bytes'], in_total + len(chunk))
                            if lo < hi:
                                h.update(chunk[lo - in_total:hi - in_total])

                        for nm, h in fixed_hashes.items():
                            fp = base_parts[nm]
                            lo = max(fp['offset_bytes'], in_total)
                            hi = min(fp['offset_bytes'] + fp['size_bytes'], in_total + len(chunk))
                            if lo < hi:
                                h.update(chunk[lo - in_total:hi - in_total])

                        # Compute expected `misc` SHA-256 (first `misc_wipe_len` zeroed + preserved tail)
                        lo = max(misc_part['offset_bytes'], in_total)
                        hi = min(misc_part['offset_bytes'] + misc_part['size_bytes'], in_total + len(chunk))
                        if lo < hi:
                            rel_start = lo - misc_part['offset_bytes']
                            slice_bytes = chunk[lo - in_total:hi - in_total]
                            if rel_start < misc_wipe_len:
                                zero_cnt = min(len(slice_bytes), misc_wipe_len - rel_start)
                                misc_expected_hash.update(b'\x00' * zero_cnt)
                                if zero_cnt < len(slice_bytes):
                                    misc_expected_hash.update(slice_bytes[zero_cnt:])
                            else:
                                misc_expected_hash.update(slice_bytes)

                        # Capture reserved partition directly
                        lo = max(rsv_off, in_total)
                        hi = min(rsv_off + rsv_sz, in_total + len(chunk))
                        if lo < hi:
                            rsv_fh.write(chunk[lo - in_total:hi - in_total])

                        # Capture MPT header
                        lo = max(mpt_off, in_total)
                        hi = min(mpt_off + mpt_peek_len, in_total + len(chunk))
                        if lo < hi:
                            mpt_peek.extend(chunk[lo - in_total:hi - in_total])

                        # Once past MPT, parse MPT and set up moved-partition captures (all >= boot offset!)
                        if in_parts is None and len(mpt_peek) >= mpt_peek_len:
                            rsv_fh.flush()
                            parsed_in_mpt = parse_mpt_bytes(bytes(mpt_peek), base_layout['backup_bytes'],
                                                            base_layout.get('mpt_version', '01.00.00'))
                            in_parts = {p['name']: p for p in parsed_in_mpt['partitions']}
                            if [p['name'] for p in parsed_in_mpt['partitions']] != [p['name'] for p in base_layout['partitions']]:
                                raise ValueError('Input MPT partition order differs from expected 20-partition Amlogic layout')
                            for nm in fixed_unchanged_names + ['reserved', 'cache', 'misc']:
                                if in_parts[nm] != base_parts[nm]:
                                    raise ValueError(f'Input MPT pre-boot partition {nm} drifted from base layout')

                            in_layout = {
                                'backup_bytes': base_layout['backup_bytes'],
                                'mpt_offset': base_layout['mpt_offset'],
                                'mpt_version': parsed_in_mpt['version'],
                                'partition_count': len(parsed_in_mpt['partitions']),
                                'partitions': parsed_in_mpt['partitions'],
                            }
                            new_layout = compute_resized_layout(
                                in_layout,
                                boot_mib=boot_mib,
                                system_mib=system_mib,
                                min_data_bytes=min_data_bytes,
                            )
                            new_parts = {p['name']: p for p in new_layout['partitions']}
                            need_extract = list(MOVED_BYTE_EXACT_PARTITIONS)
                            if boot_path is None:
                                need_extract.append('boot')
                            if vendor_path is None:
                                need_extract.append('vendor')
                            if system_path is None:
                                need_extract.append('system')
                            for nm in need_extract:
                                p_info = in_parts[nm]
                                if p_info['offset_bytes'] < in_total:
                                    raise AssertionError(f'Unexpected early partition {nm} before MPT')
                                cp = work / f'old_{nm}.bin'
                                capture_paths[nm] = cp
                                capture_files[nm] = cp.open('wb')
                                capture_ranges.append((p_info['offset_bytes'], p_info['size_bytes'], nm))

                        if in_parts is not None:
                            for off, sz, nm in capture_ranges:
                                lo = max(off, in_total)
                                hi = min(off + sz, in_total + len(chunk))
                                if lo < hi:
                                    capture_files[nm].write(chunk[lo - in_total:hi - in_total])
                        in_total += len(chunk)
                        progress('Scanning source', in_total, base_layout['backup_bytes'])
                rsv_fh.close()
                for fh in capture_files.values():
                    fh.close()

                if in_total != base_layout['backup_bytes'] or in_parts is None:
                    raise ValueError(f'Unexpected input backup size {in_total} != {base_layout["backup_bytes"]}')

                # Verify protected partitions (when matching stock layout)
                prot_report = {}
                for k, h in prot_hashes.items():
                    exp_sz, exp_md5 = PROTECTED_STOCK_MD5[k]
                    act_md5 = h.hexdigest()
                    matched = (act_md5 == exp_md5 and in_parts[k]['size_bytes'] == exp_sz)
                    prot_report[k] = {'expected_md5': exp_md5, 'actual_md5': act_md5, 'matched': matched}
                    if not matched and not allow_modified_protected:
                        raise ValueError(
                            f'Protected partition {k} MD5 mismatch ({act_md5} != {exp_md5}); '
                            'pass --allow-modified-protected to proceed while preserving it untouched'
                        )

                new_sizes_by_name = {
                    'boot': new_parts['boot']['size_bytes'],
                    'system': new_parts['system']['size_bytes'],
                }

                progress_note('Preparing and checking boot, DTBs, vendor and system images. This may take time.')
                # Prepare updated `reserved` (MPT + aml_dtb_rsv)
                old_rsv_bytes = rsv_path.read_bytes()
                rsv_path.unlink(missing_ok=True)
                new_rsv_bytes, rsv_info = update_reserved_partition(old_rsv_bytes, new_layout, new_sizes_by_name)
                new_rsv_path = work / 'new_reserved.bin'
                new_rsv_path.write_bytes(new_rsv_bytes)

                # Prepare updated `boot` (30 MiB, uncompressed ARM64 Image if applicable, updated `second` DTB)
                src_boot_bytes = Path(boot_path).read_bytes() if boot_path is not None else capture_paths['boot'].read_bytes()
                if 'boot' in capture_paths:
                    capture_paths['boot'].unlink(missing_ok=True)
                new_boot_bytes, boot_info = repack_boot_for_repartition(
                    src_boot_bytes,
                    new_parts['boot']['size_bytes'],
                    new_sizes_by_name,
                    decompress_kernel=decompress_boot_kernel,
                )
                new_boot_path = work / 'new_boot.img'
                new_boot_path.write_bytes(new_boot_bytes)

                # Prepare `vendor`
                if vendor_path is not None:
                    new_vendor_path = work / 'new_vendor.img'
                    _unpack_raw_or_xz(vendor_path, new_vendor_path, exact_size=new_parts['vendor']['size_bytes'])
                else:
                    new_vendor_path = capture_paths['vendor']
                _verify_ext4_if_present(new_vendor_path, 'vendor')
                fstab_policy = _parse_fstab_policy(new_vendor_path)

                # Prepare `system`
                if system_path is not None:
                    new_system_path = work / 'new_system.img'
                    sys_src_bytes = _unpack_raw_or_xz(
                        system_path, new_system_path, allow_pad_to=new_parts['system']['size_bytes']
                    )
                else:
                    new_system_path = capture_paths['system']
                    sys_src_bytes = new_system_path.stat().st_size
                    if sys_src_bytes > new_parts['system']['size_bytes']:
                        raise ValueError(f'Existing system ({sys_src_bytes} B) > target ({new_parts["system"]["size_bytes"]} B)')
                    with new_system_path.open('r+b') as fh:
                        fh.truncate(new_parts['system']['size_bytes'])
                sys_ext4 = _verify_ext4_if_present(new_system_path, 'system')
                if expand_system_fs and sys_ext4:
                    _expand_system_ext4(new_system_path, new_parts['system']['size_bytes'])

                # Verify key area of `reserved` (0x4000..0x3fffff) and tail (>= 0x480000) stayed 100% untouched
                mpt_len = rsv_info['mpt_bytes']
                key_end = min(len(old_rsv_bytes), AML_DTB_COPY_OFFSET)
                if new_rsv_bytes[mpt_len:key_end] != old_rsv_bytes[mpt_len:key_end]:
                    raise AssertionError('reserved key/unifykey area altered unexpectedly')
                if len(old_rsv_bytes) > AML_DTB_COPY_OFFSET + 2 * AML_DTB_COPY_SIZE:
                    tail_off = AML_DTB_COPY_OFFSET + 2 * AML_DTB_COPY_SIZE
                    if new_rsv_bytes[tail_off:] != old_rsv_bytes[tail_off:]:
                        raise AssertionError('reserved tail region altered unexpectedly')

                # Verify moved and fixed partitions SHA-256 before Pass 2
                moved_shas = {nm: sha256_file(capture_paths[nm]) for nm in MOVED_BYTE_EXACT_PARTITIONS}
                expected_new_shas = {nm: h.hexdigest() for nm, h in fixed_hashes.items()}
                expected_new_shas.update(moved_shas)
                expected_new_shas['reserved'] = hashlib.sha256(new_rsv_bytes).hexdigest()
                expected_new_shas['boot'] = boot_info['sha256']
                expected_new_shas['vendor'] = sha256_file(new_vendor_path)
                expected_new_shas['system'] = sha256_file(new_system_path)
                expected_new_shas['metadata'] = hashlib.sha256(b'\x00' * new_parts['metadata']['size_bytes']).hexdigest()
                expected_new_shas['misc'] = misc_expected_hash.hexdigest()

                report['input'] = {
                    'raw_bytes': in_total,
                    'raw_sha256': in_whole.hexdigest(),
                    'mpt_partitions': in_layout['partitions'],
                    'protected_partitions': prot_report,
                }
                report['new_layout'] = new_layout
                report['reserved_update'] = rsv_info
                report['boot_update'] = boot_info
                report['system_source_bytes'] = sys_src_bytes
                report['system_fs_expanded'] = bool(expand_system_fs and sys_ext4)
                report['vendor_fstab_policy'] = fstab_policy

                if not repartition_untested:
                    report['status'] = 'preflight-passed-no-output-written'
                    return report

                progress_note('Creating and checking cache and data filesystems. No percentage is available for this step.')
                # Create fresh cache & data ext4 matched strictly to new sizes
                old_path = os.environ.get('PATH', '')
                os.environ['PATH'] = '/sbin:/usr/sbin:' + old_path
                try:
                    cache_img = work / 'new_cache.img'
                    data_img = work / 'new_data.img'
                    cache_pol = fstab_policy['/cache']
                    data_pol = fstab_policy['/data']
                    cache_rep = _fresh_ext4(
                        cache_img, new_parts['cache']['size_bytes'],
                        cache_pol['optional_crypto_footer_bytes'], 'cache',
                        reserved_bytes=cache_pol['reserved_size_bytes'],
                    )
                    data_rep = _fresh_ext4(
                        data_img, new_parts['data']['size_bytes'],
                        data_pol['optional_crypto_footer_bytes'], 'data',
                        reserved_bytes=data_pol['reserved_size_bytes'],
                    )
                finally:
                    os.environ['PATH'] = old_path

                expected_new_shas['cache'] = cache_rep['sha256']
                expected_new_shas['data'] = data_rep['sha256']

                replacements = [
                    (new_parts['reserved']['offset_bytes'], new_parts['reserved']['size_bytes'], new_rsv_path),
                    (new_parts['cache']['offset_bytes'], new_parts['cache']['size_bytes'], cache_img),
                    (new_parts['misc']['offset_bytes'], min(2048, new_parts['misc']['size_bytes']), None),
                    (new_parts['boot']['offset_bytes'], new_parts['boot']['size_bytes'], new_boot_path),
                    (new_parts['rsv']['offset_bytes'], new_parts['rsv']['size_bytes'], capture_paths['rsv']),
                    (new_parts['metadata']['offset_bytes'], new_parts['metadata']['size_bytes'], None),
                    (new_parts['vbmeta']['offset_bytes'], new_parts['vbmeta']['size_bytes'], capture_paths['vbmeta']),
                    (new_parts['tee']['offset_bytes'], new_parts['tee']['size_bytes'], capture_paths['tee']),
                    (new_parts['vendor']['offset_bytes'], new_parts['vendor']['size_bytes'], new_vendor_path),
                    (new_parts['odm']['offset_bytes'], new_parts['odm']['size_bytes'], capture_paths['odm']),
                    (new_parts['system']['offset_bytes'], new_parts['system']['size_bytes'], new_system_path),
                    (new_parts['product']['offset_bytes'], new_parts['product']['size_bytes'], capture_paths['product']),
                    (new_parts['data']['offset_bytes'], new_parts['data']['size_bytes'], data_img),
                ]
                # Explicitly zero every new inter-partition gap after `boot` so stale bytes never leak
                # across moved boundaries (`boot..data` gaps are 8 MiB each).
                after_boot_names = ['boot', 'rsv', 'metadata', 'vbmeta', 'tee', 'vendor', 'odm', 'system', 'product', 'data']
                for idx in range(len(after_boot_names) - 1):
                    cur_p = new_parts[after_boot_names[idx]]
                    nxt_p = new_parts[after_boot_names[idx + 1]]
                    gap_start = cur_p['offset_bytes'] + cur_p['size_bytes']
                    gap_sz = nxt_p['offset_bytes'] - gap_start
                    if gap_sz > 0:
                        replacements.append((gap_start, gap_sz, None))

                plan = _build_write_plan(new_layout['backup_bytes'], replacements)
                partial = targets['partial']
                partial.unlink(missing_ok=True)
                try:
                    built = _stream_build(source, partial, plan, report['input']['raw_sha256'])
                    verified_shas = _verify_output_roundtrip(
                        partial, built, new_layout, expected_new_shas, new_sizes_by_name
                    )

                    now = os.fstat(source.fileno())
                    if (now.st_ino, now.st_size, now.st_mtime_ns, now.st_ctime_ns) != (
                        initial.st_ino, initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns
                    ):
                        raise ValueError('Original input backup changed during repartitioning')

                    progress_note('Calculating final compressed-file SHA256. No percentage is available for this step.')
                    gz_sha = sha256_file(partial)
                    partial.replace(targets['final'])
                    targets['sha_file'].write_text(f"{gz_sha}  {targets['final'].name}\n", encoding='utf-8')
                    report.update({
                        'status': 'experimental-repartitioned-dump-created',
                        'output_file': str(targets['final']),
                        'gzip_sha256': gz_sha,
                        'fresh_filesystems': {'cache': cache_rep, 'data': data_rep},
                        'verified_partition_sha256': verified_shas,
                        'full_gzip_roundtrip_verified': True,
                    })
                    targets['report_file'].write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
                    return report
                except Exception:
                    partial.unlink(missing_ok=True)
                    raise
        except Exception as exc:
            report.update({'status': 'FAILED-no-output-written', 'error_type': type(exc).__name__, 'reason': str(exc)[:1200]})
            if targets is not None and targets['report_file'].parent.is_dir():
                targets['report_file'].write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
            raise


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input', type=Path, required=True, help='Input .img(.gz) backup (e.g. /ddbr/BACKUP-arm-64-emmc.img.gz), NEVER /dev/...')
    p.add_argument('--output', type=Path, help='New output directory or .img.gz path (required with --repartition-untested)')
    p.add_argument('--boot-mib', type=int, default=DEFAULT_BOOT_MIB, help=f'Target boot partition size in MiB (default: {DEFAULT_BOOT_MIB})')
    p.add_argument('--system-mib', type=int, default=DEFAULT_SYSTEM_MIB, help=f'Target system partition size in MiB (default: {DEFAULT_SYSTEM_MIB} = 2.5 GiB)')
    p.add_argument('--boot', type=Path, help='Optional replacement boot.img (otherwise uses dump boot, decompressing ARM64 Image.gz -> raw Image)')
    p.add_argument('--vendor', type=Path, help='Optional replacement vendor.img or .img.xz (otherwise shifts dump vendor +14 MiB)')
    p.add_argument('--system', type=Path, help='Optional replacement system.img or .img.xz <= target size (otherwise shifts dump system +14 MiB)')
    p.add_argument('--keep-compressed-kernel', action='store_true', help='Do NOT decompress ARM64 Image.gz inside boot to raw Image')
    p.add_argument('--expand-system-fs', action='store_true', help='Also run resize2fs on system ext4 filesystem to fill full system partition')
    p.add_argument('--repartition-untested', action='store_true', help='Write repartitioned .img.gz (otherwise preflight dry-run only)')
    p.add_argument('--reset-data-and-cache', action='store_true', help='Required with --repartition-untested (formats fresh cache and resized data)')
    p.add_argument('--allow-modified-protected', action='store_true', help='Allow input dumps whose bootloader/logo/dtbo/recovery/vbmeta MD5 differs from stock')
    p.add_argument('--layout', type=Path, help='Optional custom base layout JSON (default: stock 20-partition Amlogic layout)')
    p.add_argument('--progress', action='store_true', help='Report per-stage byte percentages (not overall completion)')
    for name in ('input', 'boot', 'system', 'vendor'):
        p.add_argument(f'--expected-{name}-sha256', help=f'Refuse to proceed unless {name} file SHA256 matches')
    args = p.parse_args()
    global PROGRESS_ENABLED
    PROGRESS_ENABLED = args.progress

    if args.repartition_untested and args.output is None:
        p.error('--output is required with --repartition-untested')

    try:
        for name in ('input', 'boot', 'system', 'vendor'):
            expected = getattr(args, f'expected_{name}_sha256')
            path = getattr(args, name)
            if expected:
                if not path or not re.fullmatch(r'[0-9a-fA-F]{64}', expected):
                    raise ValueError(f'Invalid expected SHA256 or missing path for {name}')
                actual = sha256_file(path)
                if actual != expected.lower():
                    raise ValueError(f'{name} SHA256 mismatch: {actual}')
                progress_note(f'{name} SHA256: OK')
        base_layout = load_base_layout(args.layout) if args.layout else None
        rep = repartition_dump(
            input_path=args.input,
            output_path=args.output,
            boot_mib=args.boot_mib,
            system_mib=args.system_mib,
            boot_path=args.boot,
            vendor_path=args.vendor,
            system_path=args.system,
            decompress_boot_kernel=not args.keep_compressed_kernel,
            expand_system_fs=args.expand_system_fs,
            repartition_untested=args.repartition_untested,
            reset_data_and_cache=args.reset_data_and_cache,
            allow_modified_protected=args.allow_modified_protected,
            base_layout=base_layout,
        )
        print(json.dumps({
            'status': rep['status'],
            'target_boot_mib': rep['target_boot_mib'],
            'target_system_mib': rep['target_system_mib'],
            'boot_kernel_action': rep['boot_update']['kernel_action'],
            'boot_used_bytes': rep['boot_update']['used_padded_bytes'],
            'boot_spare_bytes': rep['boot_update']['spare_bytes'],
            'aml_dtb_updated': rep['reserved_update']['aml_dtb'].get('updated'),
            'data_size_bytes': rep['new_layout']['partitions'][-1]['size_bytes'],
            'output_file': rep.get('output_file'),
            'ready_for_flash': False,
            'device_tested': False,
        }, indent=2))
        return 0
    except (ValueError, OSError, EOFError, lzma.LZMAError, subprocess.SubprocessError) as exc:
        p.exit(1, f'Stopped: {exc}\nNo flash operation exists.\n')


if __name__ == '__main__':
    sys.exit(main())
