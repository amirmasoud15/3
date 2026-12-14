#!/usr/bin/env python3
"""Experimental: change only the two reserved DTB slots in a gzip eMMC image.

The input must be the previously generated experimental dump with its SHA256
sidecar, and the boot image must be the known raw ARM64 test image. No block
devices are opened. This is NOT a flasher, and the result is NOT flash-ready.
"""
import argparse
import gzip
import hashlib
import json
import os
import re
import stat
import struct
import sys
from pathlib import Path

CHUNK = 4 * 1024 * 1024
SLOT_SIZE = 262144
SLOTS = (41943040, 42205184)
BOOT_OFFSET = 1438646272
BOOT_SIZE = 31457280
RAW_SIZE = 15634268160
BOOT_SHA = '9d2a014b85df1fb37106c2bf19d6ba3bd100c2a1c6ba047acc8147675f537037'
USB_DTB_SHA = '469a5aa98cd5114fc22b4fabebcfde14d2b33b35487a09c7e14f666c86fffc18'
OLD_DTB_NORMALIZED_SHA = '44b054a312a84127fd66709fb31dfb50d6111758f6c44f9c6f27d5ffb83a88d9'
TARGET = {'boot': 31457280, 'system': 3221225472}
_LAST = {}

def progress(label, current, total):
    if total <= 0:
        return
    pct = min(100, current * 100 // total)
    if _LAST.get(label) != pct:
        _LAST[label] = pct
        print(f'{label}: {pct}% ({current:,}/{total:,} bytes)', flush=True)

def safe_regular(path):
    p = Path(path)
    if p.is_symlink() or str(p.resolve()).startswith('/dev/'):
        raise ValueError(f'Refusing symlink or device: {p}')
    fd = os.open(p, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise ValueError(f'Not a regular file: {p}')
    return os.fdopen(fd, 'rb')

def sha_file(path, stage):
    h = hashlib.sha256()
    with safe_regular(path) as f:
        size = os.fstat(f.fileno()).st_size
        done = 0
        progress(stage, 0, size)
        while True:
            buf = f.read(CHUNK)
            if not buf:
                break
            done += len(buf)
            h.update(buf)
            progress(stage, done, size)
    return h.hexdigest()

def fdt_info(blob):
    if len(blob) < 40 or struct.unpack_from('>I', blob, 0)[0] != 0xd00dfeed:
        raise ValueError('Invalid FDT')
    total, off_s, off_str = struct.unpack_from('>III', blob, 4)
    str_size, struct_size = struct.unpack_from('>II', blob, 32)
    if total > len(blob) or off_s + struct_size > total or off_str + str_size > total:
        raise ValueError('Invalid FDT bounds')
    strings = blob[off_str:off_str + str_size]
    pos, end, stack = off_s, off_s + struct_size, []
    normalized = bytearray(blob)
    values = {}
    while pos + 4 <= end:
        token = struct.unpack_from('>I', blob, pos)[0]; pos += 4
        if token == 1:
            e = blob.find(b'\0', pos, end)
            if e < 0: raise ValueError('Unterminated FDT node')
            stack.append(blob[pos:e].decode('ascii', 'replace'))
            pos = (e + 4) & ~3
        elif token == 2:
            if not stack: raise ValueError('Invalid FDT nesting')
            stack.pop()
        elif token == 3:
            if pos + 8 > end: raise ValueError('Truncated FDT property')
            size, noff = struct.unpack_from('>II', blob, pos); pos += 8
            if pos + size > end or noff >= len(strings): raise ValueError('Invalid FDT property')
            e = strings.find(b'\0', noff)
            if e < 0: raise ValueError('Invalid FDT property name')
            key = strings[noff:e].decode('ascii', 'replace')
            path = '/' + '/'.join(s for s in stack if s)
            if (path, key) == ('/', 'amlogic-dt-id'):
                values['id'] = blob[pos:pos + size].rstrip(b'\0').decode('ascii')
            if key == 'size' and path in ('/partitions/boot', '/partitions/system'):
                if size != 8: raise ValueError('Unsupported partition-size encoding')
                name = path.rsplit('/', 1)[1]
                values[name] = struct.unpack_from('>Q', blob, pos)[0]
                normalized[pos:pos + 8] = struct.pack('>Q', 16777216 if name == 'boot' else 1610612736)
            pos = (pos + size + 3) & ~3
        elif token == 4:
            continue
        elif token == 9:
            break
        else:
            raise ValueError(f'Unknown FDT token {token}')
    return values, hashlib.sha256(normalized).hexdigest()

def entry(container, i):
    if container[:12] != b'AML_\x02\x00\x00\x00\x03\x00\x00\x00':
        raise ValueError('Expected AML v2 container with exactly three DTBs')
    off, size = struct.unpack_from('<II', container, 12 + 56 * i + 48)
    if off < 180 or size < 40 or off + size > len(container):
        raise ValueError('Invalid multi-DTB entry bounds')
    return off, size, container[off:off + size]

def checksum(slot):
    return sum(struct.unpack_from('<65535I', slot)) & 0xffffffff

def kernel_dtb(boot):
    if len(boot) != BOOT_SIZE or hashlib.sha256(boot).hexdigest() != BOOT_SHA:
        raise ValueError('Boot image does not match the verified 30 MiB test image')
    if boot[:8] != b'ANDROID!': raise ValueError('Invalid Android boot header')
    ks, _, rs, _, ss, _, _, page, ver, _ = struct.unpack_from('<10I', boot, 8)
    if page != 2048 or ver != 1: raise ValueError('Unsupported Android boot header')
    align = lambda x: (x + page - 1) // page * page
    offset = page + align(ks) + align(rs)
    if offset + ss > len(boot): raise ValueError('Invalid boot second section')
    _, _, dtb = entry(boot[offset:offset + ss], 2)
    values, _ = fdt_info(dtb)
    if hashlib.sha256(dtb).hexdigest() != USB_DTB_SHA or values != {'id': 'gxlx2_p291_2g', **TARGET}:
        raise ValueError('Boot DTB is not the expected patched USB DTB')
    return dtb

def patch_slot(slot, new_dtb):
    if len(slot) != SLOT_SIZE: raise ValueError('Truncated reserved DTB slot')
    magic, version, timestamp, stored = struct.unpack_from('<4I', slot, SLOT_SIZE - 16)
    if magic != 0x00447e41 or version != 1 or checksum(slot) != stored:
        raise ValueError('Reserved DTB footer/checksum invalid')
    cap = SLOT_SIZE - 16
    off, old_size, old_dtb = entry(slot[:cap], 2)
    values, normalized = fdt_info(old_dtb)
    if values != {'id': 'gxlx2_p291_2g', **TARGET} or normalized != OLD_DTB_NORMALIZED_SHA:
        raise ValueError('Unexpected reserved DTB source or partition sizes; refusing to patch')
    if off + len(new_dtb) > cap: raise ValueError('New DTB exceeds reserved slot')
    for i in (0, 1):
        other_off, other_size, _ = entry(slot[:cap], i)
        if max(off, other_off) < min(off + len(new_dtb), other_off + other_size):
            raise ValueError('New DTB overlaps another DTB')
    if len(new_dtb) > old_size and any(slot[off + old_size:off + len(new_dtb)]):
        raise ValueError('New DTB would overwrite nonzero reserved slot bytes')
    out = bytearray(slot)
    out[off:off + len(new_dtb)] = new_dtb
    if old_size > len(new_dtb): out[off + len(new_dtb):off + old_size] = bytes(old_size - len(new_dtb))
    struct.pack_into('<I', out, 12 + 2 * 56 + 52, len(new_dtb))
    struct.pack_into('<I', out, SLOT_SIZE - 8, (timestamp + 1) & 0xffffffff)
    struct.pack_into('<I', out, SLOT_SIZE - 4, checksum(out))
    if checksum(out) != struct.unpack_from('<I', out, SLOT_SIZE - 4)[0]:
        raise AssertionError('New reserved DTB checksum verification failed')
    _, _, verify = entry(out[:cap], 2)
    if verify != new_dtb: raise AssertionError('Reserved DTB readback mismatch')
    return bytes(out)

def overlay(data, start, patches):
    out = bytearray(data)
    for offset, patch in patches:
        lo, hi = max(start, offset), min(start + len(data), offset + len(patch))
        if lo < hi: out[lo - start:hi - start] = patch[lo - offset:hi - offset]
    return bytes(out)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input', required=True, type=Path, help='Original gzip dump; requires adjacent .sha256 sidecar')
    p.add_argument('--output', required=True, type=Path, help='New gzip file on SSD; must not exist')
    args = p.parse_args()
    src, dest = args.input, args.output
    if src.resolve() == dest.resolve() or dest.exists() or dest.is_symlink() or str(dest.resolve()).startswith('/dev/'):
        raise ValueError('Output must be a new regular file, not input or a device')
    if not dest.parent.is_dir(): raise ValueError('Output parent directory does not exist')
    if os.stat(dest.parent).st_dev != os.stat(src).st_dev:
        raise ValueError('Output must be on the same filesystem as the input dump')
    available = os.statvfs(dest.parent).f_bavail * os.statvfs(dest.parent).f_frsize
    if available < 20 * 1024**3: raise ValueError('At least 20 GiB free on output filesystem required')
    sidecar = Path(str(src) + '.sha256')
    with safe_regular(sidecar) as f: line = f.read(4096).decode('ascii').strip()
    match = re.fullmatch(r'([0-9a-fA-F]{64})\s+\*?(.+)', line)
    if not match or match.group(2) != src.name: raise ValueError('Invalid input SHA256 sidecar')
    if sha_file(src, 'Checking source SHA256') != match.group(1).lower():
        raise ValueError('Source compressed SHA256 does not match sidecar')
    before = src.stat()
    print('Reading reserved DTBs and boot from the source; this may take several minutes.', flush=True)
    with safe_regular(src) as raw:
        with gzip.GzipFile(fileobj=raw, mode='rb') as inp:
            slots = []
            for off in SLOTS:
                inp.seek(off); slots.append(inp.read(SLOT_SIZE))
            inp.seek(BOOT_OFFSET); boot = inp.read(BOOT_SIZE)
    if slots[0] != slots[1]: raise ValueError('Reserved DTB copies differ; inspect manually')
    new_dtb = kernel_dtb(boot)
    patched = patch_slot(slots[0], new_dtb)
    patches = [(off, patched) for off in SLOTS]
    temp = dest.with_name(dest.name + '.partial')
    report = dest.with_name(dest.name + '.report.json')
    sums = dest.with_name(dest.name + '.sha256')
    for path in (temp, report, sums):
        if path.exists() or path.is_symlink(): raise ValueError(f'Refusing existing file: {path}')
    created = False
    try:
        print('Writing a new offline gzip dump; source and eMMC are not modified.', flush=True)
        progress('Building dump', 0, RAW_SIZE)
        with safe_regular(src) as source, gzip.GzipFile(fileobj=source, mode='rb') as inp:
            with temp.open('xb') as out_file:
                created = True
                with gzip.GzipFile(fileobj=out_file, mode='wb', compresslevel=1) as out:
                    pos = 0
                    while True:
                        data = inp.read(CHUNK)
                        if not data: break
                        if pos + len(data) > RAW_SIZE: raise ValueError('Source raw image too large')
                        out.write(overlay(data, pos, patches))
                        pos += len(data)
                        progress('Building dump', pos, RAW_SIZE)
                    if pos != RAW_SIZE: raise ValueError('Source raw image truncated')
        print('Independently comparing every decompressed byte.', flush=True)
        progress('Verifying dump', 0, RAW_SIZE)
        with safe_regular(src) as a, safe_regular(temp) as b:
            with gzip.GzipFile(fileobj=a, mode='rb') as old, gzip.GzipFile(fileobj=b, mode='rb') as new:
                pos = 0
                while True:
                    x, y = old.read(CHUNK), new.read(CHUNK)
                    if len(x) != len(y) or overlay(x, pos, patches) != y:
                        raise ValueError(f'Verification mismatch at raw offset {pos}')
                    if not x: break
                    pos += len(x)
                    progress('Verifying dump', pos, RAW_SIZE)
                if pos != RAW_SIZE: raise ValueError('Verified raw size mismatch')
        after = src.stat()
        if (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError('Input changed during processing')
        out_sha = sha_file(temp, 'Hashing output')
        # Hard-link creation fails if the final path already exists; no overwrite.
        os.link(temp, dest)
        temp.unlink(); created = False
        with sums.open('x', encoding='ascii') as f: f.write(f'{out_sha}  {dest.name}\n')
        result = {'status':'UNTESTED_NOT_FOR_FLASH', 'source_sha256':match.group(1).lower(),
                  'output_sha256':out_sha, 'raw_bytes':RAW_SIZE, 'patched_offsets':list(SLOTS),
                  'bytes_changed_outside_reserved_slots':False, 'boot_image_sha256':BOOT_SHA,
                  'dtb_entry_2_sha256':USB_DTB_SHA, 'eMMC_written':False,
                  'warning':'Actual bootloader DTB selection, boot, HDMI and recovery remain unverified.'}
        with report.open('x', encoding='utf-8') as f: json.dump(result, f, indent=2); f.write('\n')
        print(json.dumps(result, indent=2))
        print(f'Output: {dest}')
    except Exception:
        if created:
            temp.unlink(missing_ok=True)
        raise

if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, EOFError, struct.error) as exc:
        print(f'Stopped: {exc}\nNo device was written.', file=sys.stderr)
        sys.exit(1)
