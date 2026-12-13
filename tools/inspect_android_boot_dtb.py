#!/usr/bin/env python3
"""Read-only inspection of this device's Android boot image and AML v2 DTBs."""
import gzip
import hashlib
import io
import struct
import sys
from pathlib import Path

KNOWN = {
    '44b054a312a84127fd66709fb31dfb50d6111758f6c44f9c6f27d5ffb83a88d9': 'factory p291_2g DTB',
    '666e29f537f1f22d94dd5852284ab3028328f726653717e173cd7acdd2029af3': 'dtb_a10 used for USB Android boot',
}

def u32(b, offset):
    return struct.unpack_from('>I', b, offset)[0]

def dtb_details(blob):
    if len(blob) < 40 or u32(blob, 0) != 0xd00dfeed:
        raise ValueError('invalid FDT magic/header')
    total, off_struct, off_strings = struct.unpack_from('>III', blob, 4)
    size_strings, size_struct = struct.unpack_from('>II', blob, 32)
    if total > len(blob) or off_struct + size_struct > total or off_strings + size_strings > total:
        raise ValueError('FDT bounds invalid')
    strings = blob[off_strings:off_strings + size_strings]
    pos, end, stack, props = off_struct, off_struct + size_struct, [], {}
    normalized = bytearray(blob)
    while pos + 4 <= end:
        token = u32(blob, pos); pos += 4
        if token == 1:
            stop = blob.find(b'\0', pos, end)
            if stop < 0: raise ValueError('unterminated node')
            stack.append(blob[pos:stop].decode('ascii', 'replace'))
            pos = (stop + 4) & ~3
        elif token == 2:
            if not stack: raise ValueError('invalid node end')
            stack.pop()
        elif token == 3:
            if pos + 8 > end: raise ValueError('truncated property')
            length, nameoff = struct.unpack_from('>II', blob, pos); pos += 8
            if pos + length > end or nameoff >= len(strings): raise ValueError('invalid property bounds')
            name_end = strings.find(b'\0', nameoff)
            if name_end < 0: raise ValueError('unterminated property name')
            name = strings[nameoff:name_end].decode('ascii', 'replace')
            path = '/' + '/'.join(s for s in stack if s)
            value = blob[pos:pos + length]
            if (path, name) in (('/', 'amlogic-dt-id'), ('/', 'compatible'),
                                ('/', '#address-cells'), ('/', '#size-cells'),
                                ('/cpus', '#address-cells'), ('/cpus', '#size-cells'),
                                ('/partitions/boot', 'size'), ('/partitions/system', 'size')):
                props[(path, name)] = value
            if name == 'compatible' and path.startswith('/cpus/') and path.count('/') == 2:
                props[(path, name)] = value
            if name == 'size' and path in ('/partitions/boot', '/partitions/system') and length == 8:
                old = 16777216 if path.endswith('/boot') else 1610612736
                normalized[pos:pos + 8] = struct.pack('>Q', old)
            pos = (pos + length + 3) & ~3
        elif token == 4:
            continue
        elif token == 9:
            break
        else:
            raise ValueError(f'unknown FDT token {token}')
    return props, bytes(normalized)

def main(path):
    if path.resolve().is_relative_to(Path('/dev')):
        raise ValueError('Only image files, not block devices')
    with path.open('rb') as f:
        data = f.read(128 * 1024 * 1024 + 1)
    if len(data) > 128 * 1024 * 1024: raise ValueError('boot image too large')
    if len(data) < 2048 or data[:8] != b'ANDROID!': raise ValueError('not Android boot image')
    ks, ka, rs, ra, ss, sa, tags, page, ver, osv = struct.unpack_from('<10I', data, 8)
    if page < 2048 or page > 65536 or page & (page - 1): raise ValueError('unsupported page size')
    align = lambda n: (n + page - 1) // page * page
    ro = page + align(ks); so = ro + align(rs)
    if so + ss > len(data): raise ValueError('sections exceed image')
    k, second = data[page:page + ks], data[so:so + ss]
    print('boot SHA256:', hashlib.sha256(data).hexdigest())
    print('page=', page, 'header_version=', ver, 'kernel=', ks, 'ramdisk=', rs, 'second=', ss)
    if k[:2] == b'\x1f\x8b':
        with gzip.GzipFile(fileobj=io.BytesIO(k)) as g:
            raw = g.read(96 * 1024 * 1024 + 1)
        if len(raw) > 96 * 1024 * 1024: raise ValueError('kernel exceeds safety limit')
        print('kernel: gzip, expanded bytes=', len(raw))
    else:
        raw = k
        print('kernel: not gzip, bytes=', len(raw))
    if len(raw) >= 64 and raw[56:60] == b'ARM\x64':
        print('kernel header: ARM64 Image; text_offset=', hex(struct.unpack_from('<Q', raw, 8)[0]))
    else:
        print('kernel header: ARM64 Image magic not found; format/architecture UNKNOWN')
    print('kernel expanded SHA256:', hashlib.sha256(raw).hexdigest())
    if len(second) < 12 or second[:4] != b'AML_': raise ValueError('second is not AML_ multi-DTB')
    version, count = struct.unpack_from('<II', second, 4)
    if version != 2 or not 1 <= count <= 32 or 12 + count * 56 > len(second):
        raise ValueError('unsupported AML_ version/count')
    for i in range(count):
        off, size = struct.unpack_from('<II', second, 12 + i * 56 + 48)
        if off + size > len(second) or size < 40: raise ValueError('DTB out of bounds')
        blob = second[off:off + size]
        props, normalized = dtb_details(blob)
        print(f'\nDTB {i}: offset={off} bytes={size} sha256={hashlib.sha256(blob).hexdigest()}')
        norm_hash = hashlib.sha256(normalized).hexdigest()
        print('known source after normalizing ONLY boot/system sizes:', KNOWN.get(norm_hash, 'unknown'), norm_hash)
        for (node, prop), val in props.items():
            node = node.rstrip('/')
            if prop == 'size' and len(val) == 8:
                num = struct.unpack('>Q', val)[0]
                print(f'  {node}/size = {num} bytes = {num / 1048576:g} MiB (0x{num:016x})')
            elif prop.startswith('#') and len(val) == 4:
                print(f'  {node}/{prop} = {u32(val, 0)}')
            else:
                print(f'  {node}/{prop} = {val.rstrip(bytes([0])).replace(bytes([0]), b", ").decode("ascii", "replace")}')
    print('\nNOTE: DTBs are hardware descriptions; these properties alone cannot prove 32/64-bit kernel compatibility or bootloader selection.')
    print('Read-only inspection; no flash or file modifications.')

if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('Usage: python3 inspect_android_boot_dtb.py /path/to/boot.img')
    try:
        main(Path(sys.argv[1]))
    except (OSError, ValueError, struct.error, EOFError) as e:
        raise SystemExit(f'Stopped: {e}')
