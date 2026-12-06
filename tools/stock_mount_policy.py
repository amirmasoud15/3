#!/usr/bin/env python3
"""Read flattened DT mount entries from a stock Android boot image, no writes."""
import argparse
import hashlib
import json
from pathlib import Path
import struct


def dt_properties(blob):
    if len(blob) < 40:
        raise ValueError('Truncated FDT header')
    magic, total, off, strings, reserve, version, compat, cpu, nstrings, nstruct = struct.unpack_from('>10I', blob)
    if magic != 0xd00dfeed or not 40 <= total <= len(blob) or off + nstruct > total or strings + nstrings > total:
        raise ValueError('Invalid FDT ranges')
    table = blob[strings:strings + nstrings]
    pos, end, stack, properties = off, off + nstruct, [], {}
    while pos + 4 <= end:
        token = struct.unpack_from('>I', blob, pos)[0]
        pos += 4
        if token == 1:
            stop = blob.find(b'\0', pos, end)
            if stop < 0:
                raise ValueError('Unterminated FDT node')
            stack.append(blob[pos:stop].decode('ascii'))
            pos = (stop + 4) & ~3
        elif token == 2:
            if not stack:
                raise ValueError('Unbalanced FDT')
            stack.pop()
        elif token == 3:
            if not stack or pos + 8 > end:
                raise ValueError('Invalid FDT property')
            length, nameoff = struct.unpack_from('>II', blob, pos)
            pos += 8
            stop = table.find(b'\0', nameoff)
            if stop < 0 or pos + length > end:
                raise ValueError('Invalid FDT property bounds')
            name = table[nameoff:stop].decode('ascii')
            key = '/' + '/'.join(stack[1:])
            if name in properties.setdefault(key, {}):
                raise ValueError('Duplicate FDT property')
            properties[key][name] = blob[pos:pos + length]
            pos = (pos + length + 3) & ~3
        elif token == 4:
            continue
        elif token == 9:
            if stack:
                raise ValueError('Unbalanced FDT at end')
            return properties
        else:
            raise ValueError('Unknown FDT token')
    raise ValueError('No FDT end token')


def inspect_boot(path):
    data = path.read_bytes()
    if data[:8] != b'ANDROID!' or len(data) < 48:
        raise ValueError('Expected stock Android boot image')
    ks, ka, rs, ra, ss, sa, tags, page, version = struct.unpack_from('<9I', data, 8)
    if version != 1 or page not in (2048, 4096, 8192, 16384):
        raise ValueError('Unsupported boot layout')
    start = page + ((ks + page - 1) // page) * page + ((rs + page - 1) // page) * page
    if not 0 < ss <= len(data) - start:
        raise ValueError('Invalid second DTB area')
    second = data[start:start + ss]
    profiles, offset = [], 0
    while True:
        offset = second.find(b'\xd0\x0d\xfe\xed', offset)
        if offset < 0:
            break
        size = struct.unpack_from('>I', second, offset + 4)[0]
        blob = second[offset:offset + size]
        props = dt_properties(blob)
        entries = [(name, values) for name, values in props.items()
                   if name.endswith('/fstab/system') and values.get('compatible') == b'android,system\0']
        if len(entries) != 1:
            raise ValueError('Expected one system mount entry per DTB')
        name, values = entries[0]
        def text(key):
            value = values.get(key, b'')
            if not value.endswith(b'\0') or b'\0' in value[:-1]:
                raise ValueError('Expected one DTB string')
            return value[:-1].decode('ascii')
        if text('type') != 'ext4' or text('dev') != '/dev/block/system':
            raise ValueError('Unexpected system mount device/type')
        flags = text('fsmgr_flags').split(',')
        entry = {'dtb_sha256': hashlib.sha256(blob).hexdigest(), 'dtb_offset_in_second': offset,
                 'node': name, 'fstype': 'ext4', 'mountpoint': '/system',
                 'mount_flags': text('mnt_flags').split(','), 'fs_mgr_flags': flags,
                 'verification_requested': any(f.split('=', 1)[0] in ('verify', 'avb', 'verifyatboot') for f in flags)}
        profiles.append(entry)
        offset += size
    if len(profiles) != 3:
        raise ValueError('Expected all three known stock DTBs')
    return {'source_boot_sha256': hashlib.sha256(data).hexdigest(),
            'source_second_sha256': hashlib.sha256(second).hexdigest(),
            'method': 'Parsed FDT structure/properties from all three stock boot second-area DTBs',
            'runtime_or_bootloader_policy_proven': False, 'system_entries': profiles}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--boot', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.write_text(json.dumps(inspect_boot(args.boot), indent=2) + '\n')
