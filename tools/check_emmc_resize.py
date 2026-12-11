#!/usr/bin/env python3
"""READ-ONLY Armbian eMMC check for P291: boot 40 MiB, system 2560 MiB.

Python 3 standard library only; no downloads, writes, mount/unmount, filesystem
repair, partition reread, or resize commands. JSON goes to stdout. Run:
  python3 check_emmc_resize.py --list
  sudo python3 check_emmc_resize.py --device /dev/mmcblkX > /tmp/emmc-resize-report.json

Replace X using --list; NEVER assume mmcblk0 is the internal eMMC. MMC boot0,
boot1, rpmb and partitions are refused. Reports cannot authorize repartitioning:
bootloader/DTB/restore compatibility and an EXTERNAL backup remain prerequisites.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import zlib

MIB = 1024 ** 2
GIB = 1024 ** 3
MPT_OFFSET = 36 * MIB
KNOWN_BYTES = 15634268160
KNOWN_LAYOUT_SHA256 = '1fb72a9327e175e45f8466cabd2145a9e9b635939847a8241b474618ba3076f0'


def text(path, limit=4096):
    try:
        with Path(path).open('rb') as stream:
            raw = stream.read(limit + 1)
        if len(raw) > limit: return None
        return raw.decode('utf-8', errors='replace').strip().replace('\x00', ';')
    except OSError:
        return None


def inventory(sys_block=Path('/sys/class/block')):
    rows = []
    for node in sorted(sys_block.glob('mmcblk*')):
        if not re.fullmatch(r'mmcblk\d+', node.name): continue
        size = text(node / 'size')
        rows.append({'device': '/dev/' + node.name, 'type': text(node / 'device/type'),
                     'bytes': int(size) * 512 if size and size.isdecimal() else None,
                     'kernel_read_only': text(node / 'ro'),
                     'note': 'MMC usually means eMMC; SD is not the requested internal eMMC'})
    return rows


def decode_mpt(header, raw, disk_bytes):
    if len(header) != 24 or header[:4] != b'MPT\0':
        raise ValueError('No MPT signature at the known stock offset (36 MiB)')
    version = header[4:16].split(b'\0', 1)[0].decode('ascii')
    count, checksum = struct.unpack_from('<II', header, 16)
    if version not in ('01.00.00', '01.02.00') or not 1 <= count <= 32:
        raise ValueError('Unsupported MPT version or count')
    if len(raw) != count * 40: raise ValueError('Truncated MPT records')
    words = struct.unpack('<' + 'I' * (len(raw) // 4), raw)
    actual = (sum(words[:10]) * count if version == '01.00.00' else sum(words)) & 0xffffffff
    if actual != checksum: raise ValueError('MPT checksum mismatch')
    entries = []
    for i in range(count):
        name, size, offset, flags = struct.unpack_from('<16sQQI', raw, i * 40)
        name = name.split(b'\0', 1)[0].decode('ascii')
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,16}', name): raise ValueError('Invalid MPT name')
        if not 0 < size <= disk_bytes - offset: raise ValueError('MPT partition exceeds device capacity')
        entries.append({'name': name, 'offset_bytes': offset, 'size_bytes': size, 'flags': flags})
    ordered = sorted(entries, key=lambda row: row['offset_bytes'])
    if len({e['name'] for e in entries}) != count: raise ValueError('Duplicate MPT names')
    if any(a['offset_bytes'] + a['size_bytes'] > b['offset_bytes'] for a, b in zip(ordered, ordered[1:])):
        raise ValueError('Overlapping MPT partitions')
    digest = hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return {'offset_bytes': MPT_OFFSET, 'version': version, 'checksum_valid': True,
            'checksum_warning': ('v1 checksum covers only the first entry repeated; it does NOT authenticate the other entries'
                                 if version == '01.00.00' else 'Checksum is not cryptographic authentication'),
            'entries': entries, 'layout_sha256': digest,
            'matches_project_stock_layout': digest == KNOWN_LAYOUT_SHA256,
            'raw_table_sha256': hashlib.sha256(header + raw).hexdigest(),
            'may_be_stale_until_compared_with_kernel_and_bootloader': True}


def read_tables(fd, disk_bytes, sector_bytes):
    # Only bounded reads: first sector, primary GPT header, and known MPT region.
    mbr = os.pread(fd, 512, 0)
    mbr_entries = []
    if len(mbr) == 512 and mbr[510:512] == b'\x55\xaa':
        for index in range(4):
            row = mbr[446 + index * 16:462 + index * 16]
            start, count = struct.unpack_from('<II', row, 8)
            if row[4] and count:
                mbr_entries.append({'type': row[4], 'start_lba': start, 'sectors': count})
    header = os.pread(fd, sector_bytes, sector_bytes)
    gpt = {'primary_signature_present': header[:8] == b'EFI PART', 'full_GPT_validation_performed': False}
    if gpt['primary_signature_present'] and len(header) >= 92:
        length, crc = struct.unpack_from('<II', header, 12)
        if 92 <= length <= len(header):
            raw = bytearray(header[:length]); raw[16:20] = b'\0' * 4
            gpt['primary_header_crc_valid'] = zlib.crc32(raw) & 0xffffffff == crc
    result = {'mbr_entries': mbr_entries, 'gpt': gpt,
              'conflicting_MBR_or_GPT_present': bool(mbr_entries) or gpt['primary_signature_present'],
              'MPT_search_scope': 'Known stock offset only, not a full disk search'}
    try:
        h = os.pread(fd, 24, MPT_OFFSET)
        count = struct.unpack_from('<I', h, 16)[0] if len(h) == 24 else 0
        raw = os.pread(fd, count * 40, MPT_OFFSET + 24) if 1 <= count <= 32 else b''
        result['mpt'] = decode_mpt(h, raw, disk_bytes)
    except (ValueError, UnicodeError, OSError) as exc:
        result['mpt_error'] = str(exc)
    return result


def proposed_layout(entries, disk_bytes):
    """Arithmetic ONLY. Preserve all existing gaps and final data end; no writes."""
    rows = sorted(entries, key=lambda e: e['offset_bytes'])
    names = [r['name'] for r in rows]
    if any(names.count(n) != 1 for n in ('boot', 'system', 'data')):
        raise ValueError('Unique boot/system/data partitions required')
    if not names.index('boot') < names.index('system') < names.index('data') == len(rows) - 1:
        raise ValueError('Unexpected partition order; no hypothetical plan produced')
    shift = 0; out = []; changes = []
    for row in rows:
        new = dict(row); new['offset_bytes'] += shift
        if row['name'] in ('boot', 'system'):
            new['size_bytes'] = (40 if row['name'] == 'boot' else 2560) * MIB
            if new['size_bytes'] < row['size_bytes']:
                raise ValueError('This checker does not propose shrinking boot/system')
            shift += new['size_bytes'] - row['size_bytes']
        elif row['name'] == 'data':
            new['size_bytes'] -= shift
        if new['size_bytes'] <= 0 or new['offset_bytes'] + new['size_bytes'] > disk_bytes:
            raise ValueError('Requested layout does not fit')
        if new != row:
            changes.append({'name': row['name'], 'old_offset_bytes': row['offset_bytes'],
                            'new_offset_bytes': new['offset_bytes'], 'old_size_bytes': row['size_bytes'],
                            'new_size_bytes': new['size_bytes']})
        out.append(new)
    if any(a['offset_bytes'] + a['size_bytes'] > b['offset_bytes'] for a, b in zip(out, out[1:])):
        raise ValueError('Proposed ranges overlap')
    data = out[-1]
    return {'arithmetic_capacity_fits': True, 'hypothetical_only_NOT_an_installation_map': True,
            'boot_mib': 40, 'system_mib': 2560, 'data_bytes': data['size_bytes'],
            'data_gib_before_filesystem_overhead': round(data['size_bytes'] / GIB, 6),
            'data_capacity_removed_bytes': shift, 'changes': changes,
            'partitions_with_changed_start': [c['name'] for c in changes if c['old_offset_bytes'] != c['new_offset_bytes']],
            'requires_data_migration_or_restore': True, 'preserves_existing_gaps': True,
            'requires_coordinated_MPT_DTB_loader_and_restore_review': True}


def unescape_mount(value):
    return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), value)


def usage(name, sys_block=Path('/sys/class/block'), proc=Path('/proc')):
    related = {name}; partitions = []; errors = []
    for node in sys_block.glob(name + 'p*'):
        if not (node / 'partition').exists(): continue
        related.add(node.name)
        start, size = text(node / 'start'), text(node / 'size')
        if start and size and start.isdecimal() and size.isdecimal():
            partitions.append({'name': node.name, 'offset_bytes': int(start) * 512, 'size_bytes': int(size) * 512})
        else: errors.append('Cannot read kernel partition extent: ' + node.name)
    # Follow dm/LVM/crypt/md holders as well as direct mmc partitions.
    todo = list(related)
    while todo:
        node = todo.pop()
        try:
            for holder in (sys_block / node / 'holders').iterdir():
                if holder.name not in related:
                    related.add(holder.name); todo.append(holder.name)
        except OSError:
            errors.append('Cannot inspect holders for ' + node)
    devs = set()
    for node in related:
        value = text(sys_block / node / 'dev')
        if value: devs.add(value)
        else: errors.append('Cannot read device number: ' + node)
    mounts = []
    try:
        lines = (proc / 'self/mountinfo').read_text().splitlines()
        for line in lines:
            left, right = line.split(' - ', 1); a, b = left.split(), right.split()
            if a[2] in devs:
                mounts.append({'device_number': a[2], 'mountpoint': unescape_mount(a[4]),
                               'mount_options': a[5], 'filesystem': b[0]})
    except (OSError, ValueError, IndexError):
        errors.append('Cannot completely parse current mount namespace')
    swaps = []
    try:
        for line in (proc / 'swaps').read_text().splitlines()[1:]:
            filename = unescape_mount(line.split()[0])
            try:
                info = os.stat(filename)
                dev = info.st_rdev if stat.S_ISBLK(info.st_mode) else info.st_dev
                if '%d:%d' % (os.major(dev), os.minor(dev)) in devs:
                    swaps.append({'backing_file_or_device': filename})
            except OSError: errors.append('Cannot resolve an active swap entry')
    except (OSError, IndexError): errors.append('Cannot inspect swaps')
    return {'related_kernel_devices': sorted(related), 'kernel_partitions': partitions,
            'mounted_filesystems': mounts, 'active_swaps': swaps, 'inspection_errors': errors,
            'in_use_in_current_namespace': bool(mounts or swaps),
            'usage_assessment_complete': not errors,
            'limitations': ['Current mount namespace only; other namespaces, open raw handles and all loop-backed users are not exhaustively checked',
                           'An unmounted device is not automatically safe to repartition']}


def live_dt():
    root = Path('/proc/device-tree')
    result = {key: text(root / key, 512) for key in ('model', 'compatible', 'amlogic-dt-id')}
    definitions = []
    # Only known partition-property names; never dump entire DT or key/serial data.
    directory = root / 'partitions'
    if directory.is_dir():
        for node in sorted(directory.iterdir())[:64]:
            if not node.is_dir(): continue
            row = {'node': node.name}
            for prop in ('pname', 'size', 'mask'):
                try:
                    with (node / prop).open('rb') as stream:
                        raw = stream.read(33)
                    if len(raw) <= 32: row[prop + '_hex'] = raw.hex()
                except OSError: pass
            if len(row) > 1: definitions.append(row)
    result['live_partition_definitions'] = definitions
    result['live_DT_is_Armbian_DT_not_necessarily_Android_boot_DT'] = True
    result['bootloader_partition_policy_verified'] = False
    return result


def assess(tables, used, disk_bytes):
    blockers = []
    mpt = tables.get('mpt')
    if not mpt: blockers.append(tables.get('mpt_error', 'No validated MPT'))
    elif not mpt['matches_project_stock_layout']: blockers.append('MPT differs from the known project stock layout')
    if disk_bytes != KNOWN_BYTES: blockers.append('Device capacity differs from the known stock backup; exact plan needs review')
    if tables['conflicting_MBR_or_GPT_present']:
        blockers.append('MBR/GPT detected: MPT may be stale; this checker will NOT choose between layouts')
    if mpt and used['kernel_partitions']:
        ranges = {(r['offset_bytes'], r['size_bytes']) for r in mpt['entries']}
        if any((r['offset_bytes'], r['size_bytes']) not in ranges for r in used['kernel_partitions']):
            blockers.append('Kernel partition ranges disagree with MPT')
    result = {'layout_review_blockers': blockers, 'repartition_approved': False,
              'external_backup_verified': False, 'bootloader_compatibility_verified': False,
              'data_contents_fit_after_migration_verified': False,
              'writes_or_partition_changes_performed': False}
    if not blockers:
        try:
            result['hypothetical_plan'] = proposed_layout(mpt['entries'], disk_bytes)
            result['verdict'] = 'CAPACITY_FITS_ONLY__NOT_PERMISSION_TO_REPARTITION'
        except ValueError as exc:
            result['verdict'] = 'REQUESTED_LAYOUT_NOT_SUPPORTED_BY_CHECKER'
            blockers.append(str(exc))
    else: result['verdict'] = 'INCONCLUSIVE__LIVE_LAYOUT_REVIEW_REQUIRED'
    result['device_use_warning'] = ('IN_USE: migration would require an independent boot environment and quiescent storage'
                                     if used['in_use_in_current_namespace'] else
                                     'No mounts/swaps found in current namespace; this does NOT prove the device is unused')
    result['usage_assessment_complete'] = used['usage_assessment_complete']
    return result


def inspect(device):
    device = Path(device).resolve(strict=True)
    if device.parent != Path('/dev') or not re.fullmatch(r'mmcblk\d+', device.name):
        raise ValueError('Select an entire /dev/mmcblkN eMMC, NOT a partition, boot0/boot1/rpmb or image file')
    node = Path('/sys/class/block') / device.name
    if text(node / 'device/type') != 'MMC': raise ValueError('Selected device is not identified as MMC/eMMC (SD refused)')
    flags = os.O_RDONLY | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(str(device), flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISBLK(info.st_mode): raise ValueError('Not a block device')
        if text(node / 'dev') != '%d:%d' % (os.major(info.st_rdev), os.minor(info.st_rdev)):
            raise ValueError('Device node and sysfs disagree')
        sectors = text(node / 'size'); logical = text(node / 'queue/logical_block_size')
        if not sectors or not sectors.isdecimal(): raise ValueError('Cannot determine block capacity')
        size = int(sectors) * 512
        sector_size = int(logical) if logical and logical.isdecimal() else 512
        if sector_size not in (512, 1024, 2048, 4096): raise ValueError('Unexpected logical sector size')
        tables = read_tables(fd, size, sector_size)
    finally:
        os.close(fd)
    used = usage(device.name)
    return {'tool': 'P291 Armbian eMMC READ-ONLY resize checker', 'schema_version': 1,
            'time_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'time_is_from_device_and_may_be_wrong': True,
            'device': str(device), 'device_bytes': size, 'logical_sector_bytes': sector_size,
            'device_type': 'MMC', 'kernel_read_only': text(node / 'ro'),
            'requested': {'boot_mib': 40, 'system_mib': 2560, 'data_goal': 'approximately 10 GiB, not exactly 10 GiB'},
            'tables': tables, 'usage': used, 'live_device_tree': live_dt(),
            'assessment': assess(tables, used, size),
            'privacy': 'No user files, raw partition dumps, serial/CID, MAC addresses, passwords or keys are included. Device/mount paths are included.',
            'read_only_guarantee': 'Device opened O_RDONLY; only bounded pread and sysfs/proc reads; output is JSON on stdout'}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--list', action='store_true', help='List MMC/SD candidates without opening devices')
    group.add_argument('--device', help='Explicit entire eMMC, e.g. /dev/mmcblk1; never guess its number')
    args = parser.parse_args()
    try:
        report = {'candidates': inventory(), 'device_opened': False} if args.list else inspect(args.device)
    except (OSError, ValueError) as exc:
        json.dump({'error': str(exc), 'writes_performed': False, 'repartition_approved': False}, sys.stdout, indent=2)
        print(); return 1
    json.dump(report, sys.stdout, indent=2, ensure_ascii=False); print()
    return 0


if __name__ == '__main__':
    sys.exit(main())
