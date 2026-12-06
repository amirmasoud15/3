#!/usr/bin/env python3
"""Build a LOCAL UNTESTED eMMC user-area dump. Never open a block device.

Requires Python 3.9+, debugfs, mke2fs, tune2fs and e2fsck. No root or loop mounts needed.
Stock backup is read-only; original userdata is never read. No flash command exists.
"""
import argparse
import gzip
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import urllib.request
from urllib.parse import urlparse
import zlib
from vendor_adb_hardening import harden_vendor_adb, review_system_integration

BUNDLE_CONFIG = None
TOOL_VERSION = '1.2-integration-adb'
CHUNK = 8 * 1024**2


def load_config():
    if BUNDLE_CONFIG is not None:
        return BUNDLE_CONFIG
    root = Path(__file__).resolve().parents[1] / 'config'
    return {name: json.loads((root / filename).read_text()) for name, filename in (
        ('layout', 'stock-emmc-layout.json'), ('firmware', 'stock-firmware.json'),
        ('base', 'lineage17-base.json'), ('evidence', 'lineage17-candidate-evidence.json'),
        ('integration', 'android10-integration-profile.json'))}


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


def copy_range(source, target, offset, size, target_offset=None):
    source.seek(offset)
    target.seek(offset if target_offset is None else target_offset)
    while size:
        data = source.read(min(CHUNK, size))
        if not data:
            raise ValueError('Truncated input during copy')
        target.write(data)
        size -= len(data)


def parse_mpt(stream, layout):
    if os.fstat(stream.fileno()).st_size != layout['backup_bytes']:
        raise ValueError('Backup size differs from the known original raw backup; gzip input is not accepted')
    stream.seek(layout['mpt_offset'])
    header = stream.read(24)
    if len(header) != 24 or header[:4] != b'MPT\0':
        raise ValueError('Expected stock MPT not found; do not use the current Armbian disk')
    version = header[4:16].split(b'\0', 1)[0].decode('ascii')
    count, checksum = struct.unpack_from('<II', header, 16)
    if version not in ('01.00.00', '01.02.00') or not 1 <= count <= 32:
        raise ValueError('Unsupported MPT version/count')
    raw = stream.read(count * 40)
    if len(raw) != count * 40:
        raise ValueError('Truncated MPT')
    words = struct.unpack('<' + 'I' * (len(raw) // 4), raw)
    # Amlogic v1 intentionally repeats the FIRST record count times; v2 fixes it.
    actual = (sum(words[:10]) * count if version == '01.00.00' else sum(words)) & 0xffffffff
    if checksum != actual:
        raise ValueError('MPT checksum mismatch')
    entries = []
    for i in range(count):
        name, size, offset, flags = struct.unpack_from('<16sQQI', raw, i * 40)
        name = name.split(b'\0', 1)[0].decode('ascii')
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,16}', name) or not 0 < size <= layout['backup_bytes'] - offset:
            raise ValueError('Invalid MPT entry')
        entries.append(dict(name=name, offset_bytes=offset, size_bytes=size, flags=flags))
    ordered = sorted(entries, key=lambda p: p['offset_bytes'])
    if len({p['name'] for p in entries}) != count or any(
            a['offset_bytes'] + a['size_bytes'] > b['offset_bytes'] for a, b in zip(ordered, ordered[1:])):
        raise ValueError('Duplicate/overlapping partitions')
    if version != layout['mpt_version'] or entries != layout['partitions']:
        raise ValueError('Actual MPT differs from the user-confirmed layout')
    return {p['name']: p for p in entries}


def tool(args, timeout=600):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=timeout, env=dict(os.environ, LC_ALL='C'), check=False)
    if result.returncode:
        raise ValueError('Host tool failed: ' + args[0] + '; no flashable image is released')
    return result.stdout


def parse_reserved_size(value):
    # Android 9 fs_mgr parse_size uses decimal bytes with optional binary K/M/G.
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
    # Android 9 tune_reserved_size caps reservations at 2% of ALL filesystem
    # blocks, not 2% of free space, and sets reserved-disk GID 1065.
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
            key, sep, value = flag.partition('=')
            if key in ('forceencrypt', 'forcefdeorfbe', 'fileencryption', 'metadata_encryption', 'keydirectory',
                       'avb', 'verify', 'verifyatboot', 'logical', 'formattable_with_metadata'):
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
        # Do not export original block paths or arbitrary fstab values into reports.
        entries[mount] = {'filesystem': 'ext4', 'optional_crypto_footer_bytes': 16384 if footer else 0,
                          'reserved_size_bytes': reserved_bytes}
    if set(entries) != {'/data', '/cache'}:
        raise ValueError('Both /data and /cache ext4 entries are required in stock vendor fstab')
    return entries


def zero_range(target, offset, size):
    target.seek(offset)
    zeros = bytes(min(CHUNK, size))
    while size:
        count = min(len(zeros), size)
        target.write(zeros[:count])
        size -= count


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
    # Explicit legacy feature set: do not inherit modern host mke2fs defaults.
    features = 'none,has_journal,ext_attr,resize_inode,dir_index,filetype,extent,sparse_super,large_file,uninit_bg,dir_nlink,extra_isize'
    tool(['mke2fs', '-q', '-t', 'ext4', '-b', '4096', '-I', '256', '-m', '0', '-L', label,
          '-O', features, '-E', 'lazy_itable_init=0,lazy_journal_init=0', '-F', str(path), str(filesystem_size // 4096)])
    if reserved_bytes is not None:
        tool(['tune2fs', '-r', str(reserved), '-g', '1065', str(path)])
    # Verify numeric superblock fields directly; never infer success from a log.
    with path.open('rb') as stream:
        stream.seek(1024)
        sb = stream.read(1024)
    if (len(sb) != 1024 or sb[56:58] != b'\x53\xef' or
            struct.unpack_from('<I', sb, 4)[0] != blocks or
            struct.unpack_from('<I', sb, 8)[0] != reserved or
            (reserved_bytes is not None and struct.unpack_from('<H', sb, 82)[0] != 1065)):
        raise ValueError('Fresh ext4 reservation/superblock verification failed')
    tool(['e2fsck', '-fn', str(path)])
    return {'filesystem_bytes': filesystem_size, 'optional_crypto_footer_bytes': footer,
            'reserved_size_requested_bytes': reserved_bytes, 'reserved_blocks': reserved,
            'reserved_bytes_effective': reserved * 4096,
            'reserved_gid': struct.unpack_from('<H', sb, 82)[0]}


def decoded_chunks(stream):
    first = stream.read(6)
    stream.seek(0)
    if first != b'\xfd7zXZ\0':
        while True:
            chunk = stream.read(CHUNK)
            if not chunk:
                return
            yield chunk
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=512 * 1024**2)
    while True:
        compressed = stream.read(1024**2)
        if not compressed:
            raise ValueError('Truncated XZ stream')
        while True:
            data = decoder.decompress(compressed, max_length=CHUNK)
            compressed = b''
            yield data
            if decoder.eof:
                if decoder.unused_data or stream.read(1):
                    raise ValueError('Trailing data after XZ stream')
                return
            if decoder.needs_input:
                break


def expand_sparse(source, target, expected_size):
    header = source.read(28)
    if len(header) != 28:
        raise ValueError('Truncated sparse image header')
    magic, major, minor, file_hdr, chunk_hdr, block_size, blocks, chunks, checksum = struct.unpack('<I4H4I', header)
    if (magic != 0xed26ff3a or major != 1 or minor != 0 or not 28 <= file_hdr <= 4096
            or not 12 <= chunk_hdr <= 4096 or not 4 <= block_size <= 65536 or block_size % 4
            or blocks * block_size != expected_size or not 0 < chunks <= 1000000):
        raise ValueError('Unsupported/oversized sparse header')
    if len(source.read(file_hdr - 28)) != file_hdr - 28:
        raise ValueError('Truncated sparse header extension')
    written, crc = 0, 0
    def emit(data):
        nonlocal written, crc
        if written + len(data) > expected_size:
            raise ValueError('Sparse image exceeds pinned size')
        target.write(data)
        crc = zlib.crc32(data, crc)
        written += len(data)
    for _ in range(chunks):
        chunk = source.read(chunk_hdr)
        if len(chunk) != chunk_hdr:
            raise ValueError('Truncated sparse chunk header')
        kind, reserved, count, total = struct.unpack_from('<2H2I', chunk)
        size = count * block_size
        if size > expected_size - written:
            raise ValueError('Sparse chunk exceeds pinned size')
        if kind == 0xcac1 and total == chunk_hdr + size:
            while size:
                data = source.read(min(size, CHUNK))
                if not data:
                    raise ValueError('Truncated sparse RAW chunk')
                emit(data)
                size -= len(data)
        elif kind in (0xcac2, 0xcac3) and total == chunk_hdr + (4 if kind == 0xcac2 else 0):
            fill = source.read(4) if kind == 0xcac2 else bytes(4)
            if len(fill) != 4:
                raise ValueError('Truncated sparse FILL chunk')
            buffer = fill * (min(size, CHUNK) // 4)
            while size:
                take = min(size, len(buffer))
                emit(buffer[:take])
                size -= take
        elif kind == 0xcac4 and count == 0 and total == chunk_hdr + 4:
            value = source.read(4)
            if len(value) != 4 or struct.unpack('<I', value)[0] != crc:
                raise ValueError('Sparse chunk CRC mismatch')
        else:
            raise ValueError('Unsupported/invalid sparse chunk')
    if written != expected_size or source.read(1) or (checksum and checksum != crc):
        raise ValueError('Sparse image size/trailing data/checksum mismatch')


def unpack_system(source, dest, expected):
    with tempfile.TemporaryDirectory(prefix='decode-', dir=dest.parent) as tmp:
        decoded = Path(tmp) / 'source.img'
        count = 0
        with open_regular(source) as stream, decoded.open('xb') as output:
            for chunk in decoded_chunks(stream):
                count += len(chunk)
                if count > 2 * expected['image_bytes'] + 4096:
                    raise ValueError('Decoded source exceeds size budget')
                output.write(chunk)
        with decoded.open('rb') as stream, dest.open('xb') as output:
            magic = stream.read(4)
            stream.seek(0)
            if magic == b'\x3a\xff\x26\xed':
                expand_sparse(stream, output, expected['image_bytes'])
            else:
                if count != expected['image_bytes']:
                    raise ValueError('Raw system size mismatch')
                copy_range(stream, output, 0, count, 0)
    with dest.open('rb') as stream:
        if digest_range(stream, 0, expected['image_bytes']) != expected['image_sha256']:
            raise ValueError('System does not match the pinned, statically verified candidate')


def download_system(path, spec):
    print('Downloading pinned unofficial Lineage base (about 448 MB)...', flush=True)
    request = urllib.request.Request(spec['download_url'], headers={'User-Agent': 'LocalLineageDumpBuilder/1.0'})
    digest, count = hashlib.sha256(), 0
    with urllib.request.urlopen(request, timeout=120) as response, path.open('xb') as output:
        host = urlparse(response.geturl()).hostname or ''
        if host != 'sourceforge.net' and not host.endswith('.sourceforge.net'):
            raise ValueError('Unexpected publisher redirect')
        while True:
            chunk = response.read(CHUNK)
            if not chunk:
                break
            count += len(chunk)
            if count > 600 * 1024**2:
                raise ValueError('Source download exceeds size limit')
            digest.update(chunk)
            output.write(chunk)
    if digest.hexdigest() != spec['expected_download_sha256']:
        raise ValueError('Source download SHA-256 mismatch')


def verify_stock(source, parts, config):
    expected = {name.removesuffix('.img'): item for name, item in config['firmware'].items()}
    expected.update({
        'bootloader': {'size': 4194304, 'md5': 'd2eb57658e48cf68ec822723c8f162ec'},
        'boot': {'size': 16777216, 'md5': '4f2fd038869da8005d0869c9388a2aac'},
        'logo': {'size': 8388608, 'md5': 'a762f17eee3e55b07919e4e6d5fe2748'},
        'dtbo': {'size': 8388608, 'md5': '40e234792c60859200f85ac1b3e72c6e'},
        'recovery': {'size': 25165824, 'md5': 'c7578649bed1ff44f7111e25ff54358d'},
        'vbmeta': {'size': 2097152, 'md5': 'b2d1236c286a3c0704224fe4105eca49'}})
    for name, item in expected.items():
        part = parts[name]
        if part['size_bytes'] != item['size'] or digest_range(
                source, part['offset_bytes'], part['size_bytes'], 'md5') != item['md5']:
            raise ValueError('Stock backup partition mismatch: ' + name)
        print('Stock partition verified: ' + name, flush=True)


def run(args, config):
    for name in ('debugfs', 'mke2fs', 'tune2fs', 'e2fsck'):
        if not shutil.which(name):
            raise ValueError('Missing host tool: ' + name + '; install the e2fsprogs package first')
    # Open/validate the source before making any output. Never accept a live disk.
    with open_regular(args.backup) as source:
        initial_stat = os.fstat(source.fileno())
        parts = parse_mpt(source, config['layout'])
        verify_stock(source, parts, config)
        args.output.mkdir(parents=False, exist_ok=False)
        report = {'tool_version': TOOL_VERSION, 'status': 'started', 'ready_for_flash': False, 'ready_for_usb_boot': False,
                  'boot_tested': False, 'hardware_tested': False, 'stock_kernel_boot_modified': False,
                  'stock_backup_modified': False, 'original_userdata_read': False,
                  'contains_device_specific_non_userdata_state': True,
                  'warning': 'PRIVATE to this device. NOT a boot-tested ROM, USB boot image, or full-chip backup. No flashing operation is implemented.'}
        report_path = args.output / 'REPORT.json'
        try:
            with tempfile.TemporaryDirectory(prefix='work-', dir=args.output) as tmp:
                work = Path(tmp)
                vendor = work / 'vendor.img'
                with vendor.open('xb') as target:
                    copy_range(source, target, parts['vendor']['offset_bytes'], parts['vendor']['size_bytes'], 0)
                fstab = tool(['debugfs', '-R', 'cat /etc/fstab.amlogic', str(vendor)], timeout=60)
                report['fresh_filesystem_policy'] = data_policy(fstab)
                print('MPT, stock images and data/cache policy verified.', flush=True)
                if not args.build_untested:
                    report['status'] = 'preflight-passed-no-dump-built'
                    print('Preflight only. Use --build-untested to create a new experimental FILE, never to flash.')
                    return
                # Conservative free-space budget includes a worst-case gzip output.
                if shutil.disk_usage(work).free < 32 * 1024**3:
                    raise ValueError('At least 32 GiB free space required on the OUTPUT filesystem')
                candidate = config['evidence']['records']['Lineage candidate created']
                system_source = args.system
                if system_source is None:
                    system_source = work / 'source.img.xz'
                    download_system(system_source, config['base'])
                system = work / 'system.img'
                unpack_system(system_source, system, candidate)
                tool(['e2fsck', '-fn', str(system)])
                if system.stat().st_size > parts['system']['size_bytes']:
                    raise ValueError('Candidate exceeds system partition')
                report['integration_preflight'] = review_system_integration(system, config['integration'], tool)
                report['security_hardening'] = harden_vendor_adb(vendor, tool)
                fresh = {}
                report['fresh_filesystems'] = {}
                for name in ('data', 'cache'):
                    fresh[name] = work / (name + '.img')
                    policy = report['fresh_filesystem_policy']['/' + name]
                    print('Creating EMPTY ' + name + ' filesystem...', flush=True)
                    report['fresh_filesystems'][name] = fresh_ext4(
                        fresh[name], parts[name]['size_bytes'], policy['optional_crypto_footer_bytes'],
                        name, reserved_bytes=policy['reserved_size_bytes'])
                raw = work / 'dump.img'
                end = parts['data']['offset_bytes']
                # New file starts empty: no old data sectors are read/copied at all.
                with raw.open('x+b') as target:
                    target.truncate(config['layout']['backup_bytes'])
                    print('Copying original NON-userdata prefix into new image...', flush=True)
                    copy_range(source, target, 0, end)
                    changed = [(parts[n]['offset_bytes'], parts[n]['size_bytes']) for n in ('cache', 'system', 'metadata')]
                    # Clear only the 2-KiB bootloader-message area, not unknown misc payloads.
                    changed.append((parts['misc']['offset_bytes'], 2048))
                    changed += [(parts['vendor']['offset_bytes']+p['offset_bytes'], p['size_bytes'])
                                for p in report['security_hardening']['patches']]
                    for offset, size in changed:
                        zero_range(target, offset, size)
                    for name, path in [('system', system), ('vendor', vendor), *fresh.items()]:
                        with path.open('rb') as input_image:
                            copy_range(input_image, target, 0, path.stat().st_size, parts[name]['offset_bytes'])
                    target.flush()
                    os.fsync(target.fileno())
                    report['preserved_regions'] = []
                    for offset, size in preserved_ranges(end, changed):
                        expected = digest_range(source, offset, size)
                        if digest_range(target, offset, size) != expected:
                            raise ValueError('Unmodified backup range failed preservation check')
                        report['preserved_regions'].append({'offset_bytes': offset, 'size_bytes': size, 'sha256': expected})
                    if digest_range(target, parts['system']['offset_bytes'], candidate['image_bytes']) != candidate['image_sha256']:
                        raise ValueError('Embedded system SHA-256 mismatch')
                    for name in ('data', 'cache'):
                        with fresh[name].open('rb') as fs:
                            expected = digest_range(fs, 0, parts[name]['size_bytes'])
                        if digest_range(target, parts[name]['offset_bytes'], parts[name]['size_bytes']) != expected:
                            raise ValueError('Fresh filesystem copy mismatch')
                    report['raw_bytes'] = config['layout']['backup_bytes']
                    report['raw_sha256'] = digest_range(target, 0, report['raw_bytes'])
                now = os.fstat(source.fileno())
                if (now.st_size, now.st_mtime_ns, now.st_ctime_ns) != (initial_stat.st_size, initial_stat.st_mtime_ns, initial_stat.st_ctime_ns):
                    raise ValueError('Original backup changed during preparation')
                archive = args.output / 'lineage17-stock-kernel-emmc-UNTESTED.img.gz.partial'
                print('Compressing and then VERIFYING the complete new dump; this can take time...', flush=True)
                with raw.open('rb') as src, archive.open('xb') as output:
                    with gzip.GzipFile(filename='', fileobj=output, mode='wb', compresslevel=1, mtime=0) as dest:
                        shutil.copyfileobj(src, dest, CHUNK)
                digest, count = hashlib.sha256(), 0
                with gzip.open(archive, 'rb') as stream:
                    while True:
                        data = stream.read(CHUNK)
                        if not data:
                            break
                        digest.update(data)
                        count += len(data)
                if count != report['raw_bytes'] or digest.hexdigest() != report['raw_sha256']:
                    raise ValueError('Compressed dump round-trip verification failed')
                with archive.open('rb') as stream:
                    report['gzip_sha256'] = digest_range(stream, 0, archive.stat().st_size)
                report['changed'] = ['system replaced with pinned Lineage base; system partition tail zeroed',
                                     'data and cache replaced with new empty ext4 filesystems',
                                     'metadata zeroed for new userdata; misc bootloader-message first 2048 bytes cleared',
                                     'vendor TCP ADB defaults disabled by exact data-only edits; other prefix bytes verified unchanged']
                report['remaining_gates'] = ['Legacy-init/APEX shim hashes and SELinux28 resources statically checked; runtime behavior remains untested',
                                             'AVB acceptance, formal VINTF/linker checks, device boot and hardware tests not completed',
                                             'Old unofficial S-root base; not a security upgrade',
                                             'Full restore would replace current Armbian and potentially its bootloader; external recovery OS required']
                final = archive.with_suffix('')
                (args.output / 'SHA256SUMS').write_text(report['gzip_sha256'] + '  ' + final.name + '\n')
                report['status'] = 'experimental-dump-created-NOT-FLASH-VALIDATED'
                archive.rename(final)
                print('Created experimental dump: ' + str(final) + '\nNOT boot tested. Do NOT restore yet.', flush=True)
        except BaseException as error:
            report['status'] = 'blocked-no-approved-dump'
            report['reason'] = str(error) if isinstance(error, ValueError) else type(error).__name__
            for partial in args.output.glob('*.partial'):
                partial.unlink()
            raise
        finally:
            report_path.write_text(json.dumps(report, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', action='version', version='%(prog)s ' + TOOL_VERSION)
    parser.add_argument('--backup', type=Path, default=Path('/ddbr/stock-emmc.raw.img'))
    parser.add_argument('--system', type=Path, help='Optional pinned raw .img or .img.xz; otherwise download the pinned upstream base')
    parser.add_argument('--output', type=Path, default=Path('/ddbr/lineage17-dump-UNTESTED'), help='NEW directory on a filesystem with 32 GiB free for build mode')
    parser.add_argument('--build-untested', action='store_true', help='Create an experimental regular FILE only; without this, preflight only')
    args = parser.parse_args()
    os.environ['PATH'] = os.environ.get('PATH', '') + os.pathsep + '/usr/sbin' + os.pathsep + '/sbin'
    os.umask(0o077)
    try:
        run(args, load_config())
    except (Exception, KeyboardInterrupt) as error:
        print('STOP: ' + (str(error) if isinstance(error, (ValueError, FileExistsError, FileNotFoundError)) else type(error).__name__))
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
