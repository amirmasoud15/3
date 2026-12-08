#!/usr/bin/env python3
"""Offline STOCK-only network candidate + empty data/cache in a NEW dump FILE.

Raw regular-file input only. No flash/mount/ADB/download commands. Checks first,
then builds only with --build-untested. Original data/cache sectors are not read.
Includes API28 framework upstream preference, NOT a hardware STA+AP enabler.
Network activation, original-stock boot and restore compatibility need device tests.
"""
import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import tempfile
def open_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError('Input must be a regular file, never a disk/block device')
    return os.fdopen(fd, 'rb')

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
"""Patch ONLY a private raw vendor working copy, never a live device."""
import hashlib
from pathlib import Path
import re
import struct
import tempfile
import zipfile
import io
#!/usr/bin/env python3
"""Prepare an OFFLINE, EXPERIMENTAL AP-interface-only HAL candidate.

Exact verified MBH-M302A ARM32 service only. Never opens ADB, mounts, flashes,
executes vendor code, edits the input, or installs anything. This is NOT a full
hotspot/tethering fix: the framework must also accept ap0. Device test pending.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

INPUT_SHA256 = 'f46e66793fcdfb0c52a645b0275ef20a9704790b1091b265e49ddf26146e76e8'
INPUT_SIZE = 267516
AP_CALL = 0xFA72
STA_CALL = 0x11358
ALLOCATOR = 0x13E74
HELPER = 0x38880
# Verified libc++ ARM32 short-string ABI: zero 12-byte object; length=3 << 1;
# inline bytes 'ap0\0'. Leaf Thumb function, no calls/stack/absolute addresses.
# Only r1 and condition flags are clobbered; r0 remains the sret pointer.
HELPER_CODE = bytes.fromhex(
    '0021 0160 4160 8160 0621 0170 6121 4170 7021 8170 3021 c170 7047')


def thumb_bl(source, target):
    delta = target - (source + 4)
    if source % 2 or target % 2 or not -(1 << 24) <= delta < (1 << 24):
        raise ValueError('Invalid Thumb BL range/alignment')
    s, i1, i2 = (delta >> 24) & 1, (delta >> 23) & 1, (delta >> 22) & 1
    j1, j2 = 1 ^ i1 ^ s, 1 ^ i2 ^ s
    return struct.pack('<HH', 0xF000 | (s << 10) | ((delta >> 12) & 0x3FF),
                       0xD000 | (j1 << 13) | (j2 << 11) | ((delta >> 1) & 0x7FF))


def patch_ap0_service(data):
    if len(data) != INPUT_SIZE or hashlib.sha256(data).hexdigest() != INPUT_SHA256:
        raise ValueError('Wrong input: only the exact audited stock service is accepted')
    if data[:7] != b'\x7fELF\x01\x01\x01' or struct.unpack_from('<H', data, 18)[0] != 40:
        raise ValueError('Expected little-endian ELF32 ARM')
    phoff = struct.unpack_from('<I', data, 28)[0]
    phsize, phnum = struct.unpack_from('<HH', data, 42)
    if phsize != 32:
        raise ValueError('Unexpected program header format')
    headers = [struct.unpack_from('<8I', data, phoff + i*phsize) for i in range(phnum)]
    rx = [(i, h) for i, h in enumerate(headers) if h[0] == 1 and h[6] == 5]
    if len(rx) != 1:
        raise ValueError('Expected exactly one RX segment')
    index, header = rx[0]
    if header[1:6] != (0, 0, 0, 0x3887C, 0x3887C):
        raise ValueError('Unexpected RX layout')
    end = HELPER + len(HELPER_CODE)
    next_load = min(h[1] for h in headers if h[0] == 1 and h[1] > 0)
    if not header[4] <= HELPER < end <= next_load or any(data[header[4]:end]):
        raise ValueError('Expected unused zero padding before the next segment')
    old_ap = thumb_bl(AP_CALL, ALLOCATOR)
    if data[AP_CALL:AP_CALL+4] != old_ap:
        raise ValueError('AP allocation call does not match')
    if data[STA_CALL:STA_CALL+4] != thumb_bl(STA_CALL, ALLOCATOR):
        raise ValueError('STA allocation call does not match')
    result = bytearray(data)
    result[AP_CALL:AP_CALL+4] = thumb_bl(AP_CALL, HELPER)
    result[HELPER:end] = HELPER_CODE
    # Extend existing RX mapping over only the helper, never introduce W+X.
    struct.pack_into('<II', result, phoff + index*phsize + 16, end, end)
    allowed = set(range(AP_CALL, AP_CALL+4)) | set(range(HELPER, end)) | set(
        range(phoff + index*phsize + 16, phoff + index*phsize + 24))
    changed = {i for i, (a, b) in enumerate(zip(data, result)) if a != b}
    if not changed <= allowed or result[STA_CALL:STA_CALL+4] != data[STA_CALL:STA_CALL+4]:
        raise ValueError('Patch changed bytes outside allowlist')
    return bytes(result), {
        'status': 'EXPERIMENTAL OFFLINE CANDIDATE; NOT DEVICE TESTED; NOT FULL TETHERING FIX',
        'input_sha256': INPUT_SHA256,
        'output_sha256': hashlib.sha256(result).hexdigest(),
        'size': len(result), 'changed_bytes': len(changed),
        'ap_call_offset': hex(AP_CALL), 'ap_helper_offset': hex(HELPER),
        'sta_call_unchanged': True, 'kernel_or_module_or_firmware_modified': False,
        'install_performed': False,
        'remaining_requirement': 'Framework tethering must accept ap0; stable recovery/ADB and root prerequisites must be verified before any device test',
    }



SERVICE_PATH = '/bin/hw/android.hardware.wifi@1.0-service'
OVERLAY_PATH = '/overlay/BoxNetwork/BoxNetwork.apk'


def validate_overlay(data):
    if not 0 < len(data) <= 1024**2:
        raise ValueError('Overlay APK size out of bounds')
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or not {'AndroidManifest.xml', 'resources.arsc'} <= set(names):
            raise ValueError('Overlay APK lacks compiled manifest/resources')
        if any(n.endswith(('.dex', '.so')) or n.startswith('/') or '..' in n.split('/') for n in names):
            raise ValueError('Resource overlay must not contain executable code or unsafe paths')


def patch_network_vendor(image, overlay, tool):
    validate_overlay(overlay)
    with image.open('rb') as stream:
        stream.seek(-64, 2)
        if stream.read(4) == b'AVBf':
            raise ValueError('Signed vendor working copy needs separate verification review')
        stream.seek(1024)
        sb = stream.read(1024)
    if (sb[56:58] != b'\x53\xef' or struct.unpack_from('<I', sb, 24)[0] > 6 or
            struct.unpack_from('<I', sb, 100)[0] & 0x4000):
        raise ValueError('Unsupported/shared-block vendor ext4')
    block_size = 1024 << struct.unpack_from('<I', sb, 24)[0]
    tool(['e2fsck', '-fn', str(image)])
    before_stat = tool(['debugfs', '-R', 'stat '+SERVICE_PATH, str(image)])
    if not re.search(rb'Type: +regular', before_stat):
        raise ValueError('HAL service is not a regular file')
    protected = ['/bin/hw/hostapd', '/lib/libwifi-hal.so', '/lib/libwifi-hal-common-ext.so',
                 '/firmware/WIFI_RAM_CODE_MT7668.bin', '/firmware/WIFI_RAM_CODE2_SDIO_MT7668.bin',
                 '/firmware/EEPROM_MT7668.bin', '/firmware/wifi.cfg', '/firmware/TxPwrLimit_MT76x8.dat']
    for line in tool(['debugfs', '-R', 'ls -p /lib/modules', str(image)]).decode().splitlines():
        fields = line.split('/')
        if len(fields) >= 6 and re.fullmatch(r'[A-Za-z0-9_.+-]+\.ko', fields[5]):
            protected.append('/lib/modules/'+fields[5])
    snapshots = {}
    absent = []
    for path in protected:
        info = tool(['debugfs', '-R', 'stat '+path, str(image)])
        if re.search(rb'Type: +regular', info):
            snapshots[path] = hashlib.sha256(tool(['debugfs', '-R', 'cat '+path, str(image)])).hexdigest()
        else:
            absent.append(path)
    original = tool(['debugfs', '-R', 'cat '+SERVICE_PATH, str(image)])
    candidate, report = patch_ap0_service(original)
    # Same-length data writes retain original service inode, owner, mode and labels.
    with image.open('r+b') as stream:
        for logical, start in enumerate(range(0, len(original), block_size)):
            old, new = original[start:start+block_size], candidate[start:start+block_size]
            if old == new:
                continue
            mapped = tool(['debugfs', '-R', 'bmap '+SERVICE_PATH+' '+str(logical), str(image)]).strip()
            if not re.fullmatch(rb'[0-9]+', mapped) or not 0 < int(mapped)*block_size <= image.stat().st_size-block_size:
                raise ValueError('Unsafe HAL block mapping')
            stream.seek(int(mapped)*block_size)
            if stream.read(len(old)) != old:
                raise ValueError('HAL physical data mismatch')
            stream.seek(int(mapped)*block_size)
            stream.write(new)
    if tool(['debugfs', '-R', 'cat '+SERVICE_PATH, str(image)]) != candidate:
        raise ValueError('HAL patch readback mismatch')
    if tool(['debugfs', '-R', 'stat '+SERVICE_PATH, str(image)]) != before_stat:
        raise ValueError('HAL metadata unexpectedly changed')
    if re.search(rb'Inode: +[0-9]+', tool(['debugfs', '-R', 'stat '+OVERLAY_PATH, str(image)])):
        raise ValueError('Network overlay already exists')
    for directory in ('/overlay', '/overlay/BoxNetwork'):
        info = tool(['debugfs', '-R', 'stat '+directory, str(image)])
        if not re.search(rb'Inode: +[0-9]+', info):
            tool(['debugfs', '-w', '-R', 'mkdir '+directory, str(image)])
            for field, value in (('mode', '040755'), ('uid', '0'), ('gid', '0')):
                tool(['debugfs', '-w', '-R', 'set_inode_field '+directory+' '+field+' '+value, str(image)])
            tool(['debugfs', '-w', '-R', 'ea_set '+directory+' security.selinux u:object_r:vendor_overlay_file:s0', str(image)])
        elif not re.search(rb'Type: +directory', info):
            raise ValueError('Overlay parent is not a directory')
    with tempfile.TemporaryDirectory(prefix='overlay-', dir=image.parent) as tmp:
        path = Path(tmp)/'overlay.apk'
        path.write_bytes(overlay)
        # debugfs parses its own command string; reject unusual workspace paths.
        if not re.fullmatch(r'[A-Za-z0-9_./+-]+', str(path)):
            raise ValueError('Use a workspace path without spaces or special characters')
        tool(['debugfs', '-w', '-R', 'write '+str(path)+' '+OVERLAY_PATH, str(image)])
    for field, value in (('mode', '0100644'), ('uid', '0'), ('gid', '0')):
        tool(['debugfs', '-w', '-R', 'set_inode_field '+OVERLAY_PATH+' '+field+' '+value, str(image)])
    tool(['debugfs', '-w', '-R', 'ea_set '+OVERLAY_PATH+' security.selinux u:object_r:vendor_overlay_file:s0', str(image)])
    if tool(['debugfs', '-R', 'cat '+OVERLAY_PATH, str(image)]) != overlay:
        raise ValueError('Overlay APK readback mismatch')
    xattrs = tool(['debugfs', '-R', 'ea_list '+OVERLAY_PATH, str(image)])
    if b'u:object_r:vendor_overlay_file:s0' not in xattrs:
        raise ValueError('Overlay SELinux label readback mismatch')
    for path, digest in snapshots.items():
        if hashlib.sha256(tool(['debugfs', '-R', 'cat '+path, str(image)])).hexdigest() != digest:
            raise ValueError('Protected vendor content changed: '+path)
    info = tool(['debugfs', '-R', 'stat '+OVERLAY_PATH, str(image)])
    if not (re.search(rb'Type: +regular +Mode: +0644', info) and
            re.search(rb'User: +0 +Group: +0', info)):
        raise ValueError('Overlay owner/mode readback mismatch')
    tool(['e2fsck', '-fn', str(image)])
    report['remaining_requirement'] = 'Resource overlay included; real device boot, overlay activation and network tests remain; no live ADB root needed for offline build'
    return {'protected_vendor_content_checks': len(snapshots),
            'absent_protected_paths_not_counted': absent, 'hal_candidate': report, 'overlay_sha256': hashlib.sha256(overlay).hexdigest(),
            'overlay_path': '/vendor'+OVERLAY_PATH,
            'overlay_device_activation_verified': False,
            'ethernet_policy': 'Explicit eth0 matching; normal Android DHCP and default selection retained',
            'lan_driver_repair_proven': False, 'device_tested': False}


BUNDLE_CONFIG = {'layout': {'provenance': 'User-supplied read-only MPT report from stock-emmc.raw.img; version-1 checksum reported verified. Rechecked against the actual input by the local builder.', 'backup_bytes': 15634268160, 'mpt_offset': 37748736, 'mpt_version': '01.00.00', 'partition_count': 20, 'partitions': [{'name': 'bootloader', 'offset_bytes': 0, 'size_bytes': 4194304, 'flags': 0}, {'name': 'reserved', 'offset_bytes': 37748736, 'size_bytes': 67108864, 'flags': 0}, {'name': 'cache', 'offset_bytes': 113246208, 'size_bytes': 1174405120, 'flags': 2}, {'name': 'env', 'offset_bytes': 1296039936, 'size_bytes': 8388608, 'flags': 0}, {'name': 'logo', 'offset_bytes': 1312817152, 'size_bytes': 8388608, 'flags': 1}, {'name': 'recovery', 'offset_bytes': 1329594368, 'size_bytes': 25165824, 'flags': 1}, {'name': 'misc', 'offset_bytes': 1363148800, 'size_bytes': 8388608, 'flags': 1}, {'name': 'dtbo', 'offset_bytes': 1379926016, 'size_bytes': 8388608, 'flags': 1}, {'name': 'cri_data', 'offset_bytes': 1396703232, 'size_bytes': 8388608, 'flags': 2}, {'name': 'param', 'offset_bytes': 1413480448, 'size_bytes': 16777216, 'flags': 2}, {'name': 'boot', 'offset_bytes': 1438646272, 'size_bytes': 16777216, 'flags': 1}, {'name': 'rsv', 'offset_bytes': 1463812096, 'size_bytes': 16777216, 'flags': 1}, {'name': 'metadata', 'offset_bytes': 1488977920, 'size_bytes': 16777216, 'flags': 1}, {'name': 'vbmeta', 'offset_bytes': 1514143744, 'size_bytes': 2097152, 'flags': 1}, {'name': 'tee', 'offset_bytes': 1524629504, 'size_bytes': 33554432, 'flags': 1}, {'name': 'vendor', 'offset_bytes': 1566572544, 'size_bytes': 335544320, 'flags': 1}, {'name': 'odm', 'offset_bytes': 1910505472, 'size_bytes': 134217728, 'flags': 1}, {'name': 'system', 'offset_bytes': 2053111808, 'size_bytes': 1610612736, 'flags': 1}, {'name': 'product', 'offset_bytes': 3672113152, 'size_bytes': 134217728, 'flags': 1}, {'name': 'data', 'offset_bytes': 3814719488, 'size_bytes': 11819548672, 'flags': 4}]}, 'firmware': {'system.img': {'size': 1610612736, 'md5': '2823e2be84407dd6e48419cea1b2ad5e'}, 'vendor.img': {'size': 335544320, 'md5': '42a5ef9a81c1882be3e71fa7eff12d72'}, 'odm.img': {'size': 134217728, 'md5': '93d208d625d645dc5657957fac2bcc9f'}, 'product.img': {'size': 134217728, 'md5': '1fa4950b999c86b0f344cf031558cdbf'}}, 'overlay_min_sdk': 28, 'overlay_sha256': '972c337bf5c7d78dd0668a45fa60364faa115b391263f04f0f63de139088eff5', 'overlay_upstream_types': [9, 1, 7, 0, 5, 6]}
BUNDLE_OVERLAY = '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AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD4DwAAAAAAAEFQSyBTaWcgQmxvY2sgNDJQSwECAAAAAAAACAAAACEAe/iKoV0CAAAIBgAAEwAAAAAAAAAAAAAAAAAAAAAAQW5kcm9pZE1hbmlmZXN0LnhtbFBLAQIAAAAAAAAAAAAAIQBQBerf8AMAAPADAAAOAAAAAAAAAAAAAAAAAI4CAAByZXNvdXJjZXMuYXJzY1BLAQIUABQAAAgIAAAAIQBscwMN/QAAAEkBAAAUAAAAAAAAAAAAAAAAALAGAABNRVRBLUlORi9ORVRXT1JLLS5TRlBLAQIUABQAAAgIAAAAIQD6T+bTKwQAALMEAAAVAAAAAAAAAAAAAAAAAN8HAABNRVRBLUlORi9ORVRXT1JLLS5SU0FQSwECFAAUAAAICAAAACEAna6iEqYAAADKAAAAFAAAAAAAAAAAAAAAAAA9DAAATUVUQS1JTkYvTUFOSUZFU1QuTUZQSwUGAAAAAAUABQBEAQAAACAAAAAA'
CHUNK = 8 * 1024**2
TOOL_VERSION = 'stock-network-reset-2.1-resource-diagnostics'
OVERLAY_WIFI = ['wlan0', 'softap.*', 'wifi_br0', 'wigig0', 'ap0']
# Android API28 ConnectivityManager types; not interface numbers or capabilities.
# Deliberately do not invent TYPE_USB=18 or force DUN/VPN/P2P as upstream.
OVERLAY_UPSTREAM_TYPES = [9, 1, 7, 0, 5, 6]
UPSTREAM_NAMES = {9: 'Ethernet', 1: 'Wi-Fi STA', 7: 'Bluetooth PAN',
                  0: 'Mobile', 5: 'Mobile HIPRI', 6: 'WiMAX'}


def configuration():
    if BUNDLE_CONFIG is not None: return BUNDLE_CONFIG
    root = Path(__file__).resolve().parents[1] / 'config'
    return {k: json.loads((root / p).read_text()) for k, p in
            [('layout', 'stock-emmc-layout.json'), ('firmware', 'stock-firmware.json')]}


def safe_output(path):
    path = path.expanduser().absolute()
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('Symlinked output paths refused')
    path = Path(os.path.abspath(path))
    if any(path.is_relative_to(Path(p)) for p in ('/dev', '/sys', '/proc')):
        raise ValueError('Output must be a regular working directory')
    if path.exists(): raise FileExistsError('Use a NEW output directory; existing files are never overwritten')
    if not path.parent.is_dir(): raise ValueError('Output parent must already exist')
    if not re.fullmatch(r'[A-Za-z0-9_./+-]+', str(path)):
        raise ValueError('Output path must have no spaces/special characters (debugfs safety)')
    return path


def property_sdk(data):
    values = re.findall(rb'^ro\.build\.version\.sdk\s*=\s*([0-9]+)\s*$', data, re.M)
    if len(values) != 1: raise ValueError('Cannot uniquely identify stock Android SDK')
    sdk = int(values[0])
    if sdk not in (28, 29): raise ValueError('Only reviewed Android 9/10 resource conventions are supported')
    return sdk


class FrameworkResourceError(ValueError):
    def __init__(self, message, diagnostic):
        super().__init__(message)
        self.diagnostic = diagnostic


def framework_resource_diagnostic(dump):
    # Bounded, resource-only evidence, not the complete framework dump or any
    # userdata. Preserve qualifier/spec/value context without accepting it.
    lines = dump.splitlines()
    header_pattern = r'^[ \t]*resource[ \t]+0x[0-9a-fA-F]+[ \t]+([^\n]*)'
    parsed = re.findall(header_pattern, dump, re.M)
    exact = [h for h in parsed if re.match(
        r'(?:android:)?array/config_tether_upstream_types\s*:', h)]
    related = [i for i, line in enumerate(lines) if re.search(r'tether[^\n]*upstream', line, re.I)]
    excerpts = []
    for i in related[:12]:
        excerpts.append({'line_1_based': i + 1,
                         'context': '\n'.join(line[:300] for line in lines[max(0, i-2):i+22])[:1800]})
    return {'aapt_resource_dump_sha256': hashlib.sha256(dump.encode('utf-8')).hexdigest(),
            'parsed_resource_header_count': len(parsed),
            'exact_upstream_value_header_count': len(exact),
            'related_upstream_line_count': len(related),
            'related_upstream_excerpts': excerpts,
            'excerpts_truncated': len(related) > 12,
            'interpretation': 'Evidence only. Missing or ambiguous resources still block the build; no fallback is inferred.'}


def resource_block(dump, kind, name):
    # aapt v1 --values format; unknown/configured/styled/reference forms fail closed.
    headers = list(re.finditer(r'(?m)^[ \t]*resource[ \t]+0x[0-9a-fA-F]+[ \t]+([^\n]*)', dump))
    matches = [i for i, h in enumerate(headers) if re.match(r'(?:android:)?' + re.escape(kind + '/' + name) + r'\s*:', h[1])]
    if not matches: raise ValueError('Missing framework resource: ' + name + ' (0 value entries)')
    if len(matches) > 1:
        raise ValueError('Ambiguous framework resource: ' + name + ' (' + str(len(matches)) + ' value entries; configuration-specific review needed)')
    index = matches[0]; start = headers[index].start()
    end = headers[index + 1].start() if index + 1 < len(headers) else len(dump)
    block = dump[start:end]
    # aapt v1 puts the active config BEFORE a resource header, while some
    # fixtures/tools put it inside the entry. Check both, not just the latter.
    previous = re.findall(r'(?m)^\s*(?:config\s+)?\(([^)]*)\)\s*:', dump[:start])
    if previous and previous[-1] not in ('', 'default'):
        raise ValueError('Qualified framework resource needs manual review: ' + name)
    configs = re.findall(r'(?m)^\s*(?:config\s+)?\(([^)]*)\)\s*:', block)
    if configs and (len(configs) != 1 or configs[0] not in ('', 'default')):
        raise ValueError('Qualified framework resource needs manual review: ' + name)
    return block


def upstream_values(dump):
    block = resource_block(dump, 'array', 'config_tether_upstream_types')
    tokens = re.findall(r'\((?:integer|int)\)\s*(0x[0-9a-fA-F]+|[0-9]+)(?:[ \t]+or[ \t]+([0-9]+))?[ \t]*$', block, re.M)
    entries = re.findall(r'(?m)^\s*#[0-9]+\s*\(', block)
    if not tokens or len(tokens) != len(entries):
        raise ValueError('Unsupported upstream array format or reference; manual review needed')
    values = [int(t, 16) if t.startswith('0x') else int(t) for t, display in tokens]
    if any(display and int(display) != value for (token, display), value in zip(tokens, values)):
        raise ValueError('Inconsistent hex/decimal upstream display')
    if len(set(values)) != len(values): raise ValueError('Duplicate stock upstream types need review')
    if any(v not in OVERLAY_UPSTREAM_TYPES for v in values):
        raise ValueError('Stock upstream types would be removed (possibly DUN/vendor policy); refusing generic override')
    return values


def upstream_policy(stock_types):
    if any(t not in OVERLAY_UPSTREAM_TYPES for t in stock_types):
        raise ValueError('Cannot remove an existing stock upstream type')
    return {'mode': 'API28 framework-managed ordered upstream selection',
            'stock_upstream_types': stock_types, 'new_upstream_types': OVERLAY_UPSTREAM_TYPES,
            'preference': [UPSTREAM_NAMES[t] for t in OVERLAY_UPSTREAM_TYPES],
            'stock_upstream_types_preserved': True,
            'newly_listed_upstream_types': [t for t in OVERLAY_UPSTREAM_TYPES if t not in stock_types],
            'uses_android_tethering_for_DHCP_DNS_forwarding_and_NAT': True,
            'static_IP_DNS_routes_or_iptables_injected': False,
            'framework_carrier_DUN_normalization_not_bypassed': True,
            'radio_HAL_combo_or_firmware_capability_modified': False,
            'STA_AP_simultaneous_operation_proven': False,
            'WiFi_to_hotspot_requires_simultaneous_STA_AP_in_HAL_driver_firmware': True,
            'USB_networking_only_if_Android_exposes_a_supported_upstream_network': True,
            'VPN_sharing_implemented': False, 'internet_quality_based_failover_implemented': False,
            'runtime_upstream_switch_and_internet_delivery_verified': False}


def resource_values(dump, kind, name):
    block = resource_block(dump, kind, name)
    strings = re.findall(r'\(string(?:8|16)?\)\s*("(?:[^"\\]|\\.)*")', block)
    if not strings: raise ValueError('Unsupported resource value representation: ' + name)
    try: values = [json.loads(s) for s in strings]
    except ValueError as exc: raise ValueError('Invalid quoted resource string') from exc
    if kind == 'string' and len(values) != 1: raise ValueError('Ambiguous string resource')
    if kind == 'array':
        if len(set(values)) != len(values): raise ValueError('Duplicate array entries need review')
        if any(v not in OVERLAY_WIFI for v in values):
            raise ValueError('Overlay would remove a stock Wi-Fi regex; a stock-specific overlay is needed')
    return values


def review_stock_framework(system, vendor, work, config):
    props = []
    for path in ('/build.prop', '/system/build.prop'):
        data = tool(['debugfs', '-R', 'cat ' + path, str(system)])
        if b'ro.build.version.sdk=' in data: props.append(data)
    if len(props) != 1: raise ValueError('Unexpected stock system filesystem root/build.prop')
    sdk = property_sdk(props[0])
    overlay_sdk = config['overlay_min_sdk']
    if overlay_sdk > sdk: raise ValueError('Overlay requires a newer Android SDK than stock; refusing Android10-only v1.3 overlay')
    framework = []
    for path in ('/framework/framework-res.apk', '/system/framework/framework-res.apk'):
        info = tool(['debugfs', '-R', 'stat ' + path, str(system)])
        if re.search(rb'Type: +regular', info): framework.append(path)
    if len(framework) != 1: raise ValueError('Cannot uniquely locate stock framework-res.apk')
    apk = work / 'framework-res.apk'
    apk.write_bytes(tool(['debugfs', '-R', 'cat ' + framework[0], str(system)]))
    dumped = tool(['aapt', 'dump', '--values', 'resources', str(apk)]).decode('utf-8', errors='strict')
    try:
        wifi = resource_values(dumped, 'array', 'config_tether_wifi_regexs')
        ethernet = resource_values(dumped, 'string', 'config_ethernet_iface_regex')
        if sdk != 28:
            raise ValueError('Upstream selection audit is API28-specific; Android10 automatic upstream policy needs separate review')
        if config.get('overlay_upstream_types') != OVERLAY_UPSTREAM_TYPES:
            raise ValueError('Need the new upstream-aware overlay, not the previous interface-only package')
        upstream = upstream_policy(upstream_values(dumped))
    except ValueError as exc:
        raise FrameworkResourceError(str(exc), framework_resource_diagnostic(dumped)) from exc
    fstab = tool(['debugfs', '-R', 'cat /etc/fstab.amlogic', str(vendor)])
    for line in fstab.decode('utf-8').splitlines():
        fields = line.split('#', 1)[0].split()
        if len(fields) >= 5 and fields[1] == '/vendor':
            if any(f.split('=')[0] in ('verify', 'avb', 'verifyatboot') for f in fields[4].split(',')):
                raise ValueError('Stock vendor verification policy requires separate boot review')
    return {'stock_sdk': sdk, 'overlay_min_sdk': overlay_sdk,
            'stock_wifi_regexes_preserved_by_candidate': wifi,
            'old_ethernet_regex': ethernet[0], 'new_ethernet_regex': 'eth0',
            'resource_activation_verified_on_device': False,
            'upstream_policy': upstream}, data_policy(fstab)


def unchanged_source(source, initial):
    now = os.fstat(source.fileno())
    if (initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns, initial.st_ino, initial.st_dev) != (
            now.st_size, now.st_mtime_ns, now.st_ctime_ns, now.st_ino, now.st_dev):
        raise ValueError('Input changed during operation; no final dump released')


def build(source_path, output, config, overlay, create=False):
    output = safe_output(output)
    validate_overlay(overlay)
    if hashlib.sha256(overlay).hexdigest() != config['overlay_sha256']:
        raise ValueError('Overlay package hash mismatch')
    for name in ('debugfs', 'mke2fs', 'tune2fs', 'e2fsck', 'aapt'):
        if not shutil.which(name): raise ValueError('Missing ' + name + '; install e2fsprogs and aapt')
    with open_regular(source_path) as source:
        initial = os.fstat(source.fileno())
        if source.read(2) == b'\x1f\x8b': raise ValueError('Use the original RAW stock .img, not a compressed file')
        source.seek(0)
        parts = parse_mpt(source, config['layout'])
        verify_stock(source, parts, config)
        total = config['layout']['backup_bytes']
        required = 32 * 1024**3 if create else 3 * 1024**3
        if shutil.disk_usage(output.parent).free < required:
            raise ValueError('Need at least %d GiB free on output filesystem' % (required // 1024**3))
        output.mkdir(exist_ok=False)
        report = {'tool_version': TOOL_VERSION, 'status': 'checking', 'input_is_raw_stock_file': True,
                  'upstream_and_concurrency_runtime_verified': False,
                  'input_modified': False, 'original_userdata_read': False, 'original_cache_read': False,
                  'modified_partitions': ['vendor', 'data', 'cache'],
                  'system_boot_kernel_DTB_partition_layout_preserved': True,
                  'network_patch_same_HAL_algorithm_as_v1_3': True,
                  'network_activation_verified_on_stock': False, 'ready_for_flash': False,
                  'device_tested': False, 'device_written': False,
                  'warning': 'PRIVATE TO THIS BOX. Full restore resets all current data to this output. Not a full-chip/eMMC boot-area backup. No flashing commands.'}
        final = output / 'stock-network-reset-UNTESTED.img.gz'
        partial = output / (final.name + '.partial')
        try:
            with tempfile.TemporaryDirectory(prefix='work-', dir=output) as tmp:
                work = Path(tmp)
                images = {}
                for name in ('vendor', 'system'):
                    images[name] = work / (name + '.img')
                    row = parts[name]
                    with images[name].open('xb') as target:
                        copy_range(source, target, row['offset_bytes'], row['size_bytes'], 0)
                report['framework_review'], policies = review_stock_framework(images['system'], images['vendor'], work, config)
                report['fresh_filesystem_policy'] = policies
                # Stage and check the real patch on a PRIVATE vendor clone. Never
                # accepts a hash-mismatched HAL or releases a half-patched dump.
                report['network_patch'] = patch_network_vendor(images['vendor'], overlay, tool)
                unchanged_source(source, initial)
                if not create:
                    report['status'] = 'preflight-passed-no-dump-created'
                    print('Preflight passed; no dump built. Review REPORT.json before --build-untested.', flush=True)
                    return report
                report['status'] = 'building-after-preflight'
                fresh = {}; report['fresh_filesystems'] = {}
                for name in ('data', 'cache'):
                    fresh[name] = work / (name + '.img'); p = policies['/' + name]
                    report['fresh_filesystems'][name] = fresh_ext4(fresh[name], parts[name]['size_bytes'],
                        p['optional_crypto_footer_bytes'], name, reserved_bytes=p['reserved_size_bytes'])
                changed = [(parts[n]['offset_bytes'], parts[n]['size_bytes']) for n in ('vendor', 'cache', 'data')]
                preserved = preserved_ranges(total, changed)
                raw = work / 'dump.img'; report['preserved_ranges'] = []
                with raw.open('x+b') as target:
                    target.truncate(total)
                    # Copy ONLY preserved regions. Original data and cache are
                    # never read, copied, hashed or included in the new output.
                    for offset, size in preserved:
                        copy_range(source, target, offset, size)
                        expected = digest_range(source, offset, size)
                        if digest_range(target, offset, size) != expected:
                            raise ValueError('Preservation failure outside vendor/data/cache')
                        report['preserved_ranges'].append({'offset_bytes': offset, 'size_bytes': size, 'sha256': expected})
                    report['replacement_sha256'] = {}
                    for name, path in [('vendor', images['vendor']), *fresh.items()]:
                        row = parts[name]
                        with path.open('rb') as image:
                            expected = digest_range(image, 0, row['size_bytes'])
                            copy_range(image, target, 0, row['size_bytes'], row['offset_bytes'])
                        if digest_range(target, row['offset_bytes'], row['size_bytes']) != expected:
                            raise ValueError('Replacement readback failed: ' + name)
                        report['replacement_sha256'][name] = expected
                    target.flush(); os.fsync(target.fileno())
                    report['raw_sha256'] = digest_range(target, 0, total)
                print('Preflight passed; empty data/cache and network candidate built. Compressing...', flush=True)
                with raw.open('rb') as stream, partial.open('xb') as target:
                    with gzip.GzipFile(filename='', fileobj=target, mode='wb', compresslevel=1, mtime=0) as archive:
                        shutil.copyfileobj(stream, archive, CHUNK)
                    target.flush(); os.fsync(target.fileno())
                with gzip.open(partial, 'rb') as stream:
                    digest = hashlib.sha256(); count = 0
                    while True:
                        chunk = stream.read(CHUNK)
                        if not chunk: break
                        digest.update(chunk); count += len(chunk)
                if count != total or digest.hexdigest() != report['raw_sha256']:
                    raise ValueError('Gzip full round-trip verification failed')
                unchanged_source(source, initial)
                with partial.open('rb') as stream:
                    report['gzip_sha256'] = digest_range(stream, 0, partial.stat().st_size)
                report.update(raw_bytes=total, gzip_bytes=partial.stat().st_size,
                              status='experimental-stock-network-reset-created-NOT-DEVICE-VALIDATED')
                (output / 'SHA256SUMS').write_text(report['gzip_sha256'] + '  ' + final.name + '\n')
                partial.rename(final)
                print('Created ' + str(final) + '; not device validated; NO RESTORE performed.', flush=True)
        except BaseException as exc:
            report['status'] = 'blocked-no-dump-released'
            report['failure'] = str(exc)[:1500]
            if isinstance(exc, FrameworkResourceError):
                diagnostic_name = 'FRAMEWORK-RESOURCE-DIAGNOSTIC.json'
                (output / diagnostic_name).write_text(json.dumps(exc.diagnostic, indent=2) + '\n')
                report['framework_resource_diagnostic_file'] = diagnostic_name
                print('Framework resource diagnostic saved: ' + str(output / diagnostic_name), flush=True)
            partial.unlink(missing_ok=True)
            raise
        finally:
            (output / 'REPORT.json').write_text(json.dumps(report, indent=2) + '\n')
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', action='version', version=TOOL_VERSION)
    parser.add_argument('--input', required=True, type=Path, help='Original RAW stock backup FILE, never /dev/mmcblk*')
    parser.add_argument('--output', required=True, type=Path, help='NEW directory on external ext4 storage')
    parser.add_argument('--overlay', type=Path, help='Repository mode only; standalone has built-in APK')
    parser.add_argument('--build-untested', action='store_true', help='Run all preflight checks THEN build an experimental new FILE')
    args = parser.parse_args()
    config = configuration()
    if BUNDLE_OVERLAY is None:
        if args.overlay is None: parser.error('Repository mode needs --overlay from the stock overlay CI build')
        overlay = args.overlay.read_bytes()
        metadata = json.loads(args.overlay.with_suffix('.json').read_text())
        config = dict(config, **metadata)
    else:
        if args.overlay is not None: parser.error('Standalone overlay cannot be replaced')
        overlay = base64.b64decode(BUNDLE_OVERLAY, validate=True)
    try:
        build(args.input, args.output, config, overlay, args.build_untested)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print('STOP: ' + str(exc), file=__import__('sys').stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
