#!/usr/bin/env python3
"""Offline network patch of the EXACT known v1.2 Lineage dump, never a disk.

Input must be the previously generated v1.2 FILE, not the stock backup and not
an image of the currently used device. Full restore resets data to the state of
that v1.2 image. No flash/mount/ADB or network commands are implemented.
"""
import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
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
    snapshots = {path: hashlib.sha256(tool(['debugfs', '-R', 'cat '+path, str(image)])).hexdigest()
                 for path in protected}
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
    tool(['e2fsck', '-fn', str(image)])
    return {'protected_vendor_content_checks': len(snapshots), 'hal_candidate': report, 'overlay_sha256': hashlib.sha256(overlay).hexdigest(),
            'overlay_path': '/vendor'+OVERLAY_PATH,
            'overlay_device_activation_verified': False,
            'ethernet_policy': 'Explicit eth0 matching; normal Android DHCP and default selection retained',
            'lan_driver_repair_proven': False, 'device_tested': False}


BUNDLE_LAYOUT = {'provenance': 'User-supplied read-only MPT report from stock-emmc.raw.img; version-1 checksum reported verified. Rechecked against the actual input by the local builder.', 'backup_bytes': 15634268160, 'mpt_offset': 37748736, 'mpt_version': '01.00.00', 'partition_count': 20, 'partitions': [{'name': 'bootloader', 'offset_bytes': 0, 'size_bytes': 4194304, 'flags': 0}, {'name': 'reserved', 'offset_bytes': 37748736, 'size_bytes': 67108864, 'flags': 0}, {'name': 'cache', 'offset_bytes': 113246208, 'size_bytes': 1174405120, 'flags': 2}, {'name': 'env', 'offset_bytes': 1296039936, 'size_bytes': 8388608, 'flags': 0}, {'name': 'logo', 'offset_bytes': 1312817152, 'size_bytes': 8388608, 'flags': 1}, {'name': 'recovery', 'offset_bytes': 1329594368, 'size_bytes': 25165824, 'flags': 1}, {'name': 'misc', 'offset_bytes': 1363148800, 'size_bytes': 8388608, 'flags': 1}, {'name': 'dtbo', 'offset_bytes': 1379926016, 'size_bytes': 8388608, 'flags': 1}, {'name': 'cri_data', 'offset_bytes': 1396703232, 'size_bytes': 8388608, 'flags': 2}, {'name': 'param', 'offset_bytes': 1413480448, 'size_bytes': 16777216, 'flags': 2}, {'name': 'boot', 'offset_bytes': 1438646272, 'size_bytes': 16777216, 'flags': 1}, {'name': 'rsv', 'offset_bytes': 1463812096, 'size_bytes': 16777216, 'flags': 1}, {'name': 'metadata', 'offset_bytes': 1488977920, 'size_bytes': 16777216, 'flags': 1}, {'name': 'vbmeta', 'offset_bytes': 1514143744, 'size_bytes': 2097152, 'flags': 1}, {'name': 'tee', 'offset_bytes': 1524629504, 'size_bytes': 33554432, 'flags': 1}, {'name': 'vendor', 'offset_bytes': 1566572544, 'size_bytes': 335544320, 'flags': 1}, {'name': 'odm', 'offset_bytes': 1910505472, 'size_bytes': 134217728, 'flags': 1}, {'name': 'system', 'offset_bytes': 2053111808, 'size_bytes': 1610612736, 'flags': 1}, {'name': 'product', 'offset_bytes': 3672113152, 'size_bytes': 134217728, 'flags': 1}, {'name': 'data', 'offset_bytes': 3814719488, 'size_bytes': 11819548672, 'flags': 4}]}
BUNDLE_OVERLAY = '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AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD4DwAAAAAAAEFQSyBTaWcgQmxvY2sgNDJQSwECAAAAAAAACAAAACEAh/HlCV0CAAAEBgAAEwAAAAAAAAAAAAAAAAAAAAAAQW5kcm9pZE1hbmlmZXN0LnhtbFBLAQIAAAAAAAAAAAAAIQB//i1LbAMAAGwDAAAOAAAAAAAAAAAAAAAAAI4CAAByZXNvdXJjZXMuYXJzY1BLAQIUABQAAAgIAAAAIQDwf49B/QAAAEkBAAAUAAAAAAAAAAAAAAAAACwGAABNRVRBLUlORi9ORVRXT1JLLS5TRlBLAQIUABQAAAgIAAAAIQA1QMYaLQQAAK0EAAAVAAAAAAAAAAAAAAAAAFsHAABNRVRBLUlORi9ORVRXT1JLLS5SU0FQSwECFAAUAAAICAAAACEAQ81lN6YAAADKAAAAFAAAAAAAAAAAAAAAAAC7CwAATUVUQS1JTkYvTUFOSUZFU1QuTUZQSwUGAAAAAAUABQBEAQAAACAAAAAA'
VERSION = '1.3-network-experimental'
SOURCE_RAW_SHA256 = 'de64427c6f9ec084329574e55231850cab7d6000efdac4c1f125c7908c0b1d23'
SOURCE_GZIP_SHA256 = '0ad26268ce36fb3f17884c0266ef5ef791eea2c9bdbc85a3c3b997aa77d976a2'
CHUNK = 8*1024**2


def host_tool(args, timeout=600):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=timeout, env=dict(os.environ, LC_ALL='C'), check=False)
    if result.returncode:
        raise ValueError('Host tool failed: '+args[0]+'; no approved dump released')
    return result.stdout


def regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError('Input must be a regular FILE, never a disk or symlink')
    return os.fdopen(fd, 'rb')


def hash_region(stream, offset, size):
    stream.seek(offset)
    digest = hashlib.sha256()
    while size:
        chunk = stream.read(min(CHUNK, size))
        if not chunk:
            raise ValueError('Truncated input')
        digest.update(chunk)
        size -= len(chunk)
    return digest.hexdigest()


def copy_region(source, target, size):
    while size:
        chunk = source.read(min(CHUNK, size))
        if not chunk:
            raise ValueError('Truncated image')
        target.write(chunk)
        size -= len(chunk)


def patch_dump(source_path, output, layout, overlay, build=False):
    validate_overlay(overlay)
    for name in ('debugfs', 'e2fsck'):
        if not shutil.which(name):
            raise ValueError('Install e2fsprogs first; missing '+name)
    vendor_part = next(p for p in layout['partitions'] if p['name'] == 'vendor')
    total = layout['backup_bytes']
    with regular(source_path) as source:
        initial = os.fstat(source.fileno())
        magic = source.read(2)
        source.seek(0)
        compressed = magic == b'\x1f\x8b'
        expected = SOURCE_GZIP_SHA256 if compressed else SOURCE_RAW_SHA256
        print('Verifying exact v1.2 input FILE; original stock backup is not needed...', flush=True)
        if hash_region(source, 0, initial.st_size) != expected:
            raise ValueError('Not the exact verified v1.2 Lineage dump; stock/current-device backups are refused')
        if not build:
            return {'status': 'preflight-only', 'input_verified': True, 'device_tested': False}
        if output.exists():
            raise FileExistsError('Output directory already exists')
        if shutil.disk_usage(output.parent).free < 32*1024**3:
            raise ValueError('At least 32 GiB free on output filesystem required')
        output.mkdir()
        report_path = output/'REPORT.json'
        report = {'version': VERSION, 'status': 'started', 'input_verified': True,
                  'original_stock_backup_opened': False, 'input_modified': False,
                  'only_changed_partition': 'vendor', 'device_tested': False,
                  'ready_for_flash': False, 'lan_driver_repair_proven': False,
                  'warning': 'PRIVATE to this box. Restoring full image resets current userdata to v1.2 image state. Experimental, not device validated.'}
        try:
            with tempfile.TemporaryDirectory(prefix='work-', dir=output) as tmp:
                work = Path(tmp)
                raw = work/'dump.img'
                source.seek(0)
                decoded = gzip.GzipFile(fileobj=source, mode='rb') if compressed else source
                with raw.open('xb') as target:
                    copy_region(decoded, target, total)
                    if decoded.read(1):
                        raise ValueError('Input has trailing decompressed bytes')
                if compressed:
                    decoded.close()
                with raw.open('rb') as stream:
                    if hash_region(stream, 0, total) != SOURCE_RAW_SHA256:
                        raise ValueError('Decompressed v1.2 image mismatch')
                    vstart, vsize = vendor_part['offset_bytes'], vendor_part['size_bytes']
                    preserved = [(0, vstart), (vstart+vsize, total-vstart-vsize)]
                    snapshots = [(start, size, hash_region(stream, start, size))
                                 for start, size in preserved if size]
                    vendor = work/'vendor.img'
                    stream.seek(vstart)
                    with vendor.open('xb') as target:
                        copy_region(stream, target, vsize)
                report['network_patch'] = patch_network_vendor(vendor, overlay, host_tool)
                with raw.open('r+b') as target, vendor.open('rb') as stream:
                    target.seek(vstart)
                    copy_region(stream, target, vsize)
                    target.flush()
                    os.fsync(target.fileno())
                    for start, size, digest in snapshots:
                        if hash_region(target, start, size) != digest:
                            raise ValueError('Non-vendor preservation failed')
                    report['preserved_non_vendor_ranges'] = [
                        {'offset_bytes': start, 'size_bytes': size, 'sha256': digest}
                        for start, size, digest in snapshots]
                    report['raw_sha256'] = hash_region(target, 0, total)
                partial = output/'lineage17-network-v1.3-UNTESTED.img.gz.partial'
                print('Compressing patched FILE and verifying round-trip...', flush=True)
                with raw.open('rb') as stream, partial.open('xb') as target:
                    with gzip.GzipFile(filename='', fileobj=target, mode='wb', compresslevel=1, mtime=0) as archive:
                        shutil.copyfileobj(stream, archive, CHUNK)
                digest, count = hashlib.sha256(), 0
                with gzip.open(partial, 'rb') as stream:
                    while True:
                        chunk = stream.read(CHUNK)
                        if not chunk:
                            break
                        digest.update(chunk)
                        count += len(chunk)
                if count != total or digest.hexdigest() != report['raw_sha256']:
                    raise ValueError('Patched gzip round-trip failed')
                now = os.fstat(source.fileno())
                if (initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns) != (now.st_size, now.st_mtime_ns, now.st_ctime_ns):
                    raise ValueError('Source changed during patch')
                with partial.open('rb') as stream:
                    report['gzip_sha256'] = hash_region(stream, 0, partial.stat().st_size)
                final = partial.with_suffix('')
                final_relative = final.name
                (output/'SHA256SUMS').write_text(report['gzip_sha256']+'  '+final_relative+'\n')
                report['raw_bytes'] = total
                report['status'] = 'experimental-network-dump-created-NOT-DEVICE-VALIDATED'
                partial.rename(final)
                print('Created: '+str(final)+'; NOT device validated, no restore performed.', flush=True)
        except BaseException:
            report['status'] = 'blocked-no-approved-output'
            for path in output.glob('*.partial'):
                path.unlink()
            raise
        finally:
            report_path.write_text(json.dumps(report, indent=2)+'\n')
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True, help='Exact previously built v1.2 .img.gz or raw .img FILE')
    parser.add_argument('--output', type=Path, default=Path('/ddbr/lineage17-network-v1.3'))
    parser.add_argument('--overlay', type=Path, help='Developer-only compiled resource APK; unnecessary in bundled tool')
    parser.add_argument('--build-untested', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    os.environ['PATH'] = os.environ.get('PATH', '')+':/usr/sbin:/sbin'
    try:
        layout = BUNDLE_LAYOUT or json.loads((Path(__file__).resolve().parents[1]/'config/stock-emmc-layout.json').read_text())
        if BUNDLE_OVERLAY is not None:
            if args.overlay:
                raise ValueError('Bundled overlay cannot be overridden')
            overlay = base64.b64decode(BUNDLE_OVERLAY, validate=True)
        elif args.overlay:
            with regular(args.overlay) as stream:
                overlay = stream.read(1024**2+1)
        else:
            raise ValueError('Use the bundled tool with its verified compiled overlay')
        print(json.dumps(patch_dump(args.input, args.output, layout, overlay, args.build_untested), indent=2))
    except (Exception, KeyboardInterrupt) as exc:
        print('STOP: '+(str(exc) if isinstance(exc, (ValueError, FileExistsError, FileNotFoundError)) else type(exc).__name__))
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
