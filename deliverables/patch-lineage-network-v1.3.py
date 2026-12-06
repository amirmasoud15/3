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


BUNDLE_LAYOUT = {'provenance': 'User-supplied read-only MPT report from stock-emmc.raw.img; version-1 checksum reported verified. Rechecked against the actual input by the local builder.', 'backup_bytes': 15634268160, 'mpt_offset': 37748736, 'mpt_version': '01.00.00', 'partition_count': 20, 'partitions': [{'name': 'bootloader', 'offset_bytes': 0, 'size_bytes': 4194304, 'flags': 0}, {'name': 'reserved', 'offset_bytes': 37748736, 'size_bytes': 67108864, 'flags': 0}, {'name': 'cache', 'offset_bytes': 113246208, 'size_bytes': 1174405120, 'flags': 2}, {'name': 'env', 'offset_bytes': 1296039936, 'size_bytes': 8388608, 'flags': 0}, {'name': 'logo', 'offset_bytes': 1312817152, 'size_bytes': 8388608, 'flags': 1}, {'name': 'recovery', 'offset_bytes': 1329594368, 'size_bytes': 25165824, 'flags': 1}, {'name': 'misc', 'offset_bytes': 1363148800, 'size_bytes': 8388608, 'flags': 1}, {'name': 'dtbo', 'offset_bytes': 1379926016, 'size_bytes': 8388608, 'flags': 1}, {'name': 'cri_data', 'offset_bytes': 1396703232, 'size_bytes': 8388608, 'flags': 2}, {'name': 'param', 'offset_bytes': 1413480448, 'size_bytes': 16777216, 'flags': 2}, {'name': 'boot', 'offset_bytes': 1438646272, 'size_bytes': 16777216, 'flags': 1}, {'name': 'rsv', 'offset_bytes': 1463812096, 'size_bytes': 16777216, 'flags': 1}, {'name': 'metadata', 'offset_bytes': 1488977920, 'size_bytes': 16777216, 'flags': 1}, {'name': 'vbmeta', 'offset_bytes': 1514143744, 'size_bytes': 2097152, 'flags': 1}, {'name': 'tee', 'offset_bytes': 1524629504, 'size_bytes': 33554432, 'flags': 1}, {'name': 'vendor', 'offset_bytes': 1566572544, 'size_bytes': 335544320, 'flags': 1}, {'name': 'odm', 'offset_bytes': 1910505472, 'size_bytes': 134217728, 'flags': 1}, {'name': 'system', 'offset_bytes': 2053111808, 'size_bytes': 1610612736, 'flags': 1}, {'name': 'product', 'offset_bytes': 3672113152, 'size_bytes': 134217728, 'flags': 1}, {'name': 'data', 'offset_bytes': 3814719488, 'size_bytes': 11819548672, 'flags': 4}]}
BUNDLE_OVERLAY = 'UEsDBAAAAAAIAAAAIQCH8eUJXQIAAAQGAAATAAAAQW5kcm9pZE1hbmlmZXN0LnhtbJWUu24TQRSG//HG8ULsxDEBgjASCCqkbEDiElGSFiIEiAJRYOLYiRyvV7a5RKKgoqCipKTgARBPQZFHoOcx4JvZMR4viQS7+nfm/HPmXGc2Uqy5ecmoqY+RtKrp8zaYL4KL4AZ4CDLwAXwB38EPUDLSBngG2uAz+AYOwZUSa2AM3oNP4BAIn2Xtq6UX2mGUKtpFGmlTA7XhRISZhtpDtt+xDuBqjC3kLhpjPWC+rR7frttRUx/NVI+w0NMTuCEWrYWU1QW9mmGmnoorW1jsu5X6jL+j7cbMRqxZzTHzbbhlvgNsZMj76B+989w/aE2iTIOYrinRda0hvWHvjqtP3+nYGGw1S6zfZGzqvh7rtm7xbtDJLZfHa1fTHvKm89Fhf1cv4fIM8ugqSCm+h8h7jLZOLfxleLBZhrpX6d6YN9MdrfOOWN/FV9/1NClYSnze685ej3GI7sjJsx5jZyFF6jiNsctp4DqSuM7klUk4RwOqkc7klzDmnbUn7cDl9DeTFU7RqsvQZtdxdvq6S21sh9rH9OZ/9kzPVozGyGW1BmznpXcmdnfNyJgqaIJLdl4y5jxoggw8LRszBCMgU3f3l+umXzyL7ozYe1nX14C3zzLzFd6Kv99Wr+zXY0TjuXnXbRujogXPnQj0LnvuJKh6vapfX2FseK7hudOFvXZ+JuCWfLz38l/Dn3jP+nhLQbxzwb4LnqsUuMjXpGjL+nge2LDPKe8jCnyUAns/o5yL/P/Q5jWpcTzVa9hx4rdof5JbOeCXjshN7i+W+6h5zgQ+FORWtBUVzsGk3+aY8/EbUEsDBAAAAAAAAAAAIQB//i1LbAMAAGwDAAAOAAYAcmVzb3VyY2VzLmFyc2M12QIABAACAAwAbAMAAAEAAAABABwAaAAAAAYAAAAAAAAAAAEAADQAAAAAAAAAAAAAAAYAAAANAAAAGAAAACMAAAAsAAAAAwNhcDAABARldGgwAAgIc29mdGFwLioACAh3aWZpX2JyMAAGBndpZ2lnMAAFBXdsYW4wAAACIAH4AgAAfwAAAG8AcgBnAC4AYQByAGUAbgBhAC4AYgBvAHgAbgBlAHQAdwBvAHIAawAuAG8AdgBlAHIAbABhAHkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAQAAAAAAAGQBAAAAAAAAAAAAAAEAHABEAAAAAgAAAAAAAAAAAAAAJAAAAAAAAAAAAAAADgAAAAUAYQByAHIAYQB5AAAABgBzAHQAcgBpAG4AZwAAAAAAAQAcAGAAAAACAAAAAAAAAAABAAAkAAAAAAAAAAAAAAAcAAAAGRljb25maWdfdGV0aGVyX3dpZmlfcmVnZXhzABsbY29uZmlnX2V0aGVybmV0X2lmYWNlX3JlZ2V4AAAAAgIQABQAAAABAAEAAQAAAAAAAAABAlQApAAAAAEAAAABAAAAWAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAABAAAAAAAAAAAABQAAAAEAAAEIAAADBQAAAAIAAAEIAAADAgAAAAMAAAEIAAADAwAAAAQAAAEIAAADBAAAAAUAAAEIAAADAAAAAAICEAAUAAAAAgABAAEAAAAAAAAAAQJUAGgAAAACAAAAAQAAAFgAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAAAABAAAACAAAAwEAAABQSwMEFAAACAgAAAAhAPB/j0H9AAAASQEAABQAAABNRVRBLUlORi9ORVRXT1JLLS5TRmWOy06DQABF9yT8wyw1OFjAvki6wEERLbTyEtyNzBRHC5QZKNKvt2lqTHR3c3Nzzg1ZUeG24xQmlAtWVybQ1JEsIU5xSwm8HU4FuLAqwmtGLmUpfLCgPp5AmxVUtNDDFdscgwmCmkRBp1gfaOIGva4JNOvLe8uZOSjaH3S3Sa/D0cvS8N5vFrKUwjMSWusnGB5/UGIC/QoYsiRLPi6pCc6LH4X6VW7/+k2Q6kMWk+Ewnj9vCs3oIiVhcR3vmyTDU/vxznKE9ypohcJ+8YvmVNQdz6lQMRf5f+q2eFtlubFTCCJzX7heYK8rxf9cKU1u2y4teVEaCC+nO/dE/QZQSwMEFAAACAgAAAAhAFn6nh0tBAAArQQAABUAAABNRVRBLUlORi9ORVRXT1JLLS5SU0EzaGJZycap1ebR9p2XkZ1pQRPLLIMmlmlMjIyG/Aa8bJwJbR6MqcwsTIysDAbcCIWMC5qY2QyamJkMmhhfLWBmYmRi4mTYOvHIk9iv4odB+qAKGbmB+vQNdQ202ZhDWZiFVZzyKxT8UkvK84uyFfzLUotyEisVXFLLUnPyC3JT80oUQlKLSwzkxHmNzAyNDMwMLYzMjI2ixHmNQVxjKJd0A5sYlZAdBfQMcxMjPwNQnIupiZGRYeP2S6u8WBrjLO6zHt33escn59sBfsKRAdF/UuQ1NB+obry8RWSLRmHuKxMZ29kXZ7yaOE0mn3VFsrzEBwFhnnobtlNv2ssft7DvEAx4dfeXQM8ZoZOJPXYnmMwfZGe9F3M5stL7l4NE08HJa3/EXws+VLb2GcN/gfZTfz1nGTy3NWZXzBQS1m+44T056JzeteD9ahVHcmf9mZT8UiLw+X/ZVP0qw//yi8M/3YzesvXn4pvLvi0+tPlp6YHm6ycmXF7tnTmjmS1iabLOhwKPCclBz6rf/u2x4Yu6YG+R9MhDdJWR5+E9iZXp3n3dr0ur2TXOqhxTqZmSlur8zz9Q5r6l+bnlTxg1T0XdyjnQzsTMyMC4WNFA3kAWGKyyfCxiLCKlAiW3VSpkTQ3q9oX6S+ipeCx/4YYWs8ygsPN+XjnRd87i81celb7V3/n1o8hbm21vakPuueYnTudf5nYjS2Uvy173Xxvj9iUHsrc2PJ9n6vX47sq/Ggeui7w4t+XPqXeHTnB06DJIVnx4I6N7M05QTl5oEt+7X/XMkg0/pkZvO9DOzr96hvoZC1eRVStuRoWwXGj4MOGEXuMpoW1iE77PiM8MOz9PQlh57fITDNKzAy+pskz4pPp6etSVYo9LW5Y73HwRwbFM5/F2gUMWj+cFPTkoqy5vHrJgxpx7DVZLw/9HTOaetSp1w0R5zpY9j3dpzLZnTS3dOnUj896QN9K7v6jsemd/fp977XSmLawRe5juWBWz7eH4a5Zza/F9DR09C3/WFafW314/w7CJMR2YkJKBWcbAhuSkiZZtkLMbaoJlaWJkWO0QzCD7YpufM/tehmMLl7ua5gisy6x4F89zJkRy38TTlf//fuh6NCeCUXaL83n/iBjbE2dWztywR6Aqraun5Xi9wL/ihBsZy7cLbcncFfw/aMq84IAN9wROfyzZrudZ3NV6/+Sk16oL/Gs853wq8dpuPdOk4VX/3MX1wot8Vj2UmxUsxsP2fe2HJTtmXluxSm9ldOuxo/uPB8jpxQr7zpSP+dequqVzeeeF/f/m9Z/WW3G5aim3UZd+k2ZNo9i3mCMif9qu6H04+up5pJ7GX6/VMv2LOoQ/rPT+/yx1/+GvuoeWcl211nS6vvPi/YtG/Id2Py/MKWAUrVqXmW66PuInq1yTlNG0P+18O34dkQYAUEsDBBQAAAgIAAAAIQBDzWU3pgAAAMoAAAAUAAAATUVUQS1JTkYvTUFOSUZFU1QuTUZlzMEKgjAAgOG74Dt4D82GMxU6SAYirYTSg7epU2e6yZZD376IoEPXn58PYUYbIp9mToSknAXGzrJ1TdcueCSBEbJacFqj72Ut46Brtzg0AXTNiLbvFhgA+nOFbnA4J+s9G8KeYZmron8oDxzb61jieqlXZwM6dPjRgkg+i4pICwtZ/auOL5xq6hI1RNT1iPTaudynMYGgcZV94ixOsillBdp6H/UFAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAPgPAAAAAAAAnAUAAAAAAAAahwlxlAUAAJAFAABSAwAALAAAACgAAAADAQAAIAAAAOa9xRMtVTc/TnwqZahAnO/KBLWiJ8p7t3MW7Vlq6vQGCgMAAAYDAAAwggMCMIIB6qADAgECAgkAtZHE5F31F8MwDQYJKoZIhvcNAQELBQAwLzEtMCsGA1UEAxMkQm94IE5ldHdvcmsgT3ZlcmxheSBEZXZlbG9wbWVudCBUZXN0MB4XDTI2MTIwNjE4MjYzMloXDTM2MTIwMzE4MjYzMlowLzEtMCsGA1UEAxMkQm94IE5ldHdvcmsgT3ZlcmxheSBEZXZlbG9wbWVudCBUZXN0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsbfSqkoEgV443wXFvuu48kPbUE4TWVBb/GQfKCngJbHTtBS0KHFt6jQcPZvRmOqRlhxvBahjHxjwEBMMfzwGyuyHd+OEB7gRUOrd+hCMzBLJYYw+yAI34Gtq7xZExKlL+kAYgsGTrfhf1lPCdq3mAP8Qh8r9SZow5z0zByFpEhMvgNhLk1LOLtZTvyZ4xG2a/JJj6RhR5/8dZS96Mf8fo1fy2Vu0tfmj2ab2o8Kz5XXAg9fIkNOrS2mYgwZYpWMs8HBIkGNS5nvt/Yw8DlrQPzhi4kgVqjJJw7xheWdLjovrdXsHKM0kxiR8lGZlQ/5PURzfOTfOp+QBKcpa2mzAhwIDAQABoyEwHzAdBgNVHQ4EFgQUdRB02yR4HTUwfr5VTxguJEin6EYwDQYJKoZIhvcNAQELBQADggEBAEvneZFNnKPP1OJ17S+59fEU7Ty27H1U3kVvYZcPpkbYaiS9BL1H+rFevmNRB4WA5541SuPdqf0owNcU6M60/MruwsgIiC0AGXjw7Bwt2V4RHh8Skg7u+n8DGYD4lVu2wIcHD6uYJ8w4RRSqqNlaVATQgPCQyC6ByhK2FpD3mF9pVs+eGBMjrafIABubUdIlBJDyJeuXWtRzSNK0p0DZ6FgIpizjtxDCOOOeUuTBHScfN1SgmJzegDqlV/9YkwuaqmWwkR8JhLzjuiibPwVldbWVsQO9VOwbu/Qkuu4/z75HfZcCtAVYvALcOnMGvAj9Nmzao98oLC44TwWoyq/br5gMAAAACAAAAA3w774DAAAAAAAAAAwBAAAIAQAAAwEAAAABAAAr1TZXADlrtasm7aACEYf8xCtn3VYGCUSd2CbdSE5Wj2wiuWG+SoBwbRkWT7lGbTWN5BhZV8nfKFXLspKh6eObjSMEU9KIWQoPQNYzgSU1UB6mtumyNfu2GFbB9RxS+RNmdZWQv4KvrDOVfmXxT7Z0wJAaiA5dyy29RTlI2kRG3Fn+BFKxjGi53sxjkEi9Nse823uafSVEForJL06l61FWxe/WeZj940piCUDhs8K6JX/OGgXd5U3rhseiz9PtAJONnN1A+tAS98A7XWbDY3f/DoZTzJf5FBBOx8xjC+zyAhVtnhW10NAlHtiV9qR/9GBM8sBo03zLqswNqe7UioJsJgEAADCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALG30qpKBIFeON8Fxb7ruPJD21BOE1lQW/xkHygp4CWx07QUtChxbeo0HD2b0ZjqkZYcbwWoYx8Y8BATDH88Bsrsh3fjhAe4EVDq3foQjMwSyWGMPsgCN+Brau8WRMSpS/pAGILBk634X9ZTwnat5gD/EIfK/UmaMOc9MwchaRITL4DYS5NSzi7WU78meMRtmvySY+kYUef/HWUvejH/H6NX8tlbtLX5o9mm9qPCs+V1wIPXyJDTq0tpmIMGWKVjLPBwSJBjUuZ77f2MPA5a0D84YuJIFaoyScO8YXlnS46L63V7ByjNJMYkfJRmZUP+T1Ec3zk3zqfkASnKWtpswIcCAwEAAZwFAAAAAAAAwGhT8JQFAACQBQAASgMAACwAAAAoAAAAAwEAACAAAADmvcUTLVU3P058KmWoQJzvygS1oifKe7dzFu1Zaur0BgoDAAAGAwAAMIIDAjCCAeqgAwIBAgIJALWRxORd9RfDMA0GCSqGSIb3DQEBCwUAMC8xLTArBgNVBAMTJEJveCBOZXR3b3JrIE92ZXJsYXkgRGV2ZWxvcG1lbnQgVGVzdDAeFw0yNjEyMDYxODI2MzJaFw0zNjEyMDMxODI2MzJaMC8xLTArBgNVBAMTJEJveCBOZXR3b3JrIE92ZXJsYXkgRGV2ZWxvcG1lbnQgVGVzdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALG30qpKBIFeON8Fxb7ruPJD21BOE1lQW/xkHygp4CWx07QUtChxbeo0HD2b0ZjqkZYcbwWoYx8Y8BATDH88Bsrsh3fjhAe4EVDq3foQjMwSyWGMPsgCN+Brau8WRMSpS/pAGILBk634X9ZTwnat5gD/EIfK/UmaMOc9MwchaRITL4DYS5NSzi7WU78meMRtmvySY+kYUef/HWUvejH/H6NX8tlbtLX5o9mm9qPCs+V1wIPXyJDTq0tpmIMGWKVjLPBwSJBjUuZ77f2MPA5a0D84YuJIFaoyScO8YXlnS46L63V7ByjNJMYkfJRmZUP+T1Ec3zk3zqfkASnKWtpswIcCAwEAAaMhMB8wHQYDVR0OBBYEFHUQdNskeB01MH6+VU8YLiRIp+hGMA0GCSqGSIb3DQEBCwUAA4IBAQBL53mRTZyjz9Tide0vufXxFO08tux9VN5Fb2GXD6ZG2GokvQS9R/qxXr5jUQeFgOeeNUrj3an9KMDXFOjOtPzK7sLICIgtABl48OwcLdleER4fEpIO7vp/AxmA+JVbtsCHBw+rmCfMOEUUqqjZWlQE0IDwkMgugcoSthaQ95hfaVbPnhgTI62nyAAbm1HSJQSQ8iXrl1rUc0jStKdA2ehYCKYs47cQwjjjnlLkwR0nHzdUoJic3oA6pVf/WJMLmqplsJEfCYS847oomz8FZXW1lbEDvVTsG7v0JLruP8++R32XArQFWLwC3DpzBrwI/TZs2qPfKCwuOE8FqMqv26+YGAAAAP///38AAAAAGAAAAP///38MAQAACAEAAAMBAAAAAQAAsJx2dgaHK38cepBi6VKw38XUfBC37ORJBDv3g9KwlzhYuoxvvj9pUz8m3Xt06O1N4ERdyUyvm51KuADyPp61jlBQ00GVAOOJ+AI0NPiLhDPO/POKNRah+Yh55mcYW6uivFmP9uWLcuNs3RL8SgyT+YYeKywMcIETv9B7JKAd/fsy3c8BoFh8bDZ6XSA4ENa+6U8cJQhCrnjXiUieTo/1x3dffDpIjm8YwJbb/2493bLumR0j4Yj6xG1AGIW9fk5KPy99WU7zBlHqFf2EJXruoGde3hl2NNGnX4ehvldhGyBc4P4qgFc9b1zY9OAUjLDadjD8sDmINcnEowMvhbIDoyYBAAAwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCxt9KqSgSBXjjfBcW+67jyQ9tQThNZUFv8ZB8oKeAlsdO0FLQocW3qNBw9m9GY6pGWHG8FqGMfGPAQEwx/PAbK7Id344QHuBFQ6t36EIzMEslhjD7IAjfga2rvFkTEqUv6QBiCwZOt+F/WU8J2reYA/xCHyv1JmjDnPTMHIWkSEy+A2EuTUs4u1lO/JnjEbZr8kmPpGFHn/x1lL3ox/x+jV/LZW7S1+aPZpvajwrPldcCD18iQ06tLaZiDBlilYyzwcEiQY1Lme+39jDwOWtA/OGLiSBWqMknDvGF5Z0uOi+t1ewcozSTGJHyUZmVD/k9RHN85N86n5AEpylrabMCHAgMBAAGQBAAAAAAAAHdlckIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD4DwAAAAAAAEFQSyBTaWcgQmxvY2sgNDJQSwECAAAAAAAACAAAACEAh/HlCV0CAAAEBgAAEwAAAAAAAAAAAAAAAAAAAAAAQW5kcm9pZE1hbmlmZXN0LnhtbFBLAQIAAAAAAAAAAAAAIQB//i1LbAMAAGwDAAAOAAAAAAAAAAAAAAAAAI4CAAByZXNvdXJjZXMuYXJzY1BLAQIUABQAAAgIAAAAIQDwf49B/QAAAEkBAAAUAAAAAAAAAAAAAAAAACwGAABNRVRBLUlORi9ORVRXT1JLLS5TRlBLAQIUABQAAAgIAAAAIQBZ+p4dLQQAAK0EAAAVAAAAAAAAAAAAAAAAAFsHAABNRVRBLUlORi9ORVRXT1JLLS5SU0FQSwECFAAUAAAICAAAACEAQ81lN6YAAADKAAAAFAAAAAAAAAAAAAAAAAC7CwAATUVUQS1JTkYvTUFOSUZFU1QuTUZQSwUGAAAAAAUABQBEAQAAACAAAAAA'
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
