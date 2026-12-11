#!/usr/bin/env python3
"""Experimental wificond-only patch of the EXACT already-built stock .img.gz.

No device/ADB/mount/flash commands. Source is read-only; output is a NEW gzip.
Preflight always runs first. No full raw dump is created. Kernel/vendor/data/cache
stay byte-identical. This changes system and is NOT device-tested or flash-ready.
"""
import argparse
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

VERSION = 'built-stock-wificond-iface-phy-1-experimental'
INPUT_GZIP_SHA = '84da0edfa8a95a8bb82a6798b2afff6fd4e5f6359b5526a4f2ac75ca11863ceb'
INPUT_RAW_SHA = '070653eea825db94f2acc52f087cb32d95fa0f3d1f9464446e8527c1f16197f8'
RAW_BYTES = 15634268160
SYSTEM_OFFSET = 2053111808
SYSTEM_BYTES = 1610612736
WIFICOND_SHA = 'ebd62722f86d8098a95c275b547e5a014d0eca385c5c9851ac4d0b05e53e76c8'
WIFICOND_BYTES = 319884
CALL = 0x21ed0
OLD_TARGET = 0x23174
HELPER = 0x44ee0
# Assembled from experimental/wificond/iface-phy-thumb.s. Position-independent
# Thumb code uses stock readlink PLT. Reads sysfs only; no magic phy number.
HELPER_CODE = bytes.fromhex('f0b5b1b004460a78d30702d456084d1c01e04e688d68012e58d30f2e56d868462ca10f2211f8013b00f8013b013af9d115f8013b002b49d02f2b47d000f8013b013ef5d10a2211f8013b00f8013b013af9d1684610a97f22ccf7d8ec012835db7f2833da10a911eb00010a4612f8013d302b05d3392b03d810a8824226d9f5e7551c8d4222d00df1430082421ed3792b1cd112f8013c682b18d112f8023c702b14d112f8033c2f2b10d100200a2615f8013b303ba0fb0607c01847f10007002f04d18d42f3d16062012000e0002031b0f0bd00bf2f7379732f636c6173732f6e65742f2f706879383032313100')
CHUNK = 4 * 1024**2


def sha(data):
    return hashlib.sha256(data).hexdigest()


def thumb_bl(source, target):
    delta = target - (source + 4)
    if source % 2 or target % 2 or not -(1 << 24) <= delta < (1 << 24):
        raise ValueError('Invalid Thumb branch')
    s, i1, i2 = (delta >> 24) & 1, (delta >> 23) & 1, (delta >> 22) & 1
    j1, j2 = 1 ^ i1 ^ s, 1 ^ i2 ^ s
    return struct.pack('<HH', 0xf000 | (s << 10) | ((delta >> 12) & 0x3ff),
                       0xd000 | (j1 << 13) | (j2 << 11) | ((delta >> 1) & 0x7ff))


def patch_binary(data):
    if len(data) != WIFICOND_BYTES or sha(data) != WIFICOND_SHA:
        raise ValueError('Not the exact reviewed stock wificond; no generic binary patch allowed')
    if data[:7] != b'\x7fELF\x01\x01\x01' or struct.unpack_from('<H', data, 18)[0] != 40:
        raise ValueError('Expected ELF32 ARM little-endian')
    phoff = struct.unpack_from('<I', data, 28)[0]
    phsize, phnum = struct.unpack_from('<HH', data, 42)
    if (phoff, phsize, phnum) != (52, 32, 9):
        raise ValueError('Unexpected ELF headers')
    headers = [struct.unpack_from('<8I', data, phoff + i*32) for i in range(phnum)]
    if headers[2] != (1, 0, 0, 0, HELPER, HELPER, 5, 4096):
        raise ValueError('Unexpected executable segment')
    end = HELPER + len(HELPER_CODE)
    if end > headers[3][1] or any(data[HELPER:end]):
        raise ValueError('No verified zero padding for helper')
    if data[CALL:CALL+4] != thumb_bl(CALL, OLD_TARGET):
        raise ValueError('SetupInterface callsite mismatch')
    out = bytearray(data)
    out[CALL:CALL+4] = thumb_bl(CALL, HELPER)
    out[HELPER:end] = HELPER_CODE
    struct.pack_into('<II', out, phoff + 2*32 + 16, end, end)
    allowed = set(range(CALL, CALL+4)) | set(range(HELPER, end)) | set(range(phoff+80, phoff+88))
    changed = {i for i, (a, b) in enumerate(zip(data, out)) if a != b}
    if not changed <= allowed or len(out) != len(data):
        raise ValueError('Binary patch changed bytes outside allowlist')
    return bytes(out)


def tool(args):
    p = subprocess.run(args, capture_output=True, timeout=600,
                       env=dict(os.environ, LC_ALL='C'))
    if p.returncode:
        raise ValueError('Tool failed: ' + args[0] + ': ' + p.stderr.decode(errors='replace')[-1000:])
    return p.stdout


def patch_system(image):
    with image.open('rb') as f:
        f.seek(-64, 2)
        if f.read(4) == b'AVBf': raise ValueError('System AVB footer requires separate verification review')
        f.seek(1024); sb = f.read(1024)
    if (sb[56:58] != b'\x53\xef' or struct.unpack_from('<I', sb, 24)[0] > 6 or
            struct.unpack_from('<I', sb, 100)[0] & 0x4000):
        raise ValueError('Unsupported/shared-block system ext4')
    bs = 1024 << struct.unpack_from('<I', sb, 24)[0]
    tool(['e2fsck', '-fn', str(image)])
    paths = []
    for path in ('/bin/wificond', '/system/bin/wificond'):
        info = tool(['debugfs', '-R', 'stat ' + path, str(image)])
        if re.search(rb'Type: +regular', info): paths.append((path, info))
    if len(paths) != 1: raise ValueError('Cannot uniquely locate regular system wificond')
    path, before_stat = paths[0]
    before_ea = tool(['debugfs', '-R', 'ea_list ' + path, str(image)])
    old = tool(['debugfs', '-R', 'cat ' + path, str(image)])
    new = patch_binary(old)
    edits = []
    # In-place writes ONLY to allocated file data. No inode/xattr/extent edits.
    with image.open('r+b') as f:
        for start in range(0, len(old), bs):
            a, b = old[start:start+bs], new[start:start+bs]
            if a == b: continue
            raw = tool(['debugfs', '-R', 'bmap ' + path + ' ' + str(start//bs), str(image)]).strip()
            if not re.fullmatch(rb'[0-9]+', raw): raise ValueError('Unknown block mapping')
            offset = int(raw)*bs
            if not 0 < offset <= image.stat().st_size-bs: raise ValueError('Unsafe file block mapping')
            if any(offset < x['offset']+len(x['new']) and offset+len(b) > x['offset'] for x in edits):
                raise ValueError('Aliased blocks')
            f.seek(offset)
            if f.read(len(a)) != a: raise ValueError('Physical file data mismatch')
            f.seek(offset); f.write(b)
            edits.append({'offset': offset, 'old': a, 'new': b})
        f.flush(); os.fsync(f.fileno())
    if tool(['debugfs', '-R', 'cat ' + path, str(image)]) != new:
        raise ValueError('Patched executable readback mismatch')
    if tool(['debugfs', '-R', 'stat ' + path, str(image)]) != before_stat:
        raise ValueError('Executable inode metadata changed')
    if tool(['debugfs', '-R', 'ea_list ' + path, str(image)]) != before_ea:
        raise ValueError('Executable labels/xattrs changed')
    tool(['e2fsck', '-fn', str(image)])
    return sorted(edits, key=lambda x: x['offset']), {'path': path, 'input_sha256': sha(old),
        'output_sha256': sha(new), 'inode_and_xattrs_preserved': True,
        'selection': 'requested iface -> sysfs phy80211 symlink -> dynamic wiphy index',
        'no_hardcoded_phy_index': True, 'no_fallback_to_wrong_phy': True,
        'sysfs_readlink_access_in_wificond_domain_verified': False,
        'remaining_global_wiphy_behavior_and_STA_AP_concurrency_verified': False}


def checked_output(path):
    path = path.expanduser().absolute()
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('Symlinked output refused')
    path = Path(os.path.abspath(path))
    if any(path == Path(x) or Path(x) in path.parents for x in ('/dev', '/proc', '/sys')):
        raise ValueError('Output cannot be in a device/kernel filesystem')
    if not re.fullmatch(r'[A-Za-z0-9_./+-]+', str(path)):
        raise ValueError('Output path must contain only safe ASCII characters, no spaces')
    if path.exists() or not path.parent.is_dir(): raise ValueError('Use a NEW directory with existing parent')
    return path


def unchanged(f, initial):
    now = os.fstat(f.fileno())
    keys = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    if any(getattr(now,k) != getattr(initial,k) for k in keys): raise ValueError('Input changed during patch')


def extract_checked(source, image):
    source.seek(0); h = hashlib.sha256()
    while True:
        b = source.read(CHUNK)
        if not b: break
        h.update(b)
    if h.hexdigest() != INPUT_GZIP_SHA: raise ValueError('Wrong input gzip: ONLY the reported stock-network-build1 output is accepted')
    source.seek(0); h = hashlib.sha256(); count = 0
    with gzip.GzipFile(fileobj=source, mode='rb') as g, image.open('xb') as out:
        while True:
            b = g.read(CHUNK)
            if not b: break
            end = count + len(b)
            if end > RAW_BYTES: raise ValueError('Expanded input larger than expected')
            lo, hi = max(count, SYSTEM_OFFSET), min(end, SYSTEM_OFFSET+SYSTEM_BYTES)
            if lo < hi: out.write(b[lo-count:hi-count])
            h.update(b); count = end
    if count != RAW_BYTES or h.hexdigest() != INPUT_RAW_SHA or image.stat().st_size != SYSTEM_BYTES:
        raise ValueError('Expanded raw input/geometry hash mismatch')


def write_stream(source, target, edits):
    # No full raw intermediate; read gzip sequentially and replace only audited
    # system file-data ranges. Other bytes are emitted unchanged from the input.
    source.seek(0); original = hashlib.sha256(); output = hashlib.sha256(); count = 0
    applied = [0] * len(edits)
    with gzip.GzipFile(fileobj=source, mode='rb') as g:
        while True:
            b = g.read(CHUNK)
            if not b: break
            if count + len(b) > RAW_BYTES: raise ValueError('Oversized raw input on second pass')
            original.update(b); result = bytearray(b)
            for i,e in enumerate(edits):
                start = SYSTEM_OFFSET+e['offset']; stop = start+len(e['new'])
                lo, hi = max(count,start), min(count+len(b),stop)
                if lo < hi:
                    a, z, x = lo-count, hi-count, lo-start
                    if b[a:z] != e['old'][x:x+hi-lo]: raise ValueError('Source bytes changed at an edit')
                    result[a:z] = e['new'][x:x+hi-lo]; applied[i] += hi-lo
            target.write(result); output.update(result); count += len(b)
    if count != RAW_BYTES or original.hexdigest() != INPUT_RAW_SHA:
        raise ValueError('Input raw hash changed on second pass')
    if applied != [len(e['new']) for e in edits]: raise ValueError('Not all audited edits were emitted')
    return output.hexdigest()


def build(input_path, output_path, create=False):
    output = checked_output(output_path)
    for name in ('debugfs', 'e2fsck'):
        if not shutil.which(name): raise ValueError('Missing '+name+'; install e2fsprogs')
    fd = os.open(input_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        initial = os.fstat(source.fileno())
        if not stat.S_ISREG(initial.st_mode): raise ValueError('Only a regular gzip FILE is accepted, never /dev/mmcblk*')
        if shutil.disk_usage(output.parent).free < 4*1024**3: raise ValueError('Need at least 4 GiB free')
        output.mkdir()
        report = {'tool_version': VERSION, 'status': 'checking', 'input_modified': False,
                  'device_written': False, 'ready_for_flash': False, 'device_tested': False,
                  'kernel_boot_vendor_data_cache_preserved': True, 'modified_partition': 'system',
                  'full_raw_temporary_created': False, 'stock_secure_boot_runtime_verified': False,
                  'warning': 'Experimental wificond fix only. No guaranteed hotspot/STA+AP/Internet fix. Private to this box. No restore command.'}
        final = output/'stock-network-wificond-UNTESTED.img.gz'
        partial = output/(final.name+'.partial')
        try:
            with tempfile.TemporaryDirectory(prefix='work-',dir=output) as tmp:
                image = Path(tmp)/'system.img'
                print('Checking the exact previously-built gzip and raw content; extracting only system...',flush=True)
                extract_checked(source,image)
                edits, report['wificond_patch'] = patch_system(image)
                report['input_gzip_sha256'] = INPUT_GZIP_SHA; report['input_raw_sha256'] = INPUT_RAW_SHA
                report['audited_system_file_data_ranges'] = [{'offset_bytes': SYSTEM_OFFSET+e['offset'], 'size_bytes': len(e['new']), 'before_sha256': sha(e['old']), 'after_sha256': sha(e['new'])} for e in edits]
                unchanged(source,initial)
                if not create:
                    report['status'] = 'preflight-passed-no-dump-created'
                    print('Preflight passed; NO dump built. Review REPORT.json.',flush=True)
                    return report
                print('Preflight passed. Streaming patched gzip; vendor/data/cache unchanged...',flush=True)
                with partial.open('xb') as f:
                    with gzip.GzipFile(filename='',fileobj=f,mode='wb',compresslevel=1,mtime=0) as g:
                        report['raw_sha256'] = write_stream(source,g,edits)
                    f.flush(); os.fsync(f.fileno())
                print('Verifying full output gzip round trip...',flush=True)
                h=hashlib.sha256(); count=0
                with gzip.open(partial,'rb') as g:
                    while True:
                        b=g.read(CHUNK)
                        if not b: break
                        count+=len(b); h.update(b)
                        if count>RAW_BYTES: raise ValueError('Output size exceeds expected')
                if count!=RAW_BYTES or h.hexdigest()!=report['raw_sha256']:
                    raise ValueError('Output gzip round-trip mismatch')
                h=hashlib.sha256()
                with partial.open('rb') as f:
                    while True:
                        b=f.read(CHUNK)
                        if not b: break
                        h.update(b)
                unchanged(source,initial)
                report.update(raw_bytes=count,gzip_bytes=partial.stat().st_size,gzip_sha256=h.hexdigest(),
                              status='experimental-wificond-patched-NOT-DEVICE-VALIDATED')
                (output/'SHA256SUMS').write_text(h.hexdigest()+'  '+final.name+'\n')
                partial.rename(final)
                print('Created '+str(final)+'; NO RESTORE performed.',flush=True)
        except BaseException as exc:
            report.update(status='blocked-no-dump-released',failure=str(exc)[:1500])
            partial.unlink(missing_ok=True)
            raise
        finally:
            (output/'REPORT.json').write_text(json.dumps(report,indent=2)+'\n')
        return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--version',action='version',version=VERSION)
    p.add_argument('--input',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    p.add_argument('--build-untested',action='store_true')
    a=p.parse_args()
    try: build(a.input,a.output,a.build_untested)
    except (OSError,ValueError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP: '+str(exc),file=__import__('sys').stderr); return 1
    return 0


if __name__=='__main__':
    raise SystemExit(main())
