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
from network_dump_patch import patch_network_vendor, validate_overlay

BUNDLE_LAYOUT = None
BUNDLE_OVERLAY = None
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
