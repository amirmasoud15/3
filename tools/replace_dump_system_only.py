#!/usr/bin/env python3
"""Replace ONLY system in a NEW gzip dump. No old-firmware fingerprint checks.

Python 3.9+, standard library only. No root, reset, vendor patch or flashing.
The released replacement is hash-pinned; geometry and output integrity are checked.
Existing userdata is preserved: Android-version migration/boot is NOT validated.
"""
import argparse
import contextlib
import gzip
import hashlib
import json
import lzma
import os
from pathlib import Path
import stat
import struct
import tempfile
import zlib

CHUNK = 4 * 1024**2
SPEC = {
    'dump_bytes': 15634268160, 'mpt_offset': 37748736,
    'system_offset': 2053111808, 'system_bytes': 1610612736,
    'system_sha256': '4d7022b2099428a4924a8bf568486571c72bc9e3d3dff77ded3943c94970d6f9',
    'xz_sha256': '70101ce44db9644253bbf107a7ed94c6218d8d845d422580294fcf72de9d3f35',
}


def regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError('Only regular files allowed, never devices or symlinks')
    return os.fdopen(fd, 'rb')


def digest(stream):
    h = hashlib.sha256()
    for b in iter(lambda: stream.read(CHUNK), b''):
        h.update(b)
    return h.hexdigest()


@contextlib.contextmanager
def decoded(stream):
    stream.seek(0)
    magic = stream.read(2)
    stream.seek(0)
    if magic == b'\x1f\x8b':
        with gzip.GzipFile(fileobj=stream, mode='rb') as f:
            yield f
    else:
        yield stream


def unpack(source, target, spec):
    """Bounded XZ decoding, or exact-sized raw. Never a full raw dump."""
    with regular(source) as inp:
        magic = inp.read(6)
        inp.seek(0)
        if magic == b'\xfd7zXZ\0':
            if digest(inp) != spec['xz_sha256']:
                raise ValueError('Wrong RELEASE system XZ hash (not a check of the old dump)')
            inp.seek(0)
            decoder = lzma.LZMADecompressor(memlimit=512 * 1024**2)
            size = 0
            with target.open('xb') as out:
                while not decoder.eof:
                    block = inp.read(1024**2) if decoder.needs_input else b''
                    if not block and decoder.needs_input:
                        raise ValueError('Truncated system XZ')
                    block = decoder.decompress(block, max_length=CHUNK)
                    size += len(block)
                    if size > spec['system_bytes']:
                        raise ValueError('Replacement system exceeds partition')
                    out.write(block)
                if decoder.unused_data or inp.read(1):
                    raise ValueError('Trailing system XZ data')
        else:
            if os.fstat(inp.fileno()).st_size != spec['system_bytes']:
                raise ValueError('Wrong replacement system size')
            with target.open('xb') as out:
                for b in iter(lambda: inp.read(CHUNK), b''):
                    out.write(b)
    with regular(target) as f:
        if os.fstat(f.fileno()).st_size != spec['system_bytes'] or digest(f) != spec['system_sha256']:
            raise ValueError('Expanded RELEASE system hash/size mismatch')


def check_mpt(table, spec):
    if len(table) < 24 or table[:4] != b'MPT\0':
        raise ValueError('Missing MPT partition table; cannot safely locate system')
    version = table[4:16].split(b'\0', 1)[0]
    count, checksum = struct.unpack_from('<II', table, 16)
    if version != b'01.00.00' or not 1 <= count <= 32 or len(table) != 24 + count * 40:
        raise ValueError('Unsupported MPT geometry')
    words = struct.unpack('<' + 'I' * (count * 10), table[24:])
    if (sum(words[:10]) * count) & 0xffffffff != checksum:
        raise ValueError('MPT checksum mismatch')
    entries = []
    for i in range(count):
        name, size, offset, flags = struct.unpack_from('<16sQQI', table, 24 + i * 40)
        name = name.split(b'\0', 1)[0].decode('ascii')
        if not size or offset + size > spec['dump_bytes'] or name in [e[0] for e in entries]:
            raise ValueError('Invalid/duplicate MPT partition range')
        entries.append((name, offset, size))
    wanted = ('system', spec['system_offset'], spec['system_bytes'])
    if wanted not in entries:
        raise ValueError('System offset/size differs; no repartitioning supported')
    a, b = wanted[1], wanted[1] + wanted[2]
    if any(name != 'system' and start < b and start + size > a for name, start, size in entries):
        raise ValueError('Another partition overlaps system')


def copy_bytes(inp, out, size, *hashes):
    while size:
        block = inp.read(min(CHUNK, size))
        if not block:
            raise ValueError('Truncated input')
        if out is not None:
            out.write(block)
        for h in hashes:
            h.update(block)
        size -= len(block)


def verify(path, spec, expected):
    hashes = [hashlib.sha256() for _ in range(3)]
    lengths = [spec['system_offset'], spec['system_bytes'],
               spec['dump_bytes'] - spec['system_offset'] - spec['system_bytes']]
    with gzip.open(path, 'rb') as inp:
        for size, h in zip(lengths, hashes):
            copy_bytes(inp, None, size, h)
        if inp.read(1):
            raise ValueError('Output exceeds exact dump size')
    if [h.hexdigest() for h in hashes] != expected:
        raise ValueError('Output verification failed: system or preserved bytes differ')


def replace(args, spec=SPEC):
    with regular(args.input) as source:
        initial = os.fstat(source.fileno())
        args.output.mkdir(parents=False, exist_ok=False)
        pending = args.output / 'system-only-UNTESTED.img.gz.partial'
        final = args.output / 'system-only-UNTESTED.img.gz'
        report = {'mode': 'SYSTEM-ONLY; no old-firmware fingerprint checks',
                  'ready_for_flash': False, 'device_tested': False,
                  'old_system_hash_is_not_an_acceptance_condition': True,
                  'data_cache_reset': False, 'vendor_modified': False,
                  'source_modified': False, 'full_raw_dump_intermediate': False,
                  'warning': 'Existing userdata is retained. Android9-to-10 migration, boot and hardware unverified. PRIVATE output; do not upload.'}
        try:
            with tempfile.TemporaryDirectory(prefix='work-', dir=args.output) as tmp:
                system = Path(tmp) / 'system.img'
                print('Checking and expanding only the RELEASE system (not the full dump)...', flush=True)
                unpack(args.system, system, spec)
                before, after, old_system = [hashlib.sha256() for _ in range(3)]
                print('Streaming dump: replacing ONLY system; all other bytes retained...', flush=True)
                with decoded(source) as inp, pending.open('xb') as rawout, gzip.GzipFile(filename='', fileobj=rawout, mode='wb', compresslevel=1, mtime=0) as out:
                    copy_bytes(inp, out, spec['mpt_offset'], before)
                    header = inp.read(24)
                    if len(header) != 24 or header[:4] != b'MPT\0':
                        raise ValueError('Missing/truncated MPT')
                    count = struct.unpack_from('<I', header, 16)[0]
                    if not 1 <= count <= 32:
                        raise ValueError('Invalid MPT count')
                    table = header + inp.read(count * 40)
                    check_mpt(table, spec)
                    out.write(table)
                    before.update(table)
                    remaining = spec['system_offset'] - spec['mpt_offset'] - len(table)
                    if remaining < 0:
                        raise ValueError('MPT overlaps system')
                    copy_bytes(inp, out, remaining, before)
                    copy_bytes(inp, None, spec['system_bytes'], old_system)
                    with regular(system) as replacement:
                        copy_bytes(replacement, out, spec['system_bytes'])
                    copy_bytes(inp, out, spec['dump_bytes'] - spec['system_offset'] - spec['system_bytes'], after)
                    if inp.read(1):
                        raise ValueError('Input exceeds exact dump size')
                now = os.fstat(source.fileno())
                if (initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns) != (now.st_size, now.st_mtime_ns, now.st_ctime_ns):
                    raise ValueError('Source backup changed while being read')
                expected = [before.hexdigest(), spec['system_sha256'], after.hexdigest()]
                print('Verifying entire output gzip and every preserved byte range...', flush=True)
                verify(pending, spec, expected)
                with regular(pending) as f:
                    checksum = digest(f)
                report.update(status='CREATED-SYSTEM-ONLY-NOT-BOOT-VALIDATED',
                              system_offset=spec['system_offset'], system_bytes=spec['system_bytes'],
                              dump_bytes=spec['dump_bytes'], old_system_sha256=old_system.hexdigest(),
                              replacement_system_sha256=spec['system_sha256'],
                              preserved_before_system_sha256=expected[0], preserved_after_system_sha256=expected[2],
                              all_non_system_bytes_verified_unchanged=True, gzip_sha256=checksum)
                (args.output / 'SHA256SUMS').write_text(checksum + '  ' + final.name + '\n')
                # Publish without overwriting even if a concurrent process creates final.
                os.link(pending, final)
                pending.unlink()
                print('Created: ' + str(final) + '\nNO flash/restore was performed.', flush=True)
                return report
        except Exception as error:
            pending.unlink(missing_ok=True)
            report.update(status='FAILED', error_type=type(error).__name__, reason=str(error)[:800])
            raise
        finally:
            (args.output / 'REPORT.json').write_text(json.dumps(report, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', required=True, type=Path, help='Existing gzip/raw backup FILE, never a device')
    parser.add_argument('--system', required=True, type=Path, help='Released Android10 TV RC1 system XZ or raw')
    parser.add_argument('--output', required=True, type=Path, help='NEW private output directory; old data/cache are kept')
    args = parser.parse_args()
    try:
        replace(args)
    except (ValueError, OSError, EOFError, lzma.LZMAError, zlib.error) as error:
        parser.exit(1, 'Stopped: ' + str(error) + '\nOriginal backup is not modified. No flashing implemented.\n')


if __name__ == '__main__':
    main()
