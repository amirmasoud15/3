#!/usr/bin/env python3
"""Stream-patch ONLY the 16 MiB `boot` partition inside a stock eMMC backup (.img.gz or raw .img).

Standalone Python 3.9+ standard-library script (no pip dependencies, no repo checkout required).
Never modifies the input dump, never opens block devices (/dev/...), and creates NO full raw
14.56 GiB intermediate file on disk: it streams Pass 1 (MPT + boot + preserved SHA-256 preflight),
Pass 2 (streaming gzip output with replaced 16 MiB `boot`), and Pass 3 (full gzip readback
verification of preserved ranges and injected `boot`).

Recommended mode: pass `--boot boot-ARM32-EXPERIMENTAL-NOT-FOR-FLASH.img` from the
`Aligned-ARM32-boot-image-EXPERIMENTAL-NOT-FOR-FLASH` CI artifact. Also supports `--zimage`
to wrap a raw ARM32 zImage into the dump's existing uImage/ramdisk/DTB boot partition.

No flash or device access is performed. Output remains NOT device validated (`ready_for_flash=false`).
"""
import argparse
import contextlib
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import sys
import zlib

CHUNK = 4 * 1024**2
UIMAGE_MAGIC = 0x27051956
ZIMAGE_ARM32_MAGIC = bytes.fromhex('18286f01')
BOOT_LIMIT = 16777216
EXPECTED_PAGE_SIZE = 2048
EXPECTED_HEADER_VERSION = 1

STOCK_BOOT_MD5 = '4f2fd038869da8005d0869c9388a2aac'
STOCK_BOOT_SHA256 = '90e23cfff387d53c78fde95276c24d87a0b6baef3de97cc2241ca37336c13a47'

# Images from CI run 48596351941 built from unpatched amlogic-4.9.113-pie:
# they lack GXLX2 (0x2a) CPU-ID and amhdmitx ic_type=16 MMIO handling and bootloop before /init.
KNOWN_BOOTLOOP_BOOT_SHA256 = {
    'aea79bc0bff803c8153f6c9b3077110b1dc2e8611e7539de000908fd30dec8b9': (
        'CI 48596351941 Aligned-ARM32-boot-image-EXPERIMENTAL-NOT-FOR-FLASH '
        '(bootloops on gxlx2_p291_2g due to amhdmitx ic_type=16 out-of-bounds MMIO and 0x2a CPU-ID)'
    ),
    'a107f6989a516c1fabe21d68f7f2d27538f0c3be17bfc7ff009ef367c45cc5a4': (
        'CI 48596351941 pre-alignment boot-fit.img '
        '(same unpatched 4.9.113-pie kernel with amhdmitx ic_type=16 and 0x2a CPU-ID bootloop)'
    ),
}
KNOWN_BOOTLOOP_ZIMAGE_SHA256 = {
    '3918520110635b4de2fcbffd7083f19a3ba5281ba979b2f2a1422270ce65aea4': (
        'CI 48596351941 unpatched 4.9.113-pie zImage '
        '(bootloops on gxlx2_p291_2g due to amhdmitx ic_type=16 out-of-bounds MMIO and 0x2a CPU-ID)'
    ),
}

STOCK_EMMC_LAYOUT = {
    'backup_bytes': 15634268160,
    'mpt_offset': 37748736,
    'mpt_version': '01.00.00',
    'partition_count': 20,
    'partitions': [
        {'name': 'bootloader', 'offset_bytes': 0, 'size_bytes': 4194304, 'flags': 0},
        {'name': 'reserved', 'offset_bytes': 37748736, 'size_bytes': 67108864, 'flags': 0},
        {'name': 'cache', 'offset_bytes': 113246208, 'size_bytes': 1174405120, 'flags': 2},
        {'name': 'env', 'offset_bytes': 1296039936, 'size_bytes': 8388608, 'flags': 0},
        {'name': 'logo', 'offset_bytes': 1312817152, 'size_bytes': 8388608, 'flags': 1},
        {'name': 'recovery', 'offset_bytes': 1329594368, 'size_bytes': 25165824, 'flags': 1},
        {'name': 'misc', 'offset_bytes': 1363148800, 'size_bytes': 8388608, 'flags': 1},
        {'name': 'dtbo', 'offset_bytes': 1379926016, 'size_bytes': 8388608, 'flags': 1},
        {'name': 'cri_data', 'offset_bytes': 1396703232, 'size_bytes': 8388608, 'flags': 2},
        {'name': 'param', 'offset_bytes': 1413480448, 'size_bytes': 16777216, 'flags': 2},
        {'name': 'boot', 'offset_bytes': 1438646272, 'size_bytes': 16777216, 'flags': 1},
        {'name': 'rsv', 'offset_bytes': 1463812096, 'size_bytes': 16777216, 'flags': 1},
        {'name': 'metadata', 'offset_bytes': 1488977920, 'size_bytes': 16777216, 'flags': 1},
        {'name': 'vbmeta', 'offset_bytes': 1514143744, 'size_bytes': 2097152, 'flags': 1},
        {'name': 'tee', 'offset_bytes': 1524629504, 'size_bytes': 33554432, 'flags': 1},
        {'name': 'vendor', 'offset_bytes': 1566572544, 'size_bytes': 335544320, 'flags': 1},
        {'name': 'odm', 'offset_bytes': 1910505472, 'size_bytes': 134217728, 'flags': 1},
        {'name': 'system', 'offset_bytes': 2053111808, 'size_bytes': 1610612736, 'flags': 1},
        {'name': 'product', 'offset_bytes': 3672113152, 'size_bytes': 134217728, 'flags': 1},
        {'name': 'data', 'offset_bytes': 3814719488, 'size_bytes': 11819548672, 'flags': 4},
    ],
}


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def open_regular(path):
    """Open an existing regular file strictly (rejecting symlinks and block/char devices)."""
    flags = os.O_RDONLY
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    if hasattr(os, 'O_NONBLOCK'):
        flags |= os.O_NONBLOCK
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f'Input must be a regular file, never a block device or pipe: {path}')
        return os.fdopen(fd, 'rb')
    except Exception:
        os.close(fd)
        raise


@contextlib.contextmanager
def open_decoded_stream(source_file):
    """Yield a readable binary stream whether source_file is gzipped or raw."""
    source_file.seek(0)
    magic = source_file.read(2)
    source_file.seek(0)
    if magic == b'\x1f\x8b':
        with gzip.GzipFile(fileobj=source_file, mode='rb') as gz:
            yield gz
    else:
        yield source_file


def verify_mpt(mpt_bytes, layout, total_decoded):
    """Verify Amlogic MPT magic, version, partition count, checksum, and exact layout."""
    if total_decoded != layout['backup_bytes']:
        raise ValueError(
            f"Decoded dump size ({total_decoded} bytes) does not match expected eMMC backup size ({layout['backup_bytes']} bytes)"
        )
    expected_len = 24 + len(layout['partitions']) * 40
    if len(mpt_bytes) != expected_len or mpt_bytes[:4] != b'MPT\0':
        raise ValueError('Stock Amlogic MPT header missing or truncated')
    version = mpt_bytes[4:16].split(b'\0', 1)[0].decode('ascii', 'replace')
    count, checksum = struct.unpack_from('<II', mpt_bytes, 16)
    if version != layout['mpt_version'] or count != len(layout['partitions']):
        raise ValueError(f'Unexpected MPT version/count: {version!r} / {count}')
    raw = mpt_bytes[24:]
    words = struct.unpack('<' + 'I' * (len(raw) // 4), raw)
    actual = (sum(words[:10]) * count if version == '01.00.00' else sum(words)) & 0xFFFFFFFF
    if actual != checksum:
        raise ValueError(f'MPT checksum mismatch (expected {checksum:#x}, got {actual:#x})')
    entries = []
    for i in range(count):
        name, size, offset, flags = struct.unpack_from('<16sQQI', raw, i * 40)
        entries.append({
            'name': name.split(b'\0', 1)[0].decode('ascii', 'replace'),
            'offset_bytes': offset,
            'size_bytes': size,
            'flags': flags,
        })
    if entries != layout['partitions']:
        raise ValueError('Dump partition table differs from stock layout; refusing to guess offsets')
    return {p['name']: p for p in entries}


def parse_and_validate_boot_image(boot_bytes, label='boot.img', arch='auto', boot_limit=BOOT_LIMIT):
    """Validate Android boot v1 + (ARM32 uImage or ARM64 raw Image/Image.gz) + gzipped ramdisk + multi-DTB + SHA-1 ID."""
    if len(boot_bytes) != boot_limit:
        raise ValueError(f'{label}: expected {boot_limit} bytes, got {len(boot_bytes)}')
    if boot_bytes[:8] != b'ANDROID!':
        raise ValueError(f'{label}: missing ANDROID! magic')

    ks, ka, rs, ra, ss, sa, tags, page, version, osver = struct.unpack_from('<10I', boot_bytes, 8)
    if page != EXPECTED_PAGE_SIZE or version != EXPECTED_HEADER_VERSION:
        raise ValueError(f'{label}: unsupported page_size={page} or header_version={version}')
    if struct.unpack_from('<IQI', boot_bytes, 1632) != (0, 0, 1648):
        raise ValueError(f'{label}: unexpected recovery_dtbo or header_size fields')

    align = lambda n: (n + page - 1) // page * page
    ro = page + align(ks)
    so = ro + align(rs)
    end_used = so + align(ss)
    if not ks or not rs or not ss or end_used > boot_limit:
        raise ValueError(f'{label}: invalid section bounds (end_used={end_used})')
    if any(boot_bytes[end_used:]):
        raise ValueError(f'{label}: non-zero trailing bytes after second section')

    kernel = boot_bytes[page:page + ks]
    ramdisk = boot_bytes[ro:ro + rs]
    second = boot_bytes[so:so + ss]

    if arch in ('auto', 'arm64') and (
        kernel[:2] == b'\x1f\x8b' or (len(kernel) >= 64 and kernel[56:60] == b'ARM\x64')
    ):
        if kernel[:2] == b'\x1f\x8b':
            with gzip.GzipFile(fileobj=io.BytesIO(kernel), mode='rb') as gz:
                raw_image = gz.read(96 * 1024**2 + 1)
        else:
            raw_image = kernel
        if len(raw_image) > 96 * 1024**2 or len(raw_image) < 64 or raw_image[56:60] != b'ARM\x64':
            raise ValueError(f'{label}: kernel payload is not a valid ARM64 Image')
        text_offset = struct.unpack_from('<Q', raw_image, 8)[0]
        if text_offset != 0x01080000:
            raise ValueError(f'{label}: ARM64 Image has unexpected TEXT_OFFSET={text_offset:#x}')
        zimage = raw_image
        kernel_arch = 'arm64'
    else:
        if arch == 'arm64':
            raise ValueError(f'{label}: ARM64 boot image must contain raw ARM64 Image or Image.gz, not uImage')
        # Verify uImage header + CRC + ARM32 zImage magic
        if len(kernel) <= 64:
            raise ValueError(f'{label}: kernel payload too small for uImage header')
        fields = list(struct.unpack('>7I4B32s', kernel[:64]))
        hdr = bytearray(kernel[:64])
        hdr[4:8] = bytes(4)
        if fields[0] != UIMAGE_MAGIC or fields[8:11] != [2, 2, 0] or zlib.crc32(hdr) != fields[1]:
            raise ValueError(f'{label}: invalid ARM32 uImage header or CRC')
        zimage = kernel[64:]
        if fields[3] != len(zimage) or zlib.crc32(zimage) != fields[6]:
            raise ValueError(f'{label}: uImage payload length or CRC mismatch')
        if len(zimage) < 48 or zimage[36:40] != ZIMAGE_ARM32_MAGIC:
            raise ValueError(f'{label}: kernel inside uImage is not an ARM32 zImage')
        kernel_arch = 'arm'

    # Verify gzipped ramdisk inflates cleanly
    if ramdisk[:2] != b'\x1f\x8b':
        raise ValueError(f'{label}: ramdisk is not gzip-compressed')
    with gzip.GzipFile(fileobj=io.BytesIO(ramdisk), mode='rb') as gz:
        cpio_head = gz.read(6)
    if cpio_head not in (b'070701', b'070702'):
        raise ValueError(f'{label}: ramdisk does not inflate to CPIO newc/crc')

    # Verify Android v1 SHA-1 ID
    digest = hashlib.sha1()
    for part in (kernel, ramdisk, second):
        digest.update(part)
        digest.update(struct.pack('<I', len(part)))
    digest.update(struct.pack('<I', 0))
    if boot_bytes[576:608] != digest.digest() + bytes(12):
        raise ValueError(f'{label}: Android boot v1 SHA-1 ID mismatch')

    cmdline = boot_bytes[64:576].split(b'\0', 1)[0].decode('ascii', 'replace')
    return {
        'kernel_arch': kernel_arch,
        'kernel_bytes': ks,
        'zimage_bytes': len(zimage),
        'ramdisk_bytes': rs,
        'second_bytes': ss,
        'used_padded_bytes': end_used,
        'addresses': (ka, ra, sa, tags, page, version, osver),
        'second_sha256': sha256_bytes(second),
        'second': second,
        'kernel': kernel,
        'ramdisk': ramdisk,
        'cmdline': cmdline,
    }


def repack_boot_with_zimage(dump_boot_bytes, zimage_bytes, uimage_label='ARM32-4.9.113-DS-EXP'):
    """Replace only the ARM32 zImage inside dump_boot_bytes while keeping its ramdisk/DTB/addresses."""
    if len(zimage_bytes) < 48 or zimage_bytes[36:40] != ZIMAGE_ARM32_MAGIC:
        raise ValueError('Provided kernel file is not an ARM32 zImage (missing 0x016f2818 magic)')
    parsed = parse_and_validate_boot_image(dump_boot_bytes, label='dump boot')
    page = EXPECTED_PAGE_SIZE
    align = lambda n: (n + page - 1) // page * page

    fields = list(struct.unpack('>7I4B32s', parsed['kernel'][:64]))
    fields[1] = 0
    fields[3] = len(zimage_bytes)
    fields[6] = zlib.crc32(zimage_bytes)
    fields[11] = uimage_label.encode('ascii')[:32].ljust(32, b'\0')
    wrapper = bytearray(struct.pack('>7I4B32s', *fields))
    struct.pack_into('>I', wrapper, 4, zlib.crc32(wrapper))
    new_kernel = bytes(wrapper) + zimage_bytes

    ramdisk = parsed['ramdisk']
    second = parsed['second']
    used = page + align(len(new_kernel)) + align(len(ramdisk)) + align(len(second))
    if used > BOOT_LIMIT:
        raise ValueError(f'Repacked boot ({used} bytes) exceeds 16 MiB ({BOOT_LIMIT} bytes)')

    header = bytearray(dump_boot_bytes[:page])
    struct.pack_into('<I', header, 8, len(new_kernel))
    digest = hashlib.sha1()
    for part in (new_kernel, ramdisk, second):
        digest.update(part)
        digest.update(struct.pack('<I', len(part)))
    digest.update(struct.pack('<I', 0))
    header[576:608] = digest.digest() + bytes(12)

    out = bytearray(header)
    for part in (new_kernel, ramdisk, second):
        out.extend(part)
        out.extend(bytes(align(len(part)) - len(part)))
    out.extend(bytes(BOOT_LIMIT - len(out)))
    out_bytes = bytes(out)
    parse_and_validate_boot_image(out_bytes, label='repacked zImage boot')
    return out_bytes


def _update_ranges(chunk, offset, ranges, hashes):
    for i, (start, size) in enumerate(ranges):
        lo = max(start, offset)
        hi = min(start + size, offset + len(chunk))
        if lo < hi:
            hashes[i].update(chunk[lo - offset:hi - offset])


def _maybe_report_progress(phase, done, total, next_mark_gib):
    if total < 256 * 1024**2:
        return next_mark_gib
    if done >= next_mark_gib * 1024**3 or done == total:
        print(
            f'[{phase}] {done / 1024**3:.2f} / {total / 1024**3:.2f} GiB ({100.0 * done / total:.1f}%)',
            flush=True,
        )
        while next_mark_gib * 1024**3 <= done:
            next_mark_gib += 1
    return next_mark_gib


def inspect_dump(source_file, layout):
    """Pass 1: stream input dump once to verify size, MPT, extract existing boot, and hash preserved regions."""
    total_expected = layout['backup_bytes']
    mpt_start = layout['mpt_offset']
    mpt_size = 24 + len(layout['partitions']) * 40
    boot_part = next(p for p in layout['partitions'] if p['name'] == 'boot')
    boot_start = boot_part['offset_bytes']
    boot_size = boot_part['size_bytes']

    preserved = []
    if boot_start > 0:
        preserved.append((0, boot_start))
    if boot_start + boot_size < total_expected:
        preserved.append((boot_start + boot_size, total_expected - (boot_start + boot_size)))
    preserved_hashes = [hashlib.sha256() for _ in preserved]

    mpt_buf = bytearray()
    boot_buf = bytearray()
    whole_hash = hashlib.sha256()
    total = 0
    next_gib = 1

    with open_decoded_stream(source_file) as stream:
        while True:
            chunk = stream.read(CHUNK)
            if not chunk:
                break
            if total + len(chunk) > total_expected:
                raise ValueError(f'Decoded input exceeds expected size ({total_expected} bytes)')
            whole_hash.update(chunk)
            _update_ranges(chunk, total, preserved, preserved_hashes)

            for rstart, rsize, buf in ((mpt_start, mpt_size, mpt_buf), (boot_start, boot_size, boot_buf)):
                lo = max(rstart, total)
                hi = min(rstart + rsize, total + len(chunk))
                if lo < hi:
                    buf.extend(chunk[lo - total:hi - total])

            total += len(chunk)
            next_gib = _maybe_report_progress('Pass 1/3 Preflight', total, total_expected, next_gib)

    verify_mpt(bytes(mpt_buf), layout, total)
    if len(boot_buf) != boot_size:
        raise ValueError('Failed to extract full boot partition from dump')
    dump_boot_bytes = bytes(boot_buf)
    dump_boot_info = parse_and_validate_boot_image(dump_boot_bytes, label='dump boot')

    return {
        'raw_bytes': total,
        'raw_sha256': whole_hash.hexdigest(),
        'boot_offset_bytes': boot_start,
        'boot_size_bytes': boot_size,
        'dump_boot_bytes': dump_boot_bytes,
        'dump_boot_info': dump_boot_info,
        'dump_boot_md5': hashlib.md5(dump_boot_bytes).hexdigest(),
        'dump_boot_sha256': sha256_bytes(dump_boot_bytes),
        'preserved_ranges': [
            {'offset_bytes': o, 'size_bytes': s, 'sha256': h.hexdigest()}
            for (o, s), h in zip(preserved, preserved_hashes)
        ],
    }


def stream_patch_dump(source_file, partial_path, layout, new_boot_bytes, expected_input_sha, compresslevel=1):
    """Pass 2: stream input dump and write gzip output replacing ONLY [boot_offset, boot_offset + 16 MiB)."""
    total_expected = layout['backup_bytes']
    boot_part = next(p for p in layout['partitions'] if p['name'] == 'boot')
    boot_start = boot_part['offset_bytes']
    boot_size = boot_part['size_bytes']
    if len(new_boot_bytes) != boot_size:
        raise ValueError('Replacement boot size mismatch')

    input_hash = hashlib.sha256()
    output_hash = hashlib.sha256()
    total = 0
    next_gib = 1

    with open_decoded_stream(source_file) as inp, partial_path.open('xb') as f_out, gzip.GzipFile(
        filename='',
        fileobj=f_out,
        mode='wb',
        compresslevel=compresslevel,
        mtime=0,
    ) as gz_out:
        while total < total_expected:
            # Split cleanly on boot partition boundaries so replacement is exact.
            if total < boot_start:
                step = min(CHUNK, boot_start - total)
                old = inp.read(step)
                if len(old) != step:
                    raise ValueError('Input truncated before boot partition')
                input_hash.update(old)
                gz_out.write(old)
                output_hash.update(old)
                total += step
            elif total == boot_start:
                old = b''
                rem = boot_size
                while rem:
                    piece = inp.read(min(CHUNK, rem))
                    if not piece:
                        raise ValueError('Input truncated inside boot partition')
                    input_hash.update(piece)
                    rem -= len(piece)
                gz_out.write(new_boot_bytes)
                output_hash.update(new_boot_bytes)
                total += boot_size
            else:
                step = min(CHUNK, total_expected - total)
                old = inp.read(step)
                if len(old) != step:
                    raise ValueError('Input truncated after boot partition')
                input_hash.update(old)
                gz_out.write(old)
                output_hash.update(old)
                total += step
            next_gib = _maybe_report_progress('Pass 2/3 Pack gzip', total, total_expected, next_gib)

        if inp.read(1):
            raise ValueError('Input has unexpected trailing decoded bytes')

    if input_hash.hexdigest() != expected_input_sha:
        raise ValueError('Source dump changed during packing; aborting output')
    return output_hash.hexdigest()


def verify_patched_dump(output_gz_path, layout, expected_raw_sha, preserved_ranges, expected_boot_sha):
    """Pass 3: stream packed .img.gz back to confirm exact size, boot SHA-256, and preserved ranges."""
    total_expected = layout['backup_bytes']
    boot_part = next(p for p in layout['partitions'] if p['name'] == 'boot')
    ranges = [(r['offset_bytes'], r['size_bytes']) for r in preserved_ranges] + [
        (boot_part['offset_bytes'], boot_part['size_bytes'])
    ]
    expected_hashes = [r['sha256'] for r in preserved_ranges] + [expected_boot_sha]
    actual_hashes = [hashlib.sha256() for _ in ranges]
    whole = hashlib.sha256()
    total = 0
    next_gib = 1

    with gzip.open(output_gz_path, 'rb') as gz:
        while True:
            chunk = gz.read(CHUNK)
            if not chunk:
                break
            whole.update(chunk)
            _update_ranges(chunk, total, ranges, actual_hashes)
            total += len(chunk)
            next_gib = _maybe_report_progress('Pass 3/3 Verify gzip', total, total_expected, next_gib)

    if total != total_expected:
        raise ValueError(f'Verified output size mismatch: {total} vs {total_expected}')
    if whole.hexdigest() != expected_raw_sha:
        raise ValueError('Verified output whole-image SHA-256 mismatch')
    for idx, (act, exp) in enumerate(zip(actual_hashes, expected_hashes)):
        if act.hexdigest() != exp:
            label = 'replacement boot' if idx == len(ranges) - 1 else f'preserved range {idx}'
            raise ValueError(f'Output roundtrip mismatch in {label}')


def file_sha256(path):
    h = hashlib.sha256()
    with open_regular(path) as stream:
        while True:
            b = stream.read(CHUNK)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def validate_replacement_inputs_preflight(boot_path=None, zimage_path=None, allow_known_bootloop=False):
    """Fail-fast validation of --boot or --zimage BEFORE streaming the 14.56 GiB dump."""
    if boot_path is not None:
        with open_regular(boot_path) as bf:
            new_boot_bytes = bf.read()
        new_boot_info = parse_and_validate_boot_image(new_boot_bytes, label=str(boot_path))
        new_boot_sha = sha256_bytes(new_boot_bytes)
        if not allow_known_bootloop and new_boot_sha in KNOWN_BOOTLOOP_BOOT_SHA256:
            raise ValueError(
                f'Refusing known-bootlooping replacement boot ({new_boot_sha}): '
                f'{KNOWN_BOOTLOOP_BOOT_SHA256[new_boot_sha]}. '
                'Pass --allow-known-bootloop only for serial/pstore diagnostics.'
            )
        return {'mode': 'replace_boot', 'boot_bytes': new_boot_bytes, 'boot_info': new_boot_info}

    with open_regular(zimage_path) as zf:
        zimage_bytes = zf.read()
    if len(zimage_bytes) < 48 or zimage_bytes[36:40] != ZIMAGE_ARM32_MAGIC:
        raise ValueError('Provided kernel file is not an ARM32 zImage (missing 0x016f2818 magic)')
    zimage_sha = sha256_bytes(zimage_bytes)
    if not allow_known_bootloop and zimage_sha in KNOWN_BOOTLOOP_ZIMAGE_SHA256:
        raise ValueError(
            f'Refusing known-bootlooping replacement zImage ({zimage_sha}): '
            f'{KNOWN_BOOTLOOP_ZIMAGE_SHA256[zimage_sha]}. '
            'Pass --allow-known-bootloop only for serial/pstore diagnostics.'
        )
    return {'mode': 'replace_zimage', 'zimage_bytes': zimage_bytes}


def patch_emmc_boot(
    input_path,
    output_path=None,
    boot_path=None,
    zimage_path=None,
    layout=None,
    compresslevel=1,
    allow_different_dtb=False,
    allow_known_bootloop=False,
    dry_run=False,
):
    """Validate input dump + replacement boot/zImage and optionally write verified packed .img.gz."""
    if layout is None:
        layout = STOCK_EMMC_LAYOUT
    if bool(boot_path) == bool(zimage_path):
        raise ValueError('Specify exactly one of --boot or --zimage')
    if not 1 <= compresslevel <= 9:
        raise ValueError('--compresslevel must be between 1 and 9')

    input_path = Path(input_path)
    partial_path = None
    if not dry_run:
        if output_path is None:
            raise ValueError('--output is required unless --dry-run is set')
        output_path = Path(output_path)
        if output_path.is_dir():
            raise ValueError('--output must be a new .img.gz file path, not a directory')
        if output_path.exists():
            raise FileExistsError(f'Output file already exists (refusing to overwrite): {output_path}')
        if output_path.parent.resolve() == input_path.parent.resolve() and output_path.name == input_path.name:
            raise ValueError('Output path must differ from input path')
        partial_path = output_path.with_name(output_path.name + '.partial')
        if partial_path.exists():
            raise FileExistsError(f'Partial file already exists: {partial_path}')

    # Fail fast on --boot / --zimage before decompressing 14.56 GiB of backup data.
    staged = validate_replacement_inputs_preflight(
        boot_path=boot_path,
        zimage_path=zimage_path,
        allow_known_bootloop=allow_known_bootloop,
    )
    if not dry_run:
        output_path.parent.mkdir(parents=True, exist_ok=True)

    with open_regular(input_path) as source:
        initial_stat = os.fstat(source.fileno())
        print('Checking stock eMMC layout (MPT), existing boot, and preserved ranges...', flush=True)
        preflight = inspect_dump(source, layout)

        if staged['mode'] == 'replace_boot':
            new_boot_bytes = staged['boot_bytes']
            new_boot_info = staged['boot_info']
            mode = 'replace_boot'
        else:
            zimage_bytes = staged['zimage_bytes']
            print(
                'WARNING: --zimage mode preserves the dump\'s original ramdisk/modules; '
                'prefer a GXLX2-fixed --boot image for aligned 4.9.113 modules.',
                flush=True,
            )
            new_boot_bytes = repack_boot_with_zimage(preflight['dump_boot_bytes'], zimage_bytes)
            new_boot_info = parse_and_validate_boot_image(new_boot_bytes, label='repacked zImage boot')
            mode = 'replace_zimage'

        dump_info = preflight['dump_boot_info']
        if not allow_different_dtb:
            if new_boot_info['second_sha256'] != dump_info['second_sha256']:
                raise ValueError(
                    'Replacement boot multi-DTB (second) differs from dump boot multi-DTB '
                    '(pass --allow-different-dtb only if intentional)'
                )
            if new_boot_info['addresses'] != dump_info['addresses']:
                raise ValueError(
                    'Replacement boot load addresses/page_size/os_version differ from dump boot '
                    '(pass --allow-different-dtb only if intentional)'
                )

        new_boot_sha = sha256_bytes(new_boot_bytes)
        new_boot_md5 = hashlib.md5(new_boot_bytes).hexdigest()

        report = {
            'mode': mode,
            'input_path': str(input_path),
            'input_raw_bytes': preflight['raw_bytes'],
            'input_raw_sha256': preflight['raw_sha256'],
            'input_boot_matches_stock_md5': preflight['dump_boot_md5'] == STOCK_BOOT_MD5,
            'input_boot_md5': preflight['dump_boot_md5'],
            'input_boot_sha256': preflight['dump_boot_sha256'],
            'boot_offset_bytes': preflight['boot_offset_bytes'],
            'boot_size_bytes': preflight['boot_size_bytes'],
            'replacement_boot_sha256': new_boot_sha,
            'replacement_boot_md5': new_boot_md5,
            'replacement_boot_cmdline': new_boot_info['cmdline'],
            'replacement_boot_used_bytes': new_boot_info['used_padded_bytes'],
            'dtb_matches_dump': new_boot_info['second_sha256'] == dump_info['second_sha256'],
            'addresses_match_dump': new_boot_info['addresses'] == dump_info['addresses'],
            'source_dump_modified': False,
            'ready_for_flash': False,
            'device_tested': False,
        }

        if dry_run:
            report['status'] = 'preflight-only-no-output-written'
            return report

        try:
            expected_raw_sha = stream_patch_dump(
                source,
                partial_path,
                layout,
                new_boot_bytes,
                preflight['raw_sha256'],
                compresslevel=compresslevel,
            )
            verify_patched_dump(
                partial_path,
                layout,
                expected_raw_sha,
                preflight['preserved_ranges'],
                new_boot_sha,
            )
            after_stat = os.fstat(source.fileno())
            if (after_stat.st_ino, after_stat.st_size, after_stat.st_mtime_ns, after_stat.st_ctime_ns) != (
                initial_stat.st_ino, initial_stat.st_size, initial_stat.st_mtime_ns, initial_stat.st_ctime_ns
            ):
                raise ValueError('Input dump metadata changed during packing; refusing to publish output')

            gz_sha = file_sha256(partial_path)
            partial_path.rename(output_path)

            sha_file = output_path.with_name(output_path.name + '.sha256')
            sha_file.write_text(f'{gz_sha}  {output_path.name}\n', encoding='utf-8')

            report.update({
                'status': 'patched-emmc-dump-created-NOT-DEVICE-VALIDATED',
                'output_path': str(output_path),
                'output_gzip_bytes': output_path.stat().st_size,
                'output_gzip_sha256': gz_sha,
                'output_raw_sha256': expected_raw_sha,
                'preserved_ranges_verified': True,
                'full_gzip_roundtrip_verified': True,
            })
            report_file = output_path.with_name(output_path.name + '.report.json')
            report_file.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
            return report
        except BaseException:
            partial_path.unlink(missing_ok=True)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--input',
        type=Path,
        required=True,
        help='Original regular file BACKUP-arm-64-emmc.img.gz (or raw .img), NEVER /dev/...',
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        '--boot',
        type=Path,
        help='16 MiB Android boot image (recommended: boot-ARM32-EXPERIMENTAL-NOT-FOR-FLASH.img)',
    )
    group.add_argument(
        '--zimage',
        type=Path,
        help='Raw ARM32 zImage (repacks dump boot uImage while keeping dump ramdisk/DTB)',
    )
    parser.add_argument(
        '--output',
        type=Path,
        default=None,
        help='New output .img.gz file path (must not exist; required unless --dry-run)',
    )
    parser.add_argument(
        '--compresslevel',
        type=int,
        default=1,
        help='Gzip compression level 1..9 (default: 1 for fast streaming of 14.56 GiB dump)',
    )
    parser.add_argument(
        '--allow-different-dtb',
        action='store_true',
        help='Allow replacement boot.img whose multi-DTB or load addresses differ from dump boot',
    )
    parser.add_argument(
        '--allow-known-bootloop',
        action='store_true',
        help='Allow known-bootlooping experimental images (only for serial/pstore diagnostics)',
    )
    parser.add_argument(
        '--dry-run',
        action='store_true',
        help='Verify MPT, existing boot, replacement boot/zImage, and DTB match without writing output',
    )
    args = parser.parse_args()

    try:
        report = patch_emmc_boot(
            input_path=args.input,
            output_path=args.output,
            boot_path=args.boot,
            zimage_path=args.zimage,
            compresslevel=args.compresslevel,
            allow_different_dtb=args.allow_different_dtb,
            allow_known_bootloop=args.allow_known_bootloop,
            dry_run=args.dry_run,
        )
        print(json.dumps(report, indent=2))
        return 0
    except (ValueError, OSError, EOFError, zlib.error) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
