import gzip
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import patch_emmc_boot_dump as patcher  # noqa: E402


def _make_cpio_gz(payload=b'init-bytes'):
    name = b'init\0'
    hdr = (
        b'070701'
        + f'{300000:08x}'.encode()
        + f'{0o100755:08x}'.encode()
        + b'00000000' * 4
        + f'{len(payload):08x}'.encode()
        + b'00000000' * 4
        + f'{len(name):08x}'.encode()
        + b'00000000'
    )
    out = bytearray(hdr + name)
    while len(out) & 3:
        out.append(0)
    out.extend(payload)
    while len(out) & 3:
        out.append(0)
    tname = b'TRAILER!!!\0'
    thdr = b'070701' + f'{300001:08x}'.encode() + f'{0o000755:08x}'.encode() + b'00000000' * 8 + f'{len(tname):08x}'.encode() + b'00000000'
    out.extend(thdr + tname)
    while len(out) % 512:
        out.append(0)
    buf = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=buf, compresslevel=1, mtime=0) as gz:
        gz.write(bytes(out))
    return buf.getvalue()


def _make_boot(cmdline='selinux=1 androidboot.selinux=permissive', zimage_seed=b'Z', dtb_seed=b'D', kernel_addr=0x1080000):
    page = 2048
    align = lambda n: (n + page - 1) // page * page

    zimage = bytearray(2048)
    zimage[36:40] = patcher.ZIMAGE_ARM32_MAGIC
    zimage[64:64 + len(zimage_seed)] = zimage_seed
    fields = [patcher.UIMAGE_MAGIC, 0, 0, len(zimage), kernel_addr, kernel_addr, zlib.crc32(zimage), 5, 2, 2, 0, b'ARM32-TEST'.ljust(32, b'\0')]
    hdr = bytearray(struct.pack('>7I4B32s', *fields))
    struct.pack_into('>I', hdr, 4, zlib.crc32(hdr))
    kernel = bytes(hdr) + bytes(zimage)

    ramdisk = _make_cpio_gz()
    second = (dtb_seed * 64)[:2048]

    header = bytearray(page)
    header[:8] = b'ANDROID!'
    struct.pack_into('<10I', header, 8, len(kernel), kernel_addr, len(ramdisk), 0x1000000, len(second), 0xF00000, 0x100, page, 1, 0x12000128)
    header[64:576] = cmdline.encode('ascii').ljust(512, b'\0')
    digest = hashlib.sha1()
    for part in (kernel, ramdisk, second):
        digest.update(part)
        digest.update(struct.pack('<I', len(part)))
    digest.update(struct.pack('<I', 0))
    header[576:608] = digest.digest() + bytes(12)
    struct.pack_into('<IQI', header, 1632, 0, 0, 1648)

    img = bytearray(header)
    for part in (kernel, ramdisk, second):
        img.extend(part)
        img.extend(bytes(align(len(part)) - len(part)))
    img.extend(bytes(patcher.BOOT_LIMIT - len(img)))
    return bytes(img), bytes(zimage)


def _make_synthetic_emmc_layout_and_raw(boot_bytes):
    # Compact synthetic layout (24 MiB total) using real Amlogic MPT v1 checksum math
    # with unaligned-to-4MiB boot offset to exercise chunk boundary handling too!
    mpt_off = 512 * 1024
    boot_off = 1024 * 1024 + 4096
    boot_sz = patcher.BOOT_LIMIT
    total = boot_off + boot_sz + 2 * 1024 * 1024
    parts = [
        {'name': 'bootloader', 'offset_bytes': 0, 'size_bytes': 262144, 'flags': 0},
        {'name': 'reserved', 'offset_bytes': mpt_off, 'size_bytes': 262144, 'flags': 0},
        {'name': 'boot', 'offset_bytes': boot_off, 'size_bytes': boot_sz, 'flags': 1},
        {'name': 'system', 'offset_bytes': boot_off + boot_sz, 'size_bytes': 1024 * 1024, 'flags': 1},
    ]
    layout = {
        'backup_bytes': total,
        'mpt_offset': mpt_off,
        'mpt_version': '01.00.00',
        'partition_count': len(parts),
        'partitions': parts,
    }
    raw = bytearray(total)
    # Fill recognizable non-zero sentinel bytes in preserved regions
    raw[0:4096] = b'\x11' * 4096
    raw[boot_off + boot_sz:boot_off + boot_sz + 4096] = b'\x22' * 4096
    raw[total - 4096:total] = b'\x33' * 4096

    recs = bytearray()
    for p in parts:
        recs.extend(struct.pack('<16sQQI4x', p['name'].encode('ascii').ljust(16, b'\0'), p['size_bytes'], p['offset_bytes'], p['flags']))
    words = struct.unpack('<' + 'I' * (len(recs) // 4), recs)
    checksum = (sum(words[:10]) * len(parts)) & 0xFFFFFFFF
    mpt = struct.pack('<4s12sII', b'MPT\0', b'01.00.00'.ljust(12, b'\0'), len(parts), checksum) + recs
    raw[mpt_off:mpt_off + len(mpt)] = mpt
    raw[boot_off:boot_off + boot_sz] = boot_bytes
    return layout, bytes(raw), boot_off


class PatchEmmcBootDumpTest(unittest.TestCase):
    def test_embedded_layout_matches_repo_config(self):
        cfg = json.loads((ROOT / 'config/stock-emmc-layout.json').read_text())
        for key in ('backup_bytes', 'mpt_offset', 'mpt_version', 'partition_count', 'partitions'):
            self.assertEqual(patcher.STOCK_EMMC_LAYOUT[key], cfg[key])

    def test_patch_boot_from_gzip_dump_preserves_other_bytes_and_verifies_roundtrip(self):
        orig_boot, _ = _make_boot(cmdline='selinux=1 androidboot.selinux=permissive', zimage_seed=b'OLDK')
        new_boot, _ = _make_boot(cmdline='selinux=1 androidboot.selinux=permissive swapaccount=1', zimage_seed=b'NEWK')
        layout, raw_dump, boot_off = _make_synthetic_emmc_layout_and_raw(orig_boot)

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            in_gz = td_path / 'BACKUP-arm-64-emmc.img.gz'
            with in_gz.open('wb') as f:
                with gzip.GzipFile(filename='', mode='wb', fileobj=f, compresslevel=1, mtime=0) as gz:
                    gz.write(raw_dump)
            boot_file = td_path / 'boot-new.img'
            boot_file.write_bytes(new_boot)
            out_gz = td_path / 'BACKUP-patched.img.gz'

            # Dry run creates no output file
            dry = patcher.patch_emmc_boot(in_gz, boot_path=boot_file, layout=layout, dry_run=True)
            self.assertEqual(dry['status'], 'preflight-only-no-output-written')
            self.assertFalse(out_gz.exists())

            report = patcher.patch_emmc_boot(in_gz, output_path=out_gz, boot_path=boot_file, layout=layout)
            self.assertEqual(report['mode'], 'replace_boot')
            self.assertTrue(report['preserved_ranges_verified'])
            self.assertTrue(report['full_gzip_roundtrip_verified'])
            self.assertTrue(report['dtb_matches_dump'])
            self.assertFalse(report['ready_for_flash'])
            self.assertTrue(out_gz.exists())
            self.assertTrue((td_path / 'BACKUP-patched.img.gz.sha256').exists())
            self.assertTrue((td_path / 'BACKUP-patched.img.gz.report.json').exists())

            with gzip.open(out_gz, 'rb') as gz:
                patched_raw = gz.read()
            self.assertEqual(len(patched_raw), len(raw_dump))
            self.assertEqual(patched_raw[:boot_off], raw_dump[:boot_off])
            self.assertEqual(patched_raw[boot_off:boot_off + patcher.BOOT_LIMIT], new_boot)
            self.assertEqual(patched_raw[boot_off + patcher.BOOT_LIMIT:], raw_dump[boot_off + patcher.BOOT_LIMIT:])

    def test_patch_zimage_from_raw_dump_mode(self):
        orig_boot, _ = _make_boot(zimage_seed=b'ORIG')
        _, new_zimage = _make_boot(zimage_seed=b'NEW_ZIMAGE_KERNEL')
        layout, raw_dump, boot_off = _make_synthetic_emmc_layout_and_raw(orig_boot)

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            in_raw = td_path / 'BACKUP-arm-64-emmc.img'
            in_raw.write_bytes(raw_dump)
            zimg = td_path / 'zImage'
            zimg.write_bytes(new_zimage)
            out_gz = td_path / 'out-zimage.img.gz'

            report = patcher.patch_emmc_boot(in_raw, output_path=out_gz, zimage_path=zimg, layout=layout)
            self.assertEqual(report['mode'], 'replace_zimage')
            self.assertTrue(report['full_gzip_roundtrip_verified'])
            with gzip.open(out_gz, 'rb') as gz:
                patched_raw = gz.read()
            self.assertEqual(patched_raw[:boot_off], raw_dump[:boot_off])
            self.assertEqual(patched_raw[boot_off + patcher.BOOT_LIMIT:], raw_dump[boot_off + patcher.BOOT_LIMIT:])
            boot_info = patcher.parse_and_validate_boot_image(patched_raw[boot_off:boot_off + patcher.BOOT_LIMIT])
            self.assertEqual(boot_info['kernel'][64:], new_zimage)

    def test_safety_guards_reject_dtb_mismatch_corrupt_mpt_symlink_and_overwrite(self):
        orig_boot, _ = _make_boot(dtb_seed=b'D1')
        diff_dtb_boot, _ = _make_boot(dtb_seed=b'D2')
        layout, raw_dump, _ = _make_synthetic_emmc_layout_and_raw(orig_boot)

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            in_raw = td_path / 'raw.img'
            in_raw.write_bytes(raw_dump)
            b_diff = td_path / 'diff.img'
            b_diff.write_bytes(diff_dtb_boot)
            out_gz = td_path / 'out.img.gz'

            with self.assertRaisesRegex(ValueError, 'multi-DTB'):
                patcher.patch_emmc_boot(in_raw, output_path=out_gz, boot_path=b_diff, layout=layout)
            self.assertFalse(out_gz.exists())
            self.assertFalse((td_path / 'out.img.gz.partial').exists())

            # Succeeds only when --allow-different-dtb is passed
            rep = patcher.patch_emmc_boot(in_raw, output_path=out_gz, boot_path=b_diff, layout=layout, allow_different_dtb=True)
            self.assertFalse(rep['dtb_matches_dump'])

            # Refuses to overwrite existing output
            with self.assertRaises(FileExistsError):
                patcher.patch_emmc_boot(in_raw, output_path=out_gz, boot_path=b_diff, layout=layout, allow_different_dtb=True)

            # Rejects symlink input
            link_in = td_path / 'link.img'
            link_in.symlink_to(in_raw)
            with self.assertRaises(OSError):
                patcher.patch_emmc_boot(link_in, output_path=td_path / 'out2.img.gz', boot_path=b_diff, layout=layout, allow_different_dtb=True)

            # Rejects corrupted MPT
            bad_raw = bytearray(raw_dump)
            bad_raw[layout['mpt_offset'] + 24] ^= 0xFF
            bad_file = td_path / 'bad-mpt.img'
            bad_file.write_bytes(bytes(bad_raw))
            with self.assertRaisesRegex(ValueError, 'MPT checksum mismatch'):
                patcher.patch_emmc_boot(bad_file, boot_path=b_diff, layout=layout, dry_run=True)

    def test_fail_fast_preflight_runs_before_reading_dump_and_blocks_known_bootloop(self):
        orig_boot, _ = _make_boot(zimage_seed=b'ORIG')
        layout, raw_dump, _ = _make_synthetic_emmc_layout_and_raw(orig_boot)

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            # Deliberately invalid dump content: if inspect_dump ran first it would fail on MPT/size.
            bad_dump = td_path / 'truncated-dump.img'
            bad_dump.write_bytes(b'NOT_A_FULL_DUMP')

            bad_zimg = td_path / 'bad-zimage.bin'
            bad_zimg.write_bytes(b'NOT_ZIMAGE' * 10)
            with self.assertRaisesRegex(ValueError, 'ARM32 zImage'):
                patcher.patch_emmc_boot(bad_dump, zimage_path=bad_zimg, layout=layout, dry_run=True)

            bad_boot = td_path / 'bad-boot.img'
            bad_boot.write_bytes(b'NOT_ANDROID' * 10)
            with self.assertRaisesRegex(ValueError, '16777216 bytes'):
                patcher.patch_emmc_boot(bad_dump, boot_path=bad_boot, layout=layout, dry_run=True)

            # Known-bootlooping SHA-256 guard blocks before touching dump and allows explicit override.
            in_raw = td_path / 'raw.img'
            in_raw.write_bytes(raw_dump)
            fake_known_sha = patcher.sha256_bytes(orig_boot)
            old_boot_map = dict(patcher.KNOWN_BOOTLOOP_BOOT_SHA256)
            patcher.KNOWN_BOOTLOOP_BOOT_SHA256[fake_known_sha] = 'synthetic known bootloop'
            try:
                boot_known = td_path / 'known-bootloop.img'
                boot_known.write_bytes(orig_boot)
                with self.assertRaisesRegex(ValueError, 'known-bootlooping'):
                    patcher.patch_emmc_boot(bad_dump, boot_path=boot_known, layout=layout, dry_run=True)

                rep = patcher.patch_emmc_boot(
                    in_raw,
                    boot_path=boot_known,
                    layout=layout,
                    allow_known_bootloop=True,
                    dry_run=True,
                )
                self.assertEqual(rep['status'], 'preflight-only-no-output-written')
            finally:
                patcher.KNOWN_BOOTLOOP_BOOT_SHA256.clear()
                patcher.KNOWN_BOOTLOOP_BOOT_SHA256.update(old_boot_map)

            _, orig_zimg = _make_boot(zimage_seed=b'ORIG')
            z_sha = patcher.sha256_bytes(orig_zimg)
            old_z_map = dict(patcher.KNOWN_BOOTLOOP_ZIMAGE_SHA256)
            patcher.KNOWN_BOOTLOOP_ZIMAGE_SHA256[z_sha] = 'synthetic known bootloop zImage'
            try:
                z_known = td_path / 'known-zImage'
                z_known.write_bytes(orig_zimg)
                with self.assertRaisesRegex(ValueError, 'known-bootlooping'):
                    patcher.patch_emmc_boot(bad_dump, zimage_path=z_known, layout=layout, dry_run=True)
            finally:
                patcher.KNOWN_BOOTLOOP_ZIMAGE_SHA256.clear()
                patcher.KNOWN_BOOTLOOP_ZIMAGE_SHA256.update(old_z_map)

    def test_cli_help_works_standalone(self):
        res = subprocess.run([sys.executable, str(ROOT / 'tools/patch_emmc_boot_dump.py'), '--help'], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        self.assertIn('--boot', res.stdout)
        self.assertIn('--zimage', res.stdout)
        self.assertIn('--allow-known-bootloop', res.stdout)


if __name__ == '__main__':
    unittest.main()
