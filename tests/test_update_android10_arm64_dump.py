import gzip
import hashlib
import io
import json
import lzma
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import patch_android10_arm64_dump as base  # noqa: E402
import update_android10_arm64_dump as updater  # noqa: E402

BOOT_SIZE = 16 * 1024 * 1024


def _make_static_elf64():
    buf = bytearray(128)
    buf[:4] = b'\x7fELF'
    buf[4] = 2  # ELF64
    buf[5] = 1  # little-endian
    struct.pack_into('<HHI', buf, 16, 2, 183, 1)  # ET_EXEC, EM_AARCH64
    struct.pack_into('<Q', buf, 32, 64)  # e_phoff
    struct.pack_into('<HHH', buf, 54, 56, 1, 0)  # e_phentsize=56, e_phnum=1
    struct.pack_into('<I', buf, 64, 1)  # PT_LOAD (no PT_INTERP, no PT_DYNAMIC)
    return bytes(buf)


def _make_arm64_image_gz(seed=b'K1'):
    raw = bytearray(4096)
    struct.pack_into('<QQQ', raw, 8, 0x01080000, 0x1800000, 0xA)
    raw[56:60] = b'ARM\x64'
    raw[128:128 + len(seed)] = seed
    buf = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=buf, compresslevel=1, mtime=0) as gz:
        gz.write(bytes(raw))
    return buf.getvalue()


def _make_cpio_gz(entries):
    out = bytearray()
    for idx, (name, mode, data) in enumerate(entries, start=1):
        nb = (name + '\0').encode('ascii')
        hdr = (
            b'070701'
            + f'{idx:08x}'.encode()
            + f'{mode:08x}'.encode()
            + b'00000000' * 4
            + f'{len(data):08x}'.encode()
            + b'00000000' * 4
            + f'{len(nb):08x}'.encode()
            + b'00000000'
        )
        out.extend(hdr + nb)
        while len(out) & 3:
            out.append(0)
        out.extend(data)
        while len(out) & 3:
            out.append(0)
    tname = b'TRAILER!!!\0'
    thdr = b'070701' + b'00009999' + f'{0o000755:08x}'.encode() + b'00000000' * 9 + f'{len(tname):08x}'.encode() + b'00000000'
    out.extend(thdr + tname)
    while len(out) % 512:
        out.append(0)
    buf = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=buf, compresslevel=1, mtime=0) as gz:
        gz.write(bytes(out))
    return buf.getvalue()


def _make_arm64_boot(kernel_seed=b'K1', dtb_seed=b'DTB1', init_extra=b'', raw_kernel=False, boot_size=BOOT_SIZE):
    page = 2048
    align = lambda n: ((n + page - 1) // page) * page
    kernel = _make_arm64_image_gz(kernel_seed)
    if raw_kernel:
        kernel = gzip.decompress(kernel)
    init_blob = _make_static_elf64() + init_extra
    ramdisk = _make_cpio_gz([('init', 0o100755, init_blob)])
    second = (dtb_seed * 128)[:2048]

    hdr = bytearray(page)
    hdr[:8] = b'ANDROID!'
    struct.pack_into('<10I', hdr, 8, len(kernel), 0x1080000, len(ramdisk), 0x1000000,
                     len(second), 0xF00000, 0x100, page, 1, 0x12000128)
    hdr[64:576] = b'selinux=1 androidboot.selinux=permissive'.ljust(512, b'\0')
    digest = hashlib.sha1()
    for part in (kernel, ramdisk, second):
        digest.update(part)
        digest.update(struct.pack('<I', len(part)))
    hdr[576:608] = digest.digest() + bytes(12)

    img = bytearray(hdr)
    for part in (kernel, ramdisk, second):
        img.extend(part)
        img.extend(bytes(align(len(part)) - len(part)))
    img.extend(bytes(boot_size - len(img)))
    return bytes(img)


def _mpt_bytes(entries):
    records = b''.join(
        struct.pack('<16sQQI4x', p['name'].encode(), p['size_bytes'], p['offset_bytes'], p['flags'])
        for p in entries
    )
    words = struct.unpack('<' + 'I' * (len(records) // 4), records)
    checksum = (sum(words[:10]) * len(entries)) & 0xFFFFFFFF
    return b'MPT\0' + b'01.00.00'.ljust(12, b'\0') + struct.pack('<II', len(entries), checksum) + records


def _make_synthetic_dump(tmp_dir, boot_bytes, vendor_bytes=b'OLD-VENDOR', system_bytes=b'OLD-SYSTEM'):
    boot_sz = len(boot_bytes)
    mpt_off = 512 * 1024
    boot_off = 1024 * 1024 + 4096
    vendor_off = boot_off + boot_sz + 512 * 1024
    vendor_sz = 32 * 1024 * 1024
    sys_off = vendor_off + vendor_sz + 512 * 1024
    sys_sz = 1024 * 1024
    meta_off = sys_off + sys_sz + 65536
    misc_off = meta_off + 65536
    total = misc_off + 65536

    parts = [
        {'name': 'bootloader', 'offset_bytes': 0, 'size_bytes': 262144, 'flags': 0},
        {'name': 'reserved', 'offset_bytes': mpt_off, 'size_bytes': 262144, 'flags': 0},
        {'name': 'boot', 'offset_bytes': boot_off, 'size_bytes': boot_sz, 'flags': 1},
        {'name': 'vendor', 'offset_bytes': vendor_off, 'size_bytes': vendor_sz, 'flags': 1},
        {'name': 'system', 'offset_bytes': sys_off, 'size_bytes': sys_sz, 'flags': 1},
        {'name': 'metadata', 'offset_bytes': meta_off, 'size_bytes': 65536, 'flags': 1},
        {'name': 'misc', 'offset_bytes': misc_off, 'size_bytes': 65536, 'flags': 1},
    ]
    layout = {
        'backup_bytes': total,
        'mpt_offset': mpt_off,
        'mpt_version': '01.00.00',
        'partition_count': len(parts),
        'partitions': parts,
    }
    raw = bytearray(total)
    raw[0:256] = b'BOOTLOADER-MAGIC' * 16
    raw[mpt_off:mpt_off + 24 + len(parts) * 40] = _mpt_bytes(parts)
    raw[boot_off:boot_off + boot_sz] = boot_bytes
    raw[vendor_off:vendor_off + len(vendor_bytes)] = vendor_bytes
    raw[sys_off:sys_off + len(system_bytes)] = system_bytes
    raw[meta_off:meta_off + 12] = b'META-BEFORE!'
    raw[misc_off:misc_off + 12] = b'MISC-BEFORE!'

    dump_gz = Path(tmp_dir) / 'existing-dump.img.gz'
    with gzip.open(dump_gz, 'wb', compresslevel=1) as fh:
        fh.write(bytes(raw))
    return dump_gz, bytes(raw), layout


def _make_synthetic_vendor_ext4(path, size_bytes, fstab_tag=b'new'):
    mke2fs_bin = shutil.which('mke2fs') or '/sbin/mke2fs'
    with open(path, 'wb') as fh:
        fh.truncate(size_bytes)
    subprocess.run(
        [mke2fs_bin, '-q', '-t', 'ext4', '-b', '4096', '-F', str(path), str(size_bytes // 4096)],
        check=True,
    )
    elf64 = _make_static_elf64()
    with tempfile.TemporaryDirectory() as src_dir:
        src = Path(src_dir)
        (src / 'elf64').write_bytes(elf64)
        (src / 'fstab').write_bytes(
            b'# ' + fstab_tag + b'\n'
            b'/dev/block/cache /cache ext4 noatime wait,check\n'
            b'/dev/block/data /data ext4 noatime wait,check,reservedsize=32M\n'
        )
        cmds = '\n'.join([
            'mkdir lib64',
            'mkdir lib64/egl',
            'mkdir lib64/hw',
            'mkdir lib',
            'mkdir lib/modules',
            'mkdir etc',
            f'write {src / "elf64"} lib64/egl/libGLES_mali.so',
            f'write {src / "elf64"} lib64/hw/gralloc.amlogic.so',
            f'write {src / "elf64"} lib64/libamgralloc_ext.so',
            f'write {src / "elf64"} lib/modules/mali.ko',
            f'write {src / "fstab"} etc/fstab.amlogic',
        ]) + '\n'
        debugfs_bin = shutil.which('debugfs') or '/sbin/debugfs'
        subprocess.run([debugfs_bin, '-w', str(path)], input=cmds.encode(), check=True, stdout=subprocess.PIPE)


class UpdateAndroid10Arm64DumpTests(unittest.TestCase):
    def test_boot_only_replaces_only_boot_and_preserves_vendor_and_system(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            old_boot = _make_arm64_boot(kernel_seed=b'OLD-K', dtb_seed=b'SAME-DTB')
            new_boot = _make_arm64_boot(kernel_seed=b'NEW-K', dtb_seed=b'SAME-DTB', init_extra=b'\x00' * 16)
            dump_gz, orig_raw, layout = _make_synthetic_dump(
                tmp_p, old_boot, vendor_bytes=b'STOCK-BUILT-VENDOR-1234', system_bytes=b'STOCK-BUILT-SYSTEM-9999'
            )
            new_boot_path = tmp_p / 'new-boot.img'
            new_boot_path.write_bytes(new_boot)
            out_gz = tmp_p / 'updated.img.gz'

            rep = updater.run_updater(
                input_path=dump_gz,
                output_path=out_gz,
                boot_path=new_boot_path,
                boot_only=True,
                layout=layout,
                skip_fs_space_check=True,
            )
            self.assertEqual(rep['mode'], 'boot-only')
            self.assertEqual(rep['changed_partitions'], ['boot'])
            self.assertTrue(rep['system_partition_untouched'])
            self.assertTrue(rep['unchanged_regions_verified'])
            self.assertTrue(rep['full_gzip_roundtrip_verified'])

            with gzip.open(out_gz, 'rb') as fh:
                updated_raw = fh.read()
            parts = {p['name']: p for p in layout['partitions']}
            bo, bs = parts['boot']['offset_bytes'], parts['boot']['size_bytes']
            self.assertEqual(updated_raw[bo:bo + bs], new_boot)
            self.assertEqual(updated_raw[:bo], orig_raw[:bo])
            self.assertEqual(updated_raw[bo + bs:], orig_raw[bo + bs:])
            self.assertTrue((tmp_p / 'updated.img.gz.sha256').is_file())
            self.assertTrue((tmp_p / 'updated.img.gz.report.json').is_file())

    def test_rejects_mismatched_dtb_unless_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            old_boot = _make_arm64_boot(kernel_seed=b'OLD-K', dtb_seed=b'DTB-A')
            bad_boot = _make_arm64_boot(kernel_seed=b'NEW-K', dtb_seed=b'DTB-B')
            dump_gz, _, layout = _make_synthetic_dump(tmp_p, old_boot)
            bad_boot_path = tmp_p / 'bad-boot.img'
            bad_boot_path.write_bytes(bad_boot)

            with self.assertRaisesRegex(ValueError, 'multi-DTB'):
                updater.run_updater(
                    input_path=dump_gz,
                    output_path=tmp_p / 'out_dir',
                    boot_path=bad_boot_path,
                    boot_only=True,
                    layout=layout,
                    skip_fs_space_check=True,
                )

            rep = updater.run_updater(
                input_path=dump_gz,
                output_path=tmp_p / 'out_dir_ok',
                boot_path=bad_boot_path,
                boot_only=True,
                allow_different_dtb=True,
                layout=layout,
                skip_fs_space_check=True,
            )
            self.assertEqual(rep['status'], 'experimental-android10-arm64-dump-updated')
            self.assertTrue((tmp_p / 'out_dir_ok' / 'android10-arm64-UNTESTED.img.gz').is_file())

    @unittest.skipUnless(all(shutil.which(t) or Path('/sbin/' + t).is_file() for t in ('mke2fs', 'debugfs', 'e2fsck')),
                         'e2fsprogs required')
    def test_boot_and_vendor_manifest_skips_system_download_and_updates_both(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            old_boot = _make_arm64_boot(kernel_seed=b'OLD-K', dtb_seed=b'SAME-DTB')
            new_boot = _make_arm64_boot(kernel_seed=b'NEW-K', dtb_seed=b'SAME-DTB')
            dump_gz, orig_raw, layout = _make_synthetic_dump(tmp_p, old_boot, system_bytes=b'KEEP-THIS-SYSTEM')
            parts = {p['name']: p for p in layout['partitions']}

            boot_asset = tmp_p / 'dl_boot.img'
            boot_asset.write_bytes(new_boot)
            vendor_raw = tmp_p / 'dl_vendor.img'
            _make_synthetic_vendor_ext4(vendor_raw, parts['vendor']['size_bytes'])
            vendor_xz = tmp_p / 'dl_vendor.img.xz'
            vendor_xz.write_bytes(lzma.compress(vendor_raw.read_bytes()))

            # Deliberately put an invalid/unused URL on `system`: updater must NEVER touch `system`.
            manifest = {
                'schema_version': 1,
                'release_tag': 'android10-arm64-exp-test',
                'assets': {
                    'boot': {
                        'filename': boot_asset.name,
                        'download_url': base.TRUSTED_RELEASE_PREFIX + 'test/boot.img',
                        'archive_bytes': boot_asset.stat().st_size,
                        'archive_sha256': hashlib.sha256(new_boot).hexdigest(),
                        'raw_sha256': hashlib.sha256(new_boot).hexdigest(),
                    },
                    'system': {
                        'filename': 'system.img.xz',
                        'download_url': 'https://invalid.example.invalid/must-not-fetch',
                        'archive_bytes': 123,
                        'archive_sha256': '0' * 64,
                        'raw_sha256': '0' * 64,
                    },
                    'vendor_dual_abi': {
                        'filename': vendor_xz.name,
                        'download_url': base.TRUSTED_RELEASE_PREFIX + 'test/vendor.img.xz',
                        'archive_bytes': vendor_xz.stat().st_size,
                        'archive_sha256': hashlib.sha256(vendor_xz.read_bytes()).hexdigest(),
                        'raw_sha256': hashlib.sha256(vendor_raw.read_bytes()).hexdigest(),
                    },
                },
            }
            manifest_path = tmp_p / 'manifest.json'
            manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
            cache_dir = tmp_p / 'cache'
            cache_dir.mkdir()
            shutil.copy2(boot_asset, cache_dir / boot_asset.name)
            shutil.copy2(vendor_xz, cache_dir / vendor_xz.name)

            rep = updater.run_updater(
                input_path=dump_gz,
                output_path=tmp_p / 'out_bv',
                release_manifest=manifest_path,
                cache_dir=cache_dir,
                reset_cache_and_metadata=True,
                layout=layout,
                skip_fs_space_check=True,
            )
            self.assertEqual(rep['mode'], 'boot-and-vendor')
            self.assertEqual(rep['changed_partitions'], ['boot', 'vendor', 'metadata', 'misc[0:2048]'])
            self.assertTrue(rep['release']['skipped_system_download'])
            self.assertTrue(rep['system_partition_untouched'])

            with gzip.open(tmp_p / 'out_bv' / 'android10-arm64-UNTESTED.img.gz', 'rb') as fh:
                out_raw = fh.read()
            bo, bs = parts['boot']['offset_bytes'], parts['boot']['size_bytes']
            vo, vs = parts['vendor']['offset_bytes'], parts['vendor']['size_bytes']
            so, ss = parts['system']['offset_bytes'], parts['system']['size_bytes']
            mo, ms = parts['metadata']['offset_bytes'], parts['metadata']['size_bytes']
            ko = parts['misc']['offset_bytes']
            self.assertEqual(out_raw[bo:bo + bs], new_boot)
            self.assertEqual(out_raw[vo:vo + vs], vendor_raw.read_bytes())
            self.assertEqual(out_raw[so:so + ss], orig_raw[so:so + ss])
            self.assertEqual(out_raw[mo:mo + ms], bytes(ms))
            self.assertEqual(out_raw[ko:ko + 2048], bytes(2048))
            self.assertEqual(out_raw[:bo], orig_raw[:bo])

    def test_cli_help_and_dry_run(self):
        help_res = subprocess.run(
            [sys.executable, str(ROOT / 'tools' / 'update_android10_arm64_dump.py'), '--help'],
            capture_output=True, text=True, check=True,
        )
        self.assertIn('--boot-only', help_res.stdout)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            old_boot = _make_arm64_boot(kernel_seed=b'OLD-K', dtb_seed=b'SAME-DTB')
            new_boot = _make_arm64_boot(kernel_seed=b'NEW-K', dtb_seed=b'SAME-DTB')
            dump_gz, _, layout = _make_synthetic_dump(tmp_p, old_boot)
            boot_p = tmp_p / 'boot.img'
            boot_p.write_bytes(new_boot)
            layout_p = tmp_p / 'layout.json'
            layout_p.write_text(json.dumps(layout), encoding='utf-8')
            res = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / 'tools' / 'update_android10_arm64_dump.py'),
                    '--input', str(dump_gz),
                    '--boot', str(boot_p),
                    '--layout', str(layout_p),
                    '--dry-run',
                ],
                capture_output=True, text=True, check=True,
            )
            out = json.loads(res.stdout)
            self.assertEqual(out['status'], 'preflight-passed-no-output-written')
            self.assertEqual(out['mode'], 'boot-only')

    def test_raw_uncompressed_image_on_30mib_boot_slot(self):
        boot_30m = 30 * 1024 * 1024
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            old_boot = _make_arm64_boot(kernel_seed=b'OLD-RAW', dtb_seed=b'DTB30M', raw_kernel=True, boot_size=boot_30m)
            new_boot = _make_arm64_boot(kernel_seed=b'NEW-RAW', dtb_seed=b'DTB30M', raw_kernel=True, boot_size=boot_30m)
            dump_gz, orig_raw, layout = _make_synthetic_dump(tmp_p, old_boot)
            new_boot_p = tmp_p / 'boot30m.img'
            new_boot_p.write_bytes(new_boot)
            out_gz = tmp_p / 'updated_30m.img.gz'

            rep = updater.run_updater(
                input_path=dump_gz,
                output_path=out_gz,
                boot_path=new_boot_p,
                boot_only=True,
                layout=layout,
                skip_fs_space_check=True,
            )
            self.assertFalse(rep['boot']['kernel_compressed'])
            self.assertEqual(rep['boot']['kernel_raw_bytes'], 4096)
            with gzip.open(out_gz, 'rb') as fh:
                out_raw = fh.read()
            bo = next(p for p in layout['partitions'] if p['name'] == 'boot')['offset_bytes']
            self.assertEqual(out_raw[bo:bo + boot_30m], new_boot)
            self.assertEqual(out_raw[:bo], orig_raw[:bo])
            self.assertEqual(out_raw[bo + boot_30m:], orig_raw[bo + boot_30m:])


if __name__ == '__main__':
    unittest.main()
