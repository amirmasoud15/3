import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(ROOT / 'tests'))

import build_ddbr_boot_from_git as builder  # noqa: E402
import patch_emmc_boot_dump as patcher  # noqa: E402
from test_align_arm32_ramdisk_boot import (  # noqa: E402
    _build_synthetic_stock_boot,
    _make_elf32_exec,
    _make_elf32_ko,
)
from test_patch_emmc_boot_dump import _make_synthetic_emmc_layout_and_raw  # noqa: E402


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _make_deliverables_bundle(dest_dir, zimage_bytes, modules_map):
    dest_dir.mkdir(parents=True, exist_ok=True)
    z_name = 'kernel-ARM32-EXPERIMENTAL.zImage'
    (dest_dir / z_name).write_bytes(zimage_bytes)

    tar_path = dest_dir / 'modules-ARM32-stripped.tar.gz'
    staged_rows = []
    with tarfile.open(tar_path, 'w:gz') as tar:
        for name in sorted(modules_map):
            data = modules_map[name]
            info = tarfile.TarInfo(name=f'lib/modules/{name}')
            info.size = len(data)
            info.uid = info.gid = info.mtime = 0
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
            staged_rows.append({
                'name': name,
                'stripped_bytes': len(data),
                'stripped_sha256': _sha256(data),
            })

    uts_path = dest_dir / 'utsrelease.h'
    uts_path.write_text('#define UTS_RELEASE "4.9.113"\n#define UTS_RELEASEY "4.9.y"\n', encoding='utf-8')

    vmlinux_hdr = dest_dir / 'vmlinux-elf32-header.bin'
    vmlinux_hdr.write_bytes(_make_elf32_exec(e_machine=40, e_type=2)[:52])

    boot_rep_path = dest_dir / 'aligned-boot-report.json'
    boot_rep = {
        'staged_module_count': len(staged_rows),
        'staged_modules': staged_rows,
        'expected_kernel_release': '4.9.y',
    }
    boot_rep_path.write_text(json.dumps(boot_rep, indent=2) + '\n', encoding='utf-8')

    manifest = {
        'kernel_version': '4.9.113',
        'source_run_id': 'test-run',
        'kernel_file': z_name,
        'kernel_sha256': _sha256(zimage_bytes),
        'modules_archive': 'modules-ARM32-stripped.tar.gz',
        'modules_archive_sha256': _sha256(tar_path.read_bytes()),
        'utsrelease_header': 'utsrelease.h',
        'utsrelease_header_sha256': _sha256(uts_path.read_bytes()),
        'vmlinux_header': 'vmlinux-elf32-header.bin',
        'vmlinux_header_sha256': _sha256(vmlinux_hdr.read_bytes()),
        'boot_report': 'aligned-boot-report.json',
        'boot_report_sha256': _sha256(boot_rep_path.read_bytes()),
    }
    (dest_dir / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')

    sums = []
    for p in sorted(dest_dir.iterdir()):
        if p.is_file() and p.name != 'SHA256SUMS':
            sums.append(f'{_sha256(p.read_bytes())}  {p.name}\n')
    (dest_dir / 'SHA256SUMS').write_text(''.join(sums), encoding='utf-8')


class BuildDdbrBootFromGitTest(unittest.TestCase):
    def test_end_to_end_reconstructs_boot_and_patches_emmc_dump(self):
        stock_boot, _, _ = _build_synthetic_stock_boot()
        _, new_zimage, _ = _build_synthetic_stock_boot(zimage_size=8192)
        mods = {
            'decoder_common.ko': _make_elf32_ko(),
            'wlan_mt76x8_sdio.ko': _make_elf32_ko(),
        }
        layout, raw_dump, boot_off = _make_synthetic_emmc_layout_and_raw(stock_boot)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            deliv = root / 'deliverables'
            _make_deliverables_bundle(deliv, new_zimage, mods)

            backup_gz = root / 'BACKUP-arm-64-emmc.img.gz'
            with gzip.open(backup_gz, 'wb', compresslevel=1) as gz:
                gz.write(raw_dump)

            dry = builder.build_from_git(
                deliverables_dir=deliv,
                backup_path=backup_gz,
                layout=layout,
                allow_fixture=True,
                dry_run=True,
            )
            self.assertEqual(dry['status'], 'dry-run-verified')
            self.assertEqual(dry['staged_module_count'], 2)
            self.assertFalse(dry['ready_for_flash'])
            self.assertFalse(dry['device_tested'])

            boot_out = root / 'boot-ARM32-4.9.113.img'
            dump_out = root / 'BACKUP-arm-64-emmc-4.9.113.img.gz'
            res = builder.build_from_git(
                deliverables_dir=deliv,
                backup_path=backup_gz,
                boot_output_path=boot_out,
                dump_output_path=dump_out,
                layout=layout,
                allow_fixture=True,
                dry_run=False,
            )
            self.assertEqual(res['status'], 'built-from-git')
            self.assertTrue(res['readback_verified'])
            self.assertFalse(res['ready_for_flash'])
            self.assertTrue(boot_out.is_file())
            self.assertTrue(dump_out.is_file())
            self.assertTrue((root / 'boot-ARM32-4.9.113.img.sha256').is_file())
            self.assertTrue((root / 'BACKUP-arm-64-emmc-4.9.113.img.gz.report.json').is_file())

            with gzip.open(dump_out, 'rb') as gz:
                patched_raw = gz.read()
            self.assertEqual(len(patched_raw), len(raw_dump))
            self.assertEqual(patched_raw[:boot_off], raw_dump[:boot_off])
            self.assertEqual(patched_raw[boot_off + patcher.BOOT_LIMIT:], raw_dump[boot_off + patcher.BOOT_LIMIT:])
            self.assertEqual(patched_raw[boot_off:boot_off + patcher.BOOT_LIMIT], boot_out.read_bytes())

    def test_rejects_tampered_deliverable_sha256(self):
        stock_boot, new_zimage, _ = _build_synthetic_stock_boot()
        mods = {'decoder_common.ko': _make_elf32_ko()}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            deliv = root / 'deliverables'
            _make_deliverables_bundle(deliv, new_zimage, mods)
            zpath = deliv / 'kernel-ARM32-EXPERIMENTAL.zImage'
            zdata = bytearray(zpath.read_bytes())
            zdata[-1] ^= 0xFF
            zpath.write_bytes(bytes(zdata))

            boot_in = root / 'stock-boot.img'
            boot_in.write_bytes(stock_boot)

            with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
                builder.build_from_git(
                    deliverables_dir=deliv,
                    boot_input_path=boot_in,
                    allow_fixture=True,
                    dry_run=True,
                )

    def test_rejects_unsafe_tar_member_and_same_output_paths(self):
        stock_boot, new_zimage, _ = _build_synthetic_stock_boot()
        mods = {'decoder_common.ko': _make_elf32_ko()}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            deliv = root / 'deliverables'
            _make_deliverables_bundle(deliv, new_zimage, mods)

            # Replace modules tar with a symlink member and update its manifest digest
            tar_path = deliv / 'modules-ARM32-stripped.tar.gz'
            with tarfile.open(tar_path, 'w:gz') as tar:
                sym = tarfile.TarInfo(name='lib/modules/decoder_common.ko')
                sym.type = tarfile.SYMTYPE
                sym.linkname = '/etc/passwd'
                tar.addfile(sym)
            manifest = json.loads((deliv / 'manifest.json').read_text())
            manifest['modules_archive_sha256'] = _sha256(tar_path.read_bytes())
            (deliv / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
            (deliv / 'SHA256SUMS').unlink()

            boot_in = root / 'stock-boot.img'
            boot_in.write_bytes(stock_boot)

            with self.assertRaisesRegex(ValueError, 'Non-regular archive member forbidden'):
                builder.build_from_git(
                    deliverables_dir=deliv,
                    boot_input_path=boot_in,
                    allow_fixture=True,
                    dry_run=True,
                )

            with self.assertRaisesRegex(ValueError, 'distinct paths'):
                builder.build_from_git(
                    deliverables_dir=deliv,
                    backup_path=root / 'dummy.img.gz',
                    boot_output_path=root / 'same.out',
                    dump_output_path=root / 'same.out',
                )

    def test_committed_49113_deliverables_and_edited_source_integrity(self):
        deliv = ROOT / 'deliverables/stock-arm32-4.9.113'
        src_dir = ROOT / 'source/stock-arm32-4.9.113'
        with tempfile.TemporaryDirectory() as td:
            bundle = builder.load_and_verify_deliverables(deliv, Path(td))
            self.assertEqual(bundle['uts_release'], '4.9.113')
            self.assertEqual(bundle['vermagic_prefix'], '4.9.y')
            self.assertEqual(bundle['module_count'], 38)
            self.assertEqual(
                bundle['manifest']['expected_aligned_boot_sha256'],
                'd50e492964291cbebd539a47515167e86d4090f42cf20a7d1585c487e8110631',
            )

        manifest = json.loads((src_dir / 'SOURCE-MANIFEST.json').read_text(encoding='utf-8'))
        self.assertEqual(manifest['kernel_version'], '4.9.113')
        self.assertEqual(manifest['kernel_edited_file_count'], len(manifest['kernel_files']))
        self.assertGreater(manifest['kernel_edited_file_count'], 100)
        for row in manifest['kernel_files']:
            p = src_dir / 'kernel' / row['path']
            self.assertTrue(p.is_file(), f'Missing edited kernel file: {row["path"]}')
            self.assertEqual(_sha256(p.read_bytes()), row['sha256'])
        for pid, meta in manifest['external_modules'].items():
            for row in meta['files']:
                p = src_dir / 'external-modules' / pid / row['path']
                self.assertTrue(p.is_file(), f'Missing edited external file: {pid}/{row["path"]}')
                self.assertEqual(_sha256(p.read_bytes()), row['sha256'])


if __name__ == '__main__':
    unittest.main()
