import hashlib
import json
from pathlib import Path
import tarfile
import unittest

import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import stock_arm64_kernel as arm64_k  # noqa: E402


class Arm64DeliverablesMetadataTests(unittest.TestCase):
    def test_committed_arm64_deliverables_and_clean_repo_metadata(self):
        deliv = ROOT / 'deliverables/stock-arm64-4.9.113'
        manifest = json.loads((deliv / 'manifest.json').read_text(encoding='utf-8'))
        boot_rep = json.loads((deliv / 'aligned-boot-report.json').read_text(encoding='utf-8'))
        build_meta = json.loads((ROOT / 'config/stock-arm64-kernel-build-4.9.113.json').read_text(encoding='utf-8'))
        cov = json.loads((ROOT / 'config/stock-arm64-driver-coverage-4.9.113.json').read_text(encoding='utf-8'))
        clean_meta = json.loads((ROOT / 'config/clean-lineage-arm64-repo-build.json').read_text(encoding='utf-8'))
        defcfg_path = ROOT / 'ports/stock-arm64-droidspaces/gxlx2_p291_droidspaces_arm64_defconfig'

        self.assertEqual(manifest['architecture'], 'arm64')
        self.assertEqual(manifest['kernel_version'], '4.9.113')
        self.assertTrue(manifest['release_tag'].startswith('arm64-4.9.113-gxlx2-'))
        self.assertEqual(manifest['release_tag'], clean_meta['release_tag'])
        self.assertGreaterEqual(manifest['staged_module_count'], 35)
        self.assertFalse(manifest['ready_for_flash'])

        for line in (deliv / 'SHA256SUMS').read_text(encoding='utf-8').splitlines():
            digest, _, fname = line.partition('  ')
            self.assertTrue(digest and fname)
            actual = hashlib.sha256((deliv / fname).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, msg=f'SHA256SUMS mismatch for {fname}')

        img_gz = (deliv / manifest['kernel_file']).read_bytes()
        img_meta = arm64_k.verify_arm64_image_gz(img_gz)
        self.assertEqual(img_meta['text_offset'], arm64_k.EXPECTED_ARM64_TEXT_OFFSET)
        self.assertEqual(img_meta['compressed_sha256'], manifest['kernel_sha256'])
        self.assertEqual(img_meta['uncompressed_sha256'], manifest['kernel_uncompressed_sha256'])

        vmlinux_hdr = (deliv / manifest['vmlinux_header']).read_bytes()
        arm64_k.verify_elf64_aarch64_header(vmlinux_hdr)

        self.assertTrue(boot_rep['readback_verified'])
        self.assertTrue(boot_rep['fits_whole_boot_partition'])
        self.assertLessEqual(boot_rep['boot_used_padded_bytes'], arm64_k.LIMIT)
        self.assertEqual(boot_rep['staged_module_count'], manifest['staged_module_count'])

        expected_mods = {m['name']: m for m in boot_rep['staged_modules']}
        with tarfile.open(deliv / manifest['modules_archive'], 'r:gz') as tf:
            members = [m for m in tf.getmembers() if m.isfile()]
            self.assertEqual(len(members), manifest['staged_module_count'])
            for member in members:
                name = Path(member.name).name
                self.assertIn(name, expected_mods)
                mod_bytes = tf.extractfile(member).read()
                self.assertEqual(hashlib.sha256(mod_bytes).hexdigest(), expected_mods[name]['stripped_sha256'])
                arm64_k.verify_arm64_module(mod_bytes, name, expected_release='4.9.y')

        self.assertTrue(build_meta['external_probes_all_compiled'])
        self.assertEqual(len(build_meta['external-probes']['results']), 6)
        self.assertEqual(cov['active_stock_module_count'], 28)
        self.assertEqual(cov['matched_active_filename_count'], 28)
        self.assertEqual(cov['active_filename_build_coverage_percent'], 100.0)
        self.assertFalse(cov['ready_for_flash'])

        defcfg_sha = hashlib.sha256(defcfg_path.read_bytes()).hexdigest()
        self.assertEqual(clean_meta['branch'], 'lineage-4.9-gxlx2-arm64')
        self.assertEqual(len(clean_meta['commits']), 5)
        self.assertEqual(clean_meta['external_modules_tracked_files'], 696)
        self.assertEqual(clean_meta['defconfig']['defconfig_sha256'], defcfg_sha)
        self.assertTrue(clean_meta['git_fsck_strict_passed'])
        self.assertTrue(clean_meta['bare_push_fsck_verified'])
        self.assertEqual(clean_meta['clean_room_build_verification']['kernel_release'], '4.9.113')
        self.assertEqual(clean_meta['clean_room_build_verification']['stripped_module_count'], manifest['staged_module_count'])
        self.assertTrue(clean_meta['clean_room_build_verification']['readback_verified'])


if __name__ == '__main__':
    unittest.main()
