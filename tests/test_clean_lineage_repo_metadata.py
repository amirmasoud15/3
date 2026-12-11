import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class CleanLineageRepoMetadataTests(unittest.TestCase):
    def test_committed_defconfig_and_clean_repo_build_metadata(self):
        build_path = ROOT / 'config/clean-lineage-repo-build.json'
        defcfg_path = ROOT / 'ports/stock-arm32-droidspaces/gxlx2_p291_droidspaces_defconfig'
        self.assertTrue(build_path.is_file())
        self.assertTrue(defcfg_path.is_file())

        meta = json.loads(build_path.read_text(encoding='utf-8'))
        defcfg_bytes = defcfg_path.read_bytes()
        defcfg_sha = hashlib.sha256(defcfg_bytes).hexdigest()

        self.assertEqual(meta['branch'], 'lineage-4.9-gxlx2')
        self.assertEqual(meta['history_mode'], 'clean-base')
        self.assertEqual(meta['upstream_repository'], 'LineageOS/android_kernel_amlogic_linux-4.9-pie')
        self.assertEqual(meta['upstream_commit'], '01f2925df36b70f0c250f9636ad811ee2d1e8bac')
        self.assertEqual(meta['verified_kernel_files'], 129)
        self.assertEqual(meta['external_modules_verified_manifest_files'], 25)
        self.assertGreater(meta['external_modules_tracked_files'], 600)
        self.assertEqual(len(meta['commits']), 5)
        self.assertTrue(meta['git_fsck_strict_passed'])
        self.assertTrue(meta['bare_push_fsck_verified'])

        self.assertTrue(meta['defconfig']['ok'])
        self.assertEqual(len(defcfg_bytes), meta['defconfig']['defconfig_bytes'])
        self.assertEqual(defcfg_sha, meta['defconfig']['defconfig_sha256'])
        self.assertEqual(meta['defconfig']['verified_target_symbols'], 4545)

        clean_build = meta['clean_room_build_verification']
        self.assertTrue(clean_build['clean_room_bundle_cloned'])
        self.assertTrue(clean_build['bare_repo_receive_fsck_push_ok'])
        self.assertTrue(clean_build['git_status_clean_after_build'])
        self.assertEqual(clean_build['kernel_release'], '4.9.113')
        self.assertEqual(clean_build['staged_module_count'], 38)
        self.assertTrue(clean_build['staged_modules_match_deliverables'])
        self.assertTrue(clean_build['boot_fit_readback_verified'])
        self.assertLessEqual(clean_build['boot_used_padded_bytes'], 16777216)


if __name__ == '__main__':
    unittest.main()
