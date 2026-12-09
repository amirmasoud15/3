import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class LiveARM32EvidenceTests(unittest.TestCase):
    def test_live_device_and_loaded_module_inventory_are_explicit(self):
        report = json.loads((ROOT / 'config/stock-arm32-live-device.json').read_text())
        self.assertEqual(report['active_dt_id'], 'gxlx2_p291_2g')
        self.assertEqual(report['architecture'], 'armv7l')
        names = report['loaded_module_names']
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(report['loaded_module_count'], len(names))
        self.assertTrue({'wlan_mt76x8_sdio', 'btmtksdio', 'mali', 'decoder_common', 'media_clock'}.issubset(names))
        self.assertFalse(report['ready_for_flash'])
        self.assertNotIn('known_dependencies', report)  # /proc/modules gives used-by, not imports.
        for name, identity in report['selected_module_identity'].items():
            self.assertIn(name, names)
            self.assertRegex(identity['sha256'], r'^[0-9a-f]{64}$')

    def test_algorithm_evidence_does_not_disguise_binary_or_missing_unwinder(self):
        report = json.loads((ROOT / 'config/stock-arm32-algorithm-evidence.json').read_text())
        self.assertFalse(report['ready_for_flash'])
        self.assertFalse(report['runtime_tested'])
        tb = report['tb_detect']
        self.assertFalse(tb['algorithm_implementation_source_available_in_tree'])
        self.assertEqual(tb['algorithm_object_architecture'], 'ELF32 EM_ARM')
        self.assertEqual(tb['imports_missing_from_reference_exports'], ['__aeabi_unwind_cpp_pr1'])
        self.assertEqual(len(tb['verified_files']), 4)
        for row in tb['verified_files']:
            self.assertRegex(row['git_blob'], r'^[0-9a-f]{40}$')
            self.assertRegex(row['sha256'], r'^[0-9a-f]{64}$')
        self.assertFalse(report['hdr10_tmo_alg']['implementation_source_resolved'])

    def test_qtaguid_source_review_does_not_claim_integration_or_accept_zero_counters(self):
        report = json.loads((ROOT / 'config/stock-arm32-qtaguid-source-review.json').read_text())
        self.assertFalse(report['source_integrated'])
        self.assertFalse(report['compile_tested'])
        self.assertFalse(report['runtime_tested'])
        self.assertFalse(report['ready_for_flash'])
        self.assertFalse(report['droidspaces_patch_review']['blind_application_accepted'])
        self.assertEqual(len(report['candidate']['files']), 5)
        self.assertRegex(report['candidate']['commit'], r'^[0-9a-f]{40}$')
        for row in report['candidate']['files']:
            self.assertRegex(row['git_blob'], r'^[0-9a-f]{40}$')
            self.assertRegex(row['sha256'], r'^[0-9a-f]{64}$')
        self.assertFalse(report['candidate']['unloading_supported_by_original_source'])

    def test_source_candidates_are_pinned_not_claimed_compatible(self):
        report = json.loads((ROOT / 'config/stock-arm32-driver-sources.json').read_text())
        self.assertFalse(report['ready_for_flash'])
        for candidate in report['candidates']:
            self.assertRegex(candidate['commit'], r'^[0-9a-f]{40}$')
            self.assertTrue(candidate['caveat'])
        self.assertIn('0x7608', report['candidates'][0]['evidence'])


if __name__ == '__main__':
    unittest.main()
