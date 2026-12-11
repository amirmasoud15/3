"""Completed CI evidence for the passive-cleanup extension, not a runtime test."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from arm32_driver_coverage import coverage


def load(name):
    return json.loads((ROOT / name).read_text())


class QtaguidPassiveCompletedEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = load('config/arm32-probes/48397773942.json')
        cls.previous = load('config/arm32-probes/48394795220.json')['qtaguid-probe']
        cls.probe = cls.build['qtaguid-probe']
        cls.candidate = load('config/stock-arm32-qtaguid-passive-candidate.json')

    def test_actual_ci_source_and_both_objects_passed_compile_and_static_link_preflight(self):
        self.assertEqual(self.build['overall_run_conclusion'], 'success')
        self.assertEqual(self.build['source_recipe_commit'], '2d7388d0848f47f4088ef35394b02ff2c853a128')
        for key in ('build_outcome', 'fit_outcome', 'external_outcome', 'qtaguid_probe_outcome'):
            self.assertEqual(self.build[key], 'success')
        self.assertTrue(self.probe['object_probe_passed'])
        self.assertEqual(self.probe['compile_exit_code'], 0)
        self.assertEqual(self.probe['relocatable_link_exit_code'], 0)
        self.assertEqual(self.probe['distinct_compiler_error_count'], 0)
        self.assertEqual(self.probe['undefined_combined_object_import_count'], 72)
        self.assertEqual(self.probe['imports_missing_from_actual_vmlinux'], [])
        self.assertTrue(self.probe['static_symbol_name_resolution_pass'])
        self.assertEqual(len(self.probe['objects']), 2)
        self.assertTrue(all(row['architecture'] == 'ELF32 EM_ARM' for row in self.probe['objects']))

    def test_compile_uses_exact_three_edit_chain_and_changed_only_main_object(self):
        manifest = ROOT / self.candidate['edits']
        self.assertEqual(hashlib.sha256(manifest.read_bytes()).hexdigest(), self.candidate['edits_sha256'])
        changes = self.probe['candidate_lifetime_source_edits']
        self.assertEqual(changes, self.candidate['verified_source_changes'])
        self.assertEqual(len(changes), 3)
        self.assertEqual(changes[:1], self.previous['candidate_lifetime_source_edits'])
        for before, after in zip(changes, changes[1:]):
            self.assertEqual(before['new_sha256'], after['old_sha256'])
        old = {row['path']: row for row in self.previous['objects']}
        new = {row['path']: row for row in self.probe['objects']}
        self.assertNotEqual(old['net/netfilter/xt_qtaguid.o']['sha256'], new['net/netfilter/xt_qtaguid.o']['sha256'])
        self.assertEqual(old['net/netfilter/xt_qtaguid_print.o'], new['net/netfilter/xt_qtaguid_print.o'])
        self.assertEqual(self.probe['verified_source_files'], self.previous['verified_source_files'])

    def test_no_kernel_image_change_enablement_or_claimed_lifetime_validation(self):
        self.assertEqual(self.probe['baseline_before_sha256'], self.probe['baseline_after_sha256'])
        self.assertEqual(self.probe['baseline_before_sha256'], self.previous['baseline_before_sha256'])
        self.assertTrue(self.probe['baseline_build_files_unchanged'])
        self.assertTrue(self.probe['staged_source_files_removed'])
        self.assertTrue(self.probe['candidate_detach_patch_applied_to_isolated_sources'])
        for key in ('enabled_in_candidate_kernel', 'linked_into_candidate_kernel',
                    'lifecycle_fix_validated', 'runtime_tested', 'ready_for_flash'):
            self.assertFalse(self.probe[key])
        self.assertFalse(self.candidate['lifecycle_fix_validated'])
        self.assertTrue(self.candidate['remaining_integration_gates'])

    def test_no_percentage_inflation_from_passive_cleanup_or_isolated_objects(self):
        result = coverage(self.build, load('config/stock-arm32-live-device.json'))
        self.assertEqual(result['matched_active_filename_count'], 26)
        self.assertEqual(result['active_stock_module_count'], 28)
        self.assertEqual(result['active_filename_build_coverage_percent'], 92.9)
        self.assertEqual(result['missing_active_filenames'], ['hdr10_tmo_alg', 'tb_detect'])
        self.assertIsNone(result['project_completion_percent'])
        self.assertIsNone(result['hardware_functionality_percent'])
        self.assertFalse(result['hardware_equivalence_verified'])
        self.assertFalse(result['ready_for_flash'])


if __name__ == '__main__':
    unittest.main()
