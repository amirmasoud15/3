"""Regression checks on completed CI metadata, not a replacement for that build."""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from arm32_driver_coverage import coverage


class QtaguidCompletedProbeEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = json.loads((ROOT / 'config/arm32-probes/48391365563.json').read_text())
        cls.probe = cls.build['qtaguid-probe']

    def test_completed_actual_run_passed_all_build_stages(self):
        self.assertEqual(self.build['overall_run_conclusion'], 'success')
        self.assertEqual(self.build['source_recipe_commit'], '3d429aaa84f941327c3bb2381a4bf60977084ff7')
        for key in ('build_outcome', 'fit_outcome', 'external_outcome', 'qtaguid_probe_outcome'):
            self.assertEqual(self.build[key], 'success')
        self.assertTrue(self.probe['object_probe_passed'])
        self.assertEqual(self.probe['compile_exit_code'], 0)
        self.assertEqual(self.probe['relocatable_link_exit_code'], 0)
        self.assertEqual(self.probe['distinct_compiler_error_count'], 0)

    def test_two_real_arm_objects_and_72_available_import_names_not_kernel_integration(self):
        self.assertEqual({row['path'] for row in self.probe['objects']}, {
            'net/netfilter/xt_qtaguid.o', 'net/netfilter/xt_qtaguid_print.o'})
        for row in self.probe['objects']:
            self.assertEqual(row['architecture'], 'ELF32 EM_ARM')
            self.assertGreater(row['bytes'], 0)
            self.assertEqual(len(row['sha256']), 64)
        self.assertEqual(self.probe['undefined_combined_object_import_count'], 72)
        self.assertEqual(self.probe['imports_missing_from_actual_vmlinux'], [])
        self.assertTrue(self.probe['static_symbol_name_resolution_pass'])
        for flag in ('enabled_in_candidate_kernel', 'linked_into_candidate_kernel',
                     'lifecycle_fix_applied', 'runtime_tested', 'ready_for_flash'):
            self.assertFalse(self.probe[flag])

    def test_original_sources_and_baseline_build_files_retained(self):
        review = json.loads((ROOT / 'config/stock-arm32-qtaguid-source-review.json').read_text())
        self.assertEqual(self.probe['verified_source_files'], review['candidate']['files'])
        self.assertEqual(self.probe['baseline_before_sha256'], self.probe['baseline_after_sha256'])
        self.assertEqual(set(self.probe['baseline_before_sha256']), {
            '.config', 'vmlinux', 'Module.symvers', 'arch/arm/boot/zImage'})
        self.assertTrue(self.probe['baseline_build_files_unchanged'])
        self.assertTrue(self.probe['staged_source_files_removed'])

    def test_qtaguid_object_probe_does_not_inflate_module_filename_or_hardware_coverage(self):
        live = json.loads((ROOT / 'config/stock-arm32-live-device.json').read_text())
        result = coverage(self.build, live)
        self.assertEqual(result['matched_active_filename_count'], 26)
        self.assertEqual(result['active_filename_build_coverage_percent'], 92.9)
        self.assertEqual(result['missing_active_filenames'], ['hdr10_tmo_alg', 'tb_detect'])
        self.assertIsNone(result['hardware_functionality_percent'])
        self.assertIsNone(result['project_completion_percent'])
        self.assertFalse(result['ready_for_flash'])


if __name__ == '__main__':
    unittest.main()
