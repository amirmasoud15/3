"""Compare completed isolated candidate build evidence to its original baseline."""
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


class QtaguidCandidateCompletedEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = load('config/arm32-probes/48394795220.json')
        cls.original = load('config/arm32-probes/48391365563.json')['qtaguid-probe']
        cls.probe = cls.build['qtaguid-probe']
        cls.candidate = load('config/stock-arm32-qtaguid-detach-candidate.json')

    def test_actual_candidate_build_completed_successfully(self):
        self.assertEqual(self.build['overall_run_conclusion'], 'success')
        self.assertEqual(self.build['source_recipe_commit'], 'ab9a3056306e5fda7daafff1a16000fd0045f68a')
        for key in ('build_outcome', 'fit_outcome', 'external_outcome', 'qtaguid_probe_outcome'):
            self.assertEqual(self.build[key], 'success')
        self.assertTrue(self.probe['object_probe_passed'])
        self.assertEqual(self.probe['compile_exit_code'], 0)
        self.assertEqual(self.probe['relocatable_link_exit_code'], 0)
        self.assertEqual(self.probe['distinct_compiler_error_count'], 0)
        self.assertEqual(self.probe['undefined_combined_object_import_count'], 72)
        self.assertEqual(self.probe['imports_missing_from_actual_vmlinux'], [])

    def test_only_reviewed_source_edit_is_recorded_and_candidate_object_really_changed(self):
        manifest = ROOT / self.candidate['edits']
        self.assertEqual(hashlib.sha256(manifest.read_bytes()).hexdigest(), self.candidate['edits_sha256'])
        changes = self.probe['candidate_lifetime_source_edits']
        self.assertEqual(changes, self.candidate['verified_source_change'])
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]['file'], 'net/netfilter/xt_qtaguid.c')
        original_rows = {row['path']: row for row in self.original['verified_source_files']}
        self.assertEqual(changes[0]['old_sha256'], original_rows[changes[0]['file']]['sha256'])
        original_objects = {row['path']: row for row in self.original['objects']}
        candidate_objects = {row['path']: row for row in self.probe['objects']}
        self.assertNotEqual(candidate_objects['net/netfilter/xt_qtaguid.o']['sha256'],
                            original_objects['net/netfilter/xt_qtaguid.o']['sha256'])
        self.assertEqual(candidate_objects['net/netfilter/xt_qtaguid_print.o'],
                         original_objects['net/netfilter/xt_qtaguid_print.o'])
        self.assertEqual(self.probe['verified_source_files'], self.original['verified_source_files'])

    def test_no_candidate_kernel_artifact_changes_or_feature_enablement(self):
        self.assertEqual(self.probe['baseline_before_sha256'], self.probe['baseline_after_sha256'])
        self.assertEqual(self.probe['baseline_before_sha256'], self.original['baseline_before_sha256'])
        self.assertTrue(self.probe['baseline_build_files_unchanged'])
        self.assertTrue(self.probe['staged_source_files_removed'])
        self.assertTrue(self.probe['candidate_detach_patch_applied_to_isolated_sources'])
        for flag in ('enabled_in_candidate_kernel', 'linked_into_candidate_kernel',
                     'lifecycle_fix_validated', 'runtime_tested', 'ready_for_flash'):
            self.assertFalse(self.probe[flag])
        self.assertFalse(self.candidate['lifecycle_fix_validated'])
        self.assertTrue(any('passive' in issue for issue in self.candidate['does_not_solve']))

    def test_filename_coverage_remains_26_of_28_not_hardware_completion(self):
        result = coverage(self.build, load('config/stock-arm32-live-device.json'))
        self.assertEqual(result['matched_active_filename_count'], 26)
        self.assertEqual(result['active_filename_build_coverage_percent'], 92.9)
        self.assertEqual(result['missing_active_filenames'], ['hdr10_tmo_alg', 'tb_detect'])
        self.assertIsNone(result['hardware_functionality_percent'])
        self.assertIsNone(result['project_completion_percent'])
        self.assertFalse(result['ready_for_flash'])


if __name__ == '__main__':
    unittest.main()
