"""Keep completed host-CI claims distinct from artifact/kernel/runtime evidence."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class QtaguidNamespaceHostEvidenceTests(unittest.TestCase):
    def test_completed_host_ci_report_hash_and_recorded_check_are_consistent(self):
        evidence = json.loads((ROOT / 'config/qtaguid-audits/48410301802.json').read_text())
        self.assertEqual(evidence['overall_run_conclusion'], 'success')
        self.assertEqual(evidence['source_recipe_commit'], '3372d3de65d8aabe1f4871e92aa78624c35c56ea')
        report = (ROOT / evidence['audit_report']).read_bytes()
        self.assertEqual(hashlib.sha256(report).hexdigest(), evidence['committed_audit_report_sha256'])
        self.assertTrue(evidence['json_equality_assertion_in_CI_passed'])
        steps = [step for job in evidence['jobs'] for step in job['steps']]
        self.assertTrue(any(step['name'] == 'Execute original and compiled-candidate function counterexamples, not real netns'
                            and step['conclusion'] == 'success' for step in steps))

    def test_host_audit_is_not_another_kernel_build_or_independent_artifact_verification(self):
        evidence = json.loads((ROOT / 'config/qtaguid-audits/48410301802.json').read_text())
        for flag in ('independent_downloaded_artifact_verified', 'kernel_build_performed',
                     'namespace_fix_applied', 'kernel_feature_enabled', 'runtime_tested', 'ready_for_flash'):
            self.assertFalse(evidence[flag])
        self.assertIn('no independent byte-for-byte', evidence['artifact_verification_limit'])
        coverage = json.loads((ROOT / 'config/stock-arm32-driver-coverage.json').read_text())
        self.assertEqual(coverage['active_filename_build_coverage_percent'], 92.9)
        self.assertIsNone(coverage['project_completion_percent'])
        self.assertIsNone(coverage['hardware_functionality_percent'])


if __name__ == '__main__':
    unittest.main()
