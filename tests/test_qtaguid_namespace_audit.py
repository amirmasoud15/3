"""Offline exact-function counterexamples; NOT real Linux netns/runtime tests."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import audit_qtaguid_namespace as audit


class QtaguidNamespaceSourceAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((ROOT / 'config/stock-arm32-qtaguid-namespace-audit.json').read_text())
        cls.fixture = ROOT / cls.report['offline_fixture']['path']
        cls.functions = audit.extract_functions(cls.fixture.read_text())

    def test_offline_fixture_and_extracted_bodies_match_recorded_source_audit(self):
        self.assertEqual(hashlib.sha256(self.fixture.read_bytes()).hexdigest(), self.report['offline_fixture']['sha256'])
        self.assertEqual(audit.sha(self.functions.encode()), self.report['original_source']['extracted_functions_sha256'])
        review = json.loads((ROOT / 'config/stock-arm32-qtaguid-source-review.json').read_text())
        source_row = next(row for row in review['candidate']['files'] if row['path'] == 'net/netfilter/xt_qtaguid.c')
        self.assertEqual(self.report['verified_original_file'], source_row)
        self.assertEqual(self.report['commit'], review['candidate']['commit'])
        self.assertEqual(self.report['functions_executed'], list(audit.FUNCTIONS))
        self.assertIn('(C) 2011 Google, Inc', self.fixture.read_text())
        self.assertIn('GNU General Public License version 2', self.fixture.read_text())

    def test_actual_original_functions_reproduce_recorded_host_counterexamples(self):
        if not shutil.which('cc'):
            self.skipTest('host C compiler cc not installed')
        result = audit.run_harness(self.functions)
        self.assertEqual(result, self.report['original_source'])
        observed = result['observations']
        self.assertTrue(observed['second_create_rebinds_active_row'])
        self.assertTrue(observed['packet_for_first_device_updates_other_binding'])
        self.assertTrue(observed['uid_call_boundary_discards_device_identity'])
        self.assertTrue(observed['unregister_first_device_detaches_other_binding'])
        self.assertTrue(observed['renamed_device_packet_misses_old_row'])
        self.assertFalse(observed['renamed_device_binding_detached'])

    def test_current_detach_repairs_cleanup_but_not_create_packet_or_uid_identity(self):
        if not shutil.which('cc'):
            self.skipTest('host C compiler cc not installed')
        manifest = ROOT / 'ports/stock-arm32-droidspaces/qtaguid-passive-cleanup-edits.json'
        edits = json.loads(manifest.read_text())
        # Only the first edit affects these seven functions. The other edits
        # touch a notifier/parameter comment; they are covered by their own
        # host tests and the separately recorded actual ARM32 build evidence.
        self.assertEqual(self.functions.count(edits[0]['old']), 1)
        candidate_functions = self.functions.replace(edits[0]['old'], edits[0]['new'])
        result = audit.run_harness(candidate_functions)
        self.assertEqual(result, self.report['passive_cleanup_candidate'])
        observed = result['observations']
        self.assertFalse(observed['unregister_first_device_detaches_other_binding'])
        self.assertTrue(observed['unregister_first_device_preserves_other_binding'])
        self.assertTrue(observed['renamed_device_binding_detached'])
        for key in ('same_name_devices_share_one_row', 'second_create_rebinds_active_row',
                    'packet_for_first_device_updates_other_binding',
                    'uid_call_boundary_discards_device_identity', 'renamed_device_packet_misses_old_row'):
            self.assertTrue(observed[key], 'Unresolved identity hazard must not be silently marked fixed: ' + key)

    def test_candidate_provenance_is_tied_to_actual_successful_arm32_compile(self):
        evidence = json.loads((ROOT / self.report['candidate_compile_evidence']).read_text())
        self.assertEqual(evidence['overall_run_conclusion'], 'success')
        self.assertEqual(evidence['run_url'], self.report['candidate_compile_run_url'])
        self.assertTrue(evidence['qtaguid-probe']['object_probe_passed'])
        self.assertEqual(self.report['candidate_source_changes'], evidence['qtaguid-probe']['candidate_lifetime_source_edits'])
        manifest = ROOT / 'ports/stock-arm32-droidspaces/qtaguid-passive-cleanup-edits.json'
        self.assertEqual(audit.sha(manifest.read_bytes()), self.report['combined_candidate_edits_sha256'])
        self.assertTrue(all(self.report['identity_paths_unchanged_by_lifetime_candidate'].values()))
        self.assertTrue(all(self.report['static_facts_not_runtime_validation'].values()))
        for flag in ('namespace_fix_applied', 'kernel_feature_enabled', 'runtime_tested', 'ready_for_flash'):
            self.assertFalse(self.report[flag])
        self.assertIn('real tag-tree/permission logic is examined statically only', ' '.join(self.report['limitations']))

    def test_changed_or_symlinked_source_is_rejected_before_any_compilation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'xt_qtaguid.c'
            path.write_text(self.fixture.read_text())  # excerpts are not the original full source
            with patch.object(audit, 'run_harness') as compiled:
                with self.assertRaisesRegex(ValueError, 'source identity mismatch'):
                    audit.audit(path)
                compiled.assert_not_called()
                link = Path(directory) / 'link.c'
                link.symlink_to(path)
                with self.assertRaisesRegex(ValueError, 'regular pinned'):
                    audit.audit(link)
                compiled.assert_not_called()

    def test_ambiguous_missing_or_unterminated_function_rejected(self):
        body = 'static int example(void)\n{\nreturn 0;\n}\n'
        self.assertEqual(audit.extract_function(body, 'example'), body)
        for text in (body + body, '', 'static int example(void)\n{\nreturn 0;\n'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                audit.extract_function(text, 'example')


if __name__ == '__main__':
    unittest.main()
