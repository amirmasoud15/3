"""Fault-inject the combined passive cleanup recipe; never run make/network."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import test_qtaguid_detach_probe_gates as fixtures

ROOT = Path(__file__).resolve().parents[1]
probe = fixtures.probe


class QtaguidPassiveProbeGateTests(unittest.TestCase):
    def test_combined_candidate_cleanup_on_compile_failure_timeout_and_edit_mismatch(self):
        edits = json.loads((ROOT / 'ports/stock-arm32-droidspaces/qtaguid-passive-cleanup-edits.json').read_text())
        original = '\n'.join(row['old'] for row in edits).encode()
        for failure in ('compile', 'timeout', 'edit_mismatch'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                helper = fixtures.QtaguidCandidateProbeIsolationTests()
                kernel, out, work, review, _, prepare_fixture = helper.setup_probe(Path(directory))
                if failure == 'edit_mismatch':
                    # This is still a hash-verified fixture; its exact patch
                    # precondition is wrong. No partial edits may reach make.
                    fixture_source = original.replace(edits[1]['old'].encode(), b'changed notifier fixture')
                else:
                    fixture_source = original
                for row in review['candidate']['files']:
                    if row['path'] == 'net/netfilter/xt_qtaguid.c':
                        row.update(bytes=len(fixture_source),
                                   git_blob=fixtures.git_blob_sha(fixture_source),
                                   sha256=hashlib.sha256(fixture_source).hexdigest())

                def prepared(source, destination):
                    prepare_fixture(source, destination)
                    (destination / 'net/netfilter/xt_qtaguid.c').write_bytes(fixture_source)

                def compile_fixture(*args, **kwargs):
                    staged = (kernel / 'net/netfilter/xt_qtaguid.c').read_text()
                    self.assertIn(edits[1]['new'], staged)
                    self.assertIn(edits[2]['new'], staged)
                    self.assertNotIn(edits[1]['old'], staged)
                    if failure == 'timeout':
                        raise subprocess.TimeoutExpired(args[0], 600)
                    return subprocess.CompletedProcess(args[0], 2, b'error: fixture compile failure\n')

                report = {}
                with patch.object(probe, 'prepare', side_effect=prepared), \
                     patch.object(probe.subprocess, 'run', side_effect=compile_fixture) as compiled:
                    if failure == 'edit_mismatch':
                        with self.assertRaisesRegex(ValueError, 'precondition mismatch'):
                            probe.run_probe(kernel, out, work, review, report, edits)
                        compiled.assert_not_called()
                    elif failure == 'timeout':
                        with self.assertRaises(subprocess.TimeoutExpired):
                            probe.run_probe(kernel, out, work, review, report, edits)
                    else:
                        probe.run_probe(kernel, out, work, review, report, edits)
                        self.assertEqual(report['compile_exit_code'], 2)
                self.assertTrue(report['staged_source_files_removed'])
                self.assertTrue(report['baseline_build_files_unchanged'])
                self.assertEqual((kernel / 'Makefile').read_text(), 'untouched kernel build graph')
                self.assertFalse(report.get('compiled_ARM32_builtin_objects', False))
                if failure != 'edit_mismatch':
                    self.assertEqual(len(report['candidate_lifetime_source_edits']), 3)

    def test_policy_metadata_is_hash_bound_to_recipe_without_claiming_runtime_fix(self):
        candidate = json.loads((ROOT / 'config/stock-arm32-qtaguid-passive-candidate.json').read_text())
        data = (ROOT / candidate['edits']).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), candidate['edits_sha256'])
        changes = candidate['verified_source_changes']
        previous = json.loads((ROOT / 'config/stock-arm32-qtaguid-detach-candidate.json').read_text())
        self.assertEqual(changes[:1], previous['verified_source_change'])
        self.assertEqual(len(changes), 3)
        for before, after in zip(changes, changes[1:]):
            self.assertEqual(before['new_sha256'], after['old_sha256'])
        for flag in ('kernel_feature_enabled', 'linked_into_candidate_kernel',
                     'lifecycle_fix_validated', 'runtime_tested', 'ready_for_flash'):
            self.assertFalse(candidate[flag])
        self.assertIn('include traffic while passive', candidate['policy']['passive_is_not_a_counter_freeze'])
        self.assertTrue(candidate['remaining_integration_gates'])


if __name__ == '__main__':
    unittest.main()
