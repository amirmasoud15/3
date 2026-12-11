"""Host design invariants, not Linux namespace accounting or a QTAGUID fix."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import probe_qtaguid_ledger as model


class QtaguidLedgerPrototypeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which('cc'):
            raise unittest.SkipTest('host compiler cc not installed')
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        cls.executables = [model.compile_model(Path(cls.directory.name), sanitized)[0]
                           for sanitized in (False, True)]

    def execute(self, case):
        for executable in self.executables:
            with self.subTest(mode=executable.name):
                self.assertEqual(model.execute_case(executable, case), {'case': case, 'passed': True})

    def test_same_names_are_isolated_and_old_tickets_do_not_follow_reused_bindings(self):
        self.execute('identity')

    def test_rename_history_and_explicit_resets_conserve_all_four_counters(self):
        self.execute('history')

    def test_drain_waits_for_existing_tickets_without_accepting_new_work(self):
        self.execute('teardown')

    def test_capacity_and_late_counter_failures_do_not_partially_mutate_state(self):
        self.execute('limits')

    def test_binding_ticket_and_namespace_generations_never_wrap_to_old_identity(self):
        self.execute('generations')

    def test_131072_serialized_transitions_per_mode_conserve_device_and_packet_totals(self):
        self.execute('conservation')

    def test_actual_model_report_is_reproducible_but_not_integration_or_hardware_proof(self):
        expected = json.loads((ROOT / 'config/stock-arm32-qtaguid-ledger-prototype.json').read_text())
        self.assertEqual(model.probe(), expected)
        self.assertTrue(expected['prototype_only'])
        self.assertEqual(expected['serialized_randomized_transitions_per_mode'], 131072)
        for flag in ('namespace_fix_integrated', 'kernel_build_performed', 'kernel_feature_enabled',
                     'actual_linux_netns_tested', 'board_runtime_tested', 'ready_for_flash'):
            self.assertFalse(expected[flag])
        for row in expected['sources']:
            self.assertEqual(hashlib.sha256((ROOT / row['path']).read_bytes()).hexdigest(), row['sha256'])
        self.assertTrue(any('UID/tag access control' in line for line in expected['not_implemented']))

    def test_relevant_broken_variants_are_rejected_by_executable_invariants(self):
        original = (ROOT / 'experimental/qtaguid-ledger/ledger.c').read_text()
        mutations = (
            ('lost_namespace_epoch', 'token.epoch != ns->epoch || ', '', 'identity'),
            ('lost_binding_generation', 'item->live && item->generation == token.generation',
             'item->live', 'identity'),
            ('double_raw_snapshot_on_rename', '    item->row = ns->rows++;\n    strcpy',
             '    item->row = ns->rows++;\n    ns->history[item->row].device = raw;\n    strcpy', 'history'),
            ('ticket_not_consumed', '    item->used = false;\n    return QL_OK;',
             '    /* broken: ticket not consumed */\n    return QL_OK;', 'teardown'),
            ('close_ignores_pending', 'if (ns->pending[i].used) return QL_BUSY;',
             'if (false) return QL_BUSY;', 'teardown'),
            ('ticket_generation_wrap', 'ticket->used || ticket->generation == UINT64_MAX',
             'ticket->used', 'generations'),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, old, new, case in mutations:
                with self.subTest(mutation=name):
                    self.assertGreaterEqual(original.count(old), 1)
                    source, binary = root / (name + '.c'), root / name
                    source.write_text(original.replace(old, new))
                    built = subprocess.run([shutil.which('cc'), *model.BASE_FLAGS, '-O2',
                                            '-I', str(ROOT / 'experimental/qtaguid-ledger'),
                                            str(source), str(ROOT / 'tests/qtaguid_ledger_scenarios.c'),
                                            '-o', str(binary)], capture_output=True, text=True, timeout=30)
                    self.assertEqual(built.returncode, 0, built.stderr)
                    ran = subprocess.run([str(binary), case], capture_output=True, text=True, cwd=root, timeout=30)
                    self.assertNotEqual(ran.returncode, 0, 'Broken variant passed: ' + name)
                    self.assertIn('Assertion', ran.stderr)


if __name__ == '__main__':
    unittest.main()
