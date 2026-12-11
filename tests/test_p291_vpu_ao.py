import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import port_p291_vpu_ao as port
import verify_p291_vpu_ao as verify

SOURCE = ROOT / '.cache/board-next' / port.SOURCE
STOCK = ROOT / '.cache/board-next/stock-boot.img'
ELF = ROOT / '.cache/p291-ao/probe.elf'
EMU = importlib.util.find_spec('unicorn') is not None and importlib.util.find_spec('elftools') is not None


class P291AOTests(unittest.TestCase):
    def fixture(self):
        return ('/* before */\nvoid vpu_ao_setb(unsigned int reg)\n{\n old();\n}\n'
                '\nunsigned int vpu_cbus_read(unsigned int reg) { return reg; }\n')

    def test_only_ao_helper_replaced(self):
        original = self.fixture(); changed = port.transform(original)
        self.assertIn(port.REPLACEMENT, changed)
        self.assertTrue(changed.startswith('/* before */\n'))
        self.assertEqual(changed.split('\nunsigned int vpu_cbus_read(')[1], original.split('\nunsigned int vpu_cbus_read(')[1])
        self.assertLess(changed.index('if ((_reg & 3U)'), changed.index('mask ='))
        self.assertLess(changed.index('_start >= 32'), changed.index('_len > 32 - _start'))

    def test_second_application_refused(self):
        with self.assertRaises(ValueError): port.transform(port.transform(self.fixture()))

    def test_existing_report_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / 'keep').write_text('unchanged')
            with self.assertRaises(FileExistsError): port.prepare(root / 'source', root)
            self.assertEqual((root / 'keep').read_text(), 'unchanged')

    def test_protected_nested_symlink_and_parent_traversal_refused(self):
        for kernel, output in (('/ddbr/k', '/tmp/new'), ('/tmp/k', '/dev/new'),
                               ('/tmp/k', '/tmp/k/report'), ('/tmp/../ddbr/k', '/tmp/report'),
                               ('/tmp/k', '/tmp/../dev/report')):
            with self.assertRaises(ValueError): port.prepare(Path(kernel), Path(output))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / 'link').symlink_to(root, target_is_directory=True)
            with self.assertRaises(ValueError): port.prepare(root / 'link' / 'k', root / 'report')

    def test_modified_input_does_not_write_or_create_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); source = root / 'kernel' / port.SOURCE
            source.parent.mkdir(parents=True); source.write_text('not pinned')
            with self.assertRaisesRegex(ValueError, 'Pinned'):
                port.prepare(root / 'kernel', root / 'report')
            self.assertFalse((root / 'report').exists())
            self.assertEqual(source.read_text(), 'not pinned')

    def test_expected_model_boundary_cases(self):
        self.assertEqual(verify.expected((232, 0x12345678, 0, 32), 0xffffffff),
                         [['read', 232], ['write', 232, 0x12345678]])
        self.assertEqual(verify.expected((232, 1, 31, 1), 0),
                         [['read', 232], ['write', 232, 0x80000000]])
        for args in ((1, 1, 1, 1), (0, 0, 0, 0), (232, 1, 32, 1), (232, 1, 31, 2)):
            self.assertEqual(verify.expected(args, 0xffffffff), [])

    @unittest.skipUnless(SOURCE.is_file(), 'pinned source fixture absent')
    def test_probe_contains_exact_hardened_function(self):
        probe = verify.probe_source(SOURCE)
        self.assertIn(verify.extract_helper(port.transform(SOURCE.read_text())), probe)
        self.assertNotIn('1L <<', probe)

    @unittest.skipUnless(ELF.is_file() and STOCK.is_file() and EMU, 'native/stock/emulator fixtures absent')
    def test_complete_native_field_matrix_and_stock_consumer_replays(self):
        report = verify.verify(STOCK, ELF)
        self.assertEqual(report['native_valid_cases_passed'], 2112)
        self.assertEqual(report['native_invalid_cases_passed'], 33)
        self.assertEqual(len(report['stock_valid_case_comparisons']), 5)
        for replays in report['stock_consumer_ao_replays'].values():
            self.assertEqual(len(replays), 10)
            for replay in replays:
                self.assertEqual(replay['native_hardened_calls'], [])
                self.assertEqual([x[0] for x in replay['stock_simulated_accesses']], ['read', 'write'])
        self.assertFalse(report['full_power_iso_parity_proven'])
        self.assertFalse(report['real_mmio_exposed'])
        self.assertFalse(report['hardware_tested'])
        self.assertFalse(report['flash_approved'])

    @unittest.skipUnless(STOCK.is_file() and EMU, 'stock/emulator fixture absent')
    def test_zero_length_stock_call_still_issues_same_value_write(self):
        state = verify.StockAO(STOCK)
        self.assertEqual(state.run((1, 0, 1, 0), 0xa5a55a5a),
                         [['read', 1, 4, 0xa5a55a5a], ['write', 1, 4, 0xa5a55a5a]])


if __name__ == '__main__': unittest.main()
