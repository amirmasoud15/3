"""Offline tests for tools/stock_alignment.py.

The tool is a gate: every config difference between our ARM32 build and the
extracted stock config must carry a recorded reason. These tests cover the
classification branches, redaction, refusal paths and the committed evidence
pair, without needing a kernel tree, a board or the network.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/stock_alignment.py'
sys.path.insert(0, str(ROOT / 'tools'))
import stock_alignment as a  # noqa: E402

STOCK = """CONFIG_ARM=y
CONFIG_NAMESPACES=n
CONFIG_ANDROID_PARANOID_NETWORK=y
CONFIG_RESET_MESON=y
CONFIG_LOCALVERSION=""
CONFIG_LOCALVERSION_AUTO=y
CONFIG_AMLOGIC_USER_FAULT=y
CONFIG_AMLOGIC_LCD_SPI=n
CONFIG_NETFILTER_XT_MATCH_QTAGUID=y
CONFIG_KS8851_MLL=n
"""

TARGET = """CONFIG_ARM=y
CONFIG_NAMESPACES=y
CONFIG_ANDROID_PARANOID_NETWORK=n
CONFIG_RESET_MESON=n
CONFIG_LOCALVERSION="-arena-a32-ds-exp"
CONFIG_LOCALVERSION_AUTO=n
CONFIG_AMLOGIC_USER_FAULT=y
CONFIG_OVERLAY_FS=y
"""

CONTAINER = 'CONFIG_NAMESPACES=y\nCONFIG_OVERLAY_FS=y\n'
ADAPTATIONS = 'CONFIG_AMLOGIC_USER_FAULT=y\nCONFIG_RESET_MESON=y\n'


def classify(stock=STOCK, target=TARGET, requested=None, symbols=None):
    return a.alignment(stock, target, requested or {}, symbols)


class StockAlignmentTests(unittest.TestCase):
    def test_classes_are_assigned_from_recorded_reasons(self):
        report = classify(requested={'CONFIG_NAMESPACES': 'container.config',
                                     'CONFIG_OVERLAY_FS': 'container.config'})
        by_symbol = {c['symbol']: c['class'] for c in report['changes']}
        self.assertEqual(by_symbol['CONFIG_NAMESPACES'], 'container_required')
        self.assertEqual(by_symbol['CONFIG_ANDROID_PARANOID_NETWORK'],
                         'security_tradeoff')
        self.assertEqual(by_symbol['CONFIG_RESET_MESON'], 'driver_variant')
        self.assertEqual(by_symbol['CONFIG_LOCALVERSION'], 'build_identity')
        self.assertEqual(by_symbol['CONFIG_LOCALVERSION_AUTO'], 'build_identity')
        self.assertEqual(report['unexpected_count'], 0)

    def test_unexplained_change_turns_the_gate_red(self):
        report = classify(stock='CONFIG_ARM=y\nCONFIG_FOO=y\n',
                          target='CONFIG_ARM=y\nCONFIG_FOO=n\n')
        self.assertEqual(report['unexpected_count'], 1)
        self.assertFalse(report['config_alignment_without_source_edit'])

    def test_missing_symbol_is_reported_as_unavailable_only_with_a_source(self):
        without = classify()
        self.assertNotIn('unavailable_in_source', {s['class'] for s in without['stock_only_symbols']})
        with_source = classify(symbols={'ARM_UNWIND', 'KS8851_MLL'})
        classes = {s['symbol']: s['class'] for s in with_source['stock_only_symbols']}
        self.assertEqual(classes['CONFIG_AMLOGIC_LCD_SPI'], 'unavailable_in_source')
        self.assertEqual(classes['CONFIG_KS8851_MLL'], 'off_in_target')
        self.assertEqual(classes['CONFIG_NETFILTER_XT_MATCH_QTAGUID'],
                         'unavailable_in_source')

    def test_string_values_are_redacted(self):
        report = classify(stock='CONFIG_ARM=y\nCONFIG_CMDLINE="secret-board"\n',
                          target='CONFIG_ARM=y\nCONFIG_CMDLINE="other-secret"\n')
        self.assertNotIn('secret', json.dumps(report))
        cmdline = next(c for c in report['changes']
                       if c['symbol'] == 'CONFIG_CMDLINE')
        self.assertIn('redacted_string_sha256', cmdline['target'])

    def test_percentages_ignore_symbols_missing_on_either_side(self):
        report = classify()
        self.assertEqual(report['shared_symbols'], 7)
        self.assertEqual(report['changed_shared_symbols'], 5)
        self.assertAlmostEqual(report['equal_shared_percent'],
                               100.0 * 2 / 7, places=3)

    def test_hard_gaps_are_stated_and_not_fixable_by_config(self):
        gaps = ' '.join(classify()['hard_gaps_not_fixable_by_config'])
        self.assertIn('4.9.113', gaps)
        self.assertIn('QTAGUID', gaps)

    def test_hard_gaps_describe_an_equal_version_base_honestly(self):
        report = a.alignment(STOCK, TARGET, {}, None, version='4.9.113',
                             stock_version='4.9.113', qtaguid_native=True)
        gaps = ' '.join(report['hard_gaps_not_fixable_by_config'])
        self.assertEqual(report['source_version'], '4.9.113')
        self.assertIn('also 4.9.113', gaps)
        self.assertIn('CRCs', gaps)
        self.assertIn('exists in this base', gaps)
        self.assertNotIn('is absent from this source', gaps)

    def test_hard_gaps_name_the_symbols_this_base_is_missing(self):
        report = a.alignment(STOCK, TARGET, {}, {'ARM', 'NAMESPACES'},
                             version='4.9.113', stock_version='4.9.113')
        gaps = report['hard_gaps_not_fixable_by_config']
        absent = report['stock_only_symbols']
        named = [s['symbol'] for s in absent if s['class'] == 'unavailable_in_source']
        self.assertTrue(named)
        self.assertIn(', '.join(named), ' '.join(gaps))
        self.assertIn('do not exist as symbols in this tree', ' '.join(gaps))

    def test_source_version_is_read_from_the_kernel_makefile(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, 'Makefile').write_text('VERSION = 4\nPATCHLEVEL = 9\nSUBLEVEL = 113\n')
            self.assertEqual(a.source_version(tmp), '4.9.113')
            Path(tmp, 'Makefile').write_text('NAME = nothing\n')
            self.assertIsNone(a.source_version(tmp))
        self.assertIsNone(a.source_version(None))

    def test_kconfig_symbols_detects_both_config_and_menuconfig(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, 'Kconfig').write_text(
                'config FOO_BAR\n\tbool "foo"\nmenuconfig BAZ_QUX\n\tbool "baz"\n')
            self.assertEqual(a.kconfig_symbols(tmp), {'FOO_BAR', 'BAZ_QUX'})

    def test_promptless_kconfig_default_is_classified_without_unexpected_drift(self):
        report = classify(
            stock='CONFIG_ARM=y\nCONFIG_INIT_ENV_ARG_LIMIT=32\n',
            target='CONFIG_ARM=y\nCONFIG_INIT_ENV_ARG_LIMIT=64\n')
        self.assertEqual(report['unexpected_count'], 0)
        self.assertEqual(report['changes'][0]['class'], 'kconfig_default')


class CommandLineTests(unittest.TestCase):
    def run_tool(self, *args):
        return subprocess.run([sys.executable, str(TOOL), *args],
                              capture_output=True, text=True, timeout=120)

    def test_committed_evidence_pair_has_no_unexplained_difference(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'alignment.json'
            result = self.run_tool(
                '--stock', str(ROOT / 'deliverables/stock-arm32/STOCK-REDACTED.config'),
                '--target', str(ROOT / 'deliverables/stock-arm32/TARGET-REDACTED.config'),
                '--requested',
                str(ROOT / 'ports/stock-arm32-droidspaces/container.config'),
                str(ROOT / 'ports/stock-arm32-droidspaces/stock-adaptations.config'),
                '--output', str(out))
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(out.read_text())
            self.assertEqual(report['unexpected_count'], 0)
            self.assertGreater(report['equal_shared_percent'], 99.0)
            self.assertFalse(report['scope'].lower().startswith('equivalence'))

    def test_existing_report_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            stock = Path(tmp) / 'stock.config'
            target = Path(tmp) / 'target.config'
            stock.write_text(STOCK)
            target.write_text(TARGET)
            out = Path(tmp) / 'report.json'
            out.write_text('{}')
            result = self.run_tool('--stock', str(stock), '--target', str(target),
                                   '--output', str(out))
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(out.read_text(), '{}')

    def test_missing_input_fails_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_tool('--stock', str(Path(tmp) / 'absent.config'),
                                   '--target', str(Path(tmp) / 'absent2.config'),
                                   '--output', str(Path(tmp) / 'out.json'))
            self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
