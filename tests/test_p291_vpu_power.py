import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import port_p291_vpu_power as port
import trace_p291_vpu_power as trace

STOCK = ROOT / '.cache/board-next/stock-boot.img'
ENABLED = ROOT / '.cache/p291-power/enabled.elf'
DISABLED = ROOT / '.cache/p291-power/disabled.elf'
EMU = importlib.util.find_spec('unicorn') is not None and importlib.util.find_spec('elftools') is not None


class P291PowerTests(unittest.TestCase):
    def fixture(self):
        return ('#include <linux/init.h>\nvoid vpu_power_on(void)\n{\n\tother();\n}\n'
                'void vpu_power_off(void)\n{\n\tdown();\n\tif (vpu_debug_print_flag)\n\t\tlog();\n}\n'), 'menu "VPU"\nendmenu\n'

    def test_only_power_off_gets_tail_and_power_on_is_unchanged(self):
        source, config = self.fixture()
        changed, changed_config = port.transform(source, config)
        self.assertEqual(port.function(source, 'vpu_power_on'), port.function(changed, 'vpu_power_on'))
        self.assertIn(port.TAIL, changed)
        self.assertLess(changed.index('HHI_VAPBCLK_CNTL'), changed.index('HHI_VPU_CLK_CNTL'))
        self.assertIn('default n', changed_config)
        self.assertIn('depends on AMLOGIC_VPU && ARM64 && OF', changed_config)
        self.assertEqual(changed_config.count('endmenu'), 1)

    def test_gate_uses_exact_id_not_prefix_ram_or_generic_gxl(self):
        self.assertIn('!IS_ENABLED(CONFIG_AMLOGIC_P291_VPU_POWER_PORT)', port.HELPER)
        self.assertIn('!strcmp(dt_id, "gxlx2_p291_2g")', port.HELPER)
        self.assertNotIn('strncmp', port.HELPER)
        self.assertNotIn('VPU_CHIP_GXL', port.HELPER)
        self.assertIn('return false', port.HELPER)

    def test_duplicate_application_refused(self):
        source, config = self.fixture(); changed, changed_config = port.transform(source, config)
        with self.assertRaises(ValueError): port.transform(changed, changed_config)

    def test_changed_or_ambiguous_anchors_refused(self):
        source, config = self.fixture()
        for text, kconfig in ((source.replace('#include <linux/init.h>\n', ''), config),
                              (source, config + 'endmenu\n'),
                              (source.replace('\n\tif (vpu_debug_print_flag)\n', ''), config)):
            with self.assertRaises(ValueError): port.transform(text, kconfig)

    def test_existing_report_and_symlink_outputs_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / 'keep').write_text('original')
            with self.assertRaises(FileExistsError): port.prepare(root / 'boot', root / 'source', root)
            self.assertEqual((root / 'keep').read_text(), 'original')
            link = root / 'link'; link.symlink_to(root, target_is_directory=True)
            with self.assertRaises(ValueError): port.prepare(root / 'boot', root / 'source', link / 'new')

    def test_protected_work_paths_refused(self):
        for source, output in (('/ddbr/kernel', '/tmp/report'), ('/tmp/k', '/dev/report'), ('/tmp/k', '/tmp/k/report')):
            with self.assertRaises(ValueError): port.prepare(Path('/absent'), Path(source), Path(output))

    @unittest.skipUnless(STOCK.is_file() and ENABLED.is_file() and DISABLED.is_file() and EMU, 'native/stock/emulator fixtures absent')
    def test_all_16_native_gate_cases_and_stock_tail(self):
        report = trace.compare(STOCK, ENABLED, DISABLED)
        self.assertEqual(report['native_gate_cases_passed'], 16)
        self.assertEqual(report['two_tail_writes_verified'], [
            ['vpu_hiu_setb', 125, 0, 8, 1], ['vpu_hiu_setb', 111, 0, 8, 1]])
        for value in report['traces'].values():
            self.assertTrue(value['non_ao_register_calls_equal_with_stage_enabled'])
            self.assertFalse(value['full_register_and_delay_trace_equal'])
        for key in ('power_iso_parity_proven', 'full_kernel_link_verified', 'hardware_tested', 'flash_approved'):
            self.assertFalse(report[key])

    @unittest.skipUnless(STOCK.is_file() and EMU, 'stock/emulator fixture absent')
    def test_stock_iso_layout_overrun_observed_not_repaired(self):
        result = trace.run_stock(STOCK, 'vpu_power_off')
        self.assertTrue(result['outside_table_reads'])
        self.assertTrue(any(event[0] == 'vpu_ao_setb' and event[4] == 0 for event in result['events']))
        self.assertTrue(all(event['offset'] + event['bytes'] > 40 for event in result['outside_table_reads']))
        self.assertTrue(all(event['offset'] + event['bytes'] <= 100 for event in result['iso_table_reads']))

    @unittest.skipUnless(ENABLED.is_file() and EMU, 'native fixture absent')
    def test_unknown_function_or_dt_fixture_is_not_executed(self):
        machine = trace.NativePower(ENABLED.read_bytes())
        for name, mode in (('other_function', 0), ('vpu_power_off', 42)):
            with self.assertRaises(ValueError): machine.run(name, mode)

    @unittest.skipUnless(ENABLED.is_file() and EMU, 'native fixture absent')
    def test_wrong_machine_refused(self):
        raw = bytearray(ENABLED.read_bytes()); raw[18:20] = (62).to_bytes(2, 'little')
        with self.assertRaisesRegex(ValueError, 'AArch64'): trace.NativePower(bytes(raw))

    @unittest.skipUnless((ROOT / '.cache/board-next/drivers/amlogic/media/common/vpu/vpu_power_init.c').is_file(), 'source fixture absent')
    def test_probe_uses_the_actual_patched_function_text(self):
        source = (ROOT / '.cache/board-next' / port.SOURCE).read_text()
        changed, _ = port.transform(source, 'endmenu\n')
        emitted = trace.probe_source(ROOT / '.cache/board-next', True)
        self.assertIn(port.function(changed, 'vpu_power_off'), emitted)
        self.assertIn(port.function(source, 'vpu_power_on'), emitted)


if __name__ == '__main__': unittest.main()
