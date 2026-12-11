import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import prepare_p291_vpu as port
import verify_p291_vpu as verify


class P291VpuTests(unittest.TestCase):
    def source_fixture(self):
        old = 'static int get_vpu_config(struct platform_device *pdev)\n{\n\treturn -1;\n}\n\n'
        source = '/* keep before */\n' + old + 'static void vpu_clktree_init(void) {}\nvoid probe(void) {\n\tget_vpu_config(pdev);\n}\n'
        return source, {'original_get_vpu_config_sha256': port.sha(old.encode())}

    def test_only_config_function_and_checked_caller_changed(self):
        source, profile = self.source_fixture()
        changed = port.fix_source(source, profile)
        self.assertIn('/* keep before */', changed)
        self.assertIn('static void vpu_clktree_init(void) {}', changed)
        self.assertIn(port.FIXED_CONFIG, changed)
        self.assertIn('\tret = get_vpu_config(pdev);\n\tif (ret)\n\t\treturn ret;', changed)
        self.assertIn('clk_level_max > ARRAY_SIZE(vpu_clk_table)', changed)

    def test_unknown_function_refused(self):
        source, profile = self.source_fixture()
        with self.assertRaisesRegex(ValueError, 'Unknown'):
            port.fix_source(source.replace('return -1;', 'return 0;', 1), profile)

    def test_already_patched_function_refused(self):
        source, profile = self.source_fixture()
        with self.assertRaises(ValueError): port.fix_source(port.fix_source(source, profile), profile)

    def test_missing_or_duplicate_caller_refused(self):
        source, profile = self.source_fixture()
        for changed in (source.replace('\tget_vpu_config(pdev);\n', ''), source + '\tget_vpu_config(pdev);\n'):
            with self.assertRaisesRegex(ValueError, 'call site'): port.fix_source(changed, profile)

    def test_region_hash_gate_rejects_changed_stock(self):
        class Memory:
            def read(self, address, size): return b'bad'
        with self.assertRaises(ValueError): port.region(Memory(), {'address': 0, 'bytes': 3, 'sha256': '0' * 64})

    def test_existing_and_symlink_outputs_not_touched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / 'keep').write_text('original')
            with self.assertRaises(FileExistsError): port.prepare(root / 'boot', root / 'source', root)
            self.assertEqual((root / 'keep').read_text(), 'original')
            link = root / 'link'; link.symlink_to(root, target_is_directory=True)
            with self.assertRaises(ValueError): port.prepare(root / 'boot', root / 'source', link / 'new')

    def test_protected_and_nested_outputs_rejected(self):
        for kernel, output in (('/ddbr/k', '/tmp/new'), ('/tmp/k', '/dev/new'), ('/tmp/k', '/tmp/k/reports')):
            with self.assertRaises(ValueError): port.prepare(Path('/absent-boot'), Path(kernel), Path(output))

    def test_table_comparison_does_not_hide_ids_or_iso_differences(self):
        tables = {name: [[0] * width] for name, width in zip(verify.TABLE_NAMES, verify.WIDTHS)}
        stock = {'tables': {name: [[0] * width] for name, width in zip(verify.STOCK_NAMES, verify.WIDTHS)}}
        stock['tables']['vpu_mem_pd_gxl'][0][0] = 70
        stock['tables']['vpu_hdmi_iso_gxb'][0][0] = 232
        class Native: pass
        native = Native(); native.tables = tables
        report = verify.compare_tables(stock, native)
        self.assertFalse(report[1]['raw_rows_equal'])
        self.assertTrue(report[1]['register_value_bit_length_columns_equal'])
        self.assertTrue(report[5]['consumer_layout_review_required'])
        self.assertFalse(report[5]['raw_rows_equal'])

    def test_model_covers_fallback_bounds_and_missing_node(self):
        self.assertEqual(verify.expected_config(7, 0, 7, 8, 1), (0, 7))
        self.assertEqual(verify.expected_config(0xffffffff, -2, 7, 8, 1), (0, 7))
        self.assertEqual(verify.expected_config(8, 0, 7, 8, 1), (0, 7))
        self.assertEqual(verify.expected_config(0, 0, 7, 8, 0), (-1, 0xdead))
        self.assertEqual(verify.expected_config(0, 0, 8, 8, 1), (-22, 0xdead))
        self.assertEqual(verify.expected_config(0, 0, 7, 11, 1), (-22, 0xdead))

    @unittest.skipUnless((ROOT / '.cache/board-next/stock-boot.img').is_file(), 'exact stock fixture absent')
    def test_exact_p291_stock_binding_is_gxl_not_guessed_gxlx2(self):
        profile = json.loads(port.PROFILE.read_text())
        report = port.recover(ROOT / '.cache/board-next/stock-boot.img', profile)
        self.assertEqual(report['selected_dt_id'], 'gxlx2_p291_2g')
        self.assertEqual(report['stock_image_match_selects'], 'vpu_data_gxl')
        self.assertEqual(report['clock_level'], 7)
        self.assertFalse(report['live_dt_readback_collected'])
        self.assertFalse(report['full_vpu_port_complete'])

    @unittest.skipUnless((ROOT / '.cache/board-next/stock-boot.img').is_file(), 'exact stock fixture absent')
    def test_wrong_variant_never_silently_substituted(self):
        profile = json.loads(port.PROFILE.read_text())
        profile['target_identifiers'] = ['gxlx2', 'p291', '4g']
        with self.assertRaisesRegex(ValueError, 'one exact'):
            port.recover(ROOT / '.cache/board-next/stock-boot.img', profile)

    @unittest.skipUnless((ROOT / '.cache/p291-vpu-final/probe.elf').is_file() and
                         importlib.util.find_spec('unicorn') is not None and
                         importlib.util.find_spec('elftools') is not None, 'native probe/emulator fixture absent')
    def test_all_1260_actual_aarch64_config_cases_and_native_tables(self):
        report = verify.verify(ROOT / '.cache/board-next/stock-boot.img', ROOT / '.cache/p291-vpu-final/probe.elf')
        self.assertEqual(report['fixed_clock_config_cases_passed'], 1260)
        self.assertEqual(report['missing_property_fallback_case'], [0, 7])
        self.assertTrue(report['table_comparison'][0]['raw_rows_equal'])
        self.assertTrue(report['table_comparison'][3]['raw_rows_equal'])
        for key in ('full_vpu_port_complete', 'full_kernel_link_verified', 'hardware_tested', 'flash_approved'):
            self.assertFalse(report[key])

    @unittest.skipUnless((ROOT / '.cache/p291-vpu-final/probe.elf').is_file() and
                         importlib.util.find_spec('elftools') is not None, 'native ELF fixture absent')
    def test_native_probe_rejects_wrong_machine(self):
        raw = bytearray((ROOT / '.cache/p291-vpu-final/probe.elf').read_bytes())
        raw[18:20] = (62).to_bytes(2, 'little')
        with self.assertRaisesRegex(ValueError, 'AArch64'): verify.Probe(bytes(raw))


if __name__ == '__main__': unittest.main()
