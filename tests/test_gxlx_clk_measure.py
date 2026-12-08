import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import port_gxlx_clk_measure as port
from gxlx_pinctrl_port import StockMemory
import verify_gxlx_clk_measure as verify


class ClockMeasurePortTests(unittest.TestCase):
    def fixture(self):
        base = 0x10000
        raw = bytearray(4096)
        raw[64:64 + len(b'amlogic,gxlx-measure')] = b'amlogic,gxlx-measure'
        struct.pack_into('<I', raw, 192, base + 256)
        struct.pack_into('<III', raw, 256, base + 512, 92, base + 1024)
        raw[1024:1028] = b'code'
        raw[1100:1106] = b'clk_0\0'
        for i in range(92): struct.pack_into('<I', raw, 512 + i * 4, base + 1100 if i != 24 else 0)
        def region(offset, size):
            return {'address': base + offset, 'bytes': size, 'sha256': port.sha(bytes(raw[offset:offset + size]))}
        profile = {'compatible': 'amlogic,gxlx-measure', 'stock_match': region(0, 196),
                   'stock_data': region(256, 12), 'stock_table': {**region(512, 368), 'count': 92},
                   'stock_functions': {'gxbb_clk_util_clk_msr': region(1024, 4)}}
        return StockMemory(bytes(raw), base), profile

    def test_decode_follows_stock_binding_to_table_and_function(self):
        mem, profile = self.fixture()
        labels = port.recover(mem, profile)
        self.assertEqual(len(labels), 92)
        self.assertEqual(labels[0], 'clk_0')
        self.assertIsNone(labels[24])

    def test_corrupt_stock_region_rejected(self):
        mem, profile = self.fixture()
        raw = bytearray(mem.raw); raw[1024] ^= 1
        with self.assertRaisesRegex(ValueError, 'SHA256'):
            port.recover(StockMemory(bytes(raw), mem.base), profile)

    def test_hashed_but_wrong_match_pointer_rejected(self):
        mem, profile = self.fixture()
        raw = bytearray(mem.raw); struct.pack_into('<I', raw, 192, 0)
        profile['stock_match']['sha256'] = port.sha(bytes(raw[:196]))
        with self.assertRaisesRegex(ValueError, 'does not select'):
            port.recover(StockMemory(bytes(raw), mem.base), profile)

    def test_hashed_but_wrong_function_pointer_rejected(self):
        mem, profile = self.fixture()
        raw = bytearray(mem.raw); struct.pack_into('<I', raw, 264, 0)
        profile['stock_data']['sha256'] = port.sha(bytes(raw[256:268]))
        with self.assertRaisesRegex(ValueError, 'linkage'):
            port.recover(StockMemory(bytes(raw), mem.base), profile)

    def test_label_bounds_and_c_injection_rejected(self):
        mem, _ = self.fixture()
        self.assertIsNone(port.label(mem, 0))
        for address in (1, mem.base - 1, mem.base + len(mem.raw)):
            with self.assertRaises(ValueError): port.label(mem, address)
        for label in (b'bad"label\0', b'x' * 129):
            with self.assertRaises(ValueError): port.label(StockMemory(label, 0x10000), 0x10000)

    def test_native_c_preserves_null_slot_and_indexes(self):
        mem, profile = self.fixture()
        text = port.render(port.recover(mem, profile))
        self.assertIn('[24] = NULL,', text)
        self.assertIn('[25] = "clk_0",', text)
        self.assertNotIn(hex(mem.base), text)
        self.assertIn('.clk_msr_function = gxbb_clk_util_clk_msr', text)
        with self.assertRaises(ValueError): port.render(['"unsafe'] * 92)
        with self.assertRaises(ValueError): port.render(['x'])

    def test_default_disabled_exact_binding_added_without_renaming_old_bindings(self):
        source = 'static const struct of_device_id meson_clkmsr_dt_match[] = {\n\t{ .compatible = "amlogic, gxl_measure" },\n};\n'
        pending = port.transform(source, 'old Kconfig\n', ['clk'] * 92)
        self.assertIn('default n', pending[port.KCONFIG])
        self.assertIn('depends on AMLOGIC_CLK && ARM64', pending[port.KCONFIG])
        self.assertIn('"amlogic,gxlx-measure", .data = &gxlx_clk_measure_data', pending[port.SOURCE])
        self.assertIn('"amlogic, gxl_measure"', pending[port.SOURCE])
        with self.assertRaises(ValueError): port.transform(pending[port.SOURCE], pending[port.KCONFIG], ['clk'] * 92)

    def test_source_paths_reject_symlinks_and_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'link').symlink_to('/tmp', target_is_directory=True)
            for name in ('../bad', '/tmp/bad', 'link/bad'):
                with self.assertRaises(ValueError): port.source_path(root, name)

    def test_bad_source_hash_causes_no_partial_edit(self):
        mem, profile = self.fixture()
        profile['reference_files_sha256'] = {port.SOURCE: '0' * 64, port.KCONFIG: '0' * 64}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); source = root / port.SOURCE
            source.parent.mkdir(parents=True); source.write_text('unchanged')
            with patch.object(port, 'stock_authority', return_value=('', [], mem)), \
                 patch.object(port, 'PROFILE', root / 'profile.json'):
                (root / 'profile.json').write_text(json.dumps(profile))
                with self.assertRaisesRegex(ValueError, 'source mismatch'):
                    port.prepare(root / 'boot', root)
            self.assertEqual(source.read_text(), 'unchanged')
            self.assertFalse((root / port.HEADER).exists())

    def test_native_elf_rejects_non_aarch64_probe(self):
        if importlib.util.find_spec('elftools') is None: self.skipTest('pyelftools absent')
        with self.assertRaises(Exception): verify.NativeImage(b'not an ELF', ['clk'] * 92)

    @unittest.skipUnless((ROOT / '.cache/board-next/stock-boot.img').is_file(), 'exact stock boot fixture absent')
    def test_real_stock_table_and_dt_fixtures(self):
        profile = json.loads(port.PROFILE.read_text())
        _, _, mem = port.stock_authority(ROOT / '.cache/board-next/stock-boot.img')
        labels = port.recover(mem, profile)
        self.assertEqual(labels[7], 'clk81')
        self.assertEqual(labels[35], 'cts_mali_clk')
        self.assertEqual(labels[46], 'cts_vpu_clk')
        self.assertEqual(sum(x is None for x in labels), 13)
        self.assertEqual(labels[91], 'am_ring_osc_clk_out_ee[11]')

    @unittest.skipUnless((ROOT / '.cache/board-next/measure-probe-no-lto.elf').is_file() and
                         importlib.util.find_spec('unicorn') is not None, 'native compiled/emulator fixture absent')
    def test_real_native_pointer_abi_and_all_1104_traces(self):
        result = verify.verify(ROOT / '.cache/board-next/stock-boot.img', ROOT / '.cache/board-next/measure-probe-no-lto.elf')
        self.assertEqual(result['stock_native_trace_cases_passed'], 1104)
        self.assertFalse(result['hardware_tested'])
        self.assertFalse(result['full_kernel_link_verified'])
        self.assertFalse(result['flash_approved'])


if __name__ == '__main__': unittest.main()
