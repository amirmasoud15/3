import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from apply_arm64_kernel_edits import apply
from arm32_module_inventory import arm32_header, canonical, collect, parse_modinfo


class ARM32PortFollowupTests(unittest.TestCase):
    def test_independent_diagnostics_are_outside_unwinder_choice(self):
        edits = json.loads((ROOT / 'ports/stock-arm32-droidspaces/source-edits.json').read_text())[-2:]
        block = edits[0]['old']
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'arch/arm/Kconfig.debug'
            path.parent.mkdir(parents=True)
            path.write_text('choice\n\tprompt "Choose kernel unwinder"\n' + block + 'config UNWINDER_FRAME_POINTER\n\tbool "Frame pointers"\nendchoice\n')
            apply(root, edits)
            text = path.read_text()
            self.assertEqual(text.count('config AMLOGIC_USER_FAULT'), 1)
            self.assertLess(text.index('config AMLOGIC_USER_FAULT'), text.index('choice\n'))
            self.assertIn('config UNWINDER_FRAME_POINTER', text)
            apply(root, edits)
            self.assertEqual(path.read_text(), text)

    def test_modinfo_is_allowlisted_not_arbitrary_strings(self):
        info = parse_modinfo('  [    0]  vermagic=4.9.337-test SMP modversions ARMv7\n  [  30]  depends=cfg80211\n  [  50]  secret=not-for-report\n')
        self.assertIn('vermagic', info)
        self.assertEqual(info['depends'], ['cfg80211'])
        self.assertNotIn('secret', info)

    def test_architecture_and_relocatable_object_required(self):
        header = bytearray(52)
        header[:6] = b'\x7fELF\x01\x01'
        struct.pack_into('<HH', header, 16, 1, 40)
        self.assertTrue(arm32_header(header))
        struct.pack_into('<H', header, 18, 183)
        self.assertFalse(arm32_header(header))
        self.assertFalse(arm32_header(b'not ELF'))

    def test_rejects_symlink_module_escape(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'module.ko').symlink_to('/etc/passwd')
            with self.assertRaisesRegex(ValueError, 'escapes'):
                collect(root)

    def test_legacy_non_utf8_author_does_not_break_vermagic_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            header = bytearray(52)
            header[:6] = b'\x7fELF\x01\x01'
            struct.pack_into('<HH', header, 16, 1, 40)
            (root / 'example.ko').write_bytes(header)
            output = b'  [ 0]  author=legacy \xc3 author\n  [ 10]  vermagic=4.9.test SMP modversions ARMv7\n'
            with patch('arm32_module_inventory.subprocess.check_output', return_value=output):
                rows = collect(root)
            self.assertEqual(rows[0]['modinfo']['vermagic'], ['4.9.test SMP modversions ARMv7'])
            self.assertNotIn('author', rows[0]['modinfo'])

    def test_module_names_normalize_only_name_not_abi(self):
        self.assertEqual(canonical('drivers/foo-bar.ko'), 'foo_bar')


if __name__ == '__main__':
    unittest.main()
