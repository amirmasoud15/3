import struct
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from audit_stock_module_abi import compare_versions, cstring, module_metadata


class StockModuleABITests(unittest.TestCase):
    def test_compare_versions_distinguishes_missing_and_mismatched(self):
        result = compare_versions({'a': '0x00000001', 'b': '0x00000002', 'c': '0x00000003'}, {'a': '0x00000001', 'b': '0x00000004'})
        self.assertEqual(result['matching_crc_count'], 1)
        self.assertEqual(result['missing_exports'], ['c'])
        self.assertEqual(result['crc_mismatches'][0]['symbol'], 'b')
        self.assertFalse(result['static_crc_checks_pass'])

    def test_absent_versions_do_not_mean_compatible(self):
        self.assertFalse(compare_versions({}, {})['static_crc_checks_pass'])
        self.assertTrue(compare_versions({'a': '0x00000001'}, {'a': '0x00000001'})['static_crc_checks_pass'])

    def test_bad_elf_and_wrong_machine_rejected(self):
        with self.assertRaises(ValueError):
            module_metadata(b'not ELF')
        header = bytearray(52)
        header[:6] = b'\x7fELF\x01\x01'
        struct.pack_into('<HH', header, 16, 1, 183)
        with self.assertRaisesRegex(ValueError, 'EM_ARM'):
            module_metadata(header)

    def test_cstring_does_not_silently_read_past_section(self):
        self.assertEqual(cstring(b'abc\0', 0), 'abc')
        with self.assertRaises(ValueError):
            cstring(b'abc', 0)
        with self.assertRaises(ValueError):
            cstring(b'abc\0', 9)

    def test_parses_arm32_version_record(self):
        names = b'\0.shstrtab\0__versions\0.modinfo\0'
        versions = struct.pack('<I', 0x81942506) + b'module_layout\0'.ljust(60, b'\0')
        modinfo = b'vermagic=4.9.y SMP\0author=legacy\xc3\0'
        payload = bytearray(52)
        payload[:6] = b'\x7fELF\x01\x01'
        struct.pack_into('<HH', payload, 16, 1, 40)
        nameoff = len(payload);payload.extend(names)
        veroff = len(payload);payload.extend(versions)
        infooff = len(payload);payload.extend(modinfo)
        shoff = len(payload)
        headers = [(0,)*10, (1,3,0,0,nameoff,len(names),0,0,1,0), (names.index(b'__versions'),1,0,0,veroff,len(versions),0,0,4,0), (names.index(b'.modinfo'),1,0,0,infooff,len(modinfo),0,0,1,0)]
        for header in headers:payload.extend(struct.pack('<10I', *header))
        struct.pack_into('<I', payload, 32, shoff)
        struct.pack_into('<HHH', payload, 46, 40, len(headers), 1)
        result = module_metadata(payload)
        self.assertEqual(result['versioned_symbols'], {'module_layout': '0x81942506'})
        self.assertEqual(result['modinfo']['vermagic'], ['4.9.y SMP'])
        self.assertNotIn('author', result['modinfo'])


if __name__ == '__main__':
    unittest.main()
