import hashlib
import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import patch_reserved_dtb_offline as tool


def make_slot():
    slot = bytearray(tool.SLOT_SIZE)
    struct.pack_into('<4sII', slot, 0, b'AML_', 2, 3)
    for i, off in enumerate((512, 1024, 1536)):
        struct.pack_into('<II', slot, 12 + i * 56 + 48, off, 64)
        slot[off:off + 64] = bytes([i + 1]) * 64
    struct.pack_into('<3I', slot, tool.SLOT_SIZE - 16, 0x00447e41, 1, 42)
    struct.pack_into('<I', slot, tool.SLOT_SIZE - 4, tool.checksum(slot))
    return bytes(slot)


class ReservedDTBTest(unittest.TestCase):
    def info(self, _blob):
        return {'id': 'gxlx2_p291_2g', **tool.TARGET}, tool.OLD_DTB_NORMALIZED_SHA

    def test_only_dtb_and_footer_changed(self):
        old = make_slot()
        payload = b'N' * 128
        with mock.patch.object(tool, 'fdt_info', side_effect=self.info):
            new = tool.patch_slot(old, payload)
        self.assertEqual(tool.entry(new[:-16], 2)[2], payload)
        self.assertEqual(tool.checksum(new), struct.unpack_from('<I', new, len(new) - 4)[0])
        self.assertEqual(struct.unpack_from('<I', new, len(new) - 8)[0], 43)
        allowed = set(range(12 + 2 * 56 + 52, 12 + 2 * 56 + 56))
        allowed.update(range(1536, 1536 + len(payload)))
        allowed.update(range(len(new) - 8, len(new)))
        self.assertTrue(all(i in allowed for i, (a, b) in enumerate(zip(old, new)) if a != b))

    def test_rejects_corrupt_footer(self):
        slot = bytearray(make_slot())
        slot[512] ^= 1
        with self.assertRaisesRegex(ValueError, 'footer/checksum'):
            tool.patch_slot(bytes(slot), b'N' * 128)

    def test_refuses_nonzero_growth_space(self):
        slot = bytearray(make_slot())
        slot[1600] = 1
        struct.pack_into('<I', slot, tool.SLOT_SIZE - 4, tool.checksum(slot))
        with mock.patch.object(tool, 'fdt_info', side_effect=self.info):
            with self.assertRaisesRegex(ValueError, 'nonzero'):
                tool.patch_slot(bytes(slot), b'N' * 128)

    def test_overlay_at_chunk_boundaries(self):
        data = b'abcdefghij'
        patches = [(3, b'XYZ123'), (11, b'QR')]
        self.assertEqual(tool.overlay(data, 0, patches), b'abcXYZ123j')
        self.assertEqual(tool.overlay(b'klmnop', 10, patches), b'kQRnop')


if __name__ == '__main__':
    unittest.main()
