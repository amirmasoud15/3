import struct
import tempfile
import unittest
from pathlib import Path

from tools.audit_vbmeta_dtbo import inspect_dtbo, inspect_vbmeta


class VbmetaDtboTests(unittest.TestCase):
    def test_dtbo_valid_table_and_entry(self):
        image = bytearray(64)
        struct.pack_into(">8I", image, 0, 0xD7B7AB1E, 64, 32, 32, 1, 32, 4096, 0)
        struct.pack_into(">8I", image, 32, 4, 62, 7, 1, 2, 3, 4, 5)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "dtbo.img"
            path.write_bytes(image)
            result = inspect_dtbo(path)
        self.assertTrue(result["dt_table_header_valid"])
        self.assertEqual(result["entry_count"], 1)
        self.assertEqual(result["entries"][0]["fdt_magic_valid"], False)
        self.assertEqual(result["entries"][0]["within_image"], False)

    def test_dtbo_bad_magic_is_reported_not_crashed(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "dtbo.img"
            path.write_bytes(bytes(64))
            result = inspect_dtbo(path)
        self.assertFalse(result["dt_table_header_valid"])

    def test_vbmeta_valid_empty_descriptor_header(self):
        image = bytearray(256)
        image[:4] = b"AVB0"
        struct.pack_into(">II", image, 4, 1, 0)
        # auth and auxiliary block sizes are zero; all header offsets default to zero.
        image[128:140] = b"test-release"
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "vbmeta.img"
            path.write_bytes(image)
            result = inspect_vbmeta(path)
        self.assertTrue(result["avb_header_valid"])
        self.assertEqual(result["required_version"], "1.0")
        self.assertEqual(result["modified_partitions_named_in_descriptors"], [])

    def test_vbmeta_non_avb_image_is_reported(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "vbmeta.img"
            path.write_bytes(bytes(256))
            result = inspect_vbmeta(path)
        self.assertFalse(result["avb_header_valid"])


if __name__ == "__main__":
    unittest.main()
