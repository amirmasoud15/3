import hashlib
import struct
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import audit_vbmeta_dtbo as audit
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

    def test_public_download_pins_sizes_and_md5_without_credentials(self):
        payloads = {"vbmeta-id-123456": b"vbmeta fixture",
                    "dtbo-id-1234567": b"dtbo fixture"}
        expected = {
            "vbmeta": {"size": len(payloads["vbmeta-id-123456"]),
                       "md5": hashlib.md5(payloads["vbmeta-id-123456"]).hexdigest()},
            "dtbo": {"size": len(payloads["dtbo-id-1234567"]),
                     "md5": hashlib.md5(payloads["dtbo-id-1234567"]).hexdigest()},
        }

        def fake_download(id, output, **kwargs):
            Path(output).write_bytes(payloads[id])
            return output

        fake_gdown = types.SimpleNamespace(download=fake_download)
        with tempfile.TemporaryDirectory() as td, \
                patch.object(audit, "EXPECTED", expected), \
                patch.dict(sys.modules, {"gdown": fake_gdown}):
            out, report = audit.download_public_pair(
                "vbmeta-id-123456", "dtbo-id-1234567", Path(td) / "input")
            self.assertEqual((out / "vbmeta.img").read_bytes(), payloads["vbmeta-id-123456"])
            self.assertEqual((out / "dtbo.img").read_bytes(), payloads["dtbo-id-1234567"])
            self.assertTrue(report["vbmeta"]["matches_pinned_drive_metadata"])
            self.assertIn("no credentials", report["dtbo"]["download_mode"])

    def test_public_download_rejects_wrong_checksum(self):
        payloads = {"vbmeta-id-123456": b"tampered", "dtbo-id-1234567": b"dtbo"}
        expected = {
            "vbmeta": {"size": 8, "md5": hashlib.md5(b"expected").hexdigest()},
            "dtbo": {"size": 4, "md5": hashlib.md5(b"dtbo").hexdigest()},
        }

        def fake_download(id, output, **kwargs):
            Path(output).write_bytes(payloads[id])
            return output

        fake_gdown = types.SimpleNamespace(download=fake_download)
        with tempfile.TemporaryDirectory() as td, \
                patch.object(audit, "EXPECTED", expected), \
                patch.dict(sys.modules, {"gdown": fake_gdown}):
            with self.assertRaisesRegex(RuntimeError, "MD5"):
                audit.download_public_pair(
                    "vbmeta-id-123456", "dtbo-id-1234567", Path(td) / "input")
            self.assertFalse((Path(td) / "input" / "vbmeta.img").exists())


if __name__ == "__main__":
    unittest.main()
