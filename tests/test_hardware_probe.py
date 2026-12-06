import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


probe = module("hardware_probe")
boot = module("stock_boot_audit")


class HardwareProbeTests(unittest.TestCase):
    def test_directory_parser_rejects_traversal_and_command_characters(self):
        data = (b"/1/040755/0/0/.//\n/2/040755/0/0/..//\n"
                b"/3/100644/0/0/remote.conf/123/\n"
                b"/4/100644/0/0/a;quit/123/\n")
        self.assertEqual(probe.parse_listing(data), ["remote.conf"])

    def test_elf_and_binder_literal_are_separate_evidence(self):
        data = bytearray(64)
        data[:6] = b"\x7fELF\x01\x01"
        struct.pack_into("<H", data, 18, 40)
        struct.pack_into("<I", data, 40, 0xC0306201)
        result = probe.elf_probe(data)
        self.assertEqual(result["bits"], 32)
        self.assertEqual(result["binder_write_read_ioctl_literals"], ["64-bit-struct"])
        self.assertIsNone(probe.elf_probe(b"not an ELF"))

    @unittest.skipUnless(importlib.util.find_spec("capstone"), "capstone optional offline")
    def test_arm_movw_movt_binder_width_and_register_invalidation(self):
        # ARM: movw r1,#0x6201; movt r1,#0xc030
        code = struct.pack("<II", 0xE3061201, 0xE34C1030)
        self.assertEqual(probe.arm_ioctl_constants(code), [0xC0306201])
        code32 = struct.pack("<II", 0xE3061201, 0xE34C1018)
        self.assertEqual(probe.arm_ioctl_constants(code32), [0xC0186201])
        overwritten = struct.pack("<III", 0xE3061201, 0xE3A01000, 0xE34C1030)
        self.assertEqual(probe.arm_ioctl_constants(overwritten), [])

    def test_hal_inventory_only_exports_hardware_fields(self):
        data = b'''<manifest><hal><name>android.hardware.graphics.composer</name>
          <transport arch="32">hwbinder</transport><version>2.1</version>
          <serial>DO_NOT_EXPORT</serial></hal><hal><name>unsafe field!</name></hal></manifest>'''
        result = probe.hal_inventory(data)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["arch"], "32")
        self.assertNotIn("DO_NOT_EXPORT", json.dumps(result))
        with self.assertRaises(ValueError):
            probe.hal_inventory(b'<!DOCTYPE x><manifest/>')

    def test_evidence_chunks_fit_annotation_limit_and_round_trip(self):
        sections = {name: {} for name in ("inventory", "preservation_assets", "elf_probes",
                                          "hardware_startup_references", "hal_inventory")}
        sections["inventory"] = {"/test": ["test" * 25] * 80}
        chunks = list(probe.evidence_chunks("system.img", sections))
        self.assertTrue(all(len(json.dumps(chunk)) < 3500 for chunk in chunks))
        for section, expected in sections.items():
            pieces = sorted((c for c in chunks if c['section'] == section), key=lambda c: c['part'])
            self.assertEqual(len(pieces), pieces[0]['parts'])
            raw = b''.join(base64.b64decode(c['data'], validate=True) for c in pieces)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), pieces[0]['sha256'])
            self.assertEqual(json.loads(raw), expected)

    def test_boot_config_distinguishes_disabled_and_absent(self):
        result = boot.config_values("CONFIG_ARM=y\n# CONFIG_OVERLAY_FS is not set\n")
        self.assertEqual(result["CONFIG_ARM"], "y")
        self.assertEqual(result["CONFIG_OVERLAY_FS"], "n")
        self.assertIsNone(result["CONFIG_ANDROID_BINDER_IPC_32BIT"])

    def test_boot_audit_rejects_non_images(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.img"
            path.write_bytes(b"\x00" * 4096)
            with self.assertRaises(ValueError):
                boot.audit(path)

    def test_boot_inflate_is_bounded(self):
        import gzip
        with self.assertRaises(ValueError):
            boot.inflate(gzip.compress(b"x" * 1000), 100)
        self.assertEqual(boot.inflate(gzip.compress(b"ok"), 100), b"ok")


if __name__ == "__main__":
    unittest.main()
