import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


collector = module("collect_actions_evidence")
probe = module("hardware_probe")
boot = module("stock_boot_audit")
with patch.dict(sys.modules, {"stock_boot_audit": boot}):
    guard = module("verify_boot_preservation")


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

    def test_collector_rejects_missing_duplicate_and_corrupt_chunks(self):
        hardware = {section: {} for section in collector.SECTIONS}
        chunks = list(probe.evidence_chunks('system.img', hardware))
        def annotations(items):
            return ([{'title': 'Download verified',
                      'message': 'system.img: exact size and recorded MD5 match.'}]
                    + [{'title': 'Hardware evidence chunk', 'message': json.dumps(item)} for item in items])
        self.assertEqual(collector.reassemble(annotations(chunks), 'system.img'), hardware)
        with self.assertRaises(ValueError):
            collector.reassemble(annotations(chunks[:-1]), 'system.img')
        with self.assertRaises(ValueError):
            collector.reassemble(annotations(chunks + [chunks[0]]), 'system.img')
        corrupt = copy.deepcopy(chunks)
        corrupt[0]['data'] = base64.b64encode(b'wrong').decode()
        with self.assertRaises(ValueError):
            collector.reassemble(annotations(corrupt), 'system.img')
        with self.assertRaises(ValueError):
            collector.reassemble(annotations(chunks)[1:], 'system.img')

    def test_boot_config_distinguishes_disabled_and_absent(self):
        result = boot.config_values("CONFIG_ARM=y\n# CONFIG_OVERLAY_FS is not set\n")
        self.assertEqual(result["CONFIG_ARM"], "y")
        self.assertEqual(result["CONFIG_OVERLAY_FS"], "n")
        self.assertIsNone(result["CONFIG_ANDROID_BINDER_IPC_32BIT"])

    def test_candidate_guard_rejects_kernel_layout_size_and_arch_changes(self):
        stock = json.loads((ROOT / "config/stock-boot-profile.json").read_text())
        self.assertEqual(guard.preservation_errors(stock, stock), [])
        for key in ("kernel", "layout", "size", "arch"):
            candidate = copy.deepcopy(stock)
            if key == "kernel":
                candidate['kernel']['sha256'] = '0' * 64
            elif key == "layout":
                candidate['header_addresses']['kernel'] += 2048
            elif key == "size":
                candidate['boot_bytes'] += 1
            else:
                candidate['ramdisk']['init']['bits'] = 64
            self.assertTrue(guard.preservation_errors(stock, candidate), key)

    def test_stock_usb_prerequisites_and_external_boot_remain_distinct(self):
        profile = json.loads((ROOT / 'config/stock-boot-profile.json').read_text())
        for key in ('CONFIG_USB_STORAGE', 'CONFIG_USB_XHCI_HCD', 'CONFIG_USB_DWC3_HOST',
                    'CONFIG_SCSI', 'CONFIG_BLK_DEV_SD', 'CONFIG_BLK_DEV_LOOP', 'CONFIG_EXT4_FS'):
            self.assertEqual(profile['kernel']['config'][key], 'y', key)
        port = json.loads((ROOT / 'config/lineage17-port.json').read_text())
        self.assertFalse(port['ready_for_usb_boot'])
        self.assertFalse(port['boot_target']['usb_boot_tested_with_stock_kernel'])
        self.assertTrue(port['boot_target']['no_internal_flashing'])
        self.assertTrue(port['boot_target']['separate_usb_userdata_required'])
        self.assertFalse(port['boot_target']['persistent_uboot_environment_changes_allowed'])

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
