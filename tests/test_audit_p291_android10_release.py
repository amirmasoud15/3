import gzip
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
import zipfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import audit_p291_android10_release as audit


class KernelConfigTests(unittest.TestCase):
    def test_extract_embedded_ikconfig_from_gzipped_image(self):
        config = b"CONFIG_ARM64=y\nCONFIG_AMLOGIC_WDT=y\nCONFIG_PSTORE=y\n"
        wrapped = b"prefix" + b"IKCFG_ST" + gzip.compress(config, mtime=0) + b"IKCFG_ED" + b"tail"
        result, status = audit.config_from_kernel(gzip.compress(wrapped, mtime=0))
        self.assertEqual(status, "extracted")
        self.assertEqual(result, config)

    def test_missing_or_bad_marker_is_reported(self):
        self.assertEqual(audit.config_from_kernel(b"plain image"), (None, "IKCFG_ST not found"))
        result, status = audit.config_from_kernel(b"IKCFG_STbrokenIKCFG_ED")
        self.assertIsNone(result)
        self.assertIn("invalid", status)

    def test_repository_kernel_has_requested_builtin_features(self):
        kernel = ROOT / "deliverables/stock-arm64-4.9.113/kernel-ARM64-EXPERIMENTAL.Image.gz"
        result = audit.config_facts(kernel)
        self.assertEqual(result["ikconfig_status"], "extracted")
        self.assertTrue(result["watchdog_builtin"])
        self.assertTrue(result["pstore_ram_console_builtin"])
        self.assertTrue(result["binder_abi_notes"]["binder_ipc_enabled"])
        self.assertEqual(result["required_options"]["CONFIG_ANDROID_BINDER_IPC_32BIT"], "absent")
        self.assertEqual(result["linux_version_banner"], "4.9.113")


class ModuleTests(unittest.TestCase):
    def test_repository_arm64_modules_vermagic(self):
        path = ROOT / "deliverables/stock-arm64-4.9.113/modules-ARM64-stripped.tar.gz"
        result = audit.module_facts(path, "4.9.113")
        self.assertEqual(result["module_count"], 39)
        self.assertEqual(result["vermagic_release_prefixes"], ["4.9.y"])
        self.assertEqual(len(result["modules_with_mismatched_release"]), 39)
        self.assertTrue(all(m["elf_class_bits"] == 64 and m["elf_machine"] == 183 for m in result["modules"]))

    def test_vendor_module_scan_names_exact_vermagic_failures(self):
        module = bytearray(80)
        module[:6] = b"\x7fELF\x02\x01"
        import struct
        struct.pack_into("<H", module, 18, 183)
        module.extend(b"\0vermagic=4.9.y SMP preempt modversions aarch64\0depends=\0")
        def listing(_image, directory):
            return {"/lib/modules": ["4.9.y"], "/lib/modules/4.9.y": ["mali.ko"]}.get(directory, [])
        with (patch.object(audit, "_ls", side_effect=listing),
              patch.object(audit, "_debugfs", return_value=b"Inode: 1   Type: directory   Mode: 0755"),
              patch.object(audit, "_cat", return_value=bytes(module))):
            result = audit._vendor_module_facts(Path("vendor.img"), "4.9.113")
        self.assertEqual(result["modules_with_mismatched_release"], ["/lib/modules/4.9.y/mali.ko"])

    def test_rejects_unsafe_tar_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "bad.tar"
            with tarfile.open(archive, "w") as tar:
                import io
                info = tarfile.TarInfo("../escape.ko")
                data = b"\x7fELF" + b"\0" * 32
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            with self.assertRaisesRegex(ValueError, "unsafe module archive path"):
                audit.module_facts(archive)


class VndkApexTests(unittest.TestCase):
    def test_vndk_apex_payload_libraries_are_included_as_candidates(self):
        from io import BytesIO
        stream=BytesIO()
        with zipfile.ZipFile(stream,'w') as z:
            z.writestr('apex_payload.img',b'payload')
        def listing(image, directory):
            if directory == '/apex': return ['com.android.vndk.v29.apex']
            if directory == '/system/apex': return []
            return []
        def inventory(image, origin, directories):
            return ({directories[0]: {'present': True, 'entries': ['libwifi-hal.so']}},
                    {'/lib64/libwifi-hal.so': (origin, image)})
        with (patch.object(audit, '_ls', side_effect=listing),
              patch.object(audit, '_cat', return_value=stream.getvalue()),
              patch.object(audit, '_image_inventory', side_effect=inventory)):
            directories, files, packages = audit._vndk_apex_inventory(Path('system.img'))
        self.assertTrue(packages[0]['scanned'])
        self.assertIn('libwifi-hal.so', [Path(x).name for x in files])
        self.assertIn('/lib64/vndk-29', audit.SYSTEM_LIB_DIRS)
        self.assertIn('/lib64/vndk-sp-29', audit.SYSTEM_LIB_DIRS)


class VintfTests(unittest.TestCase):
    def test_empty_and_malformed_vintf_are_reported_instead_of_aborting_audit(self):
        with patch.object(audit, "_cat", return_value=b""):
            empty = audit._vintf_summary(Path("system.img"), "/etc/vintf/compatibility_matrix.xml")
        self.assertFalse(empty["valid_xml"])
        self.assertEqual(empty["parse_error"], "empty VINTF file")
        with patch.object(audit, "_cat", return_value=b"<manifest>"):
            malformed = audit._vintf_summary(Path("vendor.img"), "/etc/vintf/manifest.xml")
        self.assertFalse(malformed["valid_xml"])
        self.assertIn("no element found", malformed["parse_error"])
        with patch.object(audit, "_cat", return_value=b"<manifest type='device'/>"):
            valid = audit._vintf_summary(Path("vendor.img"), "/etc/vintf/manifest.xml")
        self.assertTrue(valid["valid_xml"])
        self.assertEqual(valid["type"], "device")


class FstabTests(unittest.TestCase):
    def test_usb_map_requires_all_rows_and_checks_fs_mgr_flags(self):
        files = [{"entries": [
            {"source": "/dev/block/sda2", "mount_point": "/system", "mount_options": "ro", "fs_mgr_options": "wait", "all_options": ["ro", "wait"]},
            {"source": "/dev/block/sda3", "mount_point": "/vendor", "mount_options": "ro", "fs_mgr_options": "wait,verify", "all_options": ["ro", "wait,verify"]},
            {"source": "/dev/block/sda4", "mount_point": "/data", "mount_options": "rw", "fs_mgr_options": "wait", "all_options": ["rw", "wait"]},
        ]}]
        result = audit._usb_fstab_mapping(files)
        self.assertTrue(result["all_three_expected_mappings_present"])
        self.assertFalse(result["avb_or_verify_flags_absent_on_expected_rows"])
        files[0]["entries"].pop()
        result = audit._usb_fstab_mapping(files)
        self.assertFalse(result["all_three_expected_mappings_present"])
        self.assertFalse(result["avb_or_verify_flags_absent_on_expected_rows"])


class DeviceTreeTests(unittest.TestCase):
    def test_release_dtb_cells_and_disabled_secos(self):
        report = audit.audit(None,
            ROOT / "deliverables/stock-arm64-4.9.113/kernel-ARM64-EXPERIMENTAL.Image.gz",
            None, None, None,
            ROOT / "ports/android10-arm64/dts/release-assets/gxlx2_p291_2g-arm64-dtb-DRAFT-UNTESTED.dtb",
            "4.9.y")
        dtb = report["dtb"]
        self.assertEqual(dtb["amlogic_dt_id"], "gxlx2_p291_2g")
        watchdog = dtb["watchdog"]["/watchdog@0xffd0f0d0"]
        self.assertEqual(watchdog["reg_cells"], [0, 0xC11098D0, 0, 0x10])
        self.assertEqual(watchdog["firmware_timeout"], [6])
        self.assertEqual(watchdog["parent_address_cells"], [2])
        ramoops = dtb["ramoops"]["/reserved-memory/ramoops@0x07400000"]
        self.assertEqual(ramoops["reg_cells"], [0, 0x07400000, 0, 0x100000])
        self.assertEqual(dtb["secos"]["/reserved-memory/linux,secos"]["status"], "disable")


if __name__ == "__main__":
    unittest.main()
