import gzip
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools"))
import prepare_p291_usb_boot as patcher
from build_android10_arm64_ramdisk_boot import build_cpio_newc, parse_cpio_newc


class FstabPatchTests(unittest.TestCase):
    def test_rewrites_usb_rows_and_removes_avb_verify_only(self):
        source = ("/dev/block/by-name/system /system ext4 ro wait,avb,verify\n"
                  "/dev/block/by-name/vendor /vendor ext4 ro wait,verify\n"
                  "/dev/block/by-name/userdata /data ext4 rw wait,formattable,avb_keys=/avb/key\n"
                  "/dev/block/by-name/cache /cache ext4 rw wait,check\n")
        output, report = patcher.patch_fstab(source.encode())
        text = output.decode()
        self.assertIn("/dev/block/sda2\t/system\text4\tro\twait", text)
        self.assertIn("/dev/block/sda3\t/vendor\text4\tro\twait", text)
        self.assertIn("/dev/block/sda4\t/data\text4\trw\twait,formattable", text)
        self.assertIn("/dev/block/by-name/cache /cache ext4 rw wait,check", text)
        self.assertNotIn("avb", text.lower())
        self.assertNotIn("verify", text.lower())
        self.assertTrue(report["avb_verify_removal_verified"])
        self.assertEqual(report["added_missing_mountpoint_rows"], [])

    def test_adds_missing_usb_rows_and_records_them(self):
        output, report = patcher.patch_fstab(b"# preserve this comment\n/dev/block/cache /cache ext4 rw wait\n")
        text = output.decode()
        self.assertTrue(all(f"{device} {point}" in text for device, point in (
            ("/dev/block/sda2", "/system"), ("/dev/block/sda3", "/vendor"), ("/dev/block/sda4", "/data"))))
        self.assertEqual(report["added_missing_mountpoint_rows"], ["/system", "/vendor", "/data"])


class BootPatchTests(unittest.TestCase):
    def test_multidtb_patch_rewrites_only_system_vendor_first_stage_paths(self):
        old = b"old-dtb"
        new = b"patched-dtb"
        old_tree = {
            "/": {"model": b"board\0"},
            "/firmware/android/fstab/system": {"dev": b"/dev/block/system\0", "fsmgr_flags": b"wait,verify\0"},
            "/firmware/android/fstab/vendor": {"dev": b"/dev/block/vendor\0", "fsmgr_flags": b"wait,avb\0"},
            "/firmware/android/fstab/odm": {"dev": b"/dev/block/odm\0"},
            "/firmware/android/fstab/userdata": {"dev": b"/dev/block/userdata\0", "fsmgr_flags": b"wait,verify\0"},
        }
        new_tree = {
            "/": {"model": b"board\0"},
            "/firmware/android/fstab/system": {"dev": b"/dev/block/sda2\0", "fsmgr_flags": b"wait\0"},
            "/firmware/android/fstab/vendor": {"dev": b"/dev/block/sda3\0", "fsmgr_flags": b"wait\0"},
            "/firmware/android/fstab/odm": {"dev": b"/dev/block/odm\0"},
            "/firmware/android/fstab/userdata": {"dev": b"/dev/block/sda4\0", "fsmgr_flags": b"wait\0"},
        }
        record = {"ids": ("gxlx2", "p291", "2g"), "fdt": old,
                  "blob": old+b"\0"*(2048-len(old)), "record": b"R"*56, "index": 0}
        second = b"AML_"+b"\0"*64+b"X"*2048
        def run(args, **kwargs):
            pathlib.Path(args[3]).write_bytes(new)
            class Result:
                stdout=b""; stderr=b""; returncode=0
            return Result()
        import pathlib
        with (patch.object(patcher, "parse_multi_dtb", return_value=(2,[record])),
              patch.object(patcher, "parse_fdt", side_effect=lambda data: old_tree if data==old else new_tree),
              patch.object(patcher.shutil, "which", return_value="fdtput"),
              patch.object(patcher.subprocess, "run", side_effect=run)):
            output, info = patcher._patch_multidtb(second)
        self.assertEqual(info["first_stage_fstab_dev_changes"]["/firmware/android/fstab/system"], "/dev/block/sda2")
        self.assertEqual(info["odm_product_paths_left_unchanged"]["odm"], "/dev/block/odm")
        self.assertEqual(output[2048:2048+len(new)], new)
        self.assertEqual(output[2048+len(new):4096], b"\0"*(2048-len(new)))

    @staticmethod
    def android_v1_boot(entries):
        kernel = gzip.compress(b"Linux version 4.9.113\n", mtime=0)
        ramdisk = gzip.compress(build_cpio_newc(entries), mtime=0)
        second = b"AML_dummy-multidtb"
        header = bytearray(2048)
        header[:8] = b"ANDROID!"
        struct.pack_into("<9I", header, 8, len(kernel), 0x01080000, len(ramdisk), 0x1000000,
                         len(second), 0x1000000, 0x100, 2048, 1)
        image = bytearray(header)
        for component in (kernel, ramdisk, second):
            image.extend(component)
            image.extend(b"\0" * ((-len(component)) % 2048))
        image.extend(b"\0" * (65536 - len(image)))
        return bytes(image)

    def test_ramdisk_service_is_imported_and_cpio_repacked(self):
        entries = [
            {"name": "init.rc", "mode": 0o100644, "uid": 0, "gid": 0,
             "data": b"on init\n    export ro.hardware gxl\n"},
            {"name": "fstab.amlogic", "mode": 0o100644, "uid": 0, "gid": 0,
             "data": b"/dev/block/system /system ext4 ro wait,verify\n"},
        ]
        boot = self.android_v1_boot(entries)
        with patch.object(patcher, "_patch_multidtb", return_value=(b"AML_dummy-multidtb", {"tested": True})):
            output, facts, used = patcher._patch_ramdisk(boot, (ROOT / "tools/android10_usb_bootlog.sh").read_bytes())
        parts = patcher._boot_sections(output)
        decoded = parse_cpio_newc(gzip.decompress(parts["ramdisk"]))
        files = {entry["name"]: entry for entry in decoded}
        self.assertIn("import /init.p291-usb-bootlog.rc", files["init.rc"]["data"].decode())
        self.assertIn("on post-fs", files["init.p291-usb-bootlog.rc"]["data"].decode())
        self.assertIn("mount-fat32", files["sbin/p291-usb-bootlog.sh"]["data"].decode())
        self.assertIn(b"/dev/block/sda2\t/system", files["fstab.amlogic"]["data"])
        self.assertNotIn(b"verify", files["fstab.amlogic"]["data"])
        self.assertEqual(parts["kernel"], _boot_kernel(boot))
        self.assertEqual(parts["second"], b"AML_dummy-multidtb")
        self.assertEqual(len(output), len(boot))
        self.assertGreater(used, 0)
        self.assertEqual(facts["service_trigger"], "on post-fs")


def _boot_kernel(image):
    return patcher._boot_sections(image)["kernel"]


if __name__ == "__main__":
    unittest.main()
