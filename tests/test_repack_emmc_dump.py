import gzip
import hashlib
import json
import lzma
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tools import repack_emmc_dump as repack


class RepackEmmcDumpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.layout = {
            "schema_version": 1,
            "scope": "synthetic test layout",
            "device_capacity_bytes": 16384,
            "mpt_offset_bytes": 64,
            "partition_count": 4,
            "partitions": [
                {"name": "boot", "offset_bytes": 1024, "size_bytes": 1024, "flags": 1},
                {"name": "vendor", "offset_bytes": 2048, "size_bytes": 2048, "flags": 1},
                {"name": "system", "offset_bytes": 4096, "size_bytes": 4096, "flags": 1},
                {"name": "data", "offset_bytes": 8192, "size_bytes": 8192, "flags": 4},
            ],
            "mpt_metadata": {"version": "01.00.00"},
        }
        self.layout_path = self.root / "layout.json"
        self.layout_path.write_text(json.dumps(self.layout))
        self.parts = repack.validate_layout(self.layout)
        self.raw_backup = self.make_backup()
        self.backup_gz = self.root / "old.img.gz"
        with self.backup_gz.open("wb") as output:
            with gzip.GzipFile(fileobj=output, mode="wb", mtime=0) as compressed:
                compressed.write(self.raw_backup)
        self.boot = self.root / "boot.img"
        self.boot.write_bytes(b"ANDROID!" + b"B" * 792)
        vendor_raw = bytearray(b"V" * 1400)
        vendor_raw[1080:1082] = repack.EXT4_MAGIC
        self.vendor = self.root / "vendor.img.xz"
        self.vendor.write_bytes(lzma.compress(bytes(vendor_raw)))
        system_raw = bytearray(b"S" * 3000)
        system_raw[1080:1082] = repack.EXT4_MAGIC
        self.system = self.root / "system.img.xz"
        self.system.write_bytes(lzma.compress(bytes(system_raw)))

    def tearDown(self):
        self.tmp.cleanup()

    def make_backup(self):
        raw = bytearray((i % 251 for i in range(self.layout["device_capacity_bytes"])))
        records = bytearray()
        for part in self.layout["partitions"]:
            records.extend(struct.pack("<16sQQI4x", part["name"].encode().ljust(16, b"\0"),
                                       part["size_bytes"], part["offset_bytes"], part["flags"]))
        words = struct.unpack("<" + "I" * (len(records) // 4), records)
        checksum = (sum(words[:10]) * len(self.layout["partitions"])) & 0xFFFFFFFF
        header = b"MPT\0" + b"01.00.00\0\0\0\0" + struct.pack("<II", len(self.layout["partitions"]), checksum)
        table = header + records
        start = self.layout["mpt_offset_bytes"]
        raw[start:start + len(table)] = table
        return bytes(raw)

    def args(self, *, build=False, output=None):
        return SimpleNamespace(
            input=self.backup_gz,
            boot=self.boot,
            vendor=self.vendor,
            system=self.system,
            layout=self.layout_path,
            build=build,
            output=output,
            report=None,
            allow_unpinned_images=True,
        )

    def test_preflight_checks_mpt_and_images_without_output(self):
        report = repack.run(self.args())
        self.assertEqual(report["status"], "preflight-passed-no-output-created")
        self.assertTrue(report["input_validation"]["mpt"]["matched_layout"])
        self.assertEqual(report["replacement_images"]["boot"]["decoded_bytes"], 800)
        self.assertEqual(report["replacement_images"]["vendor"]["decoded_bytes"], 1400)
        self.assertFalse(list(self.root.glob("*.partial")))

    def test_build_replaces_only_three_partitions_and_verifies_gzip(self):
        output = self.root / "patched.img.gz"
        with patch.object(repack.shutil, "which", return_value="/usr/bin/ampart"), patch.object(
                repack, "sync_embedded_dtb", return_value={"method": "test", "multi_dtb_entries_verified": 3}):
            report = repack.run(self.args(build=True, output=output))
        self.assertEqual(report["status"], "created-unverified-on-device")
        self.assertTrue(report["all_bytes_outside_replacement_partitions_and_dtb_range_preserved"])
        with gzip.open(output, "rb") as stream:
            built = stream.read()
        self.assertEqual(len(built), self.layout["device_capacity_bytes"])
        targets = {name: self.parts[name] for name in repack.TARGET_PARTITIONS}
        for name, part in targets.items():
            start, size = part["offset_bytes"], part["size_bytes"]
            payload = {"boot": self.boot.read_bytes(),
                       "vendor": lzma.decompress(self.vendor.read_bytes()),
                       "system": lzma.decompress(self.system.read_bytes())}[name]
            self.assertEqual(built[start:start + size], payload + b"\0" * (size - len(payload)))
        replaced = sorted((p["offset_bytes"], p["offset_bytes"] + p["size_bytes"])
                          for p in targets.values())
        cursor = 0
        for start, end in replaced:
            self.assertEqual(built[cursor:start], self.raw_backup[cursor:start])
            cursor = end
        self.assertEqual(built[cursor:], self.raw_backup[cursor:])
        self.assertTrue(output.with_name(output.name + ".REPORT.json").is_file())
        self.assertTrue(output.with_name(output.name + ".SHA256SUMS").is_file())

    def test_dtb_mutable_range_covers_both_ampart_partition_copies(self):
        layout = {"device_capacity_bytes": 100 * 1024**2}
        parts = {"reserved": {"offset_bytes": 36 * 1024**2, "size_bytes": 64 * 1024**2}}
        self.assertEqual(repack.dtb_mutable_range(layout, parts), (40 * 1024**2, 512 * 1024))
        ranges = repack.preserved_ranges(100 * 1024**2, [], [(40 * 1024**2, 512 * 1024)])
        self.assertEqual(ranges[1][0], 40 * 1024**2 + 512 * 1024)

    def test_sync_embedded_dtb_checks_three_board_entries_without_touching_device(self):
        output = self.root / "candidate.img.gz.partial"
        with output.open("wb") as f:
            with gzip.GzipFile(fileobj=f, mode="wb", mtime=0) as compressed:
                compressed.write(self.raw_backup)
        report_text = ("boot 1e00000 ( 30.00M)\nsystem c0000000 ( 3.00G)\n") * 3
        calls = []
        def fake_ampart(args):
            calls.append(args)
            return "" if "etod" in args else report_text
        with patch.object(repack.shutil, "which", return_value="/usr/bin/ampart"), patch.object(
                repack, "run_ampart", side_effect=fake_ampart):
            result = repack.sync_embedded_dtb(output, self.root, self.layout, self.parts)
        self.assertEqual(result["multi_dtb_entries_verified"], 3)
        self.assertEqual(len(calls), 2)
        self.assertTrue(output.exists())
        with gzip.open(output, "rb") as f:
            self.assertEqual(f.read(), self.raw_backup)

    def test_wrong_mpt_aborts_before_publishing(self):
        broken = bytearray(self.raw_backup)
        broken[self.layout["mpt_offset_bytes"] + 30] ^= 1
        bad_path = self.root / "bad.img"
        bad_path.write_bytes(broken)
        args = self.args()
        args.input = bad_path
        with self.assertRaises(repack.RepackError):
            repack.run(args)

    def test_oversized_image_is_rejected(self):
        self.boot.write_bytes(b"ANDROID!" + b"X" * 2040)
        with self.assertRaises(repack.RepackError):
            repack.run(self.args())

    def test_pinned_archive_hashes_are_enforced_by_default(self):
        args = self.args()
        args.allow_unpinned_images = False
        with self.assertRaises(repack.RepackError):
            repack.run(args)

    def test_existing_output_is_never_overwritten(self):
        output = self.root / "already.img.gz"
        output.write_bytes(b"keep")
        with self.assertRaises(repack.RepackError):
            repack.run(self.args(build=True, output=output))
        self.assertEqual(output.read_bytes(), b"keep")


if __name__ == "__main__":
    unittest.main()
