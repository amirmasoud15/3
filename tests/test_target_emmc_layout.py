import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
MIB = 1024 * 1024


class UserReportedTargetLayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.layout = json.loads((ROOT / "config/target-emmc-layout-user-reported.json").read_text())
        cls.parts = cls.layout["partitions"]
        cls.by_name = {part["name"]: part for part in cls.parts}

    def test_report_is_marked_user_reported_not_raw_mpt_attestation(self):
        self.assertIn("user-pasted ampart", self.layout["scope"])
        self.assertFalse(self.layout["mpt_metadata"]["validated_from_raw_device"])
        self.assertIsNone(self.layout["mpt_metadata"]["version"])
        self.assertIsNone(self.layout["mpt_metadata"]["checksum"])
        self.assertEqual(self.layout["mpt_metadata"]["sector_size_bytes_from_user_table"], 512)
        self.assertTrue(self.layout["mpt_metadata"]["partition_addresses_cross_checked_against_user_table"])
        self.assertFalse(self.layout["flash_approved"])
        self.assertFalse(self.layout["writes_performed"])

    def test_three_user_requested_partition_sizes_and_offsets_are_normalized(self):
        target = self.layout["target_sizes"]
        self.assertEqual((target["boot_offset_bytes"], target["boot_bytes"]),
                         (1372 * MIB, 30 * MIB))
        self.assertEqual((target["system_offset_bytes"], target["system_bytes"]),
                         (1972 * MIB, 3 * 1024 * MIB))
        self.assertEqual((target["vendor_offset_bytes"], target["vendor_bytes"]),
                         (1508 * MIB, 320 * MIB))
        self.assertEqual(self.by_name["data"]["offset_bytes"], 5188 * MIB)
        self.assertEqual(self.by_name["data"]["size_bytes"], 9722 * MIB)

    def test_map_is_nonoverlapping_and_fills_known_device_capacity_exactly(self):
        self.assertEqual(len(self.parts), 20)
        self.assertEqual(len(self.by_name), 20)
        ordered = sorted(self.parts, key=lambda part: part["offset_bytes"])
        for left, right in zip(ordered, ordered[1:]):
            self.assertLessEqual(left["offset_bytes"] + left["size_bytes"], right["offset_bytes"])
        self.assertTrue(self.layout["arithmetic_checks"]["non_overlapping"])
        self.assertEqual(self.layout["arithmetic_checks"]["slack_bytes"], 0)
        self.assertEqual(ordered[-1]["offset_bytes"] + ordered[-1]["size_bytes"],
                         self.layout["device_capacity_bytes"])

    def test_original_alignment_gaps_and_mpt_offset_are_preserved(self):
        self.assertEqual(self.layout["mpt_offset_bytes"], 36 * MIB)
        for left, right in zip(self.parts, self.parts[1:]):
            if left["name"] == "bootloader" and right["name"] == "reserved":
                self.assertEqual(right["offset_bytes"] - left["offset_bytes"] - left["size_bytes"], 32 * MIB)
            else:
                self.assertEqual(right["offset_bytes"] - left["offset_bytes"] - left["size_bytes"], 8 * MIB)


if __name__ == "__main__":
    unittest.main()
