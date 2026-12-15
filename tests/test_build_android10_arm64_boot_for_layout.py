import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
import build_android10_arm64_boot_for_layout as builder  # noqa: E402
from test_repack_android10_arm64_dtb import make_arm64_template  # noqa: E402


class TestBuildAndroid10Arm64BootForLayout(unittest.TestCase):
    def test_builds_exact_reported_capacity_and_records_offline_safety_gates(self):
        source, dtb, _ = make_arm64_template()
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            source_path = temp / "source.img"
            dtb_path = temp / "dtb.img"
            output_path = temp / "boot.img"
            report_path = temp / "evidence.json"
            source_path.write_bytes(source)
            dtb_path.write_bytes(dtb)
            layout_path = ROOT / "config/target-emmc-layout-user-reported.json"
            with patch.object(builder, "EXPECTED_SOURCE_SHA256", hashlib.sha256(source).hexdigest()):
                report = builder.build(source_path, dtb_path, layout_path, output_path, report_path)

            image = output_path.read_bytes()
            self.assertEqual(len(image), 30 * 1024 * 1024)
            self.assertEqual(report["output"]["bytes"], len(image))
            self.assertEqual(report["input_source"]["expanded_template_bytes"], len(image))
            self.assertEqual(report["layout_context"]["boot_offset_bytes"], 1372 * 1024 * 1024)
            self.assertFalse(report["layout_context"]["raw_mpt_readback_verified"])
            self.assertFalse(report["device_written"])
            self.assertFalse(report["device_tested"])
            self.assertFalse(report["ready_for_flash"])
            self.assertEqual(json.loads(report_path.read_text())["output"]["sha256"], hashlib.sha256(image).hexdigest())

    def test_refuses_user_layout_with_different_target_capacity(self):
        source, dtb, _ = make_arm64_template()
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            source_path = temp / "source.img"
            dtb_path = temp / "dtb.img"
            layout_path = temp / "layout.json"
            source_path.write_bytes(source)
            dtb_path.write_bytes(dtb)
            layout = json.loads((ROOT / "config/target-emmc-layout-user-reported.json").read_text())
            layout["partitions"][10]["size_bytes"] -= 1024 * 1024
            layout_path.write_text(json.dumps(layout))
            with patch.object(builder, "EXPECTED_SOURCE_SHA256", hashlib.sha256(source).hexdigest()):
                with self.assertRaisesRegex(ValueError, "user-confirmed target layout"):
                    builder.build(source_path, dtb_path, layout_path,
                                  temp / "boot.img", temp / "evidence.json")


if __name__ == "__main__":
    unittest.main()
