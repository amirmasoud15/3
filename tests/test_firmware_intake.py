import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "firmware_intake", Path(__file__).resolve().parents[1] / "tools/firmware_intake.py"
)
intake = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(intake)


class FirmwareIntakeTests(unittest.TestCase):
    def test_checked_in_manifest(self):
        data = intake.load_expected(Path(__file__).resolve().parents[1] / "config/stock-firmware.json")
        self.assertEqual(set(data), intake.NAMES)
        self.assertEqual(data["system.img"]["size"], 1536 * 1024**2)

    def test_manifest_rejects_personal_partition(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "manifest.json"
            path.write_text(json.dumps({"data.img": {"size": 1, "md5": "0" * 32}}))
            with self.assertRaises(ValueError):
                intake.load_expected(path)

    def test_public_request_accepts_only_image_allowlist_and_bare_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            event = Path(tmp) / "event.json"
            event.write_text(json.dumps({"inputs": {"public_image": "system.img",
                                                    "public_file_id": "test_file_id_12345"}}))
            self.assertEqual(intake.public_request(event), ("system.img", "test_file_id_12345"))
            for name, file_id in (("data.img", "test_file_id_12345"),
                                  ("system.img", "https://example.com/not-an-id"),
                                  ("../../data.img", "test_file_id_12345"),
                                  ("system.img", "bad\n::warning::input")):
                event.write_text(json.dumps({"inputs": {"public_image": name,
                                                        "public_file_id": file_id}}))
                with self.assertRaises(ValueError):
                    intake.public_request(event)

    def test_public_download_verifies_bytes_and_suppresses_downloader_output(self):
        def fake_download(**kwargs):
            self.assertTrue(kwargs["quiet"])
            self.assertFalse(kwargs["use_cookies"])
            print("DO_NOT_LOG_URL")
            Path(kwargs["output"]).write_bytes(b"stock")
            return kwargs["output"]
        expected = {"system.img": {"size": 5, "md5": hashlib.md5(b"stock").hexdigest()}}
        with tempfile.TemporaryDirectory() as tmp:
            output = io.StringIO()
            with patch.dict(sys.modules, {"gdown": SimpleNamespace(download=fake_download)}), \
                    patch.dict(intake.os.environ, {"GITHUB_ACTIONS": "false"}), \
                    contextlib.redirect_stdout(output):
                intake.public_download(Path(tmp), expected, "system.img", "test_file_id_12345")
                with self.assertRaises(ValueError):
                    intake.public_download(Path(tmp), expected, "system.img", "test_file_id_12345")
            self.assertEqual((Path(tmp) / "system.img").read_bytes(), b"stock")
            self.assertFalse((Path(tmp) / "system.img.partial").exists())
            self.assertNotIn("DO_NOT_LOG_URL", output.getvalue())
            self.assertNotIn("test_file_id_12345", output.getvalue())

    def test_public_download_never_publishes_corrupt_bytes(self):
        def fake_download(**kwargs):
            Path(kwargs["output"]).write_bytes(b"wrong")
            return kwargs["output"]
        expected = {"system.img": {"size": 5, "md5": hashlib.md5(b"stock").hexdigest()}}
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(sys.modules, {"gdown": SimpleNamespace(download=fake_download)}), \
                    patch.dict(intake.os.environ, {"GITHUB_ACTIONS": "false"}), \
                    contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(ValueError):
                    intake.public_download(Path(tmp), expected, "system.img", "test_file_id_12345")
            self.assertFalse((Path(tmp) / "system.img").exists())

    def test_public_numeric_annotations_do_not_export_arbitrary_values(self):
        record = {"properties": {"/build.prop": {
            "ro.build.version.sdk": "28", "ro.treble.enabled": "true",
            "ro.vndk.version": "DO_NOT_EXPORT\n::warning::bad"}}}
        self.assertEqual(intake.safe_numeric_facts(record), "SDK=28; Treble=true")

    def test_properties_are_allowlisted(self):
        data = (b"ro.build.version.sdk=28\nro.treble.enabled=true\n"
                b"ro.fota.secret.id=DO_NOT_EXPORT\nro.serialno=DO_NOT_EXPORT\n"
                b"wifi.password=DO_NOT_EXPORT\nro.product.cpu.abilist=armeabi-v7a,armeabi\n")
        result = intake.filtered_properties(data)
        self.assertEqual(result["ro.build.version.sdk"], "28")
        self.assertEqual(len(result), 3)
        self.assertNotIn("DO_NOT_EXPORT", json.dumps(result))

    def test_oversized_or_control_character_properties_rejected(self):
        self.assertEqual(intake.filtered_properties(b"ro.build.version.sdk=" + b"9" * 257), {})
        self.assertEqual(intake.filtered_properties(b"ro.build.version.sdk=2\x008"), {})

    def test_vintf_exports_only_counts(self):
        data = b'<manifest><hal><name>private.vendor.name</name></hal><hal/></manifest>'
        self.assertEqual(intake.vintf_summary(data), {"hal_count": 2})

    def test_vintf_rejects_entities(self):
        with self.assertRaises(ValueError):
            intake.vintf_summary(b'<!DOCTYPE x [<!ENTITY x "bad">]><manifest/>')

    def test_checksums_and_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.img"
            path.write_bytes(b"stock")
            expected = {"size": 5, "md5": hashlib.md5(b"stock").hexdigest()}
            self.assertEqual(intake.checksums(path, expected)["sha256"], hashlib.sha256(b"stock").hexdigest())
            with self.assertRaises(ValueError):
                intake.checksums(path, {"size": 5, "md5": "0" * 32})
            with self.assertRaises(ValueError):
                intake.checksums(path, {"size": 4, "md5": expected["md5"]})
            link = Path(tmp) / "link.img"
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                intake.checksums(link, expected)

    def test_ext_superblock_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.img"
            data = bytearray(2048)
            data[1080:1082] = b"\x53\xef"
            struct.pack_into("<I", data, 1048, 2)
            path.write_bytes(data)
            self.assertEqual(intake.ext4_info(path)["block_size"], 4096)
            data[1080:1082] = b"\x00\x00"
            path.write_bytes(data)
            with self.assertRaises(ValueError):
                intake.ext4_info(path)

    @unittest.skipUnless(shutil.which("debugfs") and shutil.which("mke2fs"),
                         "e2fsprogs required for real-filesystem integration test")
    def test_real_ext4_intake_does_not_modify_image_or_export_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tree = root / "tree"
            (tree / "etc/vintf").mkdir(parents=True)
            (tree / "build.prop").write_text(
                "ro.build.version.sdk=28\nro.fota.secret.id=NEVER_EXPORT_ME\n"
            )
            (tree / "etc/vintf/manifest.xml").write_text(
                "<manifest><hal><name>vendor.example</name></hal></manifest>"
            )
            image = root / "fixture.img"
            with image.open("xb") as stream:
                stream.truncate(16 * 1024**2)
            subprocess.run(["mke2fs", "-q", "-t", "ext4", "-F", "-d", str(tree), str(image)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            before = hashlib.sha256(image.read_bytes()).hexdigest()
            item = {"size": image.stat().st_size,
                    "md5": hashlib.md5(image.read_bytes()).hexdigest()}
            report = root / "report.json"
            with patch.dict(intake.os.environ, {"GITHUB_STEP_SUMMARY": ""}):
                intake.inspect(root, {"fixture.img": item}, report)
            self.assertEqual(hashlib.sha256(image.read_bytes()).hexdigest(), before)
            self.assertNotIn("NEVER_EXPORT_ME", report.read_text())
            record = json.loads(report.read_text())["images"]["fixture.img"]
            self.assertEqual(record["properties"]["/build.prop"]["ro.build.version.sdk"], "28")
            self.assertEqual(record["vintf"]["/etc/vintf/manifest.xml"]["hal_count"], 1)

    def test_debugfs_is_read_only_and_paths_are_not_shell_commands(self):
        def fake_run(args, **kwargs):
            self.assertEqual(args, ["debugfs", "-R", "cat /build.prop", "image.img"])
            self.assertNotIn("shell", kwargs)
            self.assertNotIn("-w", args)
            kwargs["stdout"].write(b"ro.build.version.sdk=28\n")
            return type("Result", (), {"returncode": 0})()
        with patch.object(intake.subprocess, "run", side_effect=fake_run):
            self.assertEqual(intake.read_metadata(Path("image.img"), "/build.prop"),
                             b"ro.build.version.sdk=28\n")


if __name__ == "__main__":
    unittest.main()
