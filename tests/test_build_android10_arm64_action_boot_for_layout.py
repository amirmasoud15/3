import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
import build_android10_arm64_action_boot_for_layout as builder  # noqa: E402
import repack_android10_arm64_dtb as repacker  # noqa: E402
import build_android10_arm64_ramdisk_boot as ramdisk_builder  # noqa: E402
from test_repack_android10_arm64_dtb import make_arm64_template, make_minimal_arm64_elf  # noqa: E402


PAGE = 2048
MIB = 1024 * 1024


def action_template(module_bits=64):
    source, dtb, _ = make_arm64_template()
    parts = repacker._read_android_v1(source, len(source))
    entries = ramdisk_builder.parse_cpio_newc(gzip.decompress(parts["ramdisk"]))
    for index in range(builder.EXPECTED_KERNEL_MODULES):
        entries.append({
            "name": f"lib/modules/module{index:02d}.ko",
            "mode": 0o100644,
            "data": make_minimal_arm64_elf() if module_bits == 64 else make_minimal_elf(bits=32, e_machine=40),
        })
    ramdisk = gzip.compress(ramdisk_builder.build_cpio_newc(entries), mtime=0)
    header = bytearray(source[:PAGE])
    struct.pack_into("<I", header, 8, len(parts["kernel"]))
    struct.pack_into("<I", header, 16, len(ramdisk))
    struct.pack_into("<I", header, 24, len(parts["second"]))

    def padded(blob):
        return blob + b"\0" * ((-len(blob)) % PAGE)

    image = bytes(header) + padded(parts["kernel"]) + padded(ramdisk) + parts["second"]
    image += b"\0" * (builder.SOURCE_BOOT_BYTES - len(image))
    return image, dtb


def make_minimal_elf(bits, e_machine):
    elf = bytearray(64)
    elf[:16] = b"\x7fELF" + bytes([1 if bits == 32 else 2, 1, 1]) + b"\0" * 9
    struct.pack_into("<HH", elf, 16, 1, e_machine)
    if bits == 32:
        struct.pack_into("<I", elf, 28, 0)
        struct.pack_into("<HH", elf, 42, 32, 0)
    else:
        struct.pack_into("<Q", elf, 32, 0)
        struct.pack_into("<HH", elf, 54, 56, 0)
    return bytes(elf)


class TestBuildActionBootForLayout(unittest.TestCase):
    def test_repackages_matched_arm64_kernel_and_modules_to_exact_30mib(self):
        template, dtb = action_template()
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            template_path = temp / "boot-16m.img"
            dtb_path = temp / "dtb.img"
            output_path = temp / "boot-30m.img"
            report_path = temp / "evidence.json"
            template_path.write_bytes(template)
            dtb_path.write_bytes(dtb)
            report = builder.build(
                template_path, dtb_path,
                ROOT / "config/target-emmc-layout-user-reported.json",
                output_path, report_path,
            )
            image = output_path.read_bytes()
            self.assertEqual(len(image), 30 * MIB)
            self.assertEqual(report["output"]["bytes"], 30 * MIB)
            self.assertEqual(report["input"]["elf64_module_count"], 39)
            self.assertEqual(report["dtb"]["sha256"], hashlib.sha256(dtb).hexdigest())
            self.assertEqual(report["packaging"]["dtb"]["amlogic_dt_id"], "gxlx2_p291_2g")
            self.assertFalse(report["device_written"])
            self.assertFalse(report["device_tested"])
            self.assertFalse(report["ready_for_flash"])
            self.assertEqual(json.loads(report_path.read_text())["output"]["sha256"], hashlib.sha256(image).hexdigest())

    def test_rejects_32bit_kernel_module_before_writing_outputs(self):
        template, dtb = action_template(module_bits=32)
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            source_path = temp / "source.img"
            dtb_path = temp / "dtb.img"
            source_path.write_bytes(template)
            dtb_path.write_bytes(dtb)
            output_path = temp / "boot.img"
            report_path = temp / "evidence.json"
            with self.assertRaisesRegex(ValueError, "Non-AArch64"):
                builder.build(
                    source_path, dtb_path,
                    ROOT / "config/target-emmc-layout-user-reported.json",
                    output_path, report_path,
                )
            self.assertFalse(output_path.exists())
            self.assertFalse(report_path.exists())

    def test_rejects_wrong_partition_layout(self):
        template, dtb = action_template()
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            source_path = temp / "source.img"
            dtb_path = temp / "dtb.img"
            layout_path = temp / "layout.json"
            source_path.write_bytes(template)
            dtb_path.write_bytes(dtb)
            layout = json.loads((ROOT / "config/target-emmc-layout-user-reported.json").read_text())
            layout["partitions"][10]["size_bytes"] = 16 * MIB
            layout_path.write_text(json.dumps(layout))
            with self.assertRaisesRegex(ValueError, "offset/size"):
                builder.build(source_path, dtb_path, layout_path, temp / "boot.img", temp / "evidence.json")


if __name__ == "__main__":
    unittest.main()
