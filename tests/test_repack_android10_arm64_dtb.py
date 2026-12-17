import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import repack_android10_arm64_dtb as repacker  # noqa: E402
import build_android10_arm64_ramdisk_boot as ramdisk_builder  # noqa: E402

PAGE = 2048
PARTITION = 16 * 1024 * 1024


def _align4(data):
    return data + b"\0" * ((-len(data)) % 4)


def make_fdt(board_id, memory_bytes, marker, memory_base=0):
    """Small valid v17 FDT with the properties the offline packer requires."""
    strings = bytearray()
    string_offsets = {}

    def add_string(name):
        if name not in string_offsets:
            string_offsets[name] = len(strings)
            strings.extend(name.encode("ascii") + b"\0")
        return string_offsets[name]

    tree = bytearray()

    def token(value):
        tree.extend(struct.pack(">I", value))

    def begin(name):
        token(1)
        tree.extend(_align4(name.encode("ascii") + b"\0"))

    def prop(name, value):
        token(3)
        tree.extend(struct.pack(">II", len(value), add_string(name)))
        tree.extend(_align4(value))

    begin("")
    prop("model", b"Test Amlogic board\0")
    prop("compatible", b"amlogic, Gxl\0")
    prop("amlogic-dt-id", board_id.encode("ascii") + b"\0")
    prop("test-marker", marker.encode("ascii") + b"\0")
    prop("#address-cells", struct.pack(">I", 2))
    prop("#size-cells", struct.pack(">I", 2))
    begin("memory@0")
    prop("device_type", b"memory\0")
    prop("reg", struct.pack(">QQ", memory_base, memory_bytes))
    token(2)
    begin("firmware")
    begin("android")
    begin("fstab")
    for part in ("system", "vendor", "odm", "product"):
        begin(part)
        prop("dev", f"/dev/block/{part}".encode("ascii") + b"\0")
        prop("type", b"ext4\0")
        token(2)
    token(2)
    token(2)
    token(2)
    token(2)
    token(9)

    off_reserve = 40
    reserve_map = b"\0" * 16
    off_struct = off_reserve + len(reserve_map)
    off_strings = off_struct + len(tree)
    total = off_strings + len(strings)
    header = struct.pack(
        ">10I", 0xD00DFEED, total, off_struct, off_strings, off_reserve,
        17, 16, 0, len(strings), len(tree),
    )
    return header + reserve_map + tree + strings


def encode_selector(text):
    raw = text.encode("ascii").ljust(16, b"\0")
    return b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))


def make_multi_dtb(entries):
    table_header = b"AML_" + struct.pack("<II", 2, len(entries))
    cursor = repacker._round_page(12 + len(entries) * 56)
    out = bytearray(cursor)
    out[:12] = table_header
    for index, (ids, dtb) in enumerate(entries):
        block = dtb + b"\0" * (repacker._round_page(len(dtb)) - len(dtb))
        record = bytearray(56)
        record[:16] = encode_selector(ids[0])
        record[16:32] = encode_selector(ids[1])
        record[32:48] = encode_selector(ids[2])
        struct.pack_into("<II", record, 48, cursor, len(block))
        start = 12 + index * 56
        out[start:start + 56] = record
        out.extend(block)
        cursor += len(block)
    return bytes(out)


def make_minimal_arm64_elf():
    elf = bytearray(64)
    elf[:16] = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    struct.pack_into("<HH", elf, 16, 2, repacker.EM_AARCH64)
    struct.pack_into("<Q", elf, 32, 64)
    struct.pack_into("<HH", elf, 54, 56, 0)
    return bytes(elf)


def make_arm64_template():
    target = ("gxlx2", "p291", "2g")
    old_fdt = make_fdt("gxlx2_p291_2g", 0x7FF00000, "old-target")
    one_g = make_fdt("gxlx2_p291_1g", 0x3FF00000, "one-gig")
    gxl = make_fdt("gxlx_p271_2g", 0x7FF00000, "gxlx")
    second = make_multi_dtb([
        (("gxlx", "p271", "2g"), gxl),
        (("gxlx2", "p291", "1g"), one_g),
        (target, old_fdt),
    ])
    kernel_raw = bytearray(128)
    kernel_raw[56:60] = b"ARM\x64"
    kernel = gzip.compress(bytes(kernel_raw), mtime=0)
    init = make_minimal_arm64_elf()
    cpio = ramdisk_builder.build_cpio_newc([
        {"name": "init", "mode": 0o100750, "data": init},
        {"name": "TRAILER!!!", "mode": 0, "data": b""},
    ])
    ramdisk = gzip.compress(cpio, mtime=0)
    header = bytearray(PAGE)
    header[:8] = b"ANDROID!"
    struct.pack_into("<9I", header, 8, len(kernel), 0x01080000, len(ramdisk),
                     0x01000000, len(second), 0x00F00000, 0x01000100, PAGE, 1)

    def padded(blob):
        return blob + b"\0" * ((-len(blob)) % PAGE)

    result = bytes(header) + padded(kernel) + padded(ramdisk) + second
    return result + b"\0" * (PARTITION - len(result)), make_fdt(
        "gxlx2_p291_2g", 0x78000000, "replacement" * 512
    ), {"gxlx": gxl, "one_g": one_g, "old_target": old_fdt}


class TestArm64Android10DtbRepack(unittest.TestCase):
    def test_replaces_only_target_dtb_and_stays_inside_stock_boot_partition(self):
        template, new_dtb, original = make_arm64_template()
        image, report = repacker.repack(template, new_dtb, PARTITION)

        self.assertEqual(len(image), PARTITION)
        self.assertTrue(report["fits_partition"])
        self.assertFalse(report["mpt_modified"])
        self.assertFalse(report["device_written"])
        self.assertFalse(report["ready_for_flash"])
        self.assertEqual(report["target_selector"], ["gxlx2", "p291", "2g"])
        self.assertEqual(report["dtb"]["memory_bytes"], 0x78000000)
        self.assertGreater(report["second"]["new_bytes"], report["second"]["original_bytes"])

        fields = struct.unpack_from("<9I", image, 8)
        kernel_size, ramdisk_size, second_size, page = fields[0], fields[2], fields[4], fields[7]
        second_off = page + repacker._round_page(kernel_size, page) + repacker._round_page(ramdisk_size, page)
        self.assertEqual(second_size, report["second"]["new_bytes"])
        boot_id = hashlib.sha1()
        for component in (image[page:page + kernel_size],
                          image[page + repacker._round_page(kernel_size, page):
                                page + repacker._round_page(kernel_size, page) + ramdisk_size],
                          image[second_off:second_off + second_size]):
            boot_id.update(component)
            boot_id.update(struct.pack("<I", len(component)))
        self.assertEqual(image[576:596], boot_id.digest())
        self.assertEqual(image[596:608], b"\0" * 12)
        _, records = repacker.parse_multi_dtb(image[second_off:second_off + second_size])
        by_id = {record["ids"]: record for record in records}
        self.assertEqual(by_id[("gxlx", "p271", "2g")]["fdt"], original["gxlx"])
        self.assertEqual(by_id[("gxlx2", "p291", "1g")]["fdt"], original["one_g"])
        self.assertEqual(by_id[("gxlx2", "p291", "2g")]["fdt"], new_dtb)

    def test_published_evidence_keeps_flash_gate_closed_until_partition_and_device_checks(self):
        evidence = json.loads((ROOT / "config/arm64-android10-p291-2g-dtb-candidate.json").read_text())
        self.assertFalse(evidence["ready_for_flash"])
        self.assertFalse(evidence["device_tested"])
        self.assertFalse(evidence["mpt_modified"])
        self.assertFalse(evidence["stock_partition_layout"]["updated_mpt_report_received"])
        self.assertFalse(evidence["android10_lineage17_1_status"]["complete_lineage17_1_system_image_built"])
        self.assertEqual(evidence["output"]["bytes"], evidence["partition_bytes"])

    def test_accepts_factory_derived_p291_memory_interval(self):
        dtb = make_fdt("gxlx2_p291_2g", 0x7FF00000, "factory-derived", memory_base=0x00100000)
        info = repacker.validate_target_dtb(dtb, ("gxlx2", "p291", "2g"))
        self.assertEqual(info["memory_base"], 0x00100000)
        self.assertEqual(info["memory_bytes"], 0x7FF00000)

    def test_rejects_unreviewed_memory_tuple(self):
        dtb = make_fdt("gxlx2_p291_2g", 0x7FE00000, "unreviewed")
        with self.assertRaisesRegex(ValueError, "not one of the explicitly reviewed"):
            repacker.validate_target_dtb(dtb, ("gxlx2", "p291", "2g"))

    def test_rejects_selector_mismatch_without_modifying_template(self):
        template, _, _ = make_arm64_template()
        wrong_dtb = make_fdt("gxlx2_p291_1g", 0x3FF00000, "wrong")
        before = bytes(template)
        with self.assertRaisesRegex(ValueError, "board id"):
            repacker.repack(template, wrong_dtb, PARTITION)
        self.assertEqual(template, before)

    def test_rejects_template_without_requested_multi_dtb_entry(self):
        template, new_dtb, _ = make_arm64_template()
        fields = list(struct.unpack_from("<9I", template, 8))
        page = fields[7]
        kernel_off = page
        ramdisk_off = kernel_off + repacker._round_page(fields[0], page)
        second_off = ramdisk_off + repacker._round_page(fields[2], page)
        second = bytearray(template[second_off:second_off + fields[4]])
        record = 12 + 2 * 56
        second[record:record + 16] = encode_selector("xxxx")
        changed = bytearray(template)
        changed[second_off:second_off + fields[4]] = second
        with self.assertRaisesRegex(ValueError, "selector"):
            repacker.repack(changed, new_dtb, PARTITION)


if __name__ == "__main__":
    unittest.main()
