#!/usr/bin/env python3
"""Build a 30-MiB offline ARM64 Android boot candidate for a reported MPT.

Uses a known 16-MiB Android-v1 ARM64 candidate as the component source, pads
only its unused partition tail to the exact target capacity, and substitutes
only the selected gxlx2/p291/2g multi-DTB entry. Never writes to a device.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
MIB = 1024 * 1024
sys.path.insert(0, str(ROOT / "tools"))
import repack_android10_arm64_dtb as repacker  # noqa: E402

EXPECTED_SOURCE_SHA256 = "e9a17b0d811e12c2d345608c55935e80cb9287a0208fcbd9aa3720802f1c258d"
TARGET = ("gxlx2", "p291", "2g")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def build(source_path, dtb_path, layout_path, output_path, report_path):
    for path in (output_path, report_path):
        if path.exists():
            raise FileExistsError(f"Refusing to overwrite existing file: {path}")

    source = source_path.read_bytes()
    dtb = dtb_path.read_bytes()
    layout = json.loads(layout_path.read_text(encoding="utf-8"))
    if sha256(source) != EXPECTED_SOURCE_SHA256:
        raise ValueError("Source boot does not match the audited emmc-boot-before-change artifact")

    partitions = {part["name"]: part for part in layout["partitions"]}
    target_boot = partitions["boot"]
    target_vendor = partitions["vendor"]
    target_system = partitions["system"]
    target_size = target_boot["size_bytes"]
    expected = {
        "boot": (1372 * MIB, 30 * MIB),
        "vendor": (1508 * MIB, 320 * MIB),
        "system": (1972 * MIB, 3 * 1024 * MIB),
    }
    for name, (offset, size) in expected.items():
        part = partitions[name]
        if (part["offset_bytes"], part["size_bytes"]) != (offset, size):
            raise ValueError(f"Reported {name} partition differs from the user-confirmed target layout")
    if len(source) != 16 * MIB or target_size != 30 * MIB:
        raise ValueError("Expected a 16-MiB source candidate and an exact 30-MiB target boot partition")
    if target_boot["offset_bytes"] % 512 or target_size % 512:
        raise ValueError("Target boot offset/size are not 512-byte sector aligned")

    # Source boot's unused tail is already zero-filled; extend to the confirmed capacity.
    expanded_template = source + b"\0" * (target_size - len(source))
    source_parts = repacker._read_android_v1(expanded_template, target_size)
    image, report = repacker.repack(expanded_template, dtb, target_size, TARGET)
    if len(image) != target_size or image[:8] != b"ANDROID!":
        raise ValueError("Packaged boot does not match the target partition length/header")

    header = image[:repacker.PAGE_SIZE]
    fields = struct.unpack_from("<9I", header, 8)
    kernel_size, ramdisk_size, second_size, page = fields[0], fields[2], fields[4], fields[7]
    kernel_off = page
    ramdisk_off = kernel_off + repacker._round_page(kernel_size, page)
    second_off = ramdisk_off + repacker._round_page(ramdisk_size, page)
    kernel = image[kernel_off:kernel_off + kernel_size]
    ramdisk = image[ramdisk_off:ramdisk_off + ramdisk_size]
    second = image[second_off:second_off + second_size]
    digest = hashlib.sha1()
    for component in (kernel, ramdisk, second):
        digest.update(component)
        digest.update(struct.pack("<I", len(component)))
    if header[576:596] != digest.digest() or header[596:608] != b"\0" * 12:
        raise ValueError("Android v1 boot image ID digest did not validate")

    report.update({
        "schema_version": 1,
        "scope": "Offline 30-MiB boot candidate built from the audited local Drive artifact and user-confirmed reported layout; no device access or writes.",
        "input_source": {
            "file": source_path.name,
            "bytes": len(source),
            "sha256": sha256(source),
            "original_partition_bytes": 16 * MIB,
            "expanded_template_bytes": len(expanded_template),
            "expansion": "zero padding only; no kernel, ramdisk, header address, or source MPT changed before DTB repack",
            "kernel_aarch64_image_header": source_parts["kernel_raw"][56:60].decode("ascii"),
        },
        "layout_context": {
            "layout_file": layout_path.name,
            "layout_sha256": layout["layout_sha256"],
            "boot_offset_bytes": target_boot["offset_bytes"],
            "boot_partition_bytes": target_size,
            "vendor_offset_bytes": target_vendor["offset_bytes"],
            "vendor_partition_bytes": target_vendor["size_bytes"],
            "system_offset_bytes": target_system["offset_bytes"],
            "system_partition_bytes": target_system["size_bytes"],
            "address_table_sector_size_bytes": layout["mpt_metadata"]["sector_size_bytes_from_user_table"],
            "raw_mpt_readback_verified": layout["mpt_metadata"]["validated_from_raw_device"],
        },
        "android_v1_id_sha1": digest.hexdigest(),
        "output": {"file": output_path.name, "bytes": len(image), "sha256": sha256(image)},
        "source_init_static_elf64": source_parts["init_info"],
        "mpt_modified": False,
        "device_written": False,
        "device_tested": False,
        "ready_for_flash": False,
    })

    output_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(image)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT / "google_drive/emmc-boot-before-change.img")
    parser.add_argument("--dtb", type=Path, default=ROOT / "google_drive/dtb_a10.img")
    parser.add_argument("--layout", type=Path, default=ROOT / "config/target-emmc-layout-user-reported.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.source, args.dtb, args.layout, args.output, args.report), indent=2))


if __name__ == "__main__":
    main()
