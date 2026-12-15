#!/usr/bin/env python3
"""Repackage the Actions-built 16-MiB boot with its matching ARM64 modules
for the user-reported 30-MiB MPT and P291/2G DTB. Offline only; never flashes.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
MIB = 1024 * 1024
TARGET = ("gxlx2", "p291", "2g")
SOURCE_BOOT_BYTES = 16 * MIB
EXPECTED_KERNEL_MODULES = 39
sys.path.insert(0, str(ROOT / "tools"))
import build_android10_arm64_ramdisk_boot as ramdisk_builder  # noqa: E402
import repack_android10_arm64_dtb as repacker  # noqa: E402


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def _read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def build(template_path, dtb_path, layout_path, output_path, report_path):
    template_path, dtb_path = Path(template_path), Path(dtb_path)
    output_path, report_path = Path(output_path), Path(report_path)
    for path in (output_path, report_path):
        if path.exists():
            raise FileExistsError(f"Refusing to overwrite existing output: {path}")

    source = template_path.read_bytes()
    dtb = dtb_path.read_bytes()
    layout = _read_json(layout_path)
    parts = {part["name"]: part for part in layout["partitions"]}
    boot = parts["boot"]
    expected_boot = (1372 * MIB, 30 * MIB)
    if (boot["offset_bytes"], boot["size_bytes"]) != expected_boot:
        raise ValueError("Target boot offset/size differ from the user-confirmed 30-MiB layout")
    if len(source) != SOURCE_BOOT_BYTES:
        raise ValueError(f"Actions intermediate boot must be exactly {SOURCE_BOOT_BYTES} bytes")

    source_parts = repacker._read_android_v1(source, SOURCE_BOOT_BYTES)
    cpio = ramdisk_builder.parse_cpio_newc(gzip.decompress(source_parts["ramdisk"]))
    modules = [entry for entry in cpio if entry["name"].endswith(".ko")]
    if len(modules) != EXPECTED_KERNEL_MODULES:
        raise ValueError(f"Expected {EXPECTED_KERNEL_MODULES} ARM64 ramdisk modules, found {len(modules)}")
    for entry in modules:
        info = ramdisk_builder.parse_elf_summary(entry["data"])
        if not info or info["bits"] != 64 or info["e_machine"] != repacker.EM_AARCH64:
            raise ValueError(f"Non-AArch64 or invalid kernel module in ramdisk: {entry['name']}")

    # Extend the Actions image's unused tail to the exact target capacity; its
    # kernel, ramdisk, Android header and source multi-DTB remain the inputs.
    expanded = source + b"\0" * (boot["size_bytes"] - len(source))
    image, pack_report = repacker.repack(expanded, dtb, boot["size_bytes"], TARGET)
    if len(image) != boot["size_bytes"]:
        raise ValueError("Repacked boot length is not the exact target partition size")
    output_parts = repacker._read_android_v1(image, boot["size_bytes"])
    boot_id_hash = hashlib.sha1()
    for component in (output_parts["kernel"], output_parts["ramdisk"], output_parts["second"]):
        boot_id_hash.update(component)
        boot_id_hash.update(struct.pack("<I", len(component)))
    expected_id = boot_id_hash.digest()
    if image[576:596] != expected_id or image[596:608] != b"\0" * 12:
        raise ValueError("Repacked Android v1 boot ID did not validate")
    _, output_dtb_records = repacker.parse_multi_dtb(output_parts["second"])
    target_records = [record for record in output_dtb_records if record["ids"] == TARGET]
    if len(target_records) != 1 or target_records[0]["fdt"] != dtb:
        raise ValueError("Target P291/2G DTB was not preserved exactly in repacked output")

    kernel_raw = source_parts["kernel_raw"]
    kernel_release = re.search(rb"Linux version ([^\x00\n]+)", kernel_raw)
    boot_id = image[576:596].hex()
    report = {
        "schema_version": 1,
        "scope": "Offline DTB repack of the Actions-built ARM64 boot; its kernel and 39 ELF64 modules come from the same repository build used by the vendor candidates. No device writes or boot tests.",
        "input": {
            "file": template_path.name,
            "bytes": len(source),
            "sha256": sha256(source),
            "kernel_gzip_sha256": sha256(source_parts["kernel"]),
            "kernel_raw_sha256": sha256(kernel_raw),
            "kernel_raw_bytes": len(kernel_raw),
            "kernel_image_magic": kernel_raw[56:60].decode("ascii", errors="replace"),
            "kernel_release_string": kernel_release.group(1).decode("ascii", errors="replace") if kernel_release else None,
            "ramdisk_gzip_sha256": sha256(source_parts["ramdisk"]),
            "init_static_arm64": source_parts["init_info"],
            "elf64_module_count": len(modules),
            "module_names": sorted(entry["name"] for entry in modules),
        },
        "dtb": {"file": dtb_path.name, "bytes": len(dtb), "sha256": sha256(dtb)},
        "layout": {
            "source": Path(layout_path).name,
            "sha256": layout["layout_sha256"],
            "boot_offset_bytes": boot["offset_bytes"],
            "boot_partition_bytes": boot["size_bytes"],
            "raw_mpt_readback_verified": layout["mpt_metadata"]["validated_from_raw_device"],
        },
        "packaging": pack_report,
        "android_v1_id_sha1": boot_id,
        "output": {"file": output_path.name, "bytes": len(image), "sha256": sha256(image)},
        "mpt_modified": False,
        "device_written": False,
        "device_tested": False,
        "ready_for_flash": False,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(image)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", type=Path, required=True, help="Actions-built exact 16-MiB ARM64 boot image")
    parser.add_argument("--dtb", type=Path, required=True, help="P291/2G single-FDT image")
    parser.add_argument("--layout", type=Path, default=ROOT / "config/target-emmc-layout-user-reported.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.template, args.dtb, args.layout, args.output, args.report), indent=2))


if __name__ == "__main__":
    main()
