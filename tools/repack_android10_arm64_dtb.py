#!/usr/bin/env python3
"""Replace one selected board DTB in an Android v1 ARM64 boot image.

The tool only edits an offline boot-image file. It does not alter an eMMC MPT,
write to a device, or approve an image for flashing. It keeps all non-target
multi-DTB entries byte-for-byte and refuses an image that exceeds the recorded
boot-partition size.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
PAGE_SIZE = 2048
ANDROID_HEADER_VERSION = 1
AML_DTB_MAGIC = b"AML_"
AML_DTB_VERSION = 2
EM_AARCH64 = 183


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def _round_page(size, page=PAGE_SIZE):
    return (size + page - 1) // page * page


def _text_property(data):
    if not data or data[-1:] != b"\0":
        return None
    try:
        return data[:-1].decode("ascii")
    except UnicodeDecodeError:
        return None


def parse_fdt(data):
    """Parse bounded FDT structure tokens into path -> raw properties."""
    if len(data) < 40 or data[:4] != b"\xd0\x0d\xfe\xed":
        raise ValueError("DTB is not a flattened device tree")
    (magic, total, struct_off, strings_off, reserve_off, version, last_comp,
     boot_cpuid, strings_size, struct_size) = struct.unpack_from(">10I", data)
    if magic != 0xD00DFEED or total != len(data):
        raise ValueError("DTB total-size must exactly match the input file")
    if version < 16 or last_comp > version:
        raise ValueError("Unsupported FDT version")
    if not (40 <= struct_off <= total and struct_size <= total - struct_off
            and 40 <= strings_off <= total and strings_size <= total - strings_off
            and 40 <= reserve_off < total):
        raise ValueError("FDT header contains out-of-bounds offsets")
    tree = data[struct_off:struct_off + struct_size]
    strings = data[strings_off:strings_off + strings_size]
    pos = 0
    stack = []
    nodes = {}
    ended = False

    while pos + 4 <= len(tree):
        token = struct.unpack_from(">I", tree, pos)[0]
        pos += 4
        if token == 1:  # FDT_BEGIN_NODE
            end = tree.find(b"\0", pos)
            if end < 0:
                raise ValueError("Unterminated FDT node name")
            name = tree[pos:end].decode("ascii", "strict")
            pos = (end + 4) & ~3
            stack.append(name)
            path = "/" + "/".join(part for part in stack if part)
            if path in nodes:
                raise ValueError("Duplicate FDT node path")
            nodes[path] = {}
        elif token == 2:  # FDT_END_NODE
            if not stack:
                raise ValueError("Unbalanced FDT_END_NODE")
            stack.pop()
        elif token == 3:  # FDT_PROP
            if not stack or pos + 8 > len(tree):
                raise ValueError("Malformed FDT property")
            length, name_off = struct.unpack_from(">II", tree, pos)
            pos += 8
            if name_off >= len(strings) or length > len(tree) - pos:
                raise ValueError("FDT property exceeds bounds")
            name_end = strings.find(b"\0", name_off)
            if name_end < 0:
                raise ValueError("Unterminated FDT property name")
            key = strings[name_off:name_end].decode("ascii", "strict")
            value = tree[pos:pos + length]
            pos = (pos + length + 3) & ~3
            path = "/" + "/".join(part for part in stack if part)
            if key in nodes[path]:
                raise ValueError("Duplicate FDT property")
            nodes[path][key] = value
        elif token == 4:  # FDT_NOP
            continue
        elif token == 9:  # FDT_END
            if stack:
                raise ValueError("FDT_END with unclosed nodes")
            ended = True
            break
        else:
            raise ValueError(f"Unknown FDT structure token {token}")
    if not ended or "/" not in nodes:
        raise ValueError("FDT structure is incomplete")
    return nodes


def validate_target_dtb(dtb, target):
    nodes = parse_fdt(dtb)
    root = nodes["/"]
    actual_id = _text_property(root.get("amlogic-dt-id", b""))
    expected_id = "_".join(target)
    if actual_id != expected_id:
        raise ValueError(f"DTB board id is {actual_id!r}, expected {expected_id!r}")
    if root.get("#address-cells") != struct.pack(">I", 2) or root.get("#size-cells") != struct.pack(">I", 2):
        raise ValueError("Target DTB must use 64-bit address and size cells")
    memory_nodes = [props for path, props in nodes.items()
                    if path.startswith("/memory@") and props.get("device_type") == b"memory\0"]
    if len(memory_nodes) != 1 or len(memory_nodes[0].get("reg", b"")) != 16:
        raise ValueError("Target DTB must contain one 64-bit memory reg tuple")
    base, size = struct.unpack(">QQ", memory_nodes[0]["reg"])
    allowed_memory_maps = {
        (0x00000000, 0x78000000),  # earlier 1.875-GiB P291 candidate
        (0x00100000, 0x7FF00000),  # factory-derived P291 2-GiB usable interval
    }
    if (base, size) not in allowed_memory_maps:
        raise ValueError("Target DTB memory tuple is not one of the explicitly reviewed P291/2G maps")
    for part in ("system", "vendor", "odm", "product"):
        path = f"/firmware/android/fstab/{part}"
        props = nodes.get(path, {})
        if _text_property(props.get("dev", b"")) != f"/dev/block/{part}":
            raise ValueError(f"Target DTB fstab is missing the expected {part} block label")
    return {"amlogic_dt_id": actual_id, "compatible": _text_property(root.get("compatible", b"")),
            "memory_base": base, "memory_bytes": size}


def _decode_id(word):
    return b"".join(word[i:i + 4][::-1] for i in range(0, 16, 4)).decode("ascii").strip(" \0")


def parse_multi_dtb(second):
    if len(second) < 12 or second[:4] != AML_DTB_MAGIC:
        raise ValueError("Android boot second component is not an AML multi-DTB table")
    version, count = struct.unpack_from("<II", second, 4)
    if version != AML_DTB_VERSION or not 1 <= count <= 32 or 12 + count * 56 > len(second):
        raise ValueError("Unsupported or malformed AML multi-DTB table")
    records = []
    ids_seen = set()
    for index in range(count):
        record_off = 12 + index * 56
        raw_record = second[record_off:record_off + 56]
        ids = tuple(_decode_id(raw_record[start:start + 16]) for start in (0, 16, 32))
        offset, size = struct.unpack_from("<II", raw_record, 48)
        if not all(ids) or ids in ids_seen:
            raise ValueError("AML multi-DTB contains empty or duplicate selectors")
        ids_seen.add(ids)
        if size < 40 or offset < 12 + count * 56 or offset + size > len(second):
            raise ValueError("AML multi-DTB entry exceeds component bounds")
        blob = second[offset:offset + size]
        if blob[:4] != b"\xd0\x0d\xfe\xed":
            raise ValueError("AML multi-DTB entry does not begin with an FDT")
        total = struct.unpack_from(">I", blob, 4)[0]
        if total < 40 or total > size:
            raise ValueError("AML multi-DTB FDT size is invalid")
        records.append({"index": index, "ids": ids, "record_offset": record_off,
                        "offset": offset, "size": size, "blob": blob,
                        "fdt": blob[:total], "record": raw_record})
    ranges = sorted((r["offset"], r["offset"] + r["size"]) for r in records)
    if any(ranges[i][1] > ranges[i + 1][0] for i in range(len(ranges) - 1)):
        raise ValueError("AML multi-DTB entries overlap")
    return version, records


def replace_multi_dtb(second, target, dtb, page=PAGE_SIZE):
    version, records = parse_multi_dtb(second)
    matches = [r for r in records if r["ids"] == tuple(target)]
    if len(matches) != 1:
        raise ValueError(f"Expected exactly one AML selector for {tuple(target)!r}")
    target_record = matches[0]
    cursor = _round_page(12 + len(records) * 56, page)
    rebuilt = bytearray(cursor)
    rebuilt[:12] = second[:12]
    output_records = []
    untouched = []
    for record in records:
        if record is target_record:
            block = dtb + b"\0" * (_round_page(len(dtb), page) - len(dtb))
        else:
            block = record["blob"]
            untouched.append({"ids": list(record["ids"]), "sha256": sha256(record["fdt"]),
                              "bytes": len(record["fdt"])})
        if cursor % page:
            raise ValueError("Internal error: AML DTB data is not page-aligned")
        raw_record = bytearray(record["record"])
        struct.pack_into("<II", raw_record, 48, cursor, len(block))
        record_off = 12 + record["index"] * 56
        rebuilt[record_off:record_off + 56] = raw_record
        rebuilt.extend(block)
        output_records.append({"ids": list(record["ids"]), "offset": cursor,
                               "size": len(block), "sha256": sha256(dtb if record is target_record else record["fdt"])})
        cursor += len(block)
    # The table's first data offset is page-aligned; every following slot is aligned by construction.
    if len(rebuilt) != cursor:
        raise ValueError("Internal error rebuilding AML multi-DTB table")
    return bytes(rebuilt), output_records, untouched


def _read_android_v1(image, partition_bytes):
    if len(image) != partition_bytes or partition_bytes < PAGE_SIZE or image[:8] != b"ANDROID!":
        raise ValueError("Template must be one exact-size Android boot partition image")
    fields = struct.unpack_from("<9I", image, 8)
    kernel_size, kernel_addr, ramdisk_size, ramdisk_addr, second_size, second_addr, tags_addr, page, version = fields
    if page != PAGE_SIZE or version != ANDROID_HEADER_VERSION:
        raise ValueError("Only the device's Android v1 / 2048-byte-page header is accepted")
    kernel_off = page
    ramdisk_off = kernel_off + _round_page(kernel_size, page)
    second_off = ramdisk_off + _round_page(ramdisk_size, page)
    end = second_off + second_size
    if not kernel_size or not ramdisk_size or not second_size or end > len(image):
        raise ValueError("Boot component lengths exceed the input partition")
    kernel = image[kernel_off:kernel_off + kernel_size]
    ramdisk = image[ramdisk_off:ramdisk_off + ramdisk_size]
    second = image[second_off:second_off + second_size]
    if kernel[:2] != b"\x1f\x8b":
        raise ValueError("ARM64 kernel payload must be a gzip-compressed Image")
    try:
        raw_kernel = gzip.decompress(kernel)
        ramdisk_cpio = gzip.decompress(ramdisk)
    except (OSError, EOFError) as exc:
        raise ValueError("Kernel or ramdisk gzip stream is invalid") from exc
    if len(raw_kernel) < 60 or raw_kernel[56:60] != b"ARM\x64":
        raise ValueError("Kernel payload is not a valid AArch64 Linux Image")
    sys.path.insert(0, str(ROOT / "tools"))
    import build_android10_arm64_ramdisk_boot as ramdisk_builder
    entries = ramdisk_builder.parse_cpio_newc(ramdisk_cpio)
    init = next((entry["data"] for entry in entries if entry["name"] == "init"), None)
    if init is None:
        raise ValueError("Boot ramdisk has no /init")
    init_info = ramdisk_builder.verify_static_arm64_init(init)
    return {"fields": fields, "kernel": kernel, "ramdisk": ramdisk, "second": second,
            "kernel_offset": kernel_off, "ramdisk_offset": ramdisk_off, "second_offset": second_off,
            "init": init, "init_info": init_info, "kernel_raw": raw_kernel}


def repack(template, dtb, partition_bytes, target=("gxlx2", "p291", "2g")):
    template = bytes(template)
    dtb = bytes(dtb)
    if len(dtb) < 40:
        raise ValueError("DTB input is too short")
    dtb_info = validate_target_dtb(dtb, target)
    parts = _read_android_v1(template, partition_bytes)
    new_second, records, untouched = replace_multi_dtb(parts["second"], target, dtb)
    kernel = parts["kernel"]
    ramdisk = parts["ramdisk"]
    header = bytearray(template[:PAGE_SIZE])
    # Header v1 field order: kernel size/address, ramdisk size/address, second size/address.
    struct.pack_into("<I", header, 8 + 4 * 4, len(new_second))
    # Android v0/v1 boot images store the SHA-1 ID over the unpadded components
    # and each component's little-endian 32-bit length. Repacking the DTB changes
    # the second component, so the ID must be regenerated rather than copied.
    boot_id = hashlib.sha1()
    for component in (kernel, ramdisk, new_second):
        boot_id.update(component)
        boot_id.update(struct.pack("<I", len(component)))
    header[576:608] = boot_id.digest().ljust(32, b"\0")
    out = bytearray(header)
    out.extend(kernel)
    out.extend(b"\0" * (_round_page(len(kernel)) - len(kernel)))
    out.extend(ramdisk)
    out.extend(b"\0" * (_round_page(len(ramdisk)) - len(ramdisk)))
    out.extend(new_second)
    out.extend(b"\0" * (_round_page(len(new_second)) - len(new_second)))
    used_bytes = len(out)
    if used_bytes > partition_bytes:
        raise ValueError(f"Repacked boot needs {used_bytes} bytes; partition has {partition_bytes}")
    out.extend(b"\0" * (partition_bytes - used_bytes))
    return bytes(out), {
        "target_selector": list(target), "dtb": {**dtb_info, "bytes": len(dtb), "sha256": sha256(dtb)},
        "kernel": {"bytes": len(kernel), "sha256": sha256(kernel),
                   "uncompressed_bytes": len(parts["kernel_raw"]),
                   "uncompressed_sha256": sha256(parts["kernel_raw"])},
        "ramdisk": {"bytes": len(ramdisk), "sha256": sha256(ramdisk),
                    "init": {**parts["init_info"], "sha256": sha256(parts["init"])}},
        "second": {"original_bytes": len(parts["second"]), "new_bytes": len(new_second),
                   "sha256": sha256(new_second), "entries": records,
                   "untouched_entries": untouched},
        "partition_bytes": partition_bytes, "used_padded_bytes": used_bytes,
        "fits_partition": True, "mpt_modified": False,
        "device_written": False, "device_tested": False, "ready_for_flash": False,
    }


def _partition_size_from_stock_layout():
    layout = json.loads((ROOT / "config/stock-emmc-layout.json").read_text())
    matches = [part["size_bytes"] for part in layout["partitions"] if part["name"] == "boot"]
    if len(matches) != 1:
        raise ValueError("Stock layout must contain exactly one boot partition")
    return matches[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", required=True, type=Path,
                        help="Offline Android v1 ARM64 boot partition image")
    parser.add_argument("--dtb", required=True, type=Path, help="Single target-board FDT")
    parser.add_argument("--output", required=True, type=Path, help="New output image; never overwritten")
    parser.add_argument("--report", type=Path, help="Optional new JSON report; never overwritten")
    parser.add_argument("--partition-bytes", type=int, default=_partition_size_from_stock_layout())
    parser.add_argument("--target", nargs=3, default=("gxlx2", "p291", "2g"),
                        metavar=("SOC", "BOARD", "RAM"))
    args = parser.parse_args()
    if args.output.exists() or (args.report and args.report.exists()):
        raise FileExistsError("Refusing to overwrite existing output or report")
    image, report = repack(args.template.read_bytes(), args.dtb.read_bytes(),
                           args.partition_bytes, tuple(args.target))
    report["template"] = {"name": args.template.name, "sha256": sha256(args.template.read_bytes())}
    report["output"] = {"name": args.output.name, "sha256": sha256(image), "bytes": len(image)}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(image)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
