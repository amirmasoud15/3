#!/usr/bin/env python3
"""Create separate, statically verified Android v1 boot/vendor USB-boot candidates.

The original inputs are never modified. No device, block device, or eMMC path is
opened. Outputs are deliberately marked NOT FOR FLASH: hardware boot and the
Amlogic U-Boot command chain remain unverified.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import audit_p291_android10_release as audit
from build_android10_arm64_ramdisk_boot import build_cpio_newc, parse_cpio_newc
from repack_android10_arm64_dtb import parse_fdt, parse_multi_dtb, _round_page

PAGE = 2048
DEVICE_MAP = {"/system": "/dev/block/sda2", "/vendor": "/dev/block/sda3",
              "/data": "/dev/block/sda4"}
FSTAB_CANDIDATES = ("/etc/fstab.amlogic", "/vendor/etc/fstab.amlogic", "/fstab.amlogic", "/etc/fstab", "/vendor/etc/fstab", "/fstab")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fstab_flags(flags: list[str]) -> list[str]:
    result = []
    for field in flags:
        parts = field.split(",")
        keep = [part for part in parts if part and not part.lower().startswith(("avb", "verify"))]
        result.append(",".join(keep))
    return result


def patch_fstab(data: bytes) -> tuple[bytes, dict]:
    """Map three Android mountpoints to the requested USB partitions; preserve other lines."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("fstab is not UTF-8 text") from exc
    lines = text.splitlines()
    found = {point: 0 for point in DEVICE_MAP}
    output = []
    removed_flags = []
    for line in lines:
        stripped = line.strip()
        fields = stripped.split()
        if not stripped or stripped.startswith("#") or len(fields) < 4:
            output.append(line)
            continue
        point = fields[1]
        if point in ("/userdata", "userdata"):
            point = "/data"
            fields[1] = "/data"
        if point not in DEVICE_MAP:
            output.append(line)
            continue
        found[point] += 1
        if found[point] > 1:
            raise ValueError("ambiguous duplicate fstab entry for " + point)
        fields[0] = DEVICE_MAP[point]
        before = fields[3:]
        fields[3:] = fstab_flags(fields[3:])
        removed_flags.extend(token for field in before for token in field.split(",")
                             if token and token.lower().startswith(("avb", "verify")))
        output.append("\t".join(fields))
    canonical = {
        "/system": "/dev/block/sda2 /system ext4 ro wait",
        "/vendor": "/dev/block/sda3 /vendor ext4 ro wait",
        "/data": "/dev/block/sda4 /data ext4 noatime,nosuid,nodev wait,check",
    }
    for point in ("/system", "/vendor", "/data"):
        if found[point] == 0:
            output.append(canonical[point])
    result = ("\n".join(output).rstrip("\n") + "\n").encode()
    target_rows_clean = True
    for line in result.decode().splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[0] not in DEVICE_MAP.values():
            continue
        if any(part.lower().startswith(("avb", "verify"))
               for option in fields[3:] for part in option.split(",")):
            target_rows_clean = False
    facts = {"input_sha256": digest(data), "output_sha256": digest(result),
             "entries": {point: {"source": DEVICE_MAP[point], "count": found.get(point, 0) or 1}
                         for point in ("/system", "/vendor", "/data")},
             "added_missing_mountpoint_rows": [point for point in ("/system", "/vendor", "/data") if found[point] == 0],
             "removed_avb_verify_flags": sorted(set(removed_flags)),
             "avb_verify_removal_verified": target_rows_clean}
    return result, facts


def _boot_sections(image: bytes) -> dict:
    if len(image) < PAGE or image[:8] != b"ANDROID!":
        raise ValueError("invalid Android boot image magic/length")
    values = struct.unpack_from("<9I", image, 8)
    ks, ka, rs, ra, ss, sa, tags, page, version = values
    if page != PAGE or version != 1:
        raise ValueError("only Android v1 / 2048-byte-page boot images are accepted")
    def align(size): return (size + page - 1) // page * page
    ko = page
    ro = ko + align(ks)
    so = ro + align(rs)
    if not (ks and rs and ss and so + ss <= len(image)):
        raise ValueError("boot components are empty or exceed image bounds")
    return {"header": image[:page], "kernel": image[ko:ko+ks], "ramdisk": image[ro:ro+rs],
            "second": image[so:so+ss], "page": page, "used_end": so + ss,
            "header_values": values}


def _pack_boot(original: bytes, kernel: bytes, ramdisk: bytes, second: bytes) -> tuple[bytes, int]:
    parts = _boot_sections(original)
    page = parts["page"]
    header = bytearray(parts["header"])
    struct.pack_into("<I", header, 8, len(kernel))
    struct.pack_into("<I", header, 16, len(ramdisk))
    struct.pack_into("<I", header, 24, len(second))
    ident = hashlib.sha1()
    for component in (kernel, ramdisk, second):
        ident.update(component)
        ident.update(struct.pack("<I", len(component)))
    header[576:608] = ident.digest().ljust(32, b"\0")
    output = bytearray(header)
    for component in (kernel, ramdisk, second):
        output.extend(component)
        output.extend(b"\0" * ((-len(component)) % page))
    used = len(output)
    if used > len(original):
        raise ValueError(f"patched boot needs {used} bytes; source partition image is {len(original)}")
    output.extend(b"\0" * (len(original) - used))
    result = bytes(output)
    checked = _boot_sections(result)
    for name, expected in (("kernel", kernel), ("ramdisk", ramdisk), ("second/DTB", second)):
        actual = checked["second"] if name == "second/DTB" else checked[name]
        if actual != expected:
            raise ValueError(
                f"repacked boot {name} readback mismatch: "
                f"len(expected)={len(expected)} sha256(expected)={digest(expected)}; "
                f"len(actual)={len(actual)} sha256(actual)={digest(actual)}"
            )
    expected_sizes = (len(kernel), len(ramdisk), len(second))
    actual_sizes = (checked["header_values"][0], checked["header_values"][2], checked["header_values"][4])
    if actual_sizes != expected_sizes:
        raise ValueError(
            f"repacked boot header size readback mismatch: expected={expected_sizes}; actual={actual_sizes}"
        )
    return result, used


def _patch_multidtb(second: bytes, replacement_dtb: bytes | None = None) -> tuple[bytes, dict]:
    if not second.startswith(b"AML_"):
        raise ValueError("boot second component is not an Amlogic multi-DTB table")
    _, records = parse_multi_dtb(second)
    target = [r for r in records if r["ids"] == ("gxlx2", "p291", "2g")]
    if len(target) != 1:
        raise ValueError("expected exactly one gxlx2/p291/2g DTB selector")
    original = replacement_dtb if replacement_dtb is not None else target[0]["fdt"]
    if replacement_dtb is not None and not original.startswith(b"\xd0\x0d\xfe\xed"):
        raise ValueError("replacement DTB is not a flattened device tree")
    old_tree = parse_fdt(original)
    target_id = old_tree.get("/", {}).get("amlogic-dt-id", b"").rstrip(b"\0").decode("ascii", "replace")
    if target_id != "gxlx2_p291_2g":
        raise ValueError("selected replacement DTB does not identify gxlx2_p291_2g")
    changes = {"/firmware/android/fstab/system": "/dev/block/sda2",
               "/firmware/android/fstab/vendor": "/dev/block/sda3"}
    for part in ("data", "userdata"):
        node = "/firmware/android/fstab/" + part
        if node in old_tree:
            changes[node] = "/dev/block/sda4"
    for node, value in changes.items():
        if node not in old_tree or "dev" not in old_tree[node]:
            raise ValueError("target DTB lacks first-stage fstab dev property: " + node)
    flags_before = {}
    with tempfile.TemporaryDirectory(prefix="p291-fdt-") as tmp:
        tool = shutil.which("fdtput")
        if not tool:
            raise RuntimeError("fdtput from device-tree-compiler is required to patch Android first-stage DT fstab")
        dtb_path = Path(tmp) / "target.dtb"
        dtb_path.write_bytes(original)
        for node, value in changes.items():
            subprocess.run([tool, "-t", "s", str(dtb_path), node, "dev", value],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            old_flags = old_tree[node].get("fsmgr_flags", b"").rstrip(b"\0").decode("ascii", "replace")
            flags_before[node] = old_flags
            tokens = [part for part in old_flags.split(",") if part and not part.lower().startswith(("avb", "verify"))]
            cleaned = ",".join(tokens)
            if cleaned != old_flags:
                subprocess.run([tool, "-t", "s", str(dtb_path), node, "fsmgr_flags", cleaned],
                               check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        patched_fdt = dtb_path.read_bytes()
    new_tree = parse_fdt(patched_fdt)
    flags_after = {}
    for node, value in changes.items():
        actual = new_tree[node]["dev"].rstrip(b"\0").decode("ascii", "replace")
        if actual != value:
            raise ValueError("patched first-stage fstab dev readback mismatch at " + node)
        flags = new_tree[node].get("fsmgr_flags", b"").rstrip(b"\0").decode("ascii", "replace")
        flags_after[node] = flags
        if any(token.lower().startswith(("avb", "verify")) for token in flags.split(",")):
            raise ValueError("AVB/verify flag remains in patched DT fstab at " + node)
    allowed = {(node, "dev") for node in changes}
    allowed.update((node, "fsmgr_flags") for node in changes if old_tree[node].get("fsmgr_flags", b"").rstrip(b"\0") != new_tree[node].get("fsmgr_flags", b"").rstrip(b"\0"))
    if old_tree.keys() != new_tree.keys():
        raise ValueError("fdtput changed the DTB node set")
    for node in old_tree:
        if old_tree[node].keys() != new_tree[node].keys():
            raise ValueError("fdtput changed property names at " + node)
        for prop, raw in old_tree[node].items():
            if (node, prop) not in allowed and raw != new_tree[node][prop]:
                raise ValueError("fdtput changed an unrelated DTB property: " + node + ":" + prop)
    # Rebuild the AML table with the new target FDT and byte-identical non-target entries.
    page = PAGE
    cursor = _round_page(12 + len(records) * 56, page)
    table = bytearray(cursor)
    table[:12 + len(records) * 56] = second[:12 + len(records) * 56]
    for record in records:
        block = (patched_fdt + b"\0" * (_round_page(len(patched_fdt), page) - len(patched_fdt))) if record is target[0] else record["blob"]
        if cursor % page:
            raise ValueError("internal error: multi-DTB payload is not page aligned")
        raw_record = bytearray(record["record"])
        struct.pack_into("<II", raw_record, 48, cursor, len(block))
        table[12 + record["index"] * 56:12 + (record["index"] + 1) * 56] = raw_record
        table.extend(block)
        cursor += len(block)
    if len(table) != cursor:
        raise ValueError("internal multi-DTB size mismatch")
    info = {"selector": list(target[0]["ids"]), "source_dtb_sha256": digest(original),
            "patched_dtb_sha256": digest(patched_fdt),
            "first_stage_fstab_dev_changes": changes,
            "fsmgr_flags_before": flags_before, "fsmgr_flags_after": flags_after,
            "avb_verify_removal_verified": True,
            "untouched_selectors": [{"ids": list(r["ids"]), "sha256": digest(r["fdt"])} for r in records if r is not target[0]],
            "odm_product_paths_left_unchanged": {part: old_tree.get("/firmware/android/fstab/"+part, {}).get("dev", b"").rstrip(b"\0").decode("ascii", "replace") for part in ("odm", "product")}}
    return bytes(table), info


def _patch_ramdisk(boot: bytes, logger: bytes, kernel_image: bytes | None = None,
                   replacement_dtb: bytes | None = None) -> tuple[bytes, dict]:
    parts = _boot_sections(boot)
    patched_second, dtb_report = _patch_multidtb(parts["second"], replacement_dtb)
    cpio = gzip.decompress(parts["ramdisk"])
    entries = parse_cpio_newc(cpio)
    by_name = {entry["name"].lstrip("./"): entry for entry in entries}
    if len(by_name) != len(entries):
        raise ValueError("ramdisk contains duplicate names")
    fstab_paths = [name for name, entry in by_name.items()
                    if PurePosixPath(name).name.startswith("fstab") and entry["data"]]
    fstab_reports = {}
    for name in fstab_paths:
        updated, info = patch_fstab(by_name[name]["data"])
        by_name[name]["data"] = updated
        fstab_reports[name] = info
    if not fstab_paths:
        name = "fstab.amlogic"
        content, info = patch_fstab(b"# USB-only GXLX2 P291 fstab fallback\n")
        entries.append({"name": name, "mode": 0o100644, "uid": 0, "gid": 0, "data": content})
        by_name[name] = entries[-1]
        fstab_reports[name] = info
    else:
        entries = [by_name[name] for name in by_name]

    init_rc = by_name.get("init.rc")
    if init_rc is None:
        raise ValueError("boot ramdisk lacks root init.rc; refusing to add an unreferenced logging service")
    init_text = init_rc["data"].decode("utf-8", "replace")
    import_line = "import /init.p291-usb-bootlog.rc"
    if import_line not in init_text.splitlines():
        init_rc["data"] = (import_line + "\n" + init_text).encode()
    if "sbin" not in by_name:
        entries.append({"name": "sbin", "mode": 0o040755, "uid": 0, "gid": 0, "data": b""})
    rc_name = "init.p291-usb-bootlog.rc"
    if rc_name in by_name:
        raise ValueError("boot ramdisk already contains the diagnostic init rc; manual review required")
    rc_text = ("# Persistent USB-only boot diagnostics; no eMMC access.\n"
               "on post-fs\n"
               "    start p291-usb-bootlog\n\n"
               "service p291-usb-bootlog /system/bin/sh /sbin/p291-usb-bootlog.sh --mount-fat32\n"
               "    class core\n"
               "    user root\n"
               "    group root\n"
               "    disabled\n")
    entries.append({"name": rc_name, "mode": 0o100644, "uid": 0, "gid": 0, "data": rc_text.encode()})
    logger_path = "sbin/p291-usb-bootlog.sh"
    if logger_path in by_name:
        raise ValueError("boot ramdisk already contains the logger script; manual review required")
    entries.append({"name": logger_path, "mode": 0o100755, "uid": 0, "gid": 0, "data": logger})
    new_cpio = build_cpio_newc(entries)
    new_ramdisk = gzip.compress(new_cpio, compresslevel=9, mtime=0)
    kernel = kernel_image if kernel_image is not None else parts["kernel"]
    if kernel_image is not None and not (kernel.startswith(b"\x1f\x8b") or kernel.startswith(b"ARMd")):
        raise ValueError("replacement kernel must be gzip-compressed Image.gz or ARM64 Image")
    output, used = _pack_boot(boot, kernel, new_ramdisk, patched_second)
    return output, {"source_ramdisk_sha256": digest(parts["ramdisk"]),
                    "patched_ramdisk_sha256": digest(new_ramdisk), "ramdisk_entry_count": len(entries),
                    "fstab": fstab_reports, "dtb_first_stage_fstab": dtb_report,
                    "init_import_present": import_line in init_rc["data"].decode("utf-8", "replace"),
                    "logger_path": "/sbin/p291-usb-bootlog.sh", "service_rc_path": "/init.p291-usb-bootlog.rc",
                    "service_trigger": "on post-fs", "log_device": "/dev/block/sda1 (FAT32; mount -t vfat, never format)"}, used


def _debugfs(image: Path, command: str) -> bytes:
    tool = shutil.which("debugfs") or next((p for p in ("/usr/sbin/debugfs", "/sbin/debugfs") if Path(p).is_file()), None)
    if not tool:
        raise RuntimeError("debugfs is required")
    p = subprocess.run([tool, "-R", command, str(image)], stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=90, check=False)
    if p.returncode:
        raise ValueError("debugfs command failed: " + p.stderr.decode("utf-8", "replace")[:300])
    return p.stdout


def _vendor_fstab_paths(image: Path) -> list[str]:
    found = []
    for path in FSTAB_CANDIDATES:
        result = _debugfs(image, "stat " + path).decode("utf-8", "replace")
        if re.search(r"\bInode:\s*\d+", result) and "Type: regular" in result:
            found.append(path)
    return found


def _debugfs_write_command(image: Path, command: str, context: str) -> None:
    tool = shutil.which("debugfs") or next((p for p in ("/usr/sbin/debugfs", "/sbin/debugfs") if Path(p).is_file()), None)
    if not tool:
        raise RuntimeError("debugfs is required")
    proc = subprocess.run([tool, "-w", "-R", command, str(image)], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=90, check=False)
    output = (proc.stdout + proc.stderr).decode("utf-8", "replace")
    if proc.returncode or "error" in output.lower() or "not found" in output.lower():
        raise ValueError("debugfs vendor update failed for " + context + ": " + output[-400:])


def _debugfs_xattr_names(output: bytes) -> list[str]:
    names = []
    for line in output.decode("utf-8", "replace").splitlines():
        match = re.match(r"\s*(?:\[\d+\]\s*)?([A-Za-z0-9_.-]+)\s+\(\d+\)\s*=", line)
        if match:
            names.append(match.group(1))
    return sorted(set(names))


def _debugfs_metadata(image: Path, path: str) -> dict:
    stat = _debugfs(image, "stat " + path).decode("ascii", "replace")
    uid = re.search(r"\bUser:\s*(\d+)", stat)
    gid = re.search(r"\bGroup:\s*(\d+)", stat)
    mode = re.search(r"\bMode:\s*([0-7]{3,6})", stat)
    if not (uid and gid and mode):
        raise ValueError("cannot read vendor file ownership/mode for " + path)
    return {"uid": uid.group(1), "gid": gid.group(1), "mode": mode.group(1),
            "xattr_names": _debugfs_xattr_names(_debugfs(image, "ea_list " + path))}


def _debugfs_replace_file(image: Path, path: str, data: bytes, temp_dir: Path) -> dict:
    temp_dir.mkdir(parents=True, exist_ok=True)
    metadata = _debugfs_metadata(image, path)
    tool = shutil.which("debugfs") or next((p for p in ("/usr/sbin/debugfs", "/sbin/debugfs") if Path(p).is_file()), None)
    if not tool:
        raise RuntimeError("debugfs is required")
    saved_attrs = []
    for index, attr in enumerate(metadata["xattr_names"]):
        attr_file = temp_dir / f"xattr-{index}.bin"
        _debugfs_write_command(image, f"ea_get -f {attr_file} {path} {attr}", path + " xattr " + attr)
        if not attr_file.is_file():
            raise ValueError("debugfs did not export extended attribute " + attr + " on " + path)
        saved_attrs.append((attr, attr_file, attr_file.read_bytes()))
    data_file = temp_dir / "replacement.bin"
    data_file.write_bytes(data)
    _debugfs_write_command(image, "rm " + path, path)
    _debugfs_write_command(image, "write " + str(data_file) + " " + path, path)
    for field in ("uid", "gid", "mode"):
        _debugfs_write_command(image, f"set_inode_field {path} {field} {metadata[field]}", path)
    for attr, attr_file, _ in saved_attrs:
        _debugfs_write_command(image, f"ea_set -f {attr_file} {path} {attr}", path + " xattr " + attr)
    if _debugfs(image, "cat " + path) != data:
        raise ValueError("vendor file readback mismatch: " + path)
    current_attrs = _debugfs_xattr_names(_debugfs(image, "ea_list " + path))
    if current_attrs != metadata["xattr_names"]:
        raise ValueError("vendor xattr names changed while replacing " + path)
    for index, (attr, _, expected) in enumerate(saved_attrs):
        verify_file = temp_dir / f"verify-{index}.bin"
        _debugfs_write_command(image, f"ea_get -f {verify_file} {path} {attr}", path + " xattr readback " + attr)
        if not verify_file.is_file() or verify_file.read_bytes() != expected:
            raise ValueError("vendor extended attribute readback mismatch: " + path + " " + attr)
    return {"uid": metadata["uid"], "gid": metadata["gid"], "mode": metadata["mode"],
            "preserved_xattrs": metadata["xattr_names"], "readback_verified": True}


def _replace_vendor_fstabs(source: Path, destination: Path) -> dict:
    shutil.copyfile(source, destination)
    paths = _vendor_fstab_paths(destination)
    if not paths:
        raise ValueError("vendor image contains no recognized fstab; refusing to invent an init-consumed path")
    report = {}
    with tempfile.TemporaryDirectory(prefix="p291-usb-fstab-", dir=destination.parent) as temp:
        for index, path in enumerate(paths):
            changed, facts = patch_fstab(_debugfs(destination, "cat " + path))
            facts.update(_debugfs_replace_file(destination, path, changed, Path(temp) / str(index)))
            report[path] = facts
    return report


def _vendor_init_rc_paths(image: Path) -> list[str]:
    result = []
    queue = [(root, 0) for root in ("/etc/init", "/vendor/etc/init")]
    visited = set()
    while queue and len(visited) < 128:
        directory, depth = queue.pop(0)
        if directory in visited or depth > 3:
            continue
        visited.add(directory)
        try:
            children = audit._ls(image, directory)
        except (ValueError, subprocess.TimeoutExpired):
            continue
        for child in children:
            path = directory.rstrip("/") + "/" + child
            if child.endswith(".rc"):
                result.append(path)
            elif depth < 3 and re.fullmatch(r"[A-Za-z0-9_.@+-]{1,120}", child):
                try:
                    stat = audit._debugfs(image, "stat " + audit._validate_img_path(path), timeout=30).decode("ascii", "replace")
                    if re.search(r"\bType:\s+directory\b", stat):
                        queue.append((path, depth + 1))
                except (ValueError, subprocess.TimeoutExpired):
                    continue
    return sorted(set(result))


def _disable_optional_missing_services(image: Path, source_audit: dict) -> dict:
    elf = source_audit.get("elf_dependency_audit", {})
    missing = {name for row in elf.get("target_elfs", [])
               for name in row.get("direct_needed_names_missing_from_scanned_images", [])}
    targets = []
    if "libwvhidl.so" in missing:
        targets.append(("libwvhidl.so", re.compile(r"widevine", re.I)))
    subtitle_lib = "vendor.amlogic.hardware.subtitleserver@1.0.so"
    if subtitle_lib in missing:
        targets.append((subtitle_lib, re.compile(r"subtitle(?:server)?", re.I)))
    # Initial USB bring-up is deliberately headless and offline when Android 10
    # vendor-only providers are absent. Disable only the service owning each
    # unresolved DT_NEEDED edge; do not synthesize or copy incompatible blobs.
    service_by_library = {
        "libhwc2on1adapter.so": r"graphics\.composer",
        "libhwc2onfbadapter.so": r"graphics\.composer",
        "libavservices_minijail_vendor.so": r"media\.omx",
        "libwifi-hal.so": r"wifi@1\.0-service",
        "libkeystore-wifi-hidl.so": r"wpa_supplicant",
        "libkeystore-engine-wifi-hidl.so": r"wpa_supplicant",
    }
    for library, pattern in service_by_library.items():
        if library in missing:
            targets.append((library, re.compile(pattern, re.I)))
    report = {"missing_libraries": sorted(missing), "disabled_services": [], "unmatched_targets": []}
    if not targets:
        return report
    paths = _vendor_init_rc_paths(image)
    with tempfile.TemporaryDirectory(prefix="p291-usb-init-", dir=image.parent) as temp:
        temp_dir = Path(temp)
        for path in paths:
            original = _debugfs(image, "cat " + path)
            lines = original.decode("utf-8", "replace").splitlines(keepends=True)
            output = []
            changed_services = []
            index = 0
            while index < len(lines):
                match = re.match(r"^service\s+(\S+)\s+(\S+)(?:\s|$)", lines[index])
                if not match:
                    output.append(lines[index]); index += 1; continue
                service_name, binary = match.group(1), match.group(2)
                end = index + 1
                while end < len(lines) and (not lines[end].strip() or lines[end].startswith((" ", "\t")) or lines[end].lstrip().startswith("#")):
                    end += 1
                reasons = [lib for lib, pattern in targets if pattern.search(service_name + " " + binary)]
                if reasons:
                    for row in lines[index:end]:
                        output.append("# p291-usb-disabled-missing-lib(" + ",".join(reasons) + "): " + row)
                    for reason in reasons:
                        changed_services.append({"name": service_name, "binary": binary, "because_missing": reason, "rc_path": path})
                else:
                    output.extend(lines[index:end])
                index = end
            if changed_services:
                changed = "".join(output).encode("utf-8")
                facts = _debugfs_replace_file(image, path, changed, temp_dir / str(len(report["disabled_services"])))
                report["disabled_services"].extend(changed_services)
                for service in changed_services:
                    service["rc_metadata"] = facts
    for lib, _ in targets:
        if not any(item["because_missing"] == lib for item in report["disabled_services"]):
            report["unmatched_targets"].append({"missing_library": lib, "reason": "no matching vendor init service definition found; no unrelated service was disabled"})
    return report


def _replace_vendor_modules(image: Path, modules_root: Path, source_audit: dict, expected_release: str) -> dict:
    rows = source_audit.get("vendor_module_abi", {}).get("modules", [])
    if not rows:
        raise ValueError("source audit contains no vendor module inventory")
    by_name = {p.name: p for p in modules_root.glob("*.ko") if p.is_file() and not p.is_symlink()}
    changes = []
    missing = []
    with tempfile.TemporaryDirectory(prefix="p291-usb-modules-", dir=image.parent) as temp:
        temp_dir = Path(temp)
        for row in rows:
            path = row.get("path")
            name = PurePosixPath(path or "").name
            if not name.endswith(".ko"):
                continue
            rebuilt = by_name.get(name)
            if rebuilt is None:
                if row.get("vermagic_release_matches_expected") is False:
                    missing.append(path)
                continue
            data = rebuilt.read_bytes()
            vm = re.search(rb"(?:^|\0)vermagic=([^\0]+)", data)
            vermagic = vm.group(1).decode("utf-8", "replace") if vm else ""
            if not data.startswith(b"\x7fELF\x02\x01") or not vm or vermagic.split(" ", 1)[0] != expected_release:
                raise ValueError("rebuilt module failed ARM64/exact vermagic verification: " + name + " " + vermagic)
            if row.get("vermagic_release_matches_expected") is False:
                _debugfs_replace_file(image, path, data, temp_dir / str(len(changes)))
                changes.append({"path": path, "vermagic": vermagic, "sha256": digest(data),
                                "preserved_mode_uid_gid_and_xattrs": True})
    if missing:
        raise ValueError("no exact 4.9.113 rebuilt module for vendor paths: " + ", ".join(sorted(missing)))
    after = audit._vendor_module_facts(image, expected_release)
    if after.get("modules_with_mismatched_release"):
        raise ValueError("vendor module vermagic mismatches remain: " + ", ".join(after["modules_with_mismatched_release"]))
    return {"rebuilt_modules": changes, "remaining_mismatched_paths": after.get("modules_with_mismatched_release", []),
            "expected_kernel_release": expected_release, "all_vendor_module_vermagic_matches": True}

def prepare(boot_path: Path, vendor_path: Path, logger_path: Path, out_dir: Path,
            kernel_release: str | None = None, source_audit_path: Path | None = None,
            modules_root: Path | None = None, kernel_image_path: Path | None = None,
            dtb_path: Path | None = None) -> dict:
    if out_dir.exists():
        raise ValueError("output directory already exists; choose a fresh path")
    out_dir.mkdir(parents=True)
    boot = boot_path.read_bytes()
    vendor_boot_facts = audit.boot_ramdisk_facts(boot_path)
    logger = logger_path.read_bytes()
    kernel_image = kernel_image_path.read_bytes() if kernel_image_path else None
    replacement_dtb = dtb_path.read_bytes() if dtb_path else None
    boot_out, boot_report, used = _patch_ramdisk(boot, logger, kernel_image, replacement_dtb)
    boot_file = out_dir / "boot-usb-patched.img"
    boot_file.write_bytes(boot_out)
    vendor_file = out_dir / "vendor-usb-patched.img"
    vendor_fstabs = _replace_vendor_fstabs(vendor_path, vendor_file)
    if modules_root and not source_audit_path:
        raise ValueError("a source audit report is required before replacing vendor modules")
    source_audit = json.loads(source_audit_path.read_text()) if source_audit_path else {}
    vendor_services = _disable_optional_missing_services(vendor_file, source_audit) if source_audit_path else {
        "missing_libraries": [], "disabled_services": [], "unmatched_targets": []}
    if modules_root:
        vendor_modules = _replace_vendor_modules(vendor_file, modules_root, source_audit,
                                                  kernel_release or "")
    else:
        source_modules = source_audit.get("vendor_module_abi", {}).get("modules", [])
        remaining = sorted(row.get("path") for row in source_modules
                           if row.get("vermagic_release_matches_expected") is False and row.get("path"))
        vendor_modules = {"rebuilt_modules": [], "remaining_mismatched_paths": remaining,
                          "expected_kernel_release": kernel_release,
                          "all_vendor_module_vermagic_matches": False if remaining else None,
                          "replacement_skipped": "No exact rebuilt module set was provided; source mismatches are retained and reported."}
    patched_report = {
        "schema_version": 1,
        "scope": "Offline USB-boot patch candidate only; source images copied/read, never modified; no block device or eMMC accessed.",
        "source": {"boot": {"path": str(boot_path), "bytes": len(boot), "sha256": digest(boot)},
                   "vendor": {"path": str(vendor_path), "bytes": vendor_path.stat().st_size,
                              "sha256": audit.sha256_file(vendor_path)}},
        "kernel_release_expected": kernel_release,
        "source_embedded_kernel_release": vendor_boot_facts["embedded_kernel"]["linux_version_banner"],
        "source_boot_dtb": vendor_boot_facts.get("selected_p291_2g_dtb"),
        "boot_patch": boot_report,
        "boot_repacked_bytes_used": used,
        "vendor_fstabs": vendor_fstabs,
        "vendor_optional_services": vendor_services,
        "vendor_module_rebuild": vendor_modules,
        "outputs": {"boot": {"name": boot_file.name, "bytes": boot_file.stat().st_size,
                              "sha256": audit.sha256_file(boot_file)},
                    "vendor": {"name": vendor_file.name, "bytes": vendor_file.stat().st_size,
                                "sha256": audit.sha256_file(vendor_file)}},
        "s905_autoscript": {"generated": False,
                            "reason": "Not emitted: this repo has no verified P291 U-Boot USB command/load-address contract; guessing an autoscript could prevent boot or select eMMC."},
        "device_written": False, "device_tested": False, "ready_for_flash": False,
        "warnings": ["USB device numbering sda1-sda4 is runtime-dependent and must be verified on the target.",
                     "The bootloader/U-Boot USB boot path and load addresses are unverified.",
                     "The helper mounts only /dev/block/sda1 as vfat and never formats it; this init service has not been run on hardware."],
    }
    (out_dir / "usb-patch-report.json").write_text(json.dumps(patched_report, indent=2, sort_keys=True) + "\n")
    return patched_report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--boot", type=Path, required=True)
    parser.add_argument("--vendor", type=Path, required=True, help="raw ext4 vendor image, unsparsed if needed")
    parser.add_argument("--logger", type=Path, default=ROOT / "tools/android10_usb_bootlog.sh")
    parser.add_argument("--kernel-release", help="release of the kernel embedded in boot")
    parser.add_argument("--kernel-image", type=Path, help="freshly built Image.gz or Image to replace stock boot kernel")
    parser.add_argument("--dtb", type=Path, help="freshly compiled standalone gxlx2_p291_2g DTB to place in the Amlogic multi-DTB")
    parser.add_argument("--source-audit", type=Path, help="source audit JSON used to target missing-library init services and vendor modules")
    parser.add_argument("--modules-root", type=Path, help="exact kernel-build .ko output directory verified for --kernel-release")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    result = prepare(args.boot, args.vendor, args.logger, args.output_dir, args.kernel_release,
                     args.source_audit, args.modules_root, args.kernel_image, args.dtb)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print("USB image preparation failed safely: " + str(exc), file=sys.stderr)
        raise SystemExit(1)
