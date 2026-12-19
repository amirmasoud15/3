#!/usr/bin/env python3
"""Read-only static audit of P291 Android 10 ARM64 boot/system/vendor artifacts.

No image is mounted for writing, no firmware is executed, and no device is touched.
Ext4 images are read with debugfs in read-only mode. Compressed ext4 images must
first be decompressed to separate scratch files. The report is evidence, not a
boot/flash approval.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import resource
import shutil
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DEBUGFS = shutil.which("debugfs") or next((p for p in ("/usr/sbin/debugfs", "/sbin/debugfs") if Path(p).is_file()), "debugfs")
SAFE_IMAGE_PATH = re.compile(r"/(?:[A-Za-z0-9_.@+${}-]+/)*[A-Za-z0-9_.@+${}-]*")
KCONFIG_KEYS = (
    "CONFIG_AMLOGIC_WDT", "CONFIG_PSTORE", "CONFIG_PSTORE_CONSOLE",
    "CONFIG_PSTORE_RAM", "CONFIG_ANDROID_BINDER_IPC",
    "CONFIG_ANDROID_BINDER_IPC_32BIT", "CONFIG_ARM64", "CONFIG_COMPAT",
    "CONFIG_USB_STORAGE", "CONFIG_SCSI", "CONFIG_EXT4_FS", "CONFIG_VFAT_FS", "CONFIG_MSDOS_FS",
)
SYSTEM_LIB_DIRS = (
    "/lib64", "/lib64/hw", "/lib64/egl", "/lib64/vndk-29", "/lib64/vndk-sp-29",
    "/lib64/vndk-28", "/lib64/vndk-sp-28", "/apex/com.android.runtime/lib64",
    "/apex/com.android.runtime/lib64/bionic", "/apex/com.android.art/lib64",
)
VENDOR_LIB_DIRS = ("/lib64", "/lib64/hw", "/lib64/egl")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(4 * 1024**2), b""):
            digest.update(chunk)
    return digest.hexdigest()


def config_from_kernel(data: bytes) -> tuple[bytes | None, str]:
    """Extract CONFIG_IKCONFIG embedded gzip stream from raw or gzip Image."""
    if data.startswith(b"\x1f\x8b"):
        data = gzip.decompress(data)
    marker = data.find(b"IKCFG_ST")
    if marker < 0:
        return None, "IKCFG_ST not found"
    start = marker + len(b"IKCFG_ST")
    end = data.find(b"IKCFG_ED", start)
    if end < 0 or data[start:start + 3] != b"\x1f\x8b\x08":
        return None, "IKCONFIG marker found but embedded gzip stream is invalid or truncated"
    try:
        config = gzip.decompress(data[start:end])
    except (OSError, EOFError) as exc:
        return None, "IKCONFIG gzip extraction failed: " + type(exc).__name__
    return config, "extracted"


def config_facts(kernel_path: Path) -> dict:
    raw = kernel_path.read_bytes()
    config, status = config_from_kernel(raw)
    image = gzip.decompress(raw) if raw.startswith(b"\x1f\x8b") else raw
    version_match = re.search(rb"Linux version ([^\s\x00]{1,96})", image)
    result = {
        "path": str(kernel_path), "file_bytes": len(raw), "sha256": sha256(raw),
        "uncompressed_image_bytes": len(image), "uncompressed_image_sha256": sha256(image),
        "linux_version_banner": version_match.group(1).decode("ascii", "replace") if version_match else None,
        "ikconfig_status": status, "required_options": {},
        "device_tested": False, "ready_for_flash": False,
    }
    if config is None:
        return result
    values = {}
    for line in config.decode("ascii", errors="replace").splitlines():
        m = re.fullmatch(r"(CONFIG_[A-Z0-9_]+)=(.*)", line)
        if m:
            values[m.group(1)] = m.group(2)
        else:
            m = re.fullmatch(r"# (CONFIG_[A-Z0-9_]+) is not set", line)
            if m:
                values[m.group(1)] = "n"
    result["ikconfig_bytes"] = len(config)
    result["ikconfig_sha256"] = sha256(config)
    result["required_options"] = {key: values.get(key, "absent") for key in KCONFIG_KEYS}
    result["watchdog_builtin"] = values.get("CONFIG_AMLOGIC_WDT") == "y"
    result["pstore_ram_console_builtin"] = all(values.get(key) == "y" for key in
        ("CONFIG_PSTORE", "CONFIG_PSTORE_CONSOLE", "CONFIG_PSTORE_RAM"))
    result["usb_storage_and_fat32_config"] = all(values.get(key) == "y" for key in
        ("CONFIG_USB_STORAGE", "CONFIG_SCSI", "CONFIG_VFAT_FS"))
    result["ext4_config"] = values.get("CONFIG_EXT4_FS") == "y"
    result["binder_abi_notes"] = {
        "binder_ipc_enabled": values.get("CONFIG_ANDROID_BINDER_IPC") == "y",
        "binder32bit_compat_option": values.get("CONFIG_ANDROID_BINDER_IPC_32BIT", "absent"),
        "interpretation": "Binder ioctl ABI must be reconciled with the actual ELF bitness of system/vendor; CONFIG_ANDROID_BINDER_IPC alone does not establish cross-ABI compatibility.",
    }
    return result


def module_facts(archive_path: Path, expected_release: str | None = None) -> dict:
    rows = []
    with tarfile.open(archive_path, "r:*") as archive:
        members = archive.getmembers()
        if len(members) > 4096 or sum(m.size for m in members) > 512 * 1024**2:
            raise ValueError("module archive exceeds audit bounds")
        names = set()
        for member in members:
            name = PurePosixPath(member.name)
            if name.is_absolute() or ".." in name.parts:
                raise ValueError("unsafe module archive path")
            if not member.isfile() or name.suffix != ".ko":
                continue
            module = name.stem
            if module in names:
                raise ValueError("duplicate module basename: " + module)
            names.add(module)
            stream = archive.extractfile(member)
            data = stream.read() if stream else b""
            if len(data) != member.size or len(data) > 64 * 1024**2:
                raise ValueError("invalid module entry size: " + module)
            if len(data) < 20 or data[:4] != b"\x7fELF":
                raise ValueError("non-ELF module: " + module)
            elf_class = {1: 32, 2: 64}.get(data[4], 0)
            machine = struct.unpack_from("<H", data, 18)[0] if data[5] == 1 else -1
            vermagic = re.search(rb"(?:^|\0)vermagic=([^\0]+)", data)
            depends = re.search(rb"(?:^|\0)depends=([^\0]*)", data)
            vermagic_text = vermagic.group(1).decode("utf-8", "replace") if vermagic else None
            rows.append({"name": module, "bytes": len(data), "sha256": sha256(data),
                         "elf_class_bits": elf_class, "elf_machine": machine,
                         "vermagic": vermagic_text,
                         "depends": depends.group(1).decode("utf-8", "replace").split(",") if depends and depends.group(1) else [],
                         "vermagic_release_matches_expected": vermagic_text.split(" ", 1)[0] == expected_release if vermagic_text and expected_release else None})
    if not rows:
        raise ValueError("no .ko files found in module archive")
    releases = sorted({(r["vermagic"] or "").split(" ", 1)[0] for r in rows})
    return {
        "path": str(archive_path), "sha256": sha256_file(archive_path),
        "module_count": len(rows), "vermagic_release_prefixes": releases,
        "expected_kernel_release": expected_release,
        "modules_with_mismatched_release": [r["name"] for r in rows if r["vermagic_release_matches_expected"] is False],
        "modules": rows,
        "note": "vermagic is an ABI hint only; matching text does not prove full symbol CRC or runtime compatibility.",
    }


def _debugfs(image: Path, command: str, timeout: int = 45) -> bytes:
    if "\n" in command or "\r" in command:
        raise ValueError("multiline debugfs commands are forbidden")
    max_output = 64 * 1024**2
    def cap_output():
        resource.setrlimit(resource.RLIMIT_FSIZE, (max_output, max_output))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with tempfile.TemporaryFile() as output:
        proc = subprocess.run([DEBUGFS, "-R", command, str(image)], stdout=output,
                              stderr=subprocess.PIPE, timeout=timeout, check=False,
                              preexec_fn=cap_output)
        if proc.returncode:
            raise ValueError("debugfs failed for " + image.name + ": " + proc.stderr.decode("utf-8", "replace")[:200])
        output.seek(0)
        data = output.read(max_output + 1)
    if data.startswith(b"debugfs:") or b"File not found by ext2_lookup" in data[:512]:
        raise ValueError("debugfs could not resolve command path on " + image.name)
    if len(data) > max_output:
        raise ValueError("debugfs output exceeds the 64 MiB audit cap for " + image.name)
    return data


def _validate_img_path(path: str) -> str:
    if not SAFE_IMAGE_PATH.fullmatch(path) or ".." in PurePosixPath(path).parts:
        raise ValueError("unsafe ext4 path: " + path)
    return path


def _ls(image: Path, directory: str) -> list[str]:
    output = _debugfs(image, "ls -p " + _validate_img_path(directory)).decode("ascii", "replace")
    found = []
    for line in output.splitlines():
        fields = line.split("/")
        if len(fields) >= 6 and re.fullmatch(r"[A-Za-z0-9_.@+${}-]{1,255}", fields[5]) and fields[5] not in (".", ".."):
            found.append(fields[5])
    return sorted(set(found))


def _cat(image: Path, path: str, max_bytes: int = 64 * 1024**2) -> bytes:
    output = _debugfs(image, "cat " + _validate_img_path(path), timeout=90)
    if len(output) > max_bytes:
        raise ValueError("file exceeds read limit: " + path)
    return output


def _elf_needed(data: bytes) -> dict | None:
    if not data.startswith(b"\x7fELF"):
        return None
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError as exc:
        raise RuntimeError("pyelftools is required for ELF dependency analysis (pip install pyelftools==0.32)") from exc
    elf = ELFFile(io.BytesIO(data))
    row = {"bits": elf.elfclass, "machine": elf["e_machine"], "needed": [], "soname": None}
    for segment in elf.iter_segments():
        if segment["p_type"] == "PT_INTERP":
            row["interpreter"] = segment.get_interp_name()
        elif segment["p_type"] == "PT_DYNAMIC":
            for tag in segment.iter_tags():
                if tag.entry.d_tag == "DT_NEEDED":
                    row["needed"].append(tag.needed)
                elif tag.entry.d_tag == "DT_SONAME":
                    row["soname"] = tag.soname
    return row


def _vendor_module_facts(image: Path, expected_release: str | None) -> dict:
    roots = ("/lib/modules", "/vendor/lib/modules", "/modules", "/system/lib/modules")
    queue = [(root, 0) for root in roots]
    visited = set()
    rows = []
    errors = []
    while queue and len(visited) < 128:
        directory, depth = queue.pop(0)
        if directory in visited or depth > 4:
            continue
        visited.add(directory)
        try:
            children = _ls(image, directory)
        except (ValueError, subprocess.TimeoutExpired) as exc:
            errors.append({"directory": directory, "error": type(exc).__name__})
            continue
        for child in children:
            path = directory.rstrip("/") + "/" + child
            if child.endswith(".ko"):
                data = _cat(image, path, 64 * 1024**2)
                if len(data) < 20 or data[:4] != b"\x7fELF":
                    rows.append({"path": path, "error": "not an ELF module"})
                    continue
                elf_class = {1: 32, 2: 64}.get(data[4], 0)
                machine = struct.unpack_from("<H", data, 18)[0] if data[5] == 1 else -1
                vm = re.search(rb"(?:^|\0)vermagic=([^\0]+)", data)
                dep = re.search(rb"(?:^|\0)depends=([^\0]*)", data)
                vermagic = vm.group(1).decode("utf-8", "replace") if vm else None
                rows.append({"path": path, "bytes": len(data), "sha256": sha256(data),
                             "elf_class_bits": elf_class, "elf_machine": machine,
                             "vermagic": vermagic,
                             "depends": dep.group(1).decode("utf-8", "replace").split(",") if dep and dep.group(1) else [],
                             "vermagic_release_matches_expected": vermagic.split(" ", 1)[0] == expected_release if vermagic and expected_release else None})
            elif depth < 4 and re.fullmatch(r"[A-Za-z0-9_.@+-]{1,120}", child):
                try:
                    details = _debugfs(image, "stat " + _validate_img_path(path), timeout=30).decode("ascii", "replace")
                    if re.search(r"\bType:\s+directory\b", details):
                        queue.append((path, depth + 1))
                except (ValueError, subprocess.TimeoutExpired):
                    continue
    mismatches = [r["path"] for r in rows if r.get("vermagic_release_matches_expected") is False]
    return {"search_roots": list(roots), "module_count": len(rows), "expected_kernel_release": expected_release,
            "modules_with_mismatched_release": mismatches, "modules": rows, "scan_errors": errors,
            "note": "This inspects module files located under conventional module directories only; no modules are loaded."}


def _vintf_summary(image: Path, path: str) -> dict | None:
    try:
        raw = _cat(image, path, 4 * 1024**2)
    except (ValueError, subprocess.TimeoutExpired):
        return None
    if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        raise ValueError("unsafe VINTF XML: " + path)
    if not raw.strip():
        return {"path": path, "bytes": len(raw), "sha256": sha256(raw),
                "valid_xml": False, "parse_error": "empty VINTF file"}
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        return {"path": path, "bytes": len(raw), "sha256": sha256(raw),
                "valid_xml": False, "parse_error": str(exc)}
    hals = []
    for hal in root.findall("hal"):
        hals.append({"name": (hal.findtext("name") or "").strip(),
                     "format": hal.get("format"), "optional": hal.get("optional") == "true",
                     "versions": sorted({(v.text or "").strip() for v in hal.findall("version")}),
                     "instances": sorted({(i.findtext("interface") or "") + "/" + (i.findtext("instance") or "") for i in hal.findall("./interface/instance")})})
    return {"path": path, "bytes": len(raw), "sha256": sha256(raw), "valid_xml": True,
            "type": root.get("type"), "level": root.get("level"),
            "target_level": root.get("target-level"), "hal_count": len(hals), "hals": hals}


def _image_inventory(image: Path, origin: str, directories: tuple[str, ...]) -> tuple[dict, dict]:
    inventory = {}
    files = {}
    for directory in directories:
        try:
            names = _ls(image, directory)
        except (ValueError, subprocess.TimeoutExpired):
            inventory[directory] = {"present": False, "entries": []}
            continue
        inventory[directory] = {"present": True, "entries": names}
        for name in names:
            if directory in ("/lib64/hw", "/bin/hw") and (directory.endswith("/hw") and name.endswith(".so") or directory == "/bin/hw"):
                files[directory + "/" + name] = (origin, image)
            elif name.endswith(".so") and (directory in ("/lib64", "/lib64/egl", "/lib64/vndk-29", "/lib64/vndk-sp-29", "/lib64/vndk-28", "/lib64/vndk-sp-28") or
                                             directory.startswith(("/apex/", "/system/apex/")) and directory.endswith("/lib64")):
                files[directory + "/" + name] = (origin, image)
    return inventory, files


def _vndk_apex_inventory(system: Path) -> tuple[dict, dict, list[dict]]:
    """Inventory VNDK libraries both in expanded APEX mounts and packaged payloads."""
    inventory = {}
    files = {}
    packages = []
    for parent in ("/apex", "/system/apex"):
        try:
            names = _ls(system, parent)
        except (ValueError, subprocess.TimeoutExpired) as exc:
            inventory[parent] = {"present": False, "entries": [], "error": type(exc).__name__}
            continue
        inventory[parent] = {"present": True, "entries": names}
        for name in names:
            if "vndk" not in name.lower():
                continue
            path = parent.rstrip("/") + "/" + name
            if name.endswith(".apex"):
                status = {"path": path, "format": "apex-package", "scanned": False}
                try:
                    blob = _cat(system, path, 64 * 1024**2)
                    with zipfile.ZipFile(io.BytesIO(blob)) as package:
                        info = package.getinfo("apex_payload.img")
                        if info.file_size > 512 * 1024**2:
                            raise ValueError("APEX payload exceeds 512 MiB audit cap")
                        payload = package.read(info)
                    with tempfile.TemporaryDirectory(prefix="p291-vndk-apex-") as tmp:
                        image = Path(tmp) / "apex_payload.img"
                        image.write_bytes(payload)
                        rows, found = _image_inventory(image, "system-vndk-apex", ("/lib64",))
                        inventory[path + "!/lib64"] = rows["/lib64"]
                        prefix = path + "!/lib64/"
                        for libpath, source in found.items():
                            files[prefix + PurePosixPath(libpath).name] = source
                    status.update({"scanned": True, "payload_bytes": len(payload),
                                   "library_count": len(found),
                                   "payload_sha256": sha256(payload)})
                except (ValueError, OSError, KeyError, zipfile.BadZipFile, subprocess.TimeoutExpired) as exc:
                    status["error"] = str(exc)[:400]
                packages.append(status)
            else:
                # Some images expose an already-expanded runtime mount tree.
                try:
                    details = _debugfs(system, "stat " + _validate_img_path(path), timeout=30).decode("ascii", "replace")
                    if re.search(r"\bType:\s+directory\b", details):
                        libdir = path.rstrip("/") + "/lib64"
                        rows, found = _image_inventory(system, "system-vndk-apex", (libdir,))
                        inventory.update(rows)
                        for libpath, source in found.items():
                            files[libpath] = source
                        packages.append({"path": path, "format": "expanded-directory", "scanned": rows[libdir]["present"],
                                         "library_count": len(found)})
                except (ValueError, subprocess.TimeoutExpired) as exc:
                    packages.append({"path": path, "format": "expanded-directory", "scanned": False,
                                     "error": type(exc).__name__})
    return inventory, files, packages


def elf_dependency_audit(system: Path, vendor: Path) -> dict:
    vendor_inventory, vendor_files = _image_inventory(vendor, "vendor", VENDOR_LIB_DIRS + ("/bin/hw",))
    system_inventory, system_files = _image_inventory(system, "system", SYSTEM_LIB_DIRS)
    apex_inventory, apex_files, apex_packages = _vndk_apex_inventory(system)
    system_inventory.update(apex_inventory)
    system_files.update(apex_files)
    candidates: dict[str, list[str]] = {}
    for path in sorted(set(vendor_files) | set(system_files)):
        candidates.setdefault(PurePosixPath(path).name, []).append(path)
    targets = sorted(path for path in vendor_files if path.startswith("/lib64/hw/") or path.startswith("/bin/hw/"))
    probes = []
    for path in targets:
        origin, image = vendor_files[path]
        info = _elf_needed(_cat(image, path))
        if info is None:
            probes.append({"path": path, "not_elf": True})
            continue
        deps = []
        for soname in info["needed"]:
            providers = candidates.get(soname, [])
            deps.append({"soname": soname, "candidate_providers": providers, "candidate_present": bool(providers)})
        probes.append({"path": path, "elf": info, "dependencies": deps,
                       "direct_needed_names_missing_from_scanned_images": [d["soname"] for d in deps if not d["candidate_present"]]})
    return {"scan_roots": {"vendor": vendor_inventory, "system_and_apex": system_inventory},
            "vndk_apex_packages": apex_packages,
            "target_elf_count": len(targets), "target_elfs": probes,
            "missing_direct_needed_count": sum(len(p.get("direct_needed_names_missing_from_scanned_images", [])) for p in probes),
            "limitations": ["Filename matching finds potential providers only; linker namespaces, symbol versions, SONAME/symlink resolution, vendor/system isolation, VNDK rules, and transitive dependency closure are not proven.",
                            "System APEX mounts are inventoried only at the explicit common ARM64 runtime/APEX paths."]}


def _read_fstab(image: Path, paths: tuple[str, ...]) -> list[dict]:
    matches = []
    for path in paths:
        try:
            data = _cat(image, path, 1024**2)
        except (ValueError, subprocess.TimeoutExpired):
            continue
        text = data.decode("utf-8", "replace")
        rows = []
        for lineno, line in enumerate(text.splitlines(), 1):
            line = line.split("#", 1)[0].strip()
            fields = line.split()
            if len(fields) >= 4:
                rows.append({"line": lineno, "source": fields[0], "mount_point": fields[1],
                             "fs_type": fields[2], "mount_options": fields[3],
                             "fs_mgr_options": fields[4] if len(fields) > 4 else "",
                             "all_options": fields[3:], "raw": line[:512]})
        matches.append({"path": path, "entries": rows})
    return matches


def dtb_facts(data: bytes, path: str | None = None) -> dict:
    sys.path.insert(0, str(ROOT / "tools"))
    from repack_android10_arm64_dtb import parse_fdt
    tree = parse_fdt(data)
    def text(node, key):
        raw = tree.get(node, {}).get(key, b"")
        return raw.rstrip(b"\0").decode("ascii", "replace") if raw else None
    def cells(node, key):
        raw = tree.get(node, {}).get(key)
        return [int.from_bytes(raw[i:i+4], "big") for i in range(0, len(raw), 4)] if raw else None
    return {"path": path, "bytes": len(data), "sha256": sha256(data),
            "compatible": text("/", "compatible"), "amlogic_dt_id": text("/", "amlogic-dt-id"),
            "watchdog": {p: {"compatible": text(p, "compatible"), "status": text(p, "status"),
                         "firmware_timeout": cells(p, "firmware_timeout"), "reg_cells": cells(p, "reg"),
                         "parent_address_cells": cells("/", "#address-cells"),
                         "parent_size_cells": cells("/", "#size-cells")}
                        for p in tree if "watchdog" in p.lower() and "reg" in tree[p]},
            "ramoops": {p: {"reg_cells": cells(p, "reg"), "status": text(p, "status"),
                            "compatible": text(p, "compatible")} for p in tree if "ramoops" in p.lower()},
            "secos": {p: {"status": text(p, "status"), "reg_cells": cells(p, "reg")} for p in tree if p.endswith("/linux,secos")},
            "android_fstab": {p: {key: (tree[p].get(key, b"").rstrip(b"\0").decode("ascii", "replace") if tree[p].get(key) else None)
                                   for key in ("dev", "type", "mnt_flags", "fsmgr_flags")}
                              for p in tree if p.startswith("/firmware/android/fstab/")}}


def boot_ramdisk_facts(boot: Path) -> dict:
    """Inspect Android v1 boot ramdisk fstab and init text without extracting to disk."""
    sys.path.insert(0, str(ROOT / "tools"))
    from repack_android10_arm64_dtb import _read_android_v1
    from build_android10_arm64_ramdisk_boot import parse_cpio_newc
    image = boot.read_bytes()
    parts = _read_android_v1(image, len(image))
    entries = parse_cpio_newc(gzip.decompress(parts["ramdisk"]))
    files = {entry["name"].lstrip("./"): entry["data"] for entry in entries if entry.get("data") is not None}
    version_match = re.search(rb"Linux version ([^\s\x00]{1,96})", parts["kernel_raw"])
    kernel_config, ikconfig_status = config_from_kernel(parts["kernel"])
    embedded_options = {}
    if kernel_config is not None:
        for line in kernel_config.decode("ascii", "replace").splitlines():
            match = re.fullmatch(r"(CONFIG_[A-Z0-9_]+)=(.*)", line)
            if match:
                embedded_options[match.group(1)] = match.group(2)
            else:
                match = re.fullmatch(r"# (CONFIG_[A-Z0-9_]+) is not set", line)
                if match:
                    embedded_options[match.group(1)] = "n"
    from repack_android10_arm64_dtb import parse_multi_dtb, parse_fdt
    second = parts["second"]
    dtb_rows = []
    if second.startswith(b"AML_"):
        _, records = parse_multi_dtb(second)
        for record in records:
            fdt = record["fdt"]
            dtb_rows.append({"selector": list(record["ids"]), "dtb": dtb_facts(fdt)})
    elif second.startswith(b"\\xd0\\x0d\\xfe\\xed"):
        fdt_size = struct.unpack_from(">I", second, 4)[0]
        fdt = second[:fdt_size]
        parse_fdt(fdt)
        dtb_rows.append({"selector": None, "dtb": dtb_facts(fdt)})
    else:
        raise ValueError("boot second component has no recognized FDT or Amlogic multi-DTB table")
    selected_dtbs = [row for row in dtb_rows if row["selector"] == ["gxlx2", "p291", "2g"]]
    fstab_files = []
    for name, data in sorted(files.items()):
        if PurePosixPath(name).name.startswith("fstab") or name.endswith(".fstab"):
            rows = []
            for lineno, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
                line = line.split("#", 1)[0].strip()
                fields = line.split()
                if len(fields) >= 4:
                    rows.append({"line": lineno, "source": fields[0], "mount_point": fields[1],
                                 "fs_type": fields[2], "mount_options": fields[3],
                                 "fs_mgr_options": fields[4] if len(fields) > 4 else "",
                                 "all_options": fields[3:], "raw": line[:512]})
            fstab_files.append({"path": name, "entries": rows})
    scripts = {}
    for name, data in sorted(files.items()):
        if name.endswith(".rc"):
            text = data.decode("utf-8", "replace")
            scripts[name] = {"sha256": sha256(data),
                             "contains_avb_verify_literal": bool(re.search(r"(?i)(?:avb|verify)", text)),
                             "mentions_s905_autoscript": "s905_autoscript" in text,
                             "usb_sda_refs": sorted(set(re.findall(r"/dev/block/sda[0-9]+", text)))}
    all_text = b"\n".join(x for x in files.values() if len(x) <= 2 * 1024**2)
    return {"android_boot_header": {"version": 1, "page_size": 2048, "image_bytes": len(image)},
            "embedded_kernel": {"compressed_bytes": len(parts["kernel"]), "compressed_sha256": sha256(parts["kernel"]),
                                "image_bytes": len(parts["kernel_raw"]), "image_sha256": sha256(parts["kernel_raw"]),
                                "linux_version_banner": version_match.group(1).decode("ascii", "replace") if version_match else None,
                                "ikconfig_status": ikconfig_status,
                                "ikconfig_sha256": sha256(kernel_config) if kernel_config is not None else None,
                                "required_options": {key: embedded_options.get(key, "absent") for key in KCONFIG_KEYS},
                                "watchdog_builtin": embedded_options.get("CONFIG_AMLOGIC_WDT") == "y",
                                "pstore_ram_console_builtin": all(embedded_options.get(key) == "y" for key in ("CONFIG_PSTORE", "CONFIG_PSTORE_CONSOLE", "CONFIG_PSTORE_RAM")),
                                "usb_storage_and_fat32_config": all(embedded_options.get(key) == "y" for key in ("CONFIG_USB_STORAGE", "CONFIG_SCSI", "CONFIG_VFAT_FS"))},
            "embedded_dtb_entries": dtb_rows,
            "selected_p291_2g_dtb_count": len(selected_dtbs),
            "selected_p291_2g_dtb": selected_dtbs[0]["dtb"] if len(selected_dtbs) == 1 else None,
            "ramdisk_entry_count": len(entries), "fstab_files": fstab_files, "init_scripts": scripts,
            "s905_autoscript_filename_in_ramdisk": any(PurePosixPath(n).name == "s905_autoscript" for n in files),
            "s905_autoscript_literal_in_ramdisk": b"s905_autoscript" in all_text,
            "usb_fstab_mapping_facts": _usb_fstab_mapping(fstab_files)}


def _usb_fstab_mapping(fstab_files: list[dict]) -> dict:
    rows = [row for file in fstab_files for row in file["entries"]]
    expected = {"/dev/block/sda2": ("/system", "system"),
                "/dev/block/sda3": ("/vendor", "vendor"),
                "/dev/block/sda4": ("/data", "userdata")}
    checks = {}
    for device, (mountpoint, _) in expected.items():
        found = [row for row in rows if row["source"] == device and row["mount_point"] in (mountpoint, "/userdata" if mountpoint == "/data" else mountpoint)]
        checks[device] = {"expected_mount_point": mountpoint, "entries": found,
                          "present": bool(found),
                          "avb_or_verify_flag_seen": any(re.search(r"(?i)(?:^|,)(?:avb|verify)(?:=|,|$)", ",".join(row.get("all_options", [row["mount_options"]]))) for row in found)}
    all_present = all(v["present"] for v in checks.values())
    return {"expected_mapping_checks": checks,
            "all_three_expected_mappings_present": all_present,
            "avb_or_verify_flags_absent_on_expected_rows": all_present and all(not v["avb_or_verify_flag_seen"] for v in checks.values())}


def audit(boot: Path | None, kernel: Path, modules: Path | None, system: Path | None,
          vendor: Path | None, dtb: Path | None, expected_kernel_release: str | None) -> dict:
    result = {
        "schema_version": 1, "target": "Amlogic GXLX2 P291 2G, Android 10 / LineageOS 17.1, ARM64",
        "scope": "Offline static audit only. No image was mounted read-write, firmware executed, or device accessed.",
        "inputs": {}, "device_tested": False, "device_written": False, "ready_for_flash": False,
    }
    result["kernel"] = config_facts(kernel)
    result["inputs"]["kernel"] = {"path": str(kernel), "bytes": kernel.stat().st_size, "sha256": sha256_file(kernel)}
    if boot:
        result["inputs"]["boot"] = {"path": str(boot), "bytes": boot.stat().st_size, "sha256": sha256_file(boot)}
        result["boot_ramdisk"] = boot_ramdisk_facts(boot)
        result["kernel"]["embedded_boot_kernel_image_matches_input"] = result["boot_ramdisk"]["embedded_kernel"]["image_sha256"] == result["kernel"]["uncompressed_image_sha256"]
    if expected_kernel_release:
        result["expected_kernel_release"] = expected_kernel_release
    boot_release = result.get("boot_ramdisk", {}).get("embedded_kernel", {}).get("linux_version_banner")
    effective_release = expected_kernel_release or boot_release or result["kernel"].get("linux_version_banner")
    if modules:
        result["modules"] = module_facts(modules, effective_release)
        result["modules"]["release_comparison_source"] = ("explicit UTS_RELEASE input" if expected_kernel_release else
            "embedded boot kernel banner" if boot_release else
            "standalone kernel Linux version banner fallback; verify against exact generated include/generated/utsrelease.h")
        result["inputs"]["module_archive"] = {"path": str(modules), "bytes": modules.stat().st_size, "sha256": sha256_file(modules)}
    if dtb:
        data = dtb.read_bytes()
        result["dtb"] = dtb_facts(data, str(dtb))
        result["inputs"]["dtb"] = {"path": str(dtb), "bytes": len(data), "sha256": sha256(data)}
    for key, path in (("system", system), ("vendor", vendor)):
        if path:
            result["inputs"][key] = {"path": str(path), "bytes": path.stat().st_size, "sha256": sha256_file(path)}
    if vendor:
        result["vendor_module_abi"] = _vendor_module_facts(vendor, effective_release)
    if system and vendor:
        result["elf_dependency_audit"] = elf_dependency_audit(system, vendor)
        result["vintf"] = {
            "system_matrices": [x for p in ("/etc/vintf/compatibility_matrix.xml", "/etc/vintf/compatibility_matrix.legacy.xml", "/system/etc/vintf/compatibility_matrix.xml") if (x := _vintf_summary(system, p))],
            "vendor_manifests": [x for p in ("/etc/vintf/manifest.xml", "/vendor/etc/vintf/manifest.xml", "/vendor/manifest.xml") if (x := _vintf_summary(vendor, p))],
            "formal_checkvintf_run": False,
            "assessment": "VINTF files are parsed for inventory only. checkvintf compatibility has not been run; manifests and matrices are not sufficient to certify boot compatibility.",
        }
        system_fstabs = _read_fstab(system, ("/etc/fstab", "/fstab.amlogic", "/etc/recovery.fstab"))
        vendor_fstabs = _read_fstab(vendor, ("/etc/fstab.amlogic", "/vendor/etc/fstab.amlogic", "/etc/fstab", "/vendor/etc/fstab"))
        result["fstab"] = {
            "system": system_fstabs, "vendor": vendor_fstabs,
            "system_usb_mapping_check": _usb_fstab_mapping(system_fstabs),
            "vendor_usb_mapping_check": _usb_fstab_mapping(vendor_fstabs),
            "usb_device_mapping_asserted": False,
            "note": "No partition is assumed to have sda numbering; USB host enumeration is runtime-dependent.",
        }
    result["assessment"] = "Evidence is incomplete unless the requested release images are supplied and all image-level analyses complete."
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True, help="raw or gzip-compressed ARM64 Image")
    parser.add_argument("--modules", type=Path, help="tar/tar.gz containing ARM64 .ko modules")
    parser.add_argument("--system", type=Path, help="raw ext4 system.img; read-only debugfs")
    parser.add_argument("--vendor", type=Path, help="raw ext4 vendor.img; read-only debugfs")
    parser.add_argument("--boot", type=Path, help="Android v1 boot image; inspect embedded kernel and ramdisk fstab/init text")
    parser.add_argument("--dtb", type=Path, help="standalone flattened device tree")
    parser.add_argument("--expected-kernel-release", help="exact UTS_RELEASE to compare with module vermagic")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if bool(args.system) != bool(args.vendor):
        parser.error("--system and --vendor must be supplied together")
    report = audit(args.boot, args.kernel, args.modules, args.system, args.vendor,
                   args.dtb, args.expected_kernel_release)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"output": str(args.output), "kernel_ikconfig": report["kernel"]["ikconfig_status"],
                      "module_count": report.get("modules", {}).get("module_count"),
                      "elf_target_count": report.get("elf_dependency_audit", {}).get("target_elf_count"),
                      "device_tested": False, "ready_for_flash": False}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
