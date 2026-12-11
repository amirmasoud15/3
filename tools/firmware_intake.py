#!/usr/bin/env python3
"""Read-only stock firmware intake. Never mounts images or executes their contents."""
import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import resource
import shutil
import stat
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET

NAMES = {"system.img", "vendor.img", "odm.img", "product.img"}
PROPERTY_KEYS = {
    "ro.build.version.sdk", "ro.build.version.release",
    "ro.build.version.security_patch", "ro.product.first_api_level",
    "ro.product.cpu.abilist", "ro.product.cpu.abilist32",
    "ro.product.cpu.abilist64", "ro.vendor.product.cpu.abilist",
    "ro.vndk.version", "ro.vendor.vndk.version", "ro.treble.enabled",
    "ro.build.system_root_image", "ro.zygote",
}
PROPERTY_PATHS = (
    "/build.prop", "/system/build.prop", "/etc/prop.default",
    "/system/etc/prop.default", "/default.prop",
)
VINTF_PATHS = (
    "/manifest.xml", "/compatibility_matrix.xml",
    "/etc/vintf/manifest.xml", "/etc/vintf/compatibility_matrix.xml",
    "/system/etc/vintf/manifest.xml",
    "/system/etc/vintf/compatibility_matrix.xml",
)
MAX_METADATA = 2 * 1024 * 1024


def load_expected(path):
    data = json.loads(Path(path).read_text())
    if not isinstance(data, dict) or set(data) != NAMES:
        raise ValueError("Expected exactly system, vendor, odm and product images")
    for item in data.values():
        if (not isinstance(item, dict) or type(item.get("size")) is not int
                or not 0 < item["size"] <= 2 * 1024**3
                or not re.fullmatch(r"[0-9a-f]{32}", str(item.get("md5", "")))):
            raise ValueError("Invalid expected image metadata")
    return data


def checksums(path, expected):
    if not path.is_file() or path.is_symlink() or path.stat().st_size != expected["size"]:
        raise ValueError("Image is missing or has an unexpected size")
    md5, sha256 = hashlib.md5(), hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(8 * 1024 * 1024), b""):
            md5.update(block)
            sha256.update(block)
    if md5.hexdigest() != expected["md5"]:
        raise ValueError("Image checksum does not match the recorded Drive metadata")
    return {"size": expected["size"], "md5": md5.hexdigest(), "sha256": sha256.hexdigest()}


def download(directory, expected):
    # Imports are deliberately local: offline inspection/tests need only stdlib.
    from google.auth.transport.requests import AuthorizedSession
    from google.oauth2 import service_account

    ids = json.loads(os.environ["STOCK_DRIVE_FILE_IDS"])
    if (not isinstance(ids, dict) or set(ids) != NAMES
            or any(not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9_-]{10,200}", v)
                   for v in ids.values())):
        raise ValueError("Invalid STOCK_DRIVE_FILE_IDS mapping")
    credentials = service_account.Credentials.from_service_account_info(
        json.loads(os.environ["GOOGLE_DRIVE_SERVICE_ACCOUNT_JSON"]),
        scopes=["https://www.googleapis.com/auth/drive.readonly"],
    )
    directory.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(directory).free < sum(v["size"] for v in expected.values()) + 1024**3:
        raise ValueError("Insufficient free runner disk space")
    with AuthorizedSession(credentials) as session:
        for name, item in expected.items():
            dest = directory / name
            partial = directory / (name + ".partial")
            if dest.exists() or dest.is_symlink() or partial.exists() or partial.is_symlink():
                raise ValueError("Download destination already exists; use a fresh directory")
            # Fixed Google API host; untrusted metadata cannot select another URL.
            url = "https://www.googleapis.com/drive/v3/files/" + ids[name]
            with session.get(url, params={"alt": "media", "supportsAllDrives": "true"},
                             stream=True, timeout=(30, 120), allow_redirects=False) as response:
                if response.status_code != 200:
                    raise ValueError(f"Drive download failed with HTTP {response.status_code}; check sharing")
                received = 0
                with partial.open("xb") as stream:
                    for block in response.iter_content(1024 * 1024):
                        received += len(block)
                        if received > item["size"]:
                            raise ValueError("Download exceeded the expected image size")
                        stream.write(block)
            checksums(partial, item)
            # Publish only a complete, verified download, without overwriting.
            os.link(partial, dest)
            partial.unlink()
            print(f"Verified download: {name}", flush=True)


def public_request(event_path):
    """Read a dispatch input without embedding Drive links in repository files."""
    inputs = json.loads(Path(event_path).read_text()).get("inputs", {})
    name = inputs.get("public_image", "system.img")
    file_id = inputs.get("public_file_id", "")
    if name not in NAMES or not isinstance(file_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{10,200}", file_id):
        raise ValueError("Invalid public image selection or Drive file ID")
    return name, file_id


def public_download(directory, expected, name, file_id):
    import gdown

    # Register masking before any downloader output. The event payload is not printed.
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print("::add-mask::" + file_id, flush=True)
    directory.mkdir(parents=True, exist_ok=True)
    item = expected[name]
    if shutil.disk_usage(directory).free < item["size"] + 1024**3:
        raise ValueError("Insufficient free runner disk space")
    dest = directory / name
    partial = directory / (name + ".partial")
    if any(p.exists() or p.is_symlink() for p in (dest, partial)):
        raise ValueError("Download destination already exists")
    print(f"Downloading public image: {name}", flush=True)
    # gdown handles the large-file confirmation page; never print its URLs/errors.
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        result = gdown.download(id=file_id, output=str(partial), quiet=True, use_cookies=False)
    if result is None:
        raise ValueError("Public Drive download did not complete")
    checksums(partial, item)
    os.link(partial, dest)
    partial.unlink()
    print(f"::notice title=Download verified::{name}: exact size and recorded MD5 match.", flush=True)


def safe_numeric_facts(record):
    """Only numeric/boolean evidence may enter public Actions annotations."""
    facts = set()
    labels = {"ro.build.version.sdk": "SDK", "ro.vndk.version": "VNDK",
              "ro.treble.enabled": "Treble"}
    for properties in record["properties"].values():
        for key, label in labels.items():
            value = properties.get(key, "")
            if re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){0,2}|true|false", value):
                facts.add(label + "=" + value)
    return "; ".join(sorted(facts))


def ext4_info(path):
    with path.open("rb") as stream:
        stream.seek(1024)
        sb = stream.read(1024)
    if len(sb) != 1024 or sb[56:58] != b"\x53\xef":
        raise ValueError("Image is not a raw ext-family filesystem; stop before parsing")
    log_block = struct.unpack_from("<I", sb, 24)[0]
    if log_block > 6:
        raise ValueError("Invalid filesystem block size")
    return {"type": "ext-family", "block_size": 1024 << log_block}


def child_limits():
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_METADATA, MAX_METADATA))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def read_metadata(image, internal_path):
    # Paths are fixed constants, not firmware-supplied names. No -w, mount or shell.
    with tempfile.TemporaryFile() as output:
        result = subprocess.run(
            ["debugfs", "-R", "cat " + internal_path, str(image)],
            stdout=output, stderr=subprocess.DEVNULL, timeout=30,
            check=False, preexec_fn=child_limits,
        )
        if result.returncode != 0:
            return b""
        output.seek(0)
        data = output.read(MAX_METADATA + 1)
        if len(data) > MAX_METADATA:
            raise ValueError("Filesystem metadata is too large")
        return data


def filtered_properties(data):
    result = {}
    for line in data.decode("utf-8", errors="replace").splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() in PROPERTY_KEYS:
            value = value.strip()
            if len(value) <= 256 and not any(ord(c) < 32 for c in value):
                result[key.strip()] = value
    return result


def vintf_summary(data):
    if b"<!DOCTYPE" in data.upper() or b"<!ENTITY" in data.upper():
        raise ValueError("DTD/entities are not accepted in VINTF metadata")
    root = ET.fromstring(data)
    # Only structural counts, never raw XML or vendor credential fields.
    return {"hal_count": sum(1 for el in root.iter() if el.tag.split("}")[-1] == "hal")}


def inspect(directory, expected, report, deep=False):
    if not shutil.which("debugfs"):
        raise ValueError("debugfs is required (e2fsprogs package)")
    records = {}
    for name, item in expected.items():
        image = directory / name
        record = checksums(image, item)
        record["filesystem"] = ext4_info(image)
        record["properties"] = {}
        record["vintf"] = {}
        for path in PROPERTY_PATHS:
            data = read_metadata(image, path)
            if data:
                props = filtered_properties(data)
                if props:
                    record["properties"][path] = props
        for path in VINTF_PATHS:
            data = read_metadata(image, path)
            if data:
                record["vintf"][path] = vintf_summary(data)
        if deep:
            import hardware_probe
            record["hardware"] = hardware_probe.collect(image, read_metadata)
        records[name] = record
        print(f"Inspected: {name}", flush=True)
        if os.environ.get("GITHUB_ACTIONS") == "true":
            print(f"::notice title=Static inspection::{name}: "
                  f"properties={len(record['properties'])}; "
                  f"VINTF={len(record['vintf'])}; {safe_numeric_facts(record)}", flush=True)
            if deep:
                hardware_probe.emit_evidence(name, record["hardware"])
    report.parent.mkdir(parents=True, exist_ok=True)
    with report.open("x") as stream:
        json.dump({"scope": "Static metadata only; no hardware/GSI compatibility guarantee",
                   "images": records}, stream, indent=2)
        stream.write("\n")
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a") as summary:
            summary.write("## Stock firmware static inspection\n\n")
            summary.write(f"{len(records)} expected image size(s)/checksum(s) verified. No mount or flashing performed.\n\n")
            summary.write("| Image | Property files | VINTF files |\n|---|---:|---:|\n")
            for name, record in records.items():
                summary.write(f"| {name} | {len(record['properties'])} | {len(record['vintf'])} |\n")
            summary.write("\nRaw images and raw property/XML files are never uploaded. "
                          "Detailed report upload is opt-in for public repositories.\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("download", "inspect", "public-download", "inspect-public"))
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--expected", type=Path, default=Path("config/stock-firmware.json"))
    parser.add_argument("--report", type=Path, default=Path("reports/stock-intake.json"))
    parser.add_argument("--deep-audit", action="store_true",
                        help="Inventory HALs, ELF and IR-related asset hashes without modifying images")
    args = parser.parse_args()
    os.umask(0o077)
    expected = load_expected(args.expected)
    if args.command in ("public-download", "inspect-public"):
        name, file_id = public_request(os.environ["GITHUB_EVENT_PATH"])
        if args.command == "public-download":
            public_download(args.directory, expected, name, file_id)
        else:
            inspect(args.directory, {name: expected[name]}, args.report, deep=args.deep_audit)
    elif args.command == "download":
        download(args.directory, expected)
    else:
        inspect(args.directory, expected, args.report, deep=args.deep_audit)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Do not print exception bodies, HTTP URLs, account JSON, or Drive IDs.
        raise SystemExit("STOP: intake failed; check credentials/sharing, image hashes, filesystem format and runner resources. No flashing was performed.") from None
