#!/usr/bin/env python3
"""Read-only GitHub Actions intake and structural audit of exactly vbmeta.img and dtbo.img."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys

EXPECTED = {
    # Public Drive metadata verified for this intake. Pin size and MD5 before parsing.
    "vbmeta": {"size": 2_097_152, "md5": "b2d1236c286a3c0704224fe4105eca49"},
    "dtbo": {"size": 8_388_608, "md5": "40e234792c60859200f85ac1b3e72c6e"},
}
AVB_FLAGS = {1: "HASHTREE_DISABLED", 2: "VERIFICATION_DISABLED"}
AVB_TAGS = {0: "PROPERTY", 1: "HASHTREE", 2: "HASH", 3: "KERNEL_CMDLINE", 4: "CHAIN_PARTITION", 5: "HOLE"}


def digest(path):
    md5, sha = hashlib.md5(), hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            md5.update(block); sha.update(block)
    return md5.hexdigest(), sha.hexdigest()


def inspect_vbmeta(path):
    data = path.read_bytes()
    result = {"size": len(data), "magic": data[:4].decode("ascii", "replace")}
    if len(data) < 256 or data[:4] != b"AVB0":
        result.update({"avb_header_valid": False, "reason": "AVB0 header absent or truncated"})
        return result
    major, minor = struct.unpack_from(">II", data, 4)
    auth_size, aux_size = struct.unpack_from(">QQ", data, 12)
    algorithm = struct.unpack_from(">I", data, 28)[0]
    pairs = [struct.unpack_from(">QQ", data, off) for off in (32, 48, 64, 80, 96)]
    rollback = struct.unpack_from(">Q", data, 112)[0]
    flags, rollback_location = struct.unpack_from(">II", data, 120)
    release = data[128:176].split(b"\0", 1)[0].decode("ascii", "replace")
    total = 256 + auth_size + aux_size
    if total > len(data):
        result.update({"avb_header_valid": False, "reason": "auth/aux blocks exceed vbmeta partition"})
        return result
    desc_off, desc_size = pairs[4]
    aux_start = 256 + auth_size
    if desc_off + desc_size > aux_size:
        result.update({"avb_header_valid": False, "reason": "descriptor block lies outside auxiliary block"})
        return result
    desc_blob = data[aux_start + desc_off:aux_start + desc_off + desc_size]
    descriptors = []
    cursor = 0
    names = set()
    while cursor < len(desc_blob):
        if len(desc_blob) - cursor < 16:
            result.update({"avb_header_valid": False, "reason": "truncated AVB descriptor header"})
            return result
        tag, following = struct.unpack_from(">QQ", desc_blob, cursor)
        end = cursor + 16 + following
        if end > len(desc_blob):
            result.update({"avb_header_valid": False, "reason": "descriptor exceeds declared descriptor block"})
            return result
        body = desc_blob[cursor + 16:end]
        ascii_strings = [x.decode("ascii", "replace") for x in re.findall(rb"[A-Za-z0-9_.-]{2,80}", body)]
        found = sorted({x for x in ascii_strings if x in {"boot", "vendor", "system", "odm", "product", "dtbo"}})
        names.update(found)
        descriptors.append({"tag": tag, "type": AVB_TAGS.get(tag, "UNKNOWN"),
                            "following_bytes": following, "partition_names_detected": found})
        cursor = end
    result.update({
        "avb_header_valid": True, "required_version": f"{major}.{minor}",
        "authentication_block_bytes": auth_size, "auxiliary_block_bytes": aux_size,
        "algorithm_type": algorithm, "rollback_index": rollback,
        "rollback_index_location": rollback_location, "flags_value": flags,
        "flags": [name for bit, name in AVB_FLAGS.items() if flags & bit],
        "release_string": release, "descriptors_bytes": desc_size,
        "descriptors": descriptors, "modified_partitions_named_in_descriptors": sorted(names),
        "bootloader_enforcement": "unknown from image alone",
    })
    return result


def inspect_dtbo(path):
    data = path.read_bytes()
    result = {"size": len(data), "magic_hex": data[:4].hex()}
    if len(data) < 32:
        result.update({"dt_table_header_valid": False, "reason": "header truncated"})
        return result
    magic, total, header_size, entry_size, count, entries_off, page_size, version = struct.unpack_from(">8I", data)
    if magic != 0xD7B7AB1E:
        result.update({"dt_table_header_valid": False, "reason": "Android DT table magic not recognized"})
        return result
    if header_size < 32 or entry_size < 32 or entries_off + entry_size * count > min(total, len(data)) or total > len(data):
        result.update({"dt_table_header_valid": False, "reason": "invalid DT table bounds"})
        return result
    entries = []
    for i in range(count):
        off = entries_off + i * entry_size
        dt_size, dt_offset, ident, rev, *custom = struct.unpack_from(">8I", data, off)
        valid = dt_offset + dt_size <= total
        fdt_magic = data[dt_offset:dt_offset + 4].hex() if valid else ""
        entries.append({"index": i, "dt_size": dt_size, "dt_offset": dt_offset,
                        "id": ident, "rev": rev, "custom": custom,
                        "within_image": valid, "fdt_magic_hex": fdt_magic,
                        "fdt_magic_valid": fdt_magic == "d00dfeed"})
    result.update({"dt_table_header_valid": True, "total_size": total,
                   "header_size": header_size, "entry_size": entry_size,
                   "entry_count": count, "entries_offset": entries_off,
                   "page_size": page_size, "version": version, "entries": entries})
    return result


def download_pair(vbmeta_id, dtbo_id, output_dir):
    from google.auth.transport.requests import AuthorizedSession
    from google.oauth2 import service_account
    raw = os.environ.get("GOOGLE_DRIVE_SERVICE_ACCOUNT_JSON")
    if not raw:
        raise RuntimeError("Actions secret GOOGLE_DRIVE_SERVICE_ACCOUNT_JSON is not configured")
    creds = service_account.Credentials.from_service_account_info(
        json.loads(raw), scopes=["https://www.googleapis.com/auth/drive.readonly"])
    output_dir.mkdir(parents=True, exist_ok=False)
    ids = {"vbmeta": vbmeta_id, "dtbo": dtbo_id}
    reports = {}
    with AuthorizedSession(creds) as session:
        for name, file_id in ids.items():
            if not re.fullmatch(r"[A-Za-z0-9_-]{10,200}", file_id):
                raise RuntimeError("invalid Drive file ID")
            dest = output_dir / f"{name}.img"
            partial = output_dir / f"{name}.img.partial"
            url = "https://www.googleapis.com/drive/v3/files/" + file_id
            with session.get(url, params={"alt": "media", "supportsAllDrives": "true"},
                             stream=True, timeout=(30, 120), allow_redirects=False) as response:
                if response.status_code != 200:
                    raise RuntimeError(f"Drive download failed for {name}; verify service-account sharing")
                received = 0
                with partial.open("xb") as out:
                    for block in response.iter_content(1024 * 1024):
                        received += len(block)
                        if received > EXPECTED[name]["size"]:
                            raise RuntimeError(f"{name} exceeded expected partition size")
                        out.write(block)
            if received != EXPECTED[name]["size"]:
                raise RuntimeError(f"{name} size differs from its expected partition size")
            md5, sha = digest(partial)
            if md5 != EXPECTED[name]["md5"]:
                raise RuntimeError(f"{name} MD5 does not match the pinned Drive metadata")
            os.link(partial, dest); partial.unlink()
            reports[name] = {"size": received, "md5": md5, "sha256": sha,
                             "matches_pinned_drive_metadata": True}
    return output_dir, reports


def download_public_pair(vbmeta_id, dtbo_id, output_dir):
    """Download exactly the two intentionally link-public Drive files, without credentials."""
    import gdown

    output_dir.mkdir(parents=True, exist_ok=False)
    ids = {"vbmeta": vbmeta_id, "dtbo": dtbo_id}
    reports = {}
    for name, file_id in ids.items():
        if not re.fullmatch(r"[A-Za-z0-9_-]{10,200}", file_id):
            raise RuntimeError("invalid Drive file ID")
        dest = output_dir / f"{name}.img"
        partial = output_dir / (name + ".img.partial")
        try:
            downloaded = gdown.download(id=file_id, output=str(partial), quiet=True,
                                        use_cookies=False, fuzzy=False)
        except Exception as exc:
            raise RuntimeError(f"public Drive download failed for {name}; verify link access") from exc
        if not downloaded or not partial.is_file() or partial.is_symlink():
            raise RuntimeError(f"public Drive download did not produce {name}")
        size = partial.stat().st_size
        if size != EXPECTED[name]["size"]:
            raise RuntimeError(f"{name} size differs from pinned Drive metadata")
        md5, sha = digest(partial)
        if md5 != EXPECTED[name]["md5"]:
            raise RuntimeError(f"{name} MD5 does not match pinned Drive metadata")
        os.link(partial, dest); partial.unlink()
        reports[name] = {"size": size, "md5": md5, "sha256": sha,
                         "matches_pinned_drive_metadata": True,
                         "download_mode": "public-link; no credentials or cookies"}
    return output_dir, reports


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--vbmeta-file-id", required=True)
    p.add_argument("--dtbo-file-id", required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--public", action="store_true",
                   help="download only files explicitly shared with anyone-with-link, without credentials")
    a = p.parse_args()
    try:
        downloader = download_public_pair if a.public else download_pair
        directory, checks = downloader(a.vbmeta_file_id, a.dtbo_file_id, a.output)
        report = {"scope": "exactly vbmeta.img and dtbo.img from Drive; no other Drive files fetched",
                  "download_mode": "public-link" if a.public else "service-account readonly",
                  "vbmeta_file": checks["vbmeta"], "vbmeta": inspect_vbmeta(directory / "vbmeta.img"),
                  "dtbo_file": checks["dtbo"], "dtbo": inspect_dtbo(directory / "dtbo.img"),
                  "device_written": False, "images_uploaded_to_artifact": False}
        a.output.parent.mkdir(parents=True, exist_ok=True)
        report_path = a.output.parent / "vbmeta-dtbo-audit.json"
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(json.dumps(report, indent=2))
        return 0
    except Exception as exc:
        print(f"AUDIT STOPPED: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
