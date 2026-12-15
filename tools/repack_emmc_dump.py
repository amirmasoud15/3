#!/usr/bin/env python3
"""Safely replace boot, vendor, and system in a compressed full-eMMC backup.

This tool creates a NEW raw-eMMC DDBR-style .img.gz file. It never opens a
block device, never repartitions, never changes the source backup, and never
flashes. All bytes outside the three named partitions are preserved and
verified byte-for-byte (including userdata, cache, metadata, misc, and MPT).

Default mode is validation-only. Building requires the explicit --build flag.
The MPT embedded in the input must match the supplied layout exactly; the
layout is a validator, not an instruction to change partition addresses.
"""
from __future__ import annotations

import argparse
import contextlib
import gzip
import hashlib
import json
import lzma
import os
import re
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from typing import BinaryIO, Iterator

CHUNK = 4 * 1024 * 1024
XZ_MAGIC = b"\xfd7zXZ\x00"
GZIP_MAGIC = b"\x1f\x8b"
ANDROID_BOOT_MAGIC = b"ANDROID!"
EXT4_MAGIC = b"\x53\xef"
VERSION = "repack-emmc-dump-1.2-p291-dtb"
TARGET_PARTITIONS = ("boot", "vendor", "system")
# Archive SHA-256 values for the three selected assets in the published
# untested release. The vendor/system checksums are for the .xz containers.
DEFAULT_TARGET_LAYOUT = json.loads('{"schema_version":1,"scope":"Arithmetic normalization of user-pasted ampart layout string; this is not a raw MPT dump and its checksum/version were not supplied.","provenance":"User messages, 2026-12-14: ampart partition string followed by a full per-partition offset/size/hex/end/512-byte-sector table pasted in chat.","units":{"M":"MiB","G":"GiB","inferred_from":"All entries align to MiB and the end exactly matches the known 14,910-MiB backup/device capacity. Confirm with ampart on the target device."},"device_capacity_bytes":15634268160,"mpt_offset_bytes":37748736,"partition_count":20,"partitions":[{"name":"bootloader","offset_bytes":0,"size_bytes":4194304,"flags":0},{"name":"reserved","offset_bytes":37748736,"size_bytes":67108864,"flags":0},{"name":"cache","offset_bytes":113246208,"size_bytes":1174405120,"flags":2},{"name":"env","offset_bytes":1296039936,"size_bytes":8388608,"flags":0},{"name":"logo","offset_bytes":1312817152,"size_bytes":8388608,"flags":1},{"name":"recovery","offset_bytes":1329594368,"size_bytes":25165824,"flags":1},{"name":"misc","offset_bytes":1363148800,"size_bytes":8388608,"flags":1},{"name":"dtbo","offset_bytes":1379926016,"size_bytes":8388608,"flags":1},{"name":"cri_data","offset_bytes":1396703232,"size_bytes":8388608,"flags":2},{"name":"param","offset_bytes":1413480448,"size_bytes":16777216,"flags":2},{"name":"boot","offset_bytes":1438646272,"size_bytes":31457280,"flags":1},{"name":"rsv","offset_bytes":1478492160,"size_bytes":16777216,"flags":1},{"name":"metadata","offset_bytes":1503657984,"size_bytes":16777216,"flags":1},{"name":"vbmeta","offset_bytes":1528823808,"size_bytes":2097152,"flags":1},{"name":"tee","offset_bytes":1539309568,"size_bytes":33554432,"flags":1},{"name":"vendor","offset_bytes":1581252608,"size_bytes":335544320,"flags":1},{"name":"odm","offset_bytes":1925185536,"size_bytes":134217728,"flags":1},{"name":"system","offset_bytes":2067791872,"size_bytes":3221225472,"flags":1},{"name":"product","offset_bytes":5297405952,"size_bytes":134217728,"flags":1},{"name":"data","offset_bytes":5440012288,"size_bytes":10194255872,"flags":4}],"layout_sha256":"b1cf27105647e6a8f0424b348ff967241f5117045de66382ab8143164d8a39a2","arithmetic_checks":{"unique_names":true,"non_overlapping":true,"all_offsets_and_sizes_mib_aligned":true,"last_partition_end_bytes":15634268160,"slack_bytes":0},"target_sizes":{"boot_bytes":31457280,"system_bytes":3221225472,"vendor_bytes":335544320,"boot_offset_bytes":1438646272,"system_offset_bytes":2067791872,"vendor_offset_bytes":1581252608},"mpt_metadata":{"version":null,"checksum":null,"raw_table_sha256":null,"sector_size_bytes_from_user_table":512,"partition_addresses_cross_checked_against_user_table":true,"validated_from_raw_device":false,"physical_device_identity_confirmed":false},"writes_performed":false,"repartition_approved":false,"flash_approved":false}')

PINNED_ARCHIVE_SHA256 = {
    "boot": "323d5eb3479d43f6328c18839efe8e88ed5b1df26be33e72c8a41de76872c7aa",
    "vendor": "58d32570838e50e2d2c1064252dc9cb5a273869966a97fa7c5f612f0b8a433e6",
    "system": "e56bd765069603ff317ce3f9e6ef9ae1ca6939b5ac136290bfc635f11336fca8",
}
class RepackError(Exception):
    """An input or safety check failed; no final output is published."""


_PROGRESS_BUCKETS: dict[str, int] = {}

def show_progress(stage: str, done: int, total: int) -> None:
    """Print throttled 5-percent progress updates to stderr."""
    if total <= 0:
        return
    percent = min(100, (done * 100) // total)
    bucket = min(100, (percent // 5) * 5)
    if _PROGRESS_BUCKETS.get(stage) != bucket or done >= total:
        _PROGRESS_BUCKETS[stage] = bucket
        print(f"[{stage}] {percent:3d}% ({done:,}/{total:,} bytes)", file=sys.stderr, flush=True)

def copy_stream_progress(source: BinaryIO, target: BinaryIO, total: int, stage: str) -> int:
    done = 0
    while True:
        chunk = source.read(CHUNK)
        if not chunk:
            break
        target.write(chunk)
        done += len(chunk)
        show_progress(stage, done, total)
    if done != total:
        raise RepackError(f"{stage}: copied {done} bytes, expected {total}")
    return done


def open_regular(path: Path) -> BinaryIO:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise RepackError(f"Expected a regular file (not a device or symlink): {path}")
    return os.fdopen(fd, "rb")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open_regular(path) as stream:
        for chunk in iter(lambda: stream.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def inspect_payload(path: Path, partition_size: int, kind: str) -> dict:
    """Validate a raw/XZ image without creating a decoded temporary file."""
    digest = hashlib.sha256()
    count = 0
    first = bytearray()
    ext_magic = bytearray()
    with open_regular(path) as raw:
        magic = raw.read(6)
        raw.seek(0)
        decoded = lzma.LZMAFile(raw, "rb") if magic == XZ_MAGIC else raw
        try:
            while True:
                chunk = decoded.read(CHUNK)
                if not chunk:
                    break
                if count + len(chunk) > partition_size:
                    raise RepackError(f"{kind} image exceeds partition capacity")
                if len(first) < 8:
                    first.extend(chunk[:8 - len(first)])
                lo, hi = max(1080, count), min(1082, count + len(chunk))
                if lo < hi:
                    ext_magic.extend(chunk[lo - count:hi - count])
                count += len(chunk)
                digest.update(chunk)
        except (lzma.LZMAError, EOFError) as exc:
            raise RepackError(f"Could not decode {kind} image: {exc}") from exc
        finally:
            if decoded is not raw:
                decoded.close()
    if count == 0:
        raise RepackError(f"{kind} image is empty")
    if kind == "boot" and bytes(first) != ANDROID_BOOT_MAGIC:
        raise RepackError("boot image does not start with Android boot magic ANDROID!")
    if kind in ("system", "vendor") and bytes(ext_magic) != EXT4_MAGIC:
        raise RepackError(f"{kind} image is not raw ext4 (Android sparse images are not accepted)")
    return {"source_file": path.name, "decoded_bytes": count,
            "partition_bytes": partition_size, "sha256": digest.hexdigest(),
            "zero_padding_bytes": partition_size - count}


def validate_layout(layout: dict) -> dict[str, dict]:
    try:
        total = layout["device_capacity_bytes"]
        mpt_offset = layout["mpt_offset_bytes"]
        version = layout.get("mpt_metadata", {}).get("version") or "01.00.00"
        entries = layout["partitions"]
    except (KeyError, TypeError) as exc:
        raise RepackError(f"Malformed layout JSON: {exc}") from exc
    if type(total) is not int or total <= 0 or type(mpt_offset) is not int or mpt_offset < 0:
        raise RepackError("Layout capacity/MPT offset must be positive integers")
    if version != "01.00.00":
        raise RepackError(f"Unsupported MPT version in expected layout: {version}")
    if not isinstance(entries, list) or not 1 <= len(entries) <= 32:
        raise RepackError("Layout must contain between 1 and 32 partition entries")

    by_name: dict[str, dict] = {}
    spans = []
    for item in entries:
        if not isinstance(item, dict):
            raise RepackError("Invalid partition entry")
        name = item.get("name")
        offset = item.get("offset_bytes")
        size = item.get("size_bytes")
        flags = item.get("flags")
        if (not isinstance(name, str) or not name or len(name.encode("ascii", "strict")) > 15
                or type(offset) is not int or type(size) is not int or type(flags) is not int
                or offset < 0 or size <= 0 or flags < 0 or offset + size > total):
            raise RepackError(f"Invalid partition geometry: {item!r}")
        if name in by_name:
            raise RepackError(f"Duplicate partition name: {name}")
        by_name[name] = {"name": name, "offset_bytes": offset, "size_bytes": size, "flags": flags}
        spans.append((offset, offset + size, name))
    spans.sort()
    for left, right in zip(spans, spans[1:]):
        if left[1] > right[0]:
            raise RepackError(f"Overlapping partitions: {left[2]} and {right[2]}")
    missing = [name for name in TARGET_PARTITIONS if name not in by_name]
    if missing:
        raise RepackError(f"Layout is missing required partitions: {', '.join(missing)}")
    mpt_bytes = 24 + 40 * len(entries)
    if mpt_offset + mpt_bytes > total:
        raise RepackError("MPT table lies outside the declared backup capacity")
    return by_name


@contextlib.contextmanager
def decode_stream(path: Path) -> Iterator[BinaryIO]:
    """Yield a streaming raw or gzip-decoded view of a regular file."""
    with open_regular(path) as source:
        magic = source.read(2)
        source.seek(0)
        if magic == GZIP_MAGIC:
            with gzip.GzipFile(fileobj=source, mode="rb") as decoded:
                yield decoded
        else:
            yield source


def mpt_bytes_check(raw: bytes, layout: dict, expected_parts: dict[str, dict], total: int) -> dict:
    part_list = layout["partitions"]
    mpt_offset = layout["mpt_offset_bytes"]
    expected_version = layout.get("mpt_metadata", {}).get("version") or "01.00.00"
    if total != layout["device_capacity_bytes"]:
        raise RepackError(f"Backup decoded size {total} != expected {layout['device_capacity_bytes']}")
    if len(raw) != 24 + 40 * len(part_list) or raw[:4] != b"MPT\0":
        raise RepackError("Missing/truncated Amlogic MPT at the configured byte offset")
    version = raw[4:16].split(b"\0", 1)[0].decode("ascii", "strict")
    count, checksum = struct.unpack_from("<II", raw, 16)
    if version != expected_version or version != "01.00.00" or count != len(part_list):
        raise RepackError(f"MPT version/count mismatch: {version!r}, {count}")
    entry_bytes = raw[24:]
    words = struct.unpack("<" + "I" * (len(entry_bytes) // 4), entry_bytes)
    # MPT 01.00.00 uses the legacy checksum over the first 40-byte record,
    # multiplied by partition count (the known format behavior used by parser).
    calculated = (sum(words[:10]) * count) & 0xFFFFFFFF
    if checksum != calculated:
        raise RepackError(f"MPT checksum mismatch: stored={checksum:08x}, calculated={calculated:08x}")
    actual = []
    for index in range(count):
        name_raw, size, offset, flags = struct.unpack_from("<16sQQI", entry_bytes, index * 40)
        try:
            name = name_raw.split(b"\0", 1)[0].decode("ascii", "strict")
        except UnicodeDecodeError as exc:
            raise RepackError("Non-ASCII partition name in MPT") from exc
        actual.append({"name": name, "offset_bytes": offset, "size_bytes": size, "flags": flags})
    if actual != part_list:
        raise RepackError("MPT inside backup differs from selected layout; refusing to guess or repartition")
    # Verify the layout mapping and the parsed table agree as dictionaries too.
    for entry in actual:
        if expected_parts.get(entry["name"]) != entry:
            raise RepackError("Internal partition-map inconsistency")
    return {"version": version, "partition_count": count, "stored_checksum": f"{checksum:08x}",
            "table_sha256": hashlib.sha256(raw).hexdigest(), "matched_layout": True}


def target_ranges(parts: dict[str, dict]) -> list[tuple[int, int, str]]:
    ranges = sorted((parts[name]["offset_bytes"],
                     parts[name]["offset_bytes"] + parts[name]["size_bytes"], name)
                    for name in TARGET_PARTITIONS)
    for previous, current in zip(ranges, ranges[1:]):
        if previous[1] > current[0]:
            raise RepackError(f"Target partitions overlap: {previous[2]} and {current[2]}")
    return ranges


def dtb_mutable_range(layout: dict, parts: dict[str, dict]) -> tuple[int, int] | None:
    """The embedded multi-DTB starts 4 MiB into reserved; ampart may resize it."""
    reserved = parts.get("reserved")
    if reserved is None:
        return None
    start = reserved["offset_bytes"] + 4 * 1024**2
    size = 512 * 1024  # ampart writes two 256-KiB DTB partition copies
    if start + size > reserved["offset_bytes"] + reserved["size_bytes"]:
        raise RepackError("DTB mutable range lies outside reserved partition")
    return start, size


def preserved_ranges(total: int, replaced: list[tuple[int, int, str]],
                     additionally_mutable: list[tuple[int, int]] | None = None) -> list[tuple[int, int]]:
    spans = [(start, end) for start, end, _ in replaced]
    spans.extend((start, start + size) for start, size in (additionally_mutable or []))
    spans.sort()
    cursor = 0
    out = []
    for start, end in spans:
        if start < cursor:
            if end <= cursor:
                continue
            start = cursor
        if start > cursor:
            out.append((cursor, start - cursor))
        cursor = end
    if cursor < total:
        out.append((cursor, total - cursor))
    return out


def update_range_hashes(chunk: bytes, offset: int, ranges: list[tuple[int, int]], hashes: list) -> None:
    end = offset + len(chunk)
    for index, (start, size) in enumerate(ranges):
        lo, hi = max(start, offset), min(start + size, end)
        if lo < hi:
            hashes[index].update(chunk[lo - offset:hi - offset])


def read_and_validate_backup(path: Path, layout: dict, parts: dict[str, dict]) -> dict:
    total_expected = layout["device_capacity_bytes"]
    mpt_offset = layout["mpt_offset_bytes"]
    mpt_size = 24 + 40 * len(layout["partitions"])
    targets = target_ranges(parts)
    mutable_dtb = dtb_mutable_range(layout, parts)
    keep = preserved_ranges(total_expected, targets, [mutable_dtb] if mutable_dtb else [])
    kept_hashes = [hashlib.sha256() for _ in keep]
    whole = hashlib.sha256()
    mpt = bytearray()
    total = 0
    with decode_stream(path) as stream:
        while True:
            chunk = stream.read(CHUNK)
            if not chunk:
                break
            if total + len(chunk) > total_expected:
                raise RepackError("Decoded backup exceeds exact layout capacity")
            whole.update(chunk)
            update_range_hashes(chunk, total, keep, kept_hashes)
            lo, hi = max(mpt_offset, total), min(mpt_offset + mpt_size, total + len(chunk))
            if lo < hi:
                mpt.extend(chunk[lo - total:hi - total])
            total += len(chunk)
            show_progress("Validate input dump", total, total_expected)
    mpt_info = mpt_bytes_check(bytes(mpt), layout, parts, total)
    return {
        "raw_bytes": total,
        "raw_sha256": whole.hexdigest(),
        "mpt": mpt_info,
        "replaced_partitions": {name: {"offset_bytes": parts[name]["offset_bytes"],
                                        "size_bytes": parts[name]["size_bytes"]}
                                 for name in TARGET_PARTITIONS},
        "preserved_ranges": [
            {"offset_bytes": offset, "size_bytes": size, "sha256": digest.hexdigest()}
            for (offset, size), digest in zip(keep, kept_hashes)
        ],
    }


def unpack_payload(source_path: Path, dest_path: Path, partition_size: int, kind: str) -> dict:
    """Decode raw or XZ image to a private temp file; cap output to partition size."""
    digest = hashlib.sha256()
    count = 0
    with open_regular(source_path) as raw:
        magic = raw.read(6)
        raw.seek(0)
        if magic == XZ_MAGIC:
            decoded: BinaryIO = lzma.LZMAFile(raw, "rb")
        else:
            decoded = raw
        try:
            with dest_path.open("xb") as out:
                while True:
                    chunk = decoded.read(CHUNK)
                    if not chunk:
                        break
                    count += len(chunk)
                    if count > partition_size:
                        raise RepackError(f"{kind} image is larger than its partition ({count} > {partition_size})")
                    out.write(chunk)
                    digest.update(chunk)
                    show_progress(f"Decode {kind} image", count, partition_size)
        except (lzma.LZMAError, EOFError) as exc:
            raise RepackError(f"Could not decode {kind} image: {exc}") from exc
        finally:
            if decoded is not raw:
                decoded.close()
    if count == 0:
        raise RepackError(f"{kind} image is empty")

    with dest_path.open("rb") as image:
        if kind == "boot":
            if image.read(8) != ANDROID_BOOT_MAGIC:
                raise RepackError("boot image does not start with Android boot magic ANDROID!")
        elif kind in ("system", "vendor"):
            image.seek(1080)
            if image.read(2) != EXT4_MAGIC:
                raise RepackError(f"{kind} image is not a raw ext4 image (or is sparse/unsupported)")
    return {"source_file": source_path.name, "decoded_bytes": count,
            "partition_bytes": partition_size, "sha256": digest.hexdigest(),
            "zero_padding_bytes": partition_size - count}


def hash_padded_image(image_path: Path, image_bytes: int, partition_bytes: int) -> str:
    digest = hashlib.sha256()
    with image_path.open("rb") as image:
        remaining = image_bytes
        while remaining:
            data = image.read(min(CHUNK, remaining))
            if not data:
                raise RepackError("Temporary image unexpectedly truncated")
            digest.update(data)
            remaining -= len(data)
    zeros = b"\0" * CHUNK
    remaining = partition_bytes - image_bytes
    while remaining:
        size = min(CHUNK, remaining)
        digest.update(zeros[:size])
        remaining -= size
    return digest.hexdigest()


def prepare_overlays(paths: dict[str, Path], parts: dict[str, dict], work: Path) -> tuple[dict[str, Path], dict]:
    prepared: dict[str, Path] = {}
    details = {}
    for name in TARGET_PARTITIONS:
        temp_path = work / f"{name}.raw"
        details[name] = unpack_payload(paths[name], temp_path, parts[name]["size_bytes"], name)
        prepared[name] = temp_path
        details[name]["partition_offset_bytes"] = parts[name]["offset_bytes"]
        details[name]["padded_partition_sha256"] = hash_padded_image(
            temp_path, details[name]["decoded_bytes"], parts[name]["size_bytes"])
    return prepared, details


def stream_patched(source_path: Path, output_partial: Path, layout: dict,
                   parts: dict[str, dict], images: dict[str, Path]) -> dict:
    total_expected = layout["device_capacity_bytes"]
    targets = target_ranges(parts)
    payloads = {name: images[name].open("rb") for name in TARGET_PARTITIONS}
    total = 0
    raw_out_hash = hashlib.sha256()
    try:
        with output_partial.open("xb") as raw_output:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw_output,
                               compresslevel=1, mtime=0) as compressed:
                with decode_stream(source_path) as source:
                    while True:
                        original = source.read(CHUNK)
                        if not original:
                            break
                        if total + len(original) > total_expected:
                            raise RepackError("Input grew beyond declared capacity during build")
                        patched = bytearray(original)
                        chunk_end = total + len(original)
                        for start, end, name in targets:
                            lo, hi = max(start, total), min(end, chunk_end)
                            if lo < hi:
                                reader = payloads[name]
                                reader.seek(lo - start)
                                remaining = hi - lo
                                pieces = bytearray()
                                while remaining:
                                    block = reader.read(min(CHUNK, remaining))
                                    if not block:
                                        # Pad image tail to fill partition with zeros.
                                        block = b"\0" * min(CHUNK, remaining)
                                    pieces.extend(block)
                                    remaining -= len(block)
                                patched[lo - total:hi - total] = pieces
                        data = bytes(patched)
                        compressed.write(data)
                        raw_out_hash.update(data)
                        total += len(original)
                        show_progress("Write patched dump", total, total_expected)
                if total != total_expected:
                    raise RepackError(f"Input ended at {total} bytes, expected {total_expected}")
        return {"raw_bytes": total, "raw_sha256": raw_out_hash.hexdigest()}
    finally:
        for stream in payloads.values():
            stream.close()


def run_ampart(arguments: list[str]) -> str:
    try:
        completed = subprocess.run(arguments, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True, check=False)
    except OSError as exc:
        raise RepackError(f"Cannot execute ampart: {exc}") from exc
    combined = completed.stdout + "\n" + completed.stderr
    if completed.returncode:
        raise RepackError(f"ampart failed ({completed.returncode}): {combined[-1200:]}")
    return combined


def sync_embedded_dtb(output_partial: Path, work: Path, layout: dict,
                      parts: dict[str, dict]) -> dict:
    """Regenerate the reserved multi-DTB partition nodes from the target MPT."""
    if not shutil.which("ampart"):
        raise RepackError("ampart is required to sync and verify reserved DTB entries")
    raw = work / "candidate-dtb.raw"
    compressed = work / "candidate-dtb.img.gz"
    with decode_stream(output_partial) as source, raw.open("xb") as target:
        copy_stream_progress(source, target, layout["device_capacity_bytes"], "Create raw DTB scratch")
        target.flush(); os.fsync(target.fileno())
    if raw.stat().st_size != layout["device_capacity_bytes"]:
        raise RepackError("scratch raw image size mismatch before DTB sync")
    print("[ampart] Synchronizing reserved DTB entries...", file=sys.stderr, flush=True)
    run_ampart(["ampart", "--content", "disk", "--strict-device", "--mode", "etod", str(raw)])
    report = run_ampart(["ampart", "--content", "disk", "--strict-device", "--mode", "webreport", str(raw)])
    boots = len(re.findall(r"\bboot\s+1e00000\s+\(\s*30\.00M\)", report))
    systems = len(re.findall(r"\bsystem\s+c0000000\s+\(\s*3\.00G\)", report))
    if boots < 3 or systems < 3:
        raise RepackError(f"reserved DTBs do not all report boot=30MiB/system=3GiB (boot={boots}, system={systems})")
    with raw.open("rb") as source, compressed.open("xb") as target:
        with gzip.GzipFile(filename="", mode="wb", fileobj=target, compresslevel=1, mtime=0) as gz:
            copy_stream_progress(source, gz, layout["device_capacity_bytes"], "Recompress DTB-synced dump")
        target.flush(); os.fsync(target.fileno())
    with decode_stream(compressed) as check:
        decoded = 0
        while True:
            chunk = check.read(CHUNK)
            if not chunk: break
            decoded += len(chunk)
            show_progress("Verify DTB-synced gzip", decoded, layout["device_capacity_bytes"])
        if decoded != layout["device_capacity_bytes"]:
            raise RepackError("DTB-synced gzip readback size mismatch")
    os.replace(compressed, output_partial)
    return {"method": "ampart-etod", "multi_dtb_entries_verified": 3,
            "boot_bytes": parts["boot"]["size_bytes"],
            "system_bytes": parts["system"]["size_bytes"]}


def verify_output(output_path: Path, layout: dict, parts: dict[str, dict],
                  expected_preserved: list[dict], expected_images: dict) -> dict:
    total_expected = layout["device_capacity_bytes"]
    targets = target_ranges(parts)
    keep = [(item["offset_bytes"], item["size_bytes"]) for item in expected_preserved]
    kept_hashes = [hashlib.sha256() for _ in keep]
    target_hashes = {name: hashlib.sha256() for name in TARGET_PARTITIONS}
    whole = hashlib.sha256()
    mpt = bytearray()
    mpt_offset = layout["mpt_offset_bytes"]
    mpt_size = 24 + 40 * len(layout["partitions"])
    total = 0
    with decode_stream(output_path) as stream:
        while True:
            chunk = stream.read(CHUNK)
            if not chunk:
                break
            if total + len(chunk) > total_expected:
                raise RepackError("Output gzip expands beyond declared device size")
            whole.update(chunk)
            update_range_hashes(chunk, total, keep, kept_hashes)
            for start, end, name in targets:
                lo, hi = max(start, total), min(end, total + len(chunk))
                if lo < hi:
                    target_hashes[name].update(chunk[lo - total:hi - total])
            lo, hi = max(mpt_offset, total), min(mpt_offset + mpt_size, total + len(chunk))
            if lo < hi:
                mpt.extend(chunk[lo - total:hi - total])
            total += len(chunk)
            show_progress("Verify final image", total, total_expected)
    mpt_info = mpt_bytes_check(bytes(mpt), layout, parts, total)
    for index, item in enumerate(expected_preserved):
        if kept_hashes[index].hexdigest() != item["sha256"]:
            raise RepackError(f"Unchanged-range verification failed at byte {item['offset_bytes']}")
    for name in TARGET_PARTITIONS:
        if target_hashes[name].hexdigest() != expected_images[name]["padded_partition_sha256"]:
            raise RepackError(f"Replacement partition readback failed: {name}")
    return {"raw_bytes": total, "raw_sha256": whole.hexdigest(), "mpt": mpt_info,
            "preserved_ranges_verified": len(keep), "replacement_partitions_verified": list(TARGET_PARTITIONS)}


def safe_publish(partial: Path, final: Path) -> None:
    if final.exists() or final.is_symlink():
        raise RepackError(f"Refusing to overwrite existing output: {final}")
    try:
        os.link(partial, final)
    except FileExistsError as exc:
        raise RepackError(f"Refusing to overwrite output created concurrently: {final}") from exc
    partial.unlink()


def run(args: argparse.Namespace) -> dict:
    layout_path = args.layout
    if layout_path is None:
        layout = DEFAULT_TARGET_LAYOUT
        layout_label = "embedded target-emmc-layout-user-reported.json"
    else:
        layout_label = str(layout_path)
        try:
            layout = json.loads(layout_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RepackError(f"Cannot read layout JSON: {exc}") from exc
    parts = validate_layout(layout)

    replacement_paths = {"boot": args.boot, "vendor": args.vendor, "system": args.system}
    archive_checks = {}
    for name, path in replacement_paths.items():
        actual_hash = sha256_file(path)
        expected_hash = PINNED_ARCHIVE_SHA256[name]
        matched = actual_hash == expected_hash
        archive_checks[name] = {"sha256": actual_hash, "expected_sha256": expected_hash,
                                "pinned_release_match": matched}
        if not matched and not args.allow_unpinned_images:
            raise RepackError(f"{name} file SHA-256 does not match the published selected release asset; "
                              "use the exact release file or explicitly pass --allow-unpinned-images")

    source_stat_before = os.stat(args.input, follow_symlinks=False)
    if not stat.S_ISREG(source_stat_before.st_mode):
        raise RepackError("Input backup must be a regular file, not a symlink or block device")
    report = {
        "tool_version": VERSION,
        "input_path": str(args.input),
        "layout_path": layout_label,
        "layout_provenance": layout.get("provenance", layout.get("scope", "unspecified")),
        "device_capacity_bytes": layout["device_capacity_bytes"],
        "mpt_offset_bytes": layout["mpt_offset_bytes"],
        "source_backup_modified": False,
        "repartitioned": False,
        "device_written": False,
        "device_tested": False,
        "ready_for_flash": False,
        "asset_archive_checks": archive_checks,
    }

    backup_info = read_and_validate_backup(args.input, layout, parts)
    report["input_validation"] = backup_info
    if not args.build:
        report["replacement_images"] = {
            name: inspect_payload(path, parts[name]["size_bytes"], name)
            for name, path in replacement_paths.items()
        }
    report["status"] = "preflight-passed-no-output-created"

    if args.report:
        write_report(args.report, report)
    if not args.build:
        return report

    if not args.output:
        raise RepackError("--output is required with --build")
    if not shutil.which("ampart"):
        raise RepackError("ampart is required to synchronize and verify the embedded reserved DTBs")
    output = args.output.absolute()
    if output.suffix != ".gz" or not output.name.endswith(".img.gz"):
        raise RepackError("Output name must end with .img.gz")
    if not output.parent.is_dir():
        raise RepackError("Output directory must already exist")
    report_path = output.with_name(output.name + ".REPORT.json")
    sums_path = output.with_name(output.name + ".SHA256SUMS")
    for path in (output, output.with_name(output.name + ".partial"), report_path, sums_path):
        if path.exists() or path.is_symlink():
            raise RepackError(f"Refusing to overwrite existing path: {path}")

    free = shutil.disk_usage(output.parent).free
    required = (2 * layout["device_capacity_bytes"]
                + sum(parts[name]["size_bytes"] for name in TARGET_PARTITIONS)
                + 2 * 1024**3)  # raw scratch image for ampart etod + compressed candidate
    if free < required:
        raise RepackError(f"Need at least {required} free bytes in output filesystem for temp partition images")

    temp_dir = None
    partial = output.with_name(output.name + ".partial")
    try:
        temp_dir = tempfile.TemporaryDirectory(prefix="repack-emmc-", dir=output.parent)
        work = Path(temp_dir.name)
        images, image_info = prepare_overlays(replacement_paths, parts, work)
        report["replacement_images"] = image_info
        report["status"] = "building-new-compressed-image"
        build_info = stream_patched(args.input, partial, layout, parts, images)
        report["build"] = build_info
        dtb_sync = sync_embedded_dtb(partial, work, layout, parts)
        report["embedded_dtb_sync"] = dtb_sync
        readback = verify_output(partial, layout, parts, backup_info["preserved_ranges"], image_info)
        report["readback"] = readback

        source_stat_after = os.stat(args.input, follow_symlinks=False)
        if (source_stat_before.st_ino, source_stat_before.st_size, source_stat_before.st_mtime_ns,
                source_stat_before.st_ctime_ns) != (source_stat_after.st_ino, source_stat_after.st_size,
                                                     source_stat_after.st_mtime_ns, source_stat_after.st_ctime_ns):
            raise RepackError("Source backup changed during processing")
        # Ensure checksum is over compressed artifact, while readback above checked
        # every decompressed byte and the gzip CRC/trailer.
        artifact_hash = hashlib.sha256()
        artifact_size = partial.stat().st_size
        artifact_done = 0
        with open_regular(partial) as stream:
            for chunk in iter(lambda: stream.read(CHUNK), b""):
                artifact_hash.update(chunk)
                artifact_done += len(chunk)
                show_progress("Hash final gzip", artifact_done, artifact_size)
        report.update({
            "status": "created-unverified-on-device",
            "output_path": str(output),
            "output_sha256": artifact_hash.hexdigest(),
            "changed_partitions": list(TARGET_PARTITIONS),
            "dtb_mutable_range_bytes": dtb_mutable_range(layout, parts),
            "all_bytes_outside_replacement_partitions_and_dtb_range_preserved": True,
            "full_gzip_readback_verified": True,
        })
        report_partial = report_path.with_name(report_path.name + ".partial")
        sums_partial = sums_path.with_name(sums_path.name + ".partial")
        with report_partial.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2, sort_keys=True)
            stream.write("\n")
        with sums_partial.open("x", encoding="utf-8") as stream:
            stream.write(f"{artifact_hash.hexdigest()}  {output.name}\n")
        published = []
        try:
            safe_publish(partial, output)
            published.append(output)
            safe_publish(report_partial, report_path)
            published.append(report_path)
            safe_publish(sums_partial, sums_path)
            published.append(sums_path)
        except Exception:
            for path in published:
                path.unlink(missing_ok=True)
            raise
        return report
    except Exception:
        partial.unlink(missing_ok=True)
        output.with_name(output.name + ".REPORT.json.partial").unlink(missing_ok=True)
        output.with_name(output.name + ".SHA256SUMS.partial").unlink(missing_ok=True)
        raise
    finally:
        if temp_dir is not None:
            temp_dir.cleanup()


def write_report(path: Path, report: dict) -> None:
    if path.exists() or path.is_symlink():
        raise RepackError(f"Refusing to overwrite report: {path}")
    with path.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--input", type=Path, required=True, help="Full raw or gzip DDBR backup FILE; never /dev/... ")
    parser.add_argument("--boot", type=Path, required=True, help="Replacement Android boot .img (raw or .xz)")
    parser.add_argument("--vendor", type=Path, required=True, help="Replacement raw ext4 vendor .img or .img.xz")
    parser.add_argument("--system", type=Path, required=True, help="Replacement raw ext4 system .img or .img.xz")
    parser.add_argument("--layout", type=Path, help="Expected MPT/layout JSON; defaults to user-reported target map")
    parser.add_argument("--build", action="store_true", help="Create a new .img.gz; without this, validation only")
    parser.add_argument("--output", type=Path, help="New output path ending .img.gz (must not exist); required with --build")
    parser.add_argument("--report", type=Path, help="Write a validation-only report to a new path")
    parser.add_argument("--allow-unpinned-images", action="store_true",
                        help="Permit image files whose archive SHA-256 differs from the selected published release")
    args = parser.parse_args(argv)
    if args.build and not args.output:
        parser.error("--output is required with --build")
    if not args.build and args.output:
        parser.error("--output is only used with --build")
    return args


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        report = run(args)
    except (RepackError, OSError, EOFError, gzip.BadGzipFile, lzma.LZMAError,
            UnicodeError, struct.error) as exc:
        print(f"STOPPED: {exc}", file=sys.stderr)
        print("No device was written; no final output is published.", file=sys.stderr)
        return 2
    print(json.dumps({"status": report["status"], "ready_for_flash": False,
                      "device_written": False, "report": report}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
