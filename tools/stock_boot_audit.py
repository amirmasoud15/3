#!/usr/bin/env python3
"""Read an Android v1 stock boot image; output a non-secret preservation profile."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import struct
import zlib

CONFIG_KEYS = (
    "CONFIG_ARM", "CONFIG_ARM64", "CONFIG_ARM64_A32",
    "CONFIG_ANDROID_BINDER_IPC", "CONFIG_ANDROID_BINDER_IPC_32BIT",
    "CONFIG_ANDROID_BINDER_DEVICES", "CONFIG_AMLOGIC_REMOTE",
    "CONFIG_AMLOGIC_MESON_REMOTE", "CONFIG_INPUT_EVDEV",
    "CONFIG_SECURITY_SELINUX", "CONFIG_SECURITY_SELINUX_DEVELOP",
    "CONFIG_SECCOMP", "CONFIG_SECCOMP_FILTER", "CONFIG_NAMESPACES",
    "CONFIG_DM_VERITY", "CONFIG_DM_VERITY_AVB", "CONFIG_OVERLAY_FS",
    "CONFIG_USB", "CONFIG_USB_STORAGE", "CONFIG_USB_XHCI_HCD",
    "CONFIG_USB_XHCI_PLATFORM", "CONFIG_USB_DWC3", "CONFIG_USB_DWC3_HOST",
    "CONFIG_AMLOGIC_USB_DWC_OTG_HCD", "CONFIG_SCSI", "CONFIG_BLK_DEV_SD",
    "CONFIG_BLK_DEV_LOOP", "CONFIG_EXT4_FS",
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inflate(data, limit):
    obj = zlib.decompressobj(31)
    result = obj.decompress(data, limit + 1)
    if len(result) > limit or not obj.eof:
        raise ValueError("Truncated or oversized gzip stream")
    return result


def config_values(text):
    found = {}
    for line in text.splitlines():
        if line.startswith("# CONFIG_") and line.endswith(" is not set"):
            found[line[2:-11]] = "n"
        elif line.startswith("CONFIG_") and "=" in line:
            key, value = line.split("=", 1)
            found[key] = value
    return {key: found.get(key) for key in CONFIG_KEYS}


def cpio_init(data):
    offset = 0
    while data[offset:offset + 6] in (b"070701", b"070702"):
        if offset + 110 > len(data):
            raise ValueError("Short CPIO header")
        fields = [int(data[offset + 6 + i * 8:offset + 14 + i * 8], 16) for i in range(13)]
        size, namesize = fields[6], fields[11]
        if not 1 <= namesize <= 4096 or offset + 110 + namesize > len(data):
            raise ValueError("Invalid CPIO name size")
        name = data[offset + 110:offset + 110 + namesize - 1]
        start = (offset + 110 + namesize + 3) & ~3
        if start + size > len(data):
            raise ValueError("Invalid CPIO payload size")
        if name in (b"init", b"./init"):
            payload = data[start:start + size]
            if len(payload) < 20 or payload[:4] != b"\x7fELF" or payload[5] != 1:
                raise ValueError("init is not a supported ELF executable")
            return {"bits": {1: 32, 2: 64}.get(payload[4]),
                    "machine": struct.unpack_from("<H", payload, 18)[0],
                    "sha256": sha(payload)}
        if name == b"TRAILER!!!":
            break
        offset = (start + size + 3) & ~3
    raise ValueError("init not found in stock ramdisk")


def audit(path):
    if not stat.S_ISREG(path.stat().st_mode) or path.is_symlink():
        raise ValueError("Input must be a regular file")
    if not 2048 <= path.stat().st_size <= 64 * 1024**2:
        raise ValueError("Unexpected boot image size")
    data = path.read_bytes()
    if data[:8] != b"ANDROID!":
        raise ValueError("Not an Android boot image")
    ks, ka, rs, ra, ss, sa, tags, page, version, osver = struct.unpack_from("<10I", data, 8)
    if version != 1 or page not in (2048, 4096, 8192, 16384):
        raise ValueError("Only known v1 stock layout accepted")
    align = lambda size: (size + page - 1) // page * page
    ro = page + align(ks)
    so = ro + align(rs)
    if not ks or not rs or so + ss > len(data):
        raise ValueError("Boot component exceeds image bounds")
    kernel, ramdisk, second = data[page:page + ks], data[ro:ro + rs], data[so:so + ss]
    if kernel[:4] != bytes.fromhex("27051956") or len(kernel) < 64:
        raise ValueError("Expected legacy uImage kernel wrapper")
    magic, hcrc, timestamp, size, load, entry, dcrc, osid, arch, kind, compression, name = struct.unpack(
        ">7I4B32s", kernel[:64]
    )
    header = bytearray(kernel[:64])
    header[4:8] = b"\x00" * 4
    payload = kernel[64:64 + size]
    if len(payload) != size or zlib.crc32(header) != hcrc or zlib.crc32(payload) != dcrc:
        raise ValueError("uImage CRC verification failed")
    if arch != 2 or compression != 0 or payload[36:40] != bytes.fromhex("18286f01"):
        raise ValueError("Expected uncompressed-wrapper ARM zImage")
    pos = payload.find(b"\x1f\x8b\x08")
    if pos < 0:
        raise ValueError("No kernel gzip stream")
    kernel_raw = inflate(payload[pos:], 128 * 1024**2)
    banner = re.search(rb"Linux version ([A-Za-z0-9_.+\-]+)", kernel_raw)
    marker = kernel_raw.find(b"IKCFG_ST")
    if marker < 0:
        raise ValueError("Embedded kernel configuration missing")
    config = inflate(kernel_raw[marker + 8:], 4 * 1024**2)
    dtbs = []
    if second[:4] == b"AML_":
        dtbversion, count = struct.unpack_from("<II", second, 4)
        if dtbversion != 2 or not 1 <= count <= 32 or 12 + count * 56 > len(second):
            raise ValueError("Invalid AML multi-DTB table")
        for i in range(count):
            record = second[12 + i * 56:12 + (i + 1) * 56]
            ids = []
            for start in (0, 16, 32):
                word = record[start:start + 16]
                ids.append(b"".join(word[j:j + 4][::-1] for j in range(0, 16, 4)).decode("ascii").strip(" \x00"))
            dtboffset, dtbsize = struct.unpack_from("<II", record, 48)
            if dtboffset + dtbsize > len(second):
                raise ValueError("DTB exceeds second component")
            dtbs.append({"identifiers": ids, "sha256": sha(second[dtboffset:dtboffset + dtbsize])})
    return {
        "boot_sha256": sha(data), "boot_bytes": len(data), "header_version": version,
        "page_size": page, "header_addresses": {"kernel": ka, "ramdisk": ra, "second": sa, "tags": tags},
        "header_android_version": [(osver >> 25) & 127, (osver >> 18) & 127, (osver >> 11) & 127],
        "kernel": {"sha256": sha(kernel), "bytes": ks, "architecture": "ARM32",
                   "version": banner.group(1).decode("ascii") if banner else None,
                   "uimage_header_crc_verified": True, "uimage_payload_crc_verified": True,
                   "embedded_config_sha256": sha(config), "config": config_values(config.decode("ascii"))},
        "ramdisk": {"sha256": sha(ramdisk), "bytes": rs,
                    "init": cpio_init(inflate(ramdisk, 64 * 1024**2))},
        "second_sha256": sha(second), "dtbs": dtbs,
        "constraints": ["Preserve the entire stock kernel payload byte-for-byte",
                        "Keep bootloader, logo, dtbo and security partitions unchanged",
                        "Android 10 init/ramdisk compatibility is not yet established",
                        "Binder ABI needs userspace/runtime evidence; absent Kconfig keys are not proof",
                        "No boot, USB-flash compatibility or hardware-function claim"]
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = audit(args.image)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print("Stock boot CRCs, layout, kernel config and component hashes audited; no bytes modified.")
