"""Bounded static hardware inventory; firmware code is never executed."""
import hashlib
import json
from pathlib import PurePosixPath
import re
import resource
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET

MAX_OUTPUT = 2 * 1024 * 1024
SAFE_NAME = re.compile(r"[A-Za-z0-9_.@+-]{1,120}")
DIRECTORIES = (
    "/etc", "/etc/init", "/etc/init/hw", "/etc/vintf", "/etc/amremote",
    "/usr/keylayout", "/usr/idc", "/lib/hw", "/lib/egl", "/lib/modules",
    "/system/etc", "/system/etc/init", "/system/etc/init/hw",
    "/system/etc/vintf", "/system/usr/keylayout", "/system/lib/hw",
)
PROBES = (
    "/lib/libbinder.so", "/system/lib/libbinder.so",
    "/lib64/libbinder.so", "/system/lib64/libbinder.so",
    "/lib/hw/gralloc.amlogic.so", "/lib/egl/libGLES_mali.so",
    "/bin/remotecfg", "/bin/remote_config", "/bin/remotectl",
)
MANIFESTS = ("/manifest.xml", "/etc/vintf/manifest.xml",
             "/system/etc/vintf/manifest.xml", "/compatibility_matrix.xml",
             "/etc/vintf/compatibility_matrix.xml",
             "/system/etc/vintf/compatibility_matrix.xml")


def limits():
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_OUTPUT, MAX_OUTPUT))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def listing(image, directory):
    if directory not in DIRECTORIES:
        raise ValueError("Directory not allowlisted")
    with tempfile.TemporaryFile() as output:
        result = subprocess.run(["debugfs", "-R", "ls -p " + directory, str(image)],
                                stdout=output, stderr=subprocess.DEVNULL,
                                timeout=30, check=False, preexec_fn=limits)
        if result.returncode:
            return []
        output.seek(0)
        return parse_listing(output.read(MAX_OUTPUT))


def parse_listing(data):
    names = set()
    for line in data.decode("ascii", errors="replace").splitlines():
        fields = line.split("/")
        if len(fields) >= 6 and SAFE_NAME.fullmatch(fields[5]) and fields[5] not in (".", ".."):
            names.add(fields[5])
    return sorted(names)[:96]


def elf_probe(data):
    if len(data) < 20 or data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] != 1:
        return None
    result = {"bits": 32 if data[4] == 1 else 64,
              "machine": struct.unpack_from("<H", data, 18)[0]}
    # These constants are only static evidence, not proof of the effective ABI.
    result["binder_write_read_ioctl_literals"] = [
        label for label, value in (("32-bit-struct", 0xC0186201), ("64-bit-struct", 0xC0306201))
        if struct.pack("<I", value) in data
    ]
    return result


def hal_inventory(data):
    if len(data) > MAX_OUTPUT or b"<!DOCTYPE" in data.upper() or b"<!ENTITY" in data.upper():
        raise ValueError("Unsafe VINTF XML")
    root = ET.fromstring(data)
    result = []
    for hal in root.findall(".//hal"):
        name = hal.findtext("name", "")
        if not re.fullmatch(r"(?:android\.hardware\.|vendor\.)[A-Za-z0-9_.]{1,100}", name):
            continue
        versions = [el.text for el in hal.findall("version")
                    if el.text and re.fullmatch(r"[0-9.\-]{1,24}", el.text)]
        transport = hal.find("transport")
        item = {"name": name, "versions": versions[:8]}
        if transport is not None:
            if transport.text in ("hwbinder", "passthrough"):
                item["transport"] = transport.text
            if transport.get("arch") in ("32", "64", "32+64"):
                item["arch"] = transport.get("arch")
        result.append(item)
    return result[:96]


def collect(image, read):
    inventory, assets, binaries, manifests, startup = {}, {}, {}, {}, {}
    for directory in DIRECTORIES:
        names = listing(image, directory)
        if not names:
            continue
        # /etc may also contain unrelated metadata: expose hardware-relevant names only.
        if directory in ("/etc", "/system/etc"):
            names = [n for n in names if re.search(r"remote|keymap|fstab|^ir[._-]", n, re.I)]
        if names:
            inventory[directory] = names
        for name in names:
            path = str(PurePosixPath(directory) / name)
            if (re.search(r"remote|keymap|^ir[._-]", name, re.I)
                    or ("keylayout" in directory and re.search(r"remote|meson|amlogic|generic", name, re.I))
                    or name.startswith("fstab")):
                data = read(image, path)
                if data:
                    item = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                    if path.endswith(".kl"):
                        item["key_entries"] = len(re.findall(rb"(?m)^\s*key\s+[0-9]+\s+[A-Z0-9_]+", data))
                    assets[path] = item
            if directory.endswith(("/init", "/init/hw")) and name.endswith(".rc"):
                data = read(image, path)
                refs = sorted(set(re.findall(
                    rb"/[A-Za-z0-9_./@+-]*(?:remote|amremote|remotecfg|[A-Za-z0-9_]+\.ko)[A-Za-z0-9_./@+-]*",
                    data)))
                if refs:
                    startup[path] = [v.decode("ascii") for v in refs[:32]]
    for path in PROBES:
        data = read(image, path)
        if data:
            info = elf_probe(data)
            if info:
                binaries[path] = info
    for path in MANIFESTS:
        data = read(image, path)
        if data:
            manifests[path] = hal_inventory(data)
    return {"inventory": inventory, "preservation_assets": assets,
            "elf_probes": binaries, "hardware_startup_references": startup,
            "hal_inventory": manifests,
            "limits": "Bounded standard paths only. Symlinks, fragments and absent files may need further inspection; IR function untested."}


def emit_evidence(name, hardware):
    # Only bounded structural hardware evidence, no raw properties/configs or Drive IDs.
    for section in ("inventory", "preservation_assets", "elf_probes", "hardware_startup_references", "hal_inventory"):
        payload = json.dumps({"image": name, "section": section, "evidence": hardware[section]},
                             separators=(",", ":"), ensure_ascii=True)
        if len(payload) > 55000:
            raise ValueError("Hardware evidence exceeds annotation budget")
        escaped = payload.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print("::notice title=Hardware evidence::" + escaped, flush=True)
