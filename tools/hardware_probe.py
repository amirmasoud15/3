"""Bounded static hardware inventory; firmware code is never executed."""
import base64
import hashlib
import io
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
    "/", "/etc", "/etc/init", "/etc/init/hw", "/etc/vintf", "/etc/amremote",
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
    return sorted(names)[:512]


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


def arm_ioctl_constants(code, thumb=False):
    """Track nearby MOVW/MOVT pairs, invalidating overwritten registers."""
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
    from capstone.arm import ARM_OP_REG, ARM_OP_IMM
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB if thumb else CS_MODE_ARM)
    decoder.detail = True
    values, found = {}, set()
    for index, insn in enumerate(decoder.disasm(code, 0)):
        ops = insn.operands
        if (insn.mnemonic in ("movw", "movt") and len(ops) == 2
                and ops[0].type == ARM_OP_REG and ops[1].type == ARM_OP_IMM):
            reg, immediate = ops[0].reg, ops[1].imm & 0xFFFF
            if insn.mnemonic == "movw":
                values[reg] = (immediate, index)
            elif reg in values and index - values[reg][1] <= 8:
                value = (values[reg][0] & 0xFFFF) | (immediate << 16)
                values[reg] = (value, index)
                if value in (0xC0186201, 0xC0306201):
                    found.add(value)
            else:
                values.pop(reg, None)
        else:
            for reg in insn.regs_access()[1]:
                values.pop(reg, None)
            if insn.mnemonic.startswith("b"):
                values.clear()
    return sorted(found)


def binder_abi_probe(data):
    """Disassemble only exported IPCThreadState::talkWithDriver, never execute it."""
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(io.BytesIO(data))
    if elf.elfclass != 32 or elf['e_machine'] != 'EM_ARM':
        return {"status": "not-arm32"}
    symbols = elf.get_section_by_name(".dynsym")
    matches = []
    if symbols is not None:
        for symbol in symbols.iter_symbols():
            if "IPCThreadState" not in symbol.name or "talkWithDriver" not in symbol.name:
                continue
            address, size = symbol['st_value'], symbol['st_size']
            start = address & ~1
            if not 0 < size <= 65536:
                continue
            for segment in elf.iter_segments():
                if (segment['p_type'] == 'PT_LOAD' and segment['p_vaddr'] <= start
                        and start + size <= segment['p_vaddr'] + segment['p_filesz']):
                    offset = segment['p_offset'] + start - segment['p_vaddr']
                    constants = arm_ioctl_constants(data[offset:offset + size], bool(address & 1))
                    matches.extend(constants)
                    break
    widths = sorted({32 if value == 0xC0186201 else 64 for value in matches})
    return {"status": "static-evidence" if widths else "unresolved",
            "binder_struct_bits": widths,
            "meaning": "Compiler constants in stock libbinder; runtime BINDER_VERSION still required"}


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
        names = names[:96]
        if names:
            inventory[directory] = names
        for name in names:
            path = str(PurePosixPath(directory) / name)
            if (re.search(r"remote|keymap|^ir[._-]", name, re.I)
                    or ("keylayout" in directory and name.endswith(".kl"))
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
                if path.endswith("/libbinder.so"):
                    info["binder_abi"] = binder_abi_probe(data)
                binaries[path] = info
    for path in MANIFESTS:
        data = read(image, path)
        if data:
            manifests[path] = hal_inventory(data)
    return {"inventory": inventory, "preservation_assets": assets,
            "elf_probes": binaries, "hardware_startup_references": startup,
            "hal_inventory": manifests,
            "limits": "Bounded standard paths only. Symlinks, fragments and absent files may need further inspection; IR function untested."}


def evidence_chunks(name, hardware):
    # GitHub may truncate annotation messages at 4096 characters. Keep each well
    # below that boundary, and checksum the complete section for reassembly.
    for section in ("inventory", "preservation_assets", "elf_probes", "hardware_startup_references", "hal_inventory"):
        payload = json.dumps(hardware[section], separators=(",", ":"), ensure_ascii=True).encode()
        if len(payload) > 55000:
            raise ValueError("Hardware evidence exceeds annotation budget")
        pieces = [payload[i:i + 2000] for i in range(0, len(payload), 2000)]
        for i, piece in enumerate(pieces):
            yield {"image": name, "section": section, "part": i, "parts": len(pieces),
                   "sha256": hashlib.sha256(payload).hexdigest(),
                   "data": base64.b64encode(piece).decode("ascii")}


def emit_evidence(name, hardware):
    # Only structural evidence. Base64 is framing, NOT encryption or privacy.
    for chunk in evidence_chunks(name, hardware):
        print("::notice title=Hardware evidence chunk::" + json.dumps(chunk, separators=(",", ":")), flush=True)
