#!/usr/bin/env python3
"""Report how the stock firmware turns remote buttons into actions, next to LineageOS.

Collects every key layout, the framework's global key table, and a readable listing of
the framework code that handles key codes. Images are read-only and nothing is executed.
"""
import argparse
import json
from pathlib import Path
import struct
import zipfile

import dex_link
import lineage16_probe as probe
from apk_port import UNITS

UNITS = list(UNITS)
for _op in list(range(0xE3, 0xE9)) + list(range(0xEB, 0xF3)):  # quickened field access
    UNITS[_op] = 2
UNITS[0xE9] = UNITS[0xEA] = 3  # quickened invoke-virtual

POLICY = "Lcom/android/server/policy/"
CLASSES = (POLICY + "PhoneWindowManager;", POLICY + "GlobalKeyManager;",
           "Lcom/android/internal/policy/PhoneFallbackEventHandler;", "Lcom/android/server/input/InputManagerService;")
KEY_WORDS = ("key", "Key", "launch", "Launch", "settings", "Settings", "start", "starfirst", "doStart", "isAvilible")
REMOTE_FILES = ("etc/remote.cfg", "etc/remote.txt", "bin/remotecfg.sh", "etc/init/init.hbg.remote.rc")
MARKERS = (b"persist.f7", b"persist.f10", b".packageName", b"/usr/keylayout", b"com.android.tv.settings.MainSettings",
           b"KEYCODE_SETTINGS", b"KEYCODE_YOUTUBE")
IF = ("eq", "ne", "lt", "ge", "gt", "le")


def bodies(dex):
    """(method, code offset, size in 16-bit units) of a DEX or CompactDex."""
    data, base = dex.data, dex.base
    compact = data[:4] == b"cdex"
    classes, class_off = struct.unpack_from("<II", data, 0x60)
    for index in range(classes):
        offset = struct.unpack_from("<I", data, class_off + 32 * index + 24)[0]
        if not offset:
            continue
        offset += base
        counts = []
        for _ in range(4):
            value, offset = dex._uleb(offset)
            counts.append(value)
        for _ in range(2 * (counts[0] + counts[1])):
            _, offset = dex._uleb(offset)
        for count in counts[2:]:
            method = 0
            for _ in range(count):
                step, offset = dex._uleb(offset)
                method += step
                _, offset = dex._uleb(offset)
                code, offset = dex._uleb(offset)
                if not code:
                    continue
                code += base
                if compact:
                    size = struct.unpack_from("<H", data, code + 2)[0]
                    large = size & 0x10
                    size >>= 5
                    if large:
                        low, high = struct.unpack_from("<H", data, code - 2)[0], struct.unpack_from("<H", data, code - 4)[0]
                        size += low + (high << 16)
                    yield dex.methods[method], code + 4, size
                else:
                    yield dex.methods[method], code + 16, struct.unpack_from("<I", data, code + 12)[0]


def named(table, index):
    return table[index] if index < len(table) else "?%d" % index


def listing(dex, start, units):
    """Constants, strings, calls, fields and branches; plain moves and arithmetic are left out."""
    data, position, lines = dex.data, 0, []
    while position < units:
        at = start + 2 * position
        unit = struct.unpack_from("<H", data, at)[0]
        op, high = unit & 0xFF, unit >> 8
        word = lambda i, f="H": struct.unpack_from("<" + f, data, at + 2 * i)[0]
        text = None
        if unit in (0x0100, 0x0200):
            count = word(1)
            if unit == 0x0100:
                first = word(2, "i")
                rows = [(first + i, word(4 + 2 * i, "i")) for i in range(count)]
                size = 2 * count + 4
            else:
                rows = [(word(2 + 2 * i, "i"), word(2 + 2 * count + 2 * i, "i")) for i in range(count)]
                size = 4 * count + 2
            text = "table " + " ".join(f"{k}:{t:+d}" for k, t in rows)
        elif unit == 0x0300:
            size = (word(1) * word(2, "I") + 1) // 2 + 4
        else:
            size = UNITS[op]
            if op == 0x12:
                value = high >> 4
                text = f"v{high & 15} = {value - 16 if value > 7 else value}"
            elif op in (0x13, 0x16):
                text = f"v{high} = {word(1, 'h')}"
            elif op in (0x14, 0x17):
                text = f"v{high} = {word(1, 'i')}"
            elif op == 0x15:
                text = f"v{high} = {word(1) << 16:#x}"
            elif op == 0x1A:
                text = f"v{high} = {named(dex.strings, word(1))!r}"
            elif op == 0x1B:
                text = f"v{high} = {named(dex.strings, word(1, 'I'))!r}"
            elif op in (0x1C, 0x22):
                text = f"v{high} = {'class' if op == 0x1C else 'new'} {named(dex.types, word(1))}"
            elif 0x28 <= op <= 0x2A:
                jump = (high ^ 128) - 128 if op == 0x28 else word(1, "h") if op == 0x29 else word(1, "i")
                text = f"goto {position + jump}"
            elif op in (0x2B, 0x2C):
                text = f"switch v{high} at {position}, table {position + word(1, 'i')}"
            elif 0x32 <= op <= 0x37:
                text = f"if v{high & 15} {IF[op - 0x32]} v{high >> 4} goto {position + word(1, 'h')}"
            elif 0x38 <= op <= 0x3D:
                text = f"if v{high} {IF[op - 0x38]} 0 goto {position + word(1, 'h')}"
            elif 0x52 <= op <= 0x5F or 0x60 <= op <= 0x6D:
                static = op >= 0x60
                write = (op - (0x60 if static else 0x52)) >= 7
                field = named(dex.fields, word(1))
                where = field[0].split("/")[-1].rstrip(";") + "." + field[1] if isinstance(field, tuple) else field
                text = f"{'put' if write else 'get'} v{high if static else high & 15} {where}"
            elif 0x6E <= op <= 0x72 or 0x74 <= op <= 0x78:
                method = named(dex.methods, word(1))
                name = method[0].split("/")[-1].rstrip(";") + "." + method[1] if isinstance(method, tuple) else method
                if op <= 0x72:
                    packed = word(2)
                    regs = [packed >> 4 * i & 15 for i in range(4)] + [high & 15]
                    regs = ",".join(f"v{r}" for r in regs[:high >> 4])
                else:
                    regs = f"v{word(2)}..v{word(2) + high - 1}"
                text = f"call {name}({regs})"
            elif op in (0xE9, 0xEA):
                text = f"call virtual#{word(1)}"
            elif 0x0E <= op <= 0x11 or op == 0x73:
                text = "return" + (f" v{high}" if op in (0x0F, 0x10, 0x11) else "")
            elif 0x0A <= op <= 0x0C:
                text = f"v{high} = result"
        if text:
            lines.append(f"{position:5d} {text}")
        position += size
    if position != units:
        raise ValueError("Instruction walk lost alignment")
    return lines


def code(jar, chosen):
    """{class: {method: listing}} for chosen(class, method name)."""
    result = {}
    for dex in dex_link.load(jar)[0]:
        for method, start, units in bodies(dex):
            if chosen(method[0], method[1]):
                result.setdefault(method[0], {})[method[1] + method[2]] = listing(dex, start, units)
    return result


def markers(root):
    """{file: marker strings it holds}, looking inside packages as well."""
    found = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 200 << 20:
            continue
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as archive:
                blobs = [archive.read(n) for n in archive.namelist() if n.endswith((".dex", ".so"))]
        else:
            blobs = [path.read_bytes()]
        hits = [m.decode() for m in MARKERS if any(m in b for b in blobs)]
        if hits:
            found["/" + str(path.relative_to(root))] = hits
    return found


def report(mounts, aapt, output):
    output.mkdir(parents=True)
    for name, root in mounts.items():
        for path in sorted((root / "usr/keylayout").glob("*.kl")):
            if name == "lineage" and path.name != "Generic.kl":
                continue
            target = output / "keylayout" / name / path.name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(path.read_text(errors="replace"))
    for name in REMOTE_FILES:
        source, target = mounts["vendor"] / name, output / "vendor" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source.read_text(errors="replace"))
    (output / "markers.json").write_text(json.dumps(
        {name: markers(root) for name, root in mounts.items()}, indent=1) + "\n")
    tables = []
    for name, root in mounts.items():
        for apk in sorted(root.glob("framework/framework-res.apk")) + sorted(root.glob("overlay/**/*.apk")):
            for entry in ("res/xml/global_keys.xml", "res/xml/bookmarks.xml"):
                status, text = probe.run(aapt, "dump", "xmltree", "--file", entry, apk, ok=None)
                tables.append(f"## {name}:/{apk.relative_to(root)} {entry} (exit {status})\n" + (text if not status else ""))
    droid = mounts["product"] / "priv-app/droidlogic-res/droidlogic-res.apk"
    _, manifest = probe.run(aapt, "dump", "xmltree", "--file", "AndroidManifest.xml", droid, ok=None)
    tables.append("## droidlogic-res manifest\n" + manifest)
    (output / "global_keys.txt").write_text("\n".join(tables))

    summary = {}
    for name in ("system", "lineage"):
        root, found = mounts[name] / "framework", {}
        for jar in ("services.jar", "framework.jar"):
            found.update(code(root / jar, lambda owner, method: owner in CLASSES
                              and any(w in method for w in KEY_WORDS)))
        # Anonymous and helper classes of the policy hold the actual handlers in some builds.
        found.update(code(root / "services.jar", lambda owner, method: owner.startswith(POLICY + "PhoneWindowManager$")
                          and any(w in method for w in ("run", "handleMessage", "onReceive"))))
        with (output / f"code-{name}.txt").open("w") as stream:
            for owner, methods in sorted(found.items()):
                for method, lines in sorted(methods.items()):
                    stream.write(f"### {owner} {method}\n" + "\n".join(lines) + "\n\n")
        summary[name] = {owner: sorted(methods) for owner, methods in found.items()}
    found = code(droid, lambda owner, method: "Key" in owner or "Receiver" in owner)
    with (output / "code-droidlogic-res.txt").open("w") as stream:
        for owner, methods in sorted(found.items()):
            for method, lines in sorted(methods.items()):
                stream.write(f"### {owner} {method}\n" + "\n".join(lines) + "\n\n")
    extra = {owner: sorted(set(methods) - set(summary["lineage"].get(owner, [])))
             for owner, methods in summary["system"].items()}
    (output / "only-in-stock.json").write_text(json.dumps({k: v for k, v in extra.items() if v}, indent=1) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("directory", "mounts", "output", "aapt2"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    report(probe.mount(args.directory, args.mounts), args.aapt2, args.output)


if __name__ == "__main__":
    main()
