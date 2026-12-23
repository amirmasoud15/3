#!/usr/bin/env python3
"""Report how the stock firmware pairs a Bluetooth remote, next to LineageOS.

Lists the vendor's pairing app, compares the Bluetooth app, its settings, the framework
classes and the native stack of both systems. Images are read-only, nothing is executed.
"""
import argparse
import difflib
import json
from pathlib import Path
import re

from elf_calls import Elf
import lineage16_probe as probe
from audit_stock_ui import Aapt
from stock_keys_probe import code

VENDOR_APP = "priv-app/BtyFirst/BtyFirst.apk"
MARKERS = (b"com.hcy.myapplication", b"PairActivity", b"bluetooth.rtkcoex", b"auto_pairing.conf", b"vendor.btmodule",
           b"vendor.bt_vendor", b"btmtksdio", b"libbt-vendor", b"/dev/stpbt", b"wifibt")
COMPARE = (("app/Bluetooth/Bluetooth.apk", re.compile(r"Lcom/android/bluetooth/(btservice|hid|gatt|Utils)")),
           ("framework/framework.jar", re.compile(r"Landroid/bluetooth/")),
           ("framework/services.jar", re.compile(r"Lcom/android/server/Bluetooth")))


def plain(lines):
    """Listing without offsets and registers, which differ between two compilers."""
    out = []
    for line in lines:
        text = re.sub(r"\bv\d+(\.\.v\d+)?\b", "v", line.split(None, 1)[1])
        text = re.sub(r"goto \d+", "goto", re.sub(r"at \d+, table \d+", "table", text))
        if not re.match(r"(v = (result|-?\d+)$|goto$|return)", text):
            out.append(text)
    return out


def write(path, found):
    with path.open("w") as stream:
        for owner, methods in sorted(found.items()):
            for method, lines in sorted(methods.items()):
                stream.write(f"### {owner} {method}\n" + "\n".join(lines) + "\n\n")


def compare(stock, lineage):
    """Unified diffs of every method whose readable listing differs."""
    out = []
    for owner in sorted(set(stock) | set(lineage)):
        old, new = lineage.get(owner, {}), stock.get(owner, {})
        for method in sorted(set(old) | set(new)):
            if method not in old or method not in new:
                out.append(f"### {owner} {method}: only in {'stock' if method in new else 'lineage'}")
                if method in new and owner in lineage:
                    out += plain(new[method])
                continue
            rows = list(difflib.unified_diff(plain(old[method]), plain(new[method]), "lineage", "stock", lineterm="", n=2))
            if rows:
                out += [f"### {owner} {method}"] + rows[2:]
    return "\n".join(out) + "\n"


def report(mounts, aapt2, output):
    output.mkdir(parents=True)
    system, lineage, vendor = mounts["system"], mounts["lineage"], mounts["vendor"]
    _, manifest = probe.run(aapt2, "dump", "xmltree", "--file", "AndroidManifest.xml", system / VENDOR_APP, ok=None)
    (output / "pairing-app-manifest.txt").write_text(manifest)
    write(output / "pairing-app.txt", code(system / VENDOR_APP, lambda owner, _: owner.startswith("Lcom/hcy/")))
    table, _ = Aapt(aapt2).resources(system / VENDOR_APP)
    (output / "pairing-app-texts.json").write_text(json.dumps(
        {name: values for name, values in table.get("string", {}).items() if not name.startswith("abc_")},
        indent=1, ensure_ascii=False) + "\n")
    write(output / "tvsettings-accessories.txt", code(system / "priv-app/TvSettings/TvSettings.apk", lambda owner, _:
          "accessor" in owner.lower() or "bluetooth" in owner.lower()))
    for name, pattern in COMPARE:
        parts = [code(root / name, lambda owner, _: bool(pattern.match(owner))) for root in (system, lineage)]
        (output / f"diff-{Path(name).stem}.txt").write_text(compare(*parts))

    aapt, values = Aapt(aapt2), []
    for root in (system, lineage):
        table, _ = aapt.resources(root / "app/Bluetooth/Bluetooth.apk")
        values.append({f"{kind}/{name}": value for kind, rows in table.items() if kind != "string"
                       for name, value in rows.items()})
    names = sorted(k for k in set(values[0]) | set(values[1]) if values[0].get(k) != values[1].get(k))
    (output / "bluetooth-app-values.json").write_text(json.dumps(
        {k: {"stock": values[0].get(k), "lineage": values[1].get(k)} for k in names}, indent=1) + "\n")

    texts = [{m.decode() for m in re.findall(rb"[\x20-\x7e]{6,}", (root / "lib/libbluetooth.so").read_bytes())}
             for root in (system, lineage)]
    (output / "libbluetooth-strings.json").write_text(json.dumps(
        {"only_stock": sorted(texts[0] - texts[1]), "only_lineage": sorted(texts[1] - texts[0])}, indent=1) + "\n")
    vendor_lib = (vendor / "lib/libbt-vendor_rtl.so").read_bytes()
    (output / "libbt-vendor-rtl-strings.txt").write_text(
        "\n".join(m.decode() for m in re.findall(rb"[\x20-\x7e]{8,}", vendor_lib)) + "\n")

    for name, root in (("system", system), ("lineage", lineage), ("vendor", vendor)):
        for path in sorted((root / "etc/bluetooth").glob("*.conf")):
            target = output / "conf" / name / path.name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(path.read_text(errors="replace"))
    users = {}
    for name, root in mounts.items():
        for path in sorted(root.rglob("*")):
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 30 << 20:
                continue
            data = path.read_bytes()
            hits = [m.decode() for m in MARKERS if m in data]
            if hits:
                users[f"{name}:/{path.relative_to(root)}"] = hits
    (output / "markers.json").write_text(json.dumps(users, indent=1) + "\n")


def driver_choice(mounts, output):
    """Which program picks the radio driver and the vendor Bluetooth library, and when."""
    vendor, users = mounts["vendor"], {}
    for name, root in mounts.items():
        for path in sorted(p for folder in ("bin", "xbin", "lib") for p in (root / folder).rglob("*")):
            if path.is_symlink() or not path.is_file() or path.read_bytes()[:4] != b"\x7fELF":
                continue
            data = path.read_bytes()
            hits = [m for m in (b"libwifi-hal-common-ext.so", b"libwifi-hal.so") if m in data]
            if hits:
                users[f"{name}:/{path.relative_to(root)}"] = [h.decode() for h in hits]
    (output / "wifi-library-users.json").write_text(json.dumps(users, indent=1) + "\n")
    for path in ("lib/libwifi-hal-common-ext.so", "lib/libwifi-hal.so", "bin/wifi_preload",
                 "lib/hw/android.hardware.bluetooth@1.0-impl.so"):
        elf = Elf(vendor / path)
        with (output / (Path(path).name + ".outline.txt")).open("w") as stream:
            stream.write("needs " + " ".join(elf.needed) + "\n\n")
            for name, lines in elf.outline():
                if any(not line.startswith("  ") for line in lines):
                    stream.write(f"### {name}\n" + "\n".join(lines) + "\n\n")


def missing_libraries(mounts, output):
    """Libraries the vendor Bluetooth service needs, searched in both systems."""
    vendor, result = mounts["vendor"], {}
    for name in ("system", "lineage"):
        root = mounts[name]
        folders = (vendor / "lib/hw", vendor / "lib", root / "lib/vndk-28", root / "lib/vndk-sp-28", root / "lib")
        queue, seen, rows = [vendor / "bin/hw/android.hardware.bluetooth@1.0-service",
                             vendor / "lib/hw/android.hardware.bluetooth@1.0-impl.so",
                             vendor / "lib/libbt-vendor_mtk.so", vendor / "lib/libbluetooth_mtkbt.so"], set(), {}
        while queue:
            path = queue.pop()
            if path in seen:
                continue
            seen.add(path)
            for library in Elf(path).needed:
                found = next((f / library for f in folders if (f / library).exists()), None)
                if found is None:
                    rows[library] = "MISSING, needed by " + path.name
                else:
                    rows[library] = str(found.parent.relative_to(vendor.parent))
                    if found.parent.name != "lib" or found.is_relative_to(vendor):
                        queue.append(found)
        result[name] = dict(sorted(rows.items()))
    (output / "vendor-bluetooth-libraries.json").write_text(json.dumps(result, indent=1) + "\n")
    text = (vendor / "ueventd.rc").read_text(errors="replace").splitlines()
    (output / "ueventd-bluetooth.txt").write_text("\n".join(l for l in text if re.search(r"bt|uhid|rfkill|stp|tty", l)) + "\n")
    for path in ("lib/libbt-vendor_mtk.so", "lib/libbluetooth_mtkbt.so"):
        elf = Elf(vendor / path)
        with (output / (Path(path).name + ".outline.txt")).open("w") as stream:
            for name, lines in elf.outline():
                if any(line.startswith("text ") for line in lines):
                    stream.write(f"### {name}\n" + "\n".join(l for l in lines if l[0] != " ") + "\n\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("directory", "mounts", "output", "aapt2"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    mounts = probe.mount(args.directory, args.mounts)
    report(mounts, args.aapt2, args.output)
    driver_choice(mounts, args.output)
    missing_libraries(mounts, args.output)


if __name__ == "__main__":
    main()
