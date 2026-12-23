#!/usr/bin/env python3
"""Build one system image: LineageOS 16 with the stock box's TV interface.

`config/lineage16-merge.json` lists every removal, addition and changed value.
The publisher's filesystem is edited in place, so all untouched files keep their
inode, owner, mode and SELinux label. The result is then unmounted, checked, and
inspected again from the finished file. No firmware binary is executed, and the
result is UNTESTED until somebody boots it.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import urllib.request
import zipfile

import apk_port
import dex_link
import lineage16_probe as probe
from audit_stock_ui import Aapt, Package

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "config/lineage16-merge.json"
OVERLAY = ROOT / "config/lineage16-tv-overlay"
KEYS = ROOT / "config/lineage16-tv-keys"
FILES = ROOT / "config/lineage16-tv-files"
REMOTE_FIX = ROOT / "config/lineage16-remote-fix"
REVIEWED = ROOT / "docs/lineage16-stock-ui/probe/ports.json"
STAMP = 1230768000  # 2009-01-01, the fixed time Android builds use
LABEL = b"u:object_r:system_file:s0\0"
BOX = "tvbox"
KEYLAYOUT = "usr/keylayout/Vendor_7545_Product_0180.kl"


# --------------------------------------------------------------------------
# Text edits
# --------------------------------------------------------------------------
def read_properties(text):
    return dict(line.split("=", 1) for line in text.splitlines() if re.match(r"[\w.]+=", line))


def set_properties(text, values):
    """Replace existing lines; add the rest at the end."""
    lines, left = [], dict(values)
    for line in text.splitlines():
        key = line.split("=", 1)[0]
        if "=" in line and key in values:
            if key not in left:
                continue
            line = f"{key}={left.pop(key)}"
        lines.append(line)
    return "\n".join(lines + [f"{k}={v}" for k, v in left.items()]) + "\n"


def fix_keylayout(text, known):
    """The vendor-only YOUTUBE label becomes F6; any other unknown label is an error."""
    fixed = re.sub(r"^(\s*key\s.*?)\bYOUTUBE\b", r"\1F6", text, flags=re.M)
    unknown = sorted(w for w in probe.key_labels(fixed) if len(w) > 1 and w.encode() not in known)
    if fixed == text or unknown:
        raise ValueError(f"Key layout does not match the review: {unknown}")
    return fixed


def safe(path):
    if path.startswith("/") or not path or ".." in Path(path).parts:
        raise ValueError(f"Unsafe path {path!r}")
    return path


# --------------------------------------------------------------------------
# Files in the mounted image
# --------------------------------------------------------------------------
class Image:
    """Writes into the mounted system with Android ownership, modes and labels."""

    def __init__(self, root):
        self.root, self.added, self.removed, self.changed = Path(root), [], [], []

    def path(self, name):
        path = self.root / safe(name)
        if not path.parent.resolve().is_relative_to(self.root.resolve()):
            raise ValueError(f"{name} leaves the image")
        return path

    def _finish(self, path, mode):
        os.chown(path, 0, 0)
        os.chmod(path, mode)
        os.setxattr(path, "security.selinux", LABEL)
        os.utime(path, (STAMP, STAMP))

    def folder(self, name):
        if name == ".":
            return
        path = self.path(name)
        if not path.is_dir():
            self.folder(str(Path(name).parent))
            path.mkdir()
            self._finish(path, 0o755)

    def remove(self, name):
        path = self.path(name)
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink()
        self.removed.append("/" + name)

    def add(self, name, source):
        path = self.path(name)
        exists = path.exists()
        self.folder(str(Path(name).parent))
        if exists:
            # Same inode, so owner, mode and label of the original stay.
            with path.open("wb") as target, open(source, "rb") as stream:
                shutil.copyfileobj(stream, target, 1 << 20)
            os.utime(path, (STAMP, STAMP))
            self.changed.append("/" + name)
        else:
            shutil.copyfile(source, path)
            self._finish(path, 0o644)
            self.added.append("/" + name)

    def text(self, name, content, work):
        source = work / "text"
        source.write_text(content)
        self.add(name, source)


# --------------------------------------------------------------------------
# APKs
# --------------------------------------------------------------------------
class Signer:
    """Signs with the public AOSP platform key, which stock and Lineage both use."""

    def __init__(self, tools, spec, work):
        self.tools, self.work, self.expected = tools, work, spec["certificate_sha256"]
        for name in ("platform.pk8", "platform.x509.pem"):
            with urllib.request.urlopen(spec["base_url"] + name, timeout=60) as stream:
                data = stream.read(1 << 16)
            if hashlib.sha256(data).hexdigest() != spec[name]:
                raise ValueError(f"{name} is not the reviewed public key file")
            (work / name).write_bytes(data)

    def sign(self, source, target):
        aligned = self.work / "aligned.apk"
        aligned.unlink(missing_ok=True)
        probe.run(self.tools["zipalign"], "-p", "4", source, aligned)
        probe.run(self.tools["apksigner"], "sign", "--key", self.work / "platform.pk8", "--cert",
                  self.work / "platform.x509.pem", "--min-sdk-version", "28", "--out", target, aligned)
        if probe.certificate(self.tools["apksigner"], target) != [self.expected]:
            raise ValueError(f"{source} does not verify with the platform certificate")
        return target


def link_apk(tools, folder, work, java=None):
    compiled, target = work / "compiled.zip", work / "linked.apk"
    for path in (compiled, target):
        path.unlink(missing_ok=True)
    probe.run(tools["aapt2"], "compile", "--dir", folder / "res", "-o", compiled)
    extra = ["--java", java] if java else []
    probe.run(tools["aapt2"], "link", "-I", tools["android_jar"], "--manifest", folder / "AndroidManifest.xml",
              "-o", target, *extra, compiled)
    return target


def javac(tools, target, sources):
    shutil.rmtree(target, ignore_errors=True)
    target.mkdir()
    program = Path(os.environ["JAVA_HOME"], "bin/javac") if os.environ.get("JAVA_HOME") else "javac"
    probe.run(program, "-nowarn", "--release", "8", "-classpath", tools["android_jar"], "-d", target, *sources)
    return list(target.rglob("*.class"))


def d8(tools, target, inputs):
    """One classes.dex; a second one would mean that a method table overflowed."""
    shutil.rmtree(target, ignore_errors=True)
    target.mkdir()
    probe.run(tools["d8"], "--release", "--min-api", "28", "--lib", tools["android_jar"], "--output", target, *inputs)
    if [p.name for p in target.iterdir()] != ["classes.dex"]:
        raise ValueError("Expected exactly one DEX")
    return target / "classes.dex"


def global_keys():
    """Key names without KEYCODE_ that the overlay sends to TvBoxRemote."""
    return set(re.findall(r'"KEYCODE_(\w+)"', (OVERLAY / "res/xml/global_keys.xml").read_text()))


def remote_fix(target, files):
    """The same button files as a small set for a box that already runs an older image."""
    shutil.rmtree(target, ignore_errors=True)
    target.mkdir()
    for name, source in files.items():
        shutil.copyfile(source, target / name)
    sums = [f"{probe.sha256(target / name)}  {name}\n" for name in sorted(files)]
    (target / "SHA256SUMS").write_text("".join(sums))
    shutil.copyfile(REMOTE_FIX / "apply.sh", target / "apply.sh")


def build_keys_app(tools, work):
    generated = work / "java"
    shutil.rmtree(generated, ignore_errors=True)
    generated.mkdir()
    apk = link_apk(tools, KEYS, work, generated)
    classes = javac(tools, work / "classes", [*KEYS.rglob("*.java"), *generated.rglob("*.java")])
    with zipfile.ZipFile(apk, "a", zipfile.ZIP_DEFLATED) as archive:
        archive.write(d8(tools, work / "dex", classes), "classes.dex")
    return apk


def add_build_model(tools, source, target, work):
    """TvSettings with a DEX that also knows Build.MODEL."""
    old = work / "settings.dex"
    with zipfile.ZipFile(source) as archive:
        old.write_bytes(archive.read("classes.dex"))
    helper = javac(tools, work / "classes", [FILES / "BuildModel.java"])
    new = d8(tools, work / "dex", [old, *helper])
    before, after = dex_link.Dex(old.read_bytes()), dex_link.Dex(new.read_bytes())
    extra = set(after.classes) - set(before.classes)
    if extra != {"Lorg/lineageos/tvbox/BuildModel;"} or any(after.classes[c] != v for c, v in before.classes.items()):
        raise ValueError(f"The merged DEX differs in its classes: {sorted(extra)[:5]}")
    apk_port.rewrite(source, target, {"classes.dex": lambda _: new.read_bytes()})
    return target


def moved_ids(names):
    now = {v: k for k, v in names["lineage"].items()}
    return {k: now.get(v) for k, v in names["system"].items() if names["lineage"].get(k) != v}


def reviewed(key):
    rows = json.loads(REVIEWED.read_text())["apps"][key]
    return sorted((file, where, value) for file, where, value, *_ in rows)


def port(source, target, key, names, moved):
    """Move private framework IDs to Lineage's numbers, exactly as reviewed."""
    found = apk_port.scan(source, moved)
    if sorted((file, where, f"0x{value:08x}") for file, where, _, value in found) != reviewed(key):
        raise ValueError(f"{key} differs from the reviewed scan")
    if any(moved[value] is None for *_, value in found):
        raise ValueError(f"{key} uses a resource that Lineage does not have")
    extra = None
    if key.endswith("TvSettings") and key.startswith("system:"):
        extra = lambda code: apk_port.replace_field(code, "Landroid/os/Build;", "USER_MODEL", ("MODEL",))
    changes = apk_port.remap(source, target, {value: moved[value] for *_, value in found}, extra=extra)
    after = [(file, where, names["lineage"].get(value)) for file, where, _, value in
             apk_port.scan(target, {moved[value]: 0 for *_, value in found})]
    before = [(file, where, names["system"][value]) for file, where, _, value in found]
    if any(row not in after for row in before):
        raise ValueError(f"{key}: a rewritten ID does not resolve to its old name")
    return [[str(v) if not isinstance(v, int) else f"0x{v:08x}" for v in row] for row in changes]


def edit_values(source, target, values):
    result = {}

    def edit(data):
        table = apk_port.Table(data)
        for name, value in values.items():
            change = table.set_string if isinstance(value, str) else table.set_number
            result[name] = change(name, value)
        return table.finish()
    apk_port.rewrite(source, target, {"resources.arsc": edit})
    return result


def verify_values(apk, values):
    with zipfile.ZipFile(apk) as archive:
        table = apk_port.Table(archive.read("resources.arsc"))
    for name, value in values.items():
        _, kind, data = table.get(name)
        now = table.strings[data][2] if kind == 3 else bool(data) if kind == 0x12 else data
        if now != value:
            raise ValueError(f"{name} is {now!r}, not {value!r}")


# --------------------------------------------------------------------------
# Overlay
# --------------------------------------------------------------------------
def check_overlay(aapt, apk, stock, lineage, without_pppoe):
    """Every overlay value must exist in Lineage; box.xml values must equal stock."""
    overlay = Package(*aapt.resources(apk), probe.DEVICE, stock)
    from_stock = set()
    for path in OVERLAY.glob("res/values*/box.xml"):
        from_stock |= set(re.findall(r'name="(\w+)"', path.read_text()))
    rows = {}
    rank = lambda package, kind, name: probe.DEVICE.rank(
        probe.DEVICE.select(package.table[kind][name]) or "")
    for kind, entries in overlay.table.items():
        for name in entries:
            if name not in lineage.table.get(kind, {}):
                raise ValueError(f"LineageOS has no {kind}/{name}")
            if rank(lineage, kind, name) > rank(overlay, kind, name):
                raise ValueError(f"{kind}/{name}: LineageOS has a more specific value that would win")
            value, box, base = (p.effective(kind, name) for p in (overlay, stock, lineage))
            if name in from_stock:
                same = value == box
                if name in without_pppoe:
                    words = lambda v: re.findall(r'"[^"]*"|\b\d+\b', str(v).split("]", 1)[0].split("[", 1)[1])
                    pppoe = lambda w: not re.match(r'"?(pppoe|18\b)', w)
                    same = words(value) == [w for w in words(box) if pppoe(w)]
                if not same:
                    raise ValueError(f"{kind}/{name}: overlay {value!r}, stock {box!r}")
            rows[f"{kind}/{name}"] = {"value": value, "lineage": base,
                                      "source": "stock" if name in from_stock else "LineageOS TV or this port"}
    missing = from_stock - {k.split("/")[1] for k in rows}
    if missing:
        raise ValueError(f"Values lost while compiling: {sorted(missing)}")
    return rows


# --------------------------------------------------------------------------
# Image
# --------------------------------------------------------------------------
def features(image):
    _, text = probe.run("dumpe2fs", "-h", image)
    facts = dict(re.findall(r"^([A-Z][\w ]+?):\s+(.*)$", text, re.M))
    return {"features": sorted(facts["Filesystem features"].split()), "blocks": int(facts["Block count"]),
            "free_blocks": int(facts["Free blocks"]), "uuid": facts["Filesystem UUID"],
            "state": facts["Filesystem state"]}


def grow(source, target, size):
    """A working copy that fills the stock system partition."""
    before = features(source)
    shutil.copyfile(source, target)
    with target.open("r+b") as stream:
        stream.truncate(size)
    probe.run("e2fsck", "-fy", target, ok=(0, 1))
    probe.run("resize2fs", target)
    probe.run("e2fsck", "-fn", target)
    after = features(target)
    if after["features"] != before["features"] or after["blocks"] * 4096 != size:
        raise ValueError(f"Unexpected filesystem change: {before} -> {after}")
    return before


def mounted(image, folder, options):
    folder.mkdir(parents=True, exist_ok=True)
    probe.run("mount", "-o", options, "-t", "ext4", image, folder)
    return folder


def packages(aapt, root):
    rows = {}
    for path in sorted(root.rglob("*.apk")):
        if path.is_symlink() or "preinstall" in path.relative_to(root).parts[:1]:
            continue
        manifest = aapt.xml(path, "AndroidManifest.xml")
        home = any(node.get("name") == "android.intent.category.HOME" for node in manifest.iter("category"))
        rows["/" + str(path.relative_to(root))] = (manifest.get("package"), home)
    return rows


# --------------------------------------------------------------------------
# Build and check
# --------------------------------------------------------------------------
def build(spec, mounts, root, work, tools, names, stock, lineage):
    image, aapt = Image(root), Aapt(tools["aapt2"])
    signer = Signer(tools, spec["keys"], work)
    moved, report = moved_ids(names), {}

    for group in spec["remove"].values():
        for name in group:
            image.remove(name)
    for folder in spec["carry_apps"]:
        name = Path(folder).name
        image.add(f"{folder}/{name}.apk", mounts["system"] / folder / f"{name}.apk")
    for name in spec["carry_files"]:
        image.add(name, mounts["system"] / name)
    for folder in spec["carry_folders"]:
        for path in sorted((mounts["system"] / folder).iterdir()):
            image.add(f"{folder}/{path.name}", path)

    report["ported"] = {}
    for folder, origin in spec["port_apps"].items():
        name, plain, signed = Path(folder).name, work / "port.apk", work / "port-signed.apk"
        key = f"{origin}:/{folder}"
        source = mounts[origin] / folder / f"{name}.apk"
        if key == "system:/priv-app/TvSettings":
            source = add_build_model(tools, source, work / "settings.apk", work)
        report["ported"][key] = port(source, plain, key, names, moved)
        signer.sign(plain, signed)
        image.add(f"{folder}/{name}.apk" if origin == "system" else f"{BOX}/{name}.apk", signed)

    report["in_place"] = {}
    for name, values in spec["in_place"].items():
        plain, signed = work / "edit.apk", work / "edit-signed.apk"
        report["in_place"][name] = edit_values(mounts["lineage"] / name, plain, values)
        verify_values(signer.sign(plain, signed), values)
        image.add(name, signed)

    overlay = signer.sign(link_apk(tools, OVERLAY, work), work / "overlay.apk")
    report["overlay"] = check_overlay(aapt, overlay, stock, lineage, spec["overlay_without_pppoe"])
    image.add("overlay/tvbox-framework.apk", overlay)
    # Android caches parsed manifests by folder name and trusts the cache for files dated 2009.
    # A changed manifest therefore needs a new folder name, or a flash without a wipe ignores it.
    keys_app = signer.sign(build_keys_app(tools, work), work / "keys.apk")
    image.add("app/TvBoxRemote/TvBoxRemote.apk", keys_app)

    known = {w for n in ("libinput.so", "libandroidfw.so") for w in probe.words(mounts["lineage"] / "lib" / n)}
    keys = global_keys()
    if any(key.encode() not in known for key in keys):
        raise ValueError("LineageOS does not know one of the global keys")
    layouts = {}
    for path in sorted((mounts["vendor"] / "usr/keylayout").glob("*.kl")):
        labels = probe.key_labels(path.read_text(errors="replace"))
        # Android drops a whole layout for one unknown label.
        unknown = {n for n in labels if len(n) > 1 and n.encode() not in known}
        if unknown - ({"YOUTUBE"} if path.name == Path(KEYLAYOUT).name else set()):
            raise ValueError(f"{path.name} has labels that LineageOS does not know: {sorted(unknown)}")
        used = sorted(labels & (keys | {"YOUTUBE"}))
        if used:
            layouts[path.name] = used
    report["shortcut_keys_in_vendor"] = layouts
    layout = work / Path(KEYLAYOUT).name
    layout.write_text(fix_keylayout((mounts["vendor"] / KEYLAYOUT).read_text(), known))
    image.text(f"{BOX}/{layout.name}", layout.read_text(), work)
    remote_fix(work / "remote-fix", {"TvBoxRemote.apk": keys_app, "tvbox-framework.apk": overlay, layout.name: layout})
    image.add("etc/init/tvbox.rc", FILES / "tvbox.rc")
    image.add("etc/sysconfig/tvbox.xml", FILES / "tvbox.xml")

    stock_values = read_properties((mounts["system"] / "build.prop").read_text())
    values = {name: stock_values[name] for name in spec["product_properties"]}
    image.text("build.prop", set_properties((mounts["lineage"] / "build.prop").read_text(), values), work)
    report["properties"] = values
    report.update(removed=image.removed, added=image.added, changed=image.changed)
    return report


def check(spec, mounts, final, work, tools, names, report):
    """Everything below reads the finished image, not the build's own variables."""
    aapt, result = Aapt(tools["aapt2"]), {}
    for name in report["removed"]:
        if (final / name[1:]).exists():
            raise ValueError(f"{name} is still present")
    for name in report["added"]:
        info, label = (final / name[1:]).lstat(), probe.label(final / name[1:])
        if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), label) != (0, 0, 0o644, LABEL[:-1].decode()):
            raise ValueError(f"Wrong owner, mode or label on {name}")
    old, new = probe.inventory(mounts["lineage"]), probe.inventory(final)
    touched = set(report["added"]) | set(report["changed"])
    for name, row in old.items():
        if name in new and name not in touched and new[name] != row:
            raise ValueError(f"{name} changed without being listed")
        if name in report["changed"] and new[name][2:] != row[2:]:
            raise ValueError(f"{name} lost its owner, mode or label")
        if name not in new and not any(name == r or name.startswith(r + "/") for r in report["removed"]):
            raise ValueError(f"{name} disappeared")
    folders = {str(p) for n in report["added"] for p in Path(n).parents}
    extra = [n for n in new if n not in old and n not in touched and n not in folders]
    if extra:
        raise ValueError(f"Unlisted new files: {extra[:5]}")

    apps = packages(aapt, final)
    seen = {}
    for path, (package, _) in apps.items():
        if package in seen and {path, seen[package]} & touched:
            raise ValueError(f"{package} is in both {seen[package]} and {path}")
        seen[package] = path
    result["packages"] = len(apps)
    result["home_screens"] = sorted(p for p, (_, home) in apps.items() if home)
    expected = {"/priv-app/TVLauncher/TVLauncher.apk", "/priv-app/TvSettings/TvSettings.apk",
                "/framework/framework-res.apk"}
    if not {"/priv-app/TVLauncher/TVLauncher.apk"} <= set(result["home_screens"]) <= expected:
        raise ValueError(f"Unexpected home screens: {result['home_screens']}")

    stock, _ = probe.platform_of(mounts["system"])
    merged, _ = probe.platform_of(final)
    moved = moved_ids(names)
    places = {f"/{f}/{Path(f).name}.apk": f for f in spec["carry_apps"]}
    ported = [f"/{f}/{Path(f).name}.apk" if origin == "system" else f"/{BOX}/{Path(f).name}.apk"
              for f, origin in spec["port_apps"].items()]
    result["apps"] = {}
    for path in [*places, *ported]:
        apk = final / path[1:]
        lost = dex_link.missing_api(dex_link.load(apk)[0], merged, stock)
        lost["members"] = [m for m in lost["members"] if "Build;->USER_MODEL" not in m]
        try:
            stale = [] if path not in places else [list(r[:2]) for r in apk_port.scan(apk, moved)]
        except ValueError as error:
            stale = [str(error)]
        result["apps"][path] = {"missing": lost["classes"] + lost["members"], "stale_ids": stale}
    # `port` has already compared the ported apps ID by ID, against their old names.
    bad = {p: r for p, r in result["apps"].items()
           if r["missing"] or r["stale_ids"] and places[p] not in spec["newer_android_ids"]}
    if bad:
        raise ValueError(f"Apps that do not fit LineageOS: {json.dumps(bad)[:1200]}")
    with zipfile.ZipFile(final / "priv-app/TvSettings/TvSettings.apk") as archive:
        for name in (n for n in archive.namelist() if n.endswith(".dex")):
            if list(apk_port.Code(archive.read(name)).field_reads("Landroid/os/Build;", "USER_MODEL")):
                raise ValueError("TvSettings still reads Build.USER_MODEL")
    for name, values in spec["in_place"].items():
        verify_values(final / name, values)

    policy = probe.compile_policy(final, mounts["vendor"], mounts["odm"], work / "final.sepolicy")
    collisions = probe.property_collisions(final, mounts["vendor"], mounts["odm"])
    linking = probe.link_report({**mounts, "lineage": final})
    result["selinux_exit_code"], result["property_collisions"] = policy["exit_code"], len(collisions)
    result["vendor_elfs"], result["newly_broken_elfs"] = linking["vendor_elfs"], len(linking["newly_broken"])
    if policy["exit_code"] or collisions or linking["newly_broken"]:
        raise ValueError(f"Vendor check failed: {json.dumps(result)[-600:]}")
    return result


def merge(directory, mounts_dir, output, work, tools):
    spec = json.loads(SPEC.read_text())
    size = json.loads((ROOT / "config/lineage16-base.json").read_text())["system_partition_bytes"]
    output.mkdir(parents=True)
    work.mkdir(parents=True, exist_ok=True)
    mounts = probe.mount(directory, mounts_dir)
    aapt = Aapt(tools["aapt2"])
    names, tables = {}, {}
    for name in ("system", "lineage"):
        table, ids = aapt.resources(mounts[name] / "framework/framework-res.apk")
        names[name] = {int(k, 16): v for k, v in ids.items()}
        tables[name] = Package(table, ids, probe.DEVICE)

    image, target = work / "system.img", mounts_dir / "merged"
    before = grow(directory / "lineage.img", image, size)
    mounted(image, target, "loop,rw")
    try:
        report = build(spec, mounts, target, work, tools, names, tables["system"], tables["lineage"])
        os.sync()
    finally:
        probe.run("umount", target)
    probe.run("e2fsck", "-fn", image)
    after = features(image)
    if after["features"] != before["features"]:
        raise ValueError(f"Filesystem features changed: {after['features']}")
    mounted(image, target, "loop,ro")
    try:
        report["checks"] = check(spec, mounts, target, work, tools, names, report)
    finally:
        probe.run("umount", target)
    report["image"] = {"file": "system.img", "bytes": image.stat().st_size, "sha256": probe.sha256(image),
                       "free_bytes": after["free_blocks"] * 4096, "uuid": after["uuid"], "state": after["state"]}
    report["not_carried"] = spec["not_carried"]
    report["boot_tested"] = False
    shutil.move(image, output / "system.img")
    shutil.copytree(work / "remote-fix", output / "remote-fix")
    (output / "build.json").write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n")
    print("::notice title=Merged image::" + json.dumps({**report["image"], **{
        k: v for k, v in report["checks"].items() if k != "apps"}}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("directory", "mounts", "output", "work", "build-tools", "android-jar"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    tools = {n: args.build_tools / n for n in ("aapt2", "apksigner", "zipalign", "d8")}
    merge(args.directory, args.mounts, args.output, args.work, {**tools, "android_jar": args.android_jar})


if __name__ == "__main__":
    main()
