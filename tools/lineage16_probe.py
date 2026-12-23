#!/usr/bin/env python3
"""Fetch and statically compare LineageOS 16 (a64, A-only) with the stock images.

Answers, before anything is built: does the stock vendor's SELinux policy still
compile, do property contexts collide, does every vendor library still link, and
do the stock TV apps still find the framework APIs and resource IDs they use?
Images are loop-mounted read-only. No firmware binary is executed.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import zipfile

from audit_stock_ui import Aapt, Device, Package, SENSITIVE, compare_tables, manifest_facts
import apk_port
import dex_link

IMAGES = ("system", "vendor", "product", "odm")
ROOT = Path(__file__).resolve().parents[1]
DEVICE = Device(1280, 720, density=213)
CONTEXT_TYPE = re.compile(r"u:object_r:(\w+):s0")


def run(*command, ok=(0,), timeout=1800):
    result = subprocess.run([str(c) for c in command], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=timeout, check=False)
    text = result.stdout.decode("utf-8", errors="replace")
    if ok is not None and result.returncode not in ok:
        raise RuntimeError(f"{command[0]} exited {result.returncode}: {text[-1500:]}")
    return result.returncode, text


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(8 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


# --------------------------------------------------------------------------
# Inputs
# --------------------------------------------------------------------------
def fetch(directory):
    """Stock images from the user's Drive links; Lineage from its publisher."""
    from firmware_intake import load_expected, public_download
    from prepare_lineage17 import decompress_xz, download_base
    directory.mkdir(parents=True)
    expected = load_expected(ROOT / "config/stock-firmware.json")
    inputs = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text()).get("inputs") or {}
    for name in IMAGES:
        file_id = (inputs.get(name + "_file_id") or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{10,200}", file_id):
            raise ValueError(f"A Drive file ID is required for {name}.img")
        public_download(directory, expected, name + ".img", file_id)
    spec = json.loads((ROOT / "config/lineage16-base.json").read_text())
    archive, unpacked = directory / "lineage.xz", directory / "lineage.unpacked"
    facts = download_base(spec, {"filename": spec["filename"], "url": spec["download_url"],
                                 "publisher_metadata": {"md5": spec["publisher_md5"]}}, archive)
    decompress_xz(archive, unpacked)
    archive.unlink()
    with unpacked.open("rb") as stream:
        sparse = stream.read(4) == b"\x3a\xff\x26\xed"
    if sparse:
        run("simg2img", unpacked, directory / "lineage.img")
        unpacked.unlink()
    else:
        unpacked.rename(directory / "lineage.img")
    facts["raw_bytes"] = (directory / "lineage.img").stat().st_size
    facts["raw_sha256"] = sha256(directory / "lineage.img")
    (directory / "lineage.json").write_text(json.dumps(facts, indent=1))
    print("::notice title=Lineage image::" + json.dumps(facts))


def mount(directory, mounts):
    for name in IMAGES + ("lineage",):
        target = mounts / name
        target.mkdir(parents=True, exist_ok=True)
        if not os.path.ismount(target):
            run("mount", "-o", "loop,ro,noload" if name != "lineage" else "loop,ro",
                "-t", "ext4", directory / (name + ".img"), target)
    return {name: mounts / name for name in IMAGES + ("lineage",)}


# --------------------------------------------------------------------------
# Files
# --------------------------------------------------------------------------
def label(path):
    try:
        return os.getxattr(path, "security.selinux", follow_symlinks=False).rstrip(b"\0").decode()
    except OSError:
        return None


def inventory(root):
    rows = {}
    for base, directories, files in os.walk(root):
        for name in directories + files:
            path = Path(base, name)
            info = path.lstat()
            kind = "l" if stat.S_ISLNK(info.st_mode) else "d" if stat.S_ISDIR(info.st_mode) else "f"
            rows["/" + str(path.relative_to(root))] = [
                kind, info.st_size if kind == "f" else (os.readlink(path) if kind == "l" else 0),
                f"{info.st_uid}:{info.st_gid}:{stat.S_IMODE(info.st_mode):o}", label(path)]
    return rows


def redact(text):
    lines = []
    for line in text.splitlines():
        key = re.match(r"\s*(?:setprop\s+)?([\w.]+)[\s=]", line)
        lines.append(key[1] + "=<redacted>" if key and SENSITIVE.search(key[1]) and "." in key[1]
                     and not key[1].startswith("ro.adb") else line)
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# SELinux and property contexts
# --------------------------------------------------------------------------
def policy_inputs(system, vendor, odm):
    """The CIL set that Android 9 init passes to secilc for a split policy."""
    version = (vendor / "etc/selinux/plat_sepolicy_vers.txt").read_text().strip()
    split = vendor / "etc/selinux"
    wanted = [system / "etc/selinux/plat_sepolicy.cil", system / f"etc/selinux/mapping/{version}.cil",
              split / "plat_pub_versioned.cil", split / "vendor_sepolicy.cil", split / "nonplat_sepolicy.cil",
              odm / "etc/selinux/odm_sepolicy.cil"]
    return version, [p for p in wanted if p.is_file()]


def compile_policy(system, vendor, odm, output, extra=()):
    version, inputs = policy_inputs(system, vendor, odm)
    code, text = run("secilc", "-m", "-M", "true", "-G", "-N", "-c", "30", "-o", output,
                     "-f", os.devnull, *inputs, *extra, ok=None)
    return {"vendor_policy_version": version, "inputs": [str(p) for p in [*inputs, *extra]],
            "exit_code": code, "bytes": output.stat().st_size if code == 0 else None,
            "messages": text.splitlines()[-40:]}


def property_entries(path):
    rows = []
    for line in path.read_text(errors="replace").splitlines():
        fields = line.split("#", 1)[0].split()
        if len(fields) >= 2:
            rows.append((fields[0], "exact" if "exact" in fields[2:3] else "prefix", fields[1]))
    return rows


def property_collisions(system, vendor, odm):
    """init aborts when the same exact/prefix property key is defined twice."""
    seen, duplicates = {}, []
    files = [system / "etc/selinux/plat_property_contexts", vendor / "etc/selinux/vendor_property_contexts",
             vendor / "etc/selinux/nonplat_property_contexts", odm / "etc/selinux/odm_property_contexts"]
    for path in files:
        for key, match, context in property_entries(path) if path.is_file() else []:
            if (key, match) in seen:
                duplicates.append({"key": key, "match": match, "first": seen[key, match],
                                   "second": [path.name, context]})
            else:
                seen[key, match] = [path.name, context]
    return duplicates


def policy_types(cil_files):
    names = set()
    for path in cil_files:
        names.update(re.findall(r"^\(type(?:attribute|alias)? (\w+)\)", path.read_text(errors="replace"), re.M))
    return names


# --------------------------------------------------------------------------
# Native linking
# --------------------------------------------------------------------------
def elf_facts(path):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.dynamic import DynamicSection
    with path.open("rb") as stream:
        if stream.read(4) != b"\x7fELF":
            return None
        elf = ELFFile(stream)
        dynamic = elf.get_section_by_name(".dynamic")
        needed = [t.needed for t in dynamic.iter_tags("DT_NEEDED")] if isinstance(dynamic, DynamicSection) else []
        exports, imports = set(), set()
        table = elf.get_section_by_name(".dynsym")
        for symbol in table.iter_symbols() if table else ():
            if not symbol.name:
                continue
            if symbol["st_shndx"] == "SHN_UNDEF":
                if symbol["st_info"]["bind"] != "STB_WEAK":
                    imports.add(symbol.name)
            else:
                exports.add(symbol.name)
        return {"class": elf.elfclass, "machine": elf["e_machine"], "needed": needed,
                "exports": exports, "imports": imports}


def scan_elfs(root, prefix, folders):
    found = {}
    for folder in folders:
        for path in sorted((root / folder).rglob("*")) if (root / folder).is_dir() else []:
            if path.is_file() and not path.is_symlink() and path.stat().st_size > 52:
                try:
                    facts = elf_facts(path)
                except Exception as error:  # damaged or intentionally packed file
                    facts = {"class": 0, "error": type(error).__name__}
                if facts:
                    found[f"/{prefix}/{path.relative_to(root)}"] = facts
    return found


def link(elfs, targets, order):
    """Missing libraries and symbols for `targets`, resolving sonames by directory order."""
    index = {}
    for path in elfs:
        folder, name = path.rsplit("/", 1)
        index.setdefault(name, {})[folder] = path

    def provider(name, user):
        options = index.get(name, {})
        for folder in [user.rsplit("/", 1)[0], *order]:
            if folder in options:
                return options[folder]
        return next(iter(sorted(options.values())), None)

    result = {}
    for target in targets:
        facts = elfs[target]
        if facts.get("class") != 32:
            continue
        queue, seen, missing = [(n, target) for n in facts["needed"]], set(), set()
        exports = set(facts["exports"])
        while queue:
            name, user = queue.pop()
            path = provider(name, user)
            if path is None:
                missing.add(name)
            elif path not in seen:
                seen.add(path)
                exports |= elfs[path].get("exports", set())
                queue += [(n, path) for n in elfs[path].get("needed", [])]
        result[target] = {"libraries": sorted(missing), "symbols": sorted(facts["imports"] - exports)}
    return result


def link_report(mounts):
    system_folders = ("lib", "bin", "xbin")
    vendor = scan_elfs(mounts["vendor"], "vendor", ("lib", "bin", "xbin"))
    vendor.update(scan_elfs(mounts["odm"], "odm", ("lib", "bin")))
    stock = scan_elfs(mounts["system"], "system", system_folders)
    lineage = scan_elfs(mounts["lineage"], "system", system_folders)
    order = ["/vendor/lib/hw", "/vendor/lib/egl", "/vendor/lib", "/odm/lib", "/system/lib/vndk-sp-28",
             "/system/lib/vndk-28", "/system/lib/vndk-sp", "/system/lib/vndk", "/system/lib"]
    before = link({**vendor, **stock}, vendor, order)
    after = link({**vendor, **lineage}, vendor, order)
    broken = {}
    for path, row in after.items():
        libraries = sorted(set(row["libraries"]) - set(before[path]["libraries"]))
        symbols = sorted(set(row["symbols"]) - set(before[path]["symbols"]))
        if libraries or symbols:
            broken[path] = {"libraries": libraries, "symbols": symbols[:40], "symbol_count": len(symbols)}
    return {"vendor_elfs": len(after), "stock_unresolved": sum(bool(r["libraries"]) for r in before.values()),
            "newly_broken": broken,
            "only_in_stock": sorted(p for p in stock if p not in lineage),
            "machines": sorted({f"{f.get('class')}/{f.get('machine')}" for f in lineage.values()})}


# --------------------------------------------------------------------------
# APKs and Java
# --------------------------------------------------------------------------
def certificate(apksigner, apk):
    _, text = run(apksigner, "verify", "--print-certs", "--min-sdk-version", "28", apk, ok=None)
    found = re.findall(r"certificate SHA-256 digest: (\w{64})", text)
    return sorted(set(found))


def apk_facts(tools, image, root, path):
    aapt = Aapt(tools["aapt2"])
    package = Package(*aapt.resources(path), DEVICE)
    manifest = aapt.xml(path, "AndroidManifest.xml")
    if manifest is None:
        return {"image": image, "path": "/" + str(path.relative_to(root)), "error": "no manifest"}
    facts = manifest_facts(manifest, package)
    row = {"image": image, "path": "/" + str(path.relative_to(root)), "bytes": path.stat().st_size}
    for key in ("package", "version", "shared_user", "min_sdk", "target_sdk", "label", "persistent", "home",
                "overlay", "roles", "launch"):
        if facts.get(key) is not None:
            row[key] = facts[key]
    row["permissions"] = sorted({n.get("name") for n in manifest.iter("uses-permission") if n.get("name")})
    row["uses_library"] = sorted(f"{n.get('name')}{'' if n.get('required') != 'false' else '?'}"
                                 for n in manifest.iter("uses-library"))
    row["defines"] = sorted({n.get("name") for n in manifest.iter("permission") if n.get("name")})
    row["authorities"] = sorted({a for n in manifest.iter("provider")
                                 for a in str(n.get("authorities", "")).split(";") if a})
    import zipfile
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
    row["dex"] = sum(bool(re.fullmatch(r"classes\d*\.dex", n)) for n in names)
    row["native"] = sorted({n.split("/")[1] for n in names if n.startswith("lib/") and n.count("/") > 1})
    row["cert"] = certificate(tools["apksigner"], path)
    return row


def platform_of(root):
    dexes, sources = [], {}
    for jar in sorted((root / "framework").glob("*.jar")):
        loaded, source = dex_link.load(jar)
        dexes += loaded
        sources[jar.name] = [source, sum(len(d.classes) for d in loaded)]
    return dex_link.Platform(dexes), sources


def java_report(mounts, tools, apps):
    stock, stock_jars = platform_of(mounts["system"])
    lineage, lineage_jars = platform_of(mounts["lineage"])
    aapt, tables = Aapt(tools["aapt2"]), {}
    for name in ("system", "lineage"):
        _, ids = aapt.resources(mounts[name] / "framework/framework-res.apk")
        tables[name] = {int(k, 16): v for k, v in ids.items()}
    result = {"stock_jars": stock_jars, "lineage_jars": lineage_jars,
              "framework_ids": {"stock": len(tables["system"]), "lineage": len(tables["lineage"]),
                                "same": sum(tables["lineage"].get(k) == v for k, v in tables["system"].items())}}
    result["apps"] = {}
    for row in apps:
        if row["image"] == "lineage" or "error" in row or row["package"] == "android":
            continue
        path = mounts[row["image"]] / row["path"][1:]
        dexes, source = dex_link.load(path)
        used = dex_link.framework_ids(path)
        moved = {f"0x{i:08x}": [tables["system"][i], tables["lineage"].get(i)] for i in sorted(used)
                 if i in tables["system"] and tables["lineage"].get(i) != tables["system"][i]}
        missing = dex_link.missing_api(dexes, lineage, stock)
        if source == "missing" and row.get("dex") == 0 and not moved:
            continue
        result["apps"][row["image"] + ":" + row["path"]] = {
            "dex": source, "missing_classes": missing["classes"][:60], "missing_members": missing["members"][:60],
            "moved_ids": dict(list(moved.items())[:80]), "moved_id_count": len(moved)}
    return result


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------
TEXTS = {
    "lineage": ["build.prop", "etc/prop.default", "etc/init/vndk.rc", "etc/init/init.treble-environ.rc",
                "etc/init/adbd.rc", "etc/ld.config.28.txt", "etc/ld.config.txt", "bin/rw-system.sh", "bin/vndk-detect",
                "bin/phh-on-boot.sh", "bin/phh-securize.sh", "etc/vintf/manifest.xml", "etc/compatibility_matrix.xml",
                "etc/hiddenapi-package-whitelist.xml", "etc/permissions/platform.xml"],
    "system": ["build.prop", "etc/prop.default", "etc/ld.config.txt", "etc/ld.config.28.txt",
               "etc/ld.config.vndk_lite.txt", "etc/hiddenapi-package-whitelist.xml", "etc/vintf/manifest.xml",
               "etc/permissions/platform.xml"],
    "vendor": ["build.prop", "default.prop", "etc/vintf/manifest.xml", "manifest.xml",
               "etc/vintf/compatibility_matrix.xml", "etc/fstab.amlogic", "bin/preinstall.sh",
               "etc/mesondisplay.cfg"],
    "product": ["build.prop"], "odm": ["build.prop", "etc/build.prop"]}
GLOBS = {"system": ["etc/init/*.rc", "etc/permissions/*.xml", "etc/sysconfig/*.xml", "etc/default-permissions/*.xml",
                    "etc/preferred-apps/*.xml"],
         "vendor": ["etc/init/**/*.rc", "etc/permissions/*.xml", "etc/public.libraries.txt"],
         "product": ["etc/**/*.xml", "etc/**/*.rc"], "odm": ["etc/**/*.rc", "etc/**/*.xml"],
         "lineage": ["etc/sysconfig/*.xml", "etc/permissions/*.xml", "etc/init/*.rc"]}


# --------------------------------------------------------------------------
# What a port of the stock TV apps has to touch
# --------------------------------------------------------------------------
PORTS = {"system": ("priv-app/TvSettings", "priv-app/TVLauncher", "priv-app/TVRecommendations",
                    "priv-app/AtvRemoteService", "priv-app/LeanbackCustomizerGYS", "priv-app/tvlauncehrapps",
                    "app/LeanbackIme", "app/AtvWidget", "app/LandscapeWallpaper", "priv-app/TvProvider",
                    "priv-app/BtyFirst"),
         "vendor": ("app/DroidTvSettings", "app/VideoPlayer", "app/FileBrowser"),
         "product": ("priv-app/droidlogic-res",)}
DEFAULTS = {"SettingsProvider": ("def_device_provisioned", "def_user_setup_complete", "def_tv_user_setup_complete",
                                 "def_lockscreen_disabled", "def_install_non_market_apps",
                                 "def_show_ime_with_hard_keyboard", "def_stay_on_while_plugged_in",
                                 "def_accelerometer_rotation", "def_heads_up_enabled",
                                 "def_lock_screen_show_notifications", "def_power_sounds_enabled",
                                 "def_screen_off_timeout", "def_sleep_timeout", "def_screen_brightness"),
            "SystemUI": ("config_statusBarComponent", "config_enableKeyguardService")}


def key_labels(text):
    rows = [line.split("#")[0].split() for line in text.splitlines()]
    labels = set()
    for row in rows:
        if row[:1] == ["key"]:
            labels.update(row[3:] if row[1:2] == ["usage"] else row[2:])
        elif row[:1] == ["axis"]:
            labels.update(w for w in row[2:] if w.isupper())
    return labels


def words(path):
    return set(re.findall(rb"[A-Za-z0-9_.]{2,}", path.read_bytes())) if path.is_file() else set()


def port_report(mounts, aapt):
    names = {}
    for name in ("system", "lineage"):
        _, ids = aapt.resources(mounts[name] / "framework/framework-res.apk")
        names[name] = {int(k, 16): v for k, v in ids.items()}
    now = {v: k for k, v in names["lineage"].items()}
    moved = {k: now.get(v) for k, v in names["system"].items() if names["lineage"].get(k) != v}
    result = {"moved_framework_ids": len(moved), "apps": {}}
    for image, folders in PORTS.items():
        for folder in folders:
            for apk in sorted((mounts[image] / folder).glob("*.apk")):
                key = f"{image}:/{folder}"
                try:
                    rows = apk_port.scan(apk, moved)
                    result["apps"][key] = [
                        [file, where, f"0x{value:08x}", names["system"][value], names["lineage"].get(value),
                         bool(moved[value])] for file, where, _, value in rows]
                except (ValueError, struct.error, IndexError) as error:
                    result["apps"][key] = f"{type(error).__name__}: {error}"
    settings = mounts["system"] / "priv-app/TvSettings/TvSettings.apk"
    with zipfile.ZipFile(settings) as archive:
        result["user_model"] = []
        for name in sorted(n for n in archive.namelist() if n.endswith(".dex")):
            code = apk_port.Code(archive.read(name))
            for field in ("USER_MODEL", "MODEL"):
                result["user_model"] += [[name, field, m[0] + "->" + m[1], hex(op)] for m, _, op in
                                         code.field_reads("Landroid/os/Build;", field)]
    result["lineage_defaults"] = {}
    for app, wanted in DEFAULTS.items():
        apk = mounts["lineage"] / f"priv-app/{app}/{app}.apk"
        with zipfile.ZipFile(apk) as archive:
            table = apk_port.Table(archive.read("resources.arsc"))
        for name in wanted:
            kinds = [k for k in table.values if k.split("/")[1] == name]
            row = {}
            for kind in kinds:
                try:
                    _, value_type, value = table.get(kind)
                    row[kind] = [value_type, table.strings[value][2] if value_type == 3 else value]
                except ValueError as error:
                    row[kind] = str(error)
            result["lineage_defaults"][name] = row
        if app == "SystemUI":
            dexes, _ = dex_link.load(apk)
            result["tv_status_bar"] = any(
                "Lcom/android/systemui/statusbar/tv/TvStatusBar;" in d.classes for d in dexes)
            result["systemui_status_bar_in_place"] = table.set_string(
                "string/config_statusBarComponent", "com.android.systemui.statusbar.tv.TvStatusBar")
    known = {name: words(mounts[name] / "lib/libinput.so") | words(mounts[name] / "lib/libandroidfw.so")
             for name in ("system", "lineage")}
    result["key_labels_unknown"] = {}
    for root in ("vendor", "lineage"):
        for path in sorted((mounts[root] / "usr/keylayout").glob("*.kl")):
            lost = sorted(w for w in key_labels(path.read_text(errors="replace"))
                          if w.encode() not in known["lineage"])
            if lost:
                result["key_labels_unknown"][f"{root}:{path.name}"] = {
                    w: w.encode() in known["system"] for w in lost}
    result["reads_build_characteristics"] = []
    for name in ("vendor", "product", "odm"):
        for path in sorted(mounts[name].rglob("*")):
            if path.is_file() and not path.is_symlink() and path.stat().st_size < 100 << 20:
                data = path.read_bytes()
                if path.suffix in (".apk", ".jar"):
                    try:
                        with zipfile.ZipFile(path) as archive:
                            data = b"".join(archive.read(n) for n in archive.namelist() if n.endswith(".dex"))
                    except (zipfile.BadZipFile, OSError):
                        pass
                if b"ro.build.characteristics" in data:
                    result["reads_build_characteristics"].append(f"{name}:/{path.relative_to(mounts[name])}")
    result["system_overlay_scan"] = b"/system/overlay" in (mounts["lineage"] / "lib/libandroid_runtime.so").read_bytes()
    return result


def probe(directory, mounts_dir, output, work, tools):
    mounts = mount(directory, mounts_dir)
    output.mkdir(parents=True)
    work.mkdir(parents=True, exist_ok=True)
    report = {"lineage": json.loads((directory / "lineage.json").read_text()), "superblocks": {}}
    for name in mounts:
        _, text = run("dumpe2fs", "-h", directory / (name + ".img"))
        report["superblocks"][name] = {m[1]: m[2] for m in re.finditer(
            r"^(Filesystem features|Block count|Free blocks|Block size|Inode count|Free inodes|"
            r"Inode size|Reserved block count):\s+(.*)$", text, re.M)}
    files = {name: inventory(root) for name, root in mounts.items()}
    with (output / "files.txt").open("w") as stream:
        for name, rows in files.items():
            for path, row in sorted(rows.items()):
                stream.write("\t".join([name, path, *(str(v) for v in row)]) + "\n")
    texts = output / "texts"
    for name, root in mounts.items():
        chosen = [root / p for p in TEXTS.get(name, [])]
        for pattern in GLOBS.get(name, []):
            chosen += sorted(root.glob(pattern))
        for path in chosen:
            if path.is_file() and path.stat().st_size < 400_000:
                target = texts / name / path.relative_to(root)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(redact(path.read_text(errors="replace")))
    save = lambda: (output / "probe.json").write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n")

    vendor, odm = mounts["vendor"], mounts["odm"]
    report["selinux"] = {}
    for name in ("system", "lineage"):
        report["selinux"][name] = dict(
            compile_policy(mounts[name], vendor, odm, work / f"{name}.sepolicy"),
            property_collisions=property_collisions(mounts[name], vendor, odm))
        _, inputs = policy_inputs(mounts[name], vendor, odm)
        types = policy_types(inputs)
        unknown = {}
        for path in sorted((vendor / "etc/selinux").glob("*_contexts")) + sorted((odm / "etc/selinux").glob("*_contexts")):
            lost = sorted(set(CONTEXT_TYPE.findall(path.read_text(errors="replace"))) - types)
            if lost:
                unknown[path.name] = lost
        report["selinux"][name]["unknown_types_in_vendor_contexts"] = unknown
    save()
    report["linking"] = link_report(mounts)
    save()

    jobs = [(name, root, path) for name, root in mounts.items() for path in sorted(root.rglob("*.apk"))
            if path.is_file() and not path.is_symlink()]
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count() or 2) as pool:
        apps = list(pool.map(lambda job: apk_facts(tools, *job), jobs))
    (output / "apps.json").write_text(json.dumps(apps, indent=0, ensure_ascii=False) + "\n")
    report["java"] = java_report(mounts, tools, apps)
    save()

    aapt = Aapt(tools["aapt2"])
    (output / "ports.json").write_text(
        json.dumps(port_report(mounts, aapt), indent=1, ensure_ascii=False) + "\n")
    resources = {}
    for title, stock_path, lineage_path in (
            ("framework", "framework/framework-res.apk", "framework/framework-res.apk"),
            ("systemui", "priv-app/SystemUI/SystemUI.apk", "priv-app/SystemUI/SystemUI.apk"),
            ("settingsprovider", "priv-app/SettingsProvider/SettingsProvider.apk",
             "priv-app/SettingsProvider/SettingsProvider.apk")):
        left, right = mounts["system"] / stock_path, mounts["lineage"] / lineage_path
        if left.is_file() and right.is_file():
            kinds = ("bool", "integer", "dimen", "fraction", "string", "array")
            resources[title] = compare_tables(
                Package(*aapt.resources(left), DEVICE), Package(*aapt.resources(right), DEVICE), kinds)
    (output / "resources.json").write_text(json.dumps(resources, indent=0, ensure_ascii=False) + "\n")
    summary = {"policy": {k: v["exit_code"] for k, v in report["selinux"].items()},
               "property_collisions": {k: len(v["property_collisions"]) for k, v in report["selinux"].items()},
               "vendor_elfs": report["linking"]["vendor_elfs"],
               "newly_broken": len(report["linking"]["newly_broken"])}
    print("::notice title=Lineage 16 probe::" + json.dumps(summary))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("fetch")
    one.add_argument("--directory", type=Path, required=True)
    two = commands.add_parser("probe")
    for name in ("directory", "mounts", "output", "work", "aapt2", "apksigner"):
        two.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    if args.command == "fetch":
        try:
            fetch(args.directory)
        except Exception as error:  # never print bodies that may hold Drive URLs or IDs
            raise SystemExit(f"STOP: download or verification failed ({type(error).__name__}).") from None
        return
    probe(args.directory, args.mounts, args.output, args.work,
          {"aapt2": args.aapt2, "apksigner": args.apksigner})


if __name__ == "__main__":
    main()
