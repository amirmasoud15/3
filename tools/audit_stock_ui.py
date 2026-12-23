#!/usr/bin/env python3
"""Read-only UI audit of the stock system image (plus optional vendor/product/odm).

Images are copied out with debugfs. Nothing is mounted, executed, modified or
flashed. Property values are published only for UI/identity keys; everything
else is reported by key name, and sensitive-looking keys are always redacted.
"""
import argparse
import fnmatch
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import xml.etree.ElementTree as ET
import zipfile

SYSTEM = "system.img"
OPTIONAL = ("vendor.img", "product.img", "odm.img")

# --------------------------------------------------------------------------
# Properties
# --------------------------------------------------------------------------
SENSITIVE = re.compile(
    r"secret|token|passw|serial|credential|imei|(^|[._])(mac|key|keys|psk|sn|uuid)([._]|$)", re.I)
CATEGORIES = (
    ("display", re.compile(
        r"density|surface_flinger|(^|\.)sf\.|\.hwc|hwcomposer|gralloc|\begl\b|opengles|hdmi|"
        r"outputmode|4k|2k|osd|display|screen|resolution|sys\.fb|rotation|overscan|colou?rspace|"
        r"hdr|dolby|vsync|firstboot|const\.window|video.*mode", re.I)),
    ("rendering", re.compile(r"hwui|renderengine|skia|dalvik\.vm\.(heap|image|dex2oat|usejit)|"
                             r"config\.low_ram|lmk|graphics", re.I)),
    ("ui", re.compile(
        r"launcher|leanback|\bhome\b|navbar|mainkeys|statusbar|systembar|animation|bootanim|"
        r"bootvideo|dream|font|theme|wallpaper|ro\.config\.|setupwizard|characteristics|"
        r"\bcec\b|suspend|sleep|powerkey|power_key|\bui\b|\.ime|input|remote|cursor|mouse|"
        r"uimode|bluetoothui|persist\.f\d+\.|poweroff|platform\.is\.tv|user_model|"
        r"strictmode\.visual|default_color", re.I)),
    ("locale", re.compile(r"locale|language|country|timezone|persist\.sys\.(lang|region)", re.I)),
    ("identity", re.compile(
        r"^ro\.(system\.|vendor\.|product\.|odm\.)?(build\.(version\.|type|tags|date|flavor|"
        r"product|display|description|fingerprint|id$|expect)|product\.(brand|model|device|name|"
        r"manufacturer|board|first_api_level|cpu|build)|board\.|hardware$|treble|vndk|zygote|"
        r"debuggable|secure$|adb\.secure|com\.google|gms)", re.I)),
)


def property_category(key):
    for name, pattern in CATEGORIES:
        if pattern.search(key):
            return name
    return None


def classify_properties(text):
    """Split properties into published categories and name-only leftovers."""
    result = {"published": {}, "names_only": [], "redacted_keys": []}
    for line in text.splitlines():
        line = line.strip()
        key, sep, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if not sep or line.startswith("#") or not re.fullmatch(r"[\w.@:/-]{1,128}", key):
            continue
        if SENSITIVE.search(key):
            result["redacted_keys"].append(key)
            continue
        category = property_category(key)
        if category is None:
            result["names_only"].append(key)
        else:
            printable = "".join(c for c in value if c.isprintable())[:200]
            result["published"].setdefault(category, {})[key] = printable
    result["names_only"] = sorted(set(result["names_only"]))
    result["redacted_keys"] = sorted(set(result["redacted_keys"]))
    return result


# --------------------------------------------------------------------------
# aapt2 output parsing
# --------------------------------------------------------------------------
TYPE_LINE = re.compile(r"^  type (\^?[\w-]+) id=")
RESOURCE_LINE = re.compile(r"^    resource (0x[0-9a-fA-F]{8}) ([\^\w-]+)/(\S+)")
VALUE_LINE = re.compile(r"^      \(([^()]*)\) ?(.*)$")


def signed_dimension(match):
    """aapt2 prints the signed 24-bit mantissa of a dimension as unsigned.

    Whole numbers and 16p7 fractions are unambiguous. Small negative fractions
    (for example -0.5dp, printed as 1.5dp) cannot be told apart and stay as printed.
    """
    number = float(match[1])
    if number >= 1 << 23:
        number -= 1 << 24
    elif 1 << 16 <= number < 1 << 17 and number != int(number):
        number -= 1 << 17
    return f"{number:.6f}{match[2]}"


def normalize_value(value):
    value = value.strip()
    if value.startswith('"'):
        return value[1:-1] if value.endswith('"') and len(value) > 1 else value[1:]
    # Private resource IDs differ between builds; only names are comparable.
    value = re.sub(r" ?\(0x[0-9a-f]{8}\)", "", value)
    # aapt2 prints fractions unscaled: 0.200000% means 20%.
    value = re.sub(r"(-?\d+\.\d{6})%", lambda m: f"{float(m[1]) * 100:.6f}%", value)
    value = re.sub(r"(?<![\d.])(\d+\.\d{6})(dp|sp|px|pt|in|mm)\b", signed_dimension, value)
    value = re.sub(r"(\d+)\.(\d{6})(?!\d)",
                   lambda m: (m[1] + "." + m[2]).rstrip("0").rstrip("."), value)
    return re.sub(r"\s+", " ", value)


def parse_resources(text):
    """Return ({type: {name: {config: value}}}, {id: 'type/name'})."""
    table, ids, current, config, chunks = {}, {}, None, None, []

    def flush():
        if current is not None and config is not None:
            current[config] = normalize_value("\n".join(chunks))

    for line in text.splitlines():
        match = RESOURCE_LINE.match(line)
        if match:
            flush()
            config = None
            kind, name = match[2].lstrip("^"), match[3]
            current = table.setdefault(kind, {}).setdefault(name, {})
            ids[match[1].lower()] = kind + "/" + name
            continue
        if TYPE_LINE.match(line):
            flush()
            current = config = None
            continue
        match = VALUE_LINE.match(line)
        if match and current is not None:
            flush()
            config, chunks = match[1], [match[2]]
        elif current is not None and config is not None:
            chunks.append(line)
    flush()
    return table, ids


DENSITIES = {"ldpi": 120, "mdpi": 160, "tvdpi": 213, "hdpi": 240, "xhdpi": 320,
             "xxhdpi": 480, "xxxhdpi": 640, "nodpi": 1, "anydpi": 65534}
SIZES = {"small": 1, "normal": 2, "large": 3, "xlarge": 4}


class Device:
    """Resource-qualifier matching for a landscape television display."""

    def __init__(self, width=1920, height=1080, density=320, sdk=28, locale=None):
        self.density, self.sdk, self.locale = density, sdk, locale
        self.w = width * 160 // density
        self.h = height * 160 // density
        self.sw = min(self.w, self.h)
        if self.w >= 960 and self.h >= 720:
            self.size = 4
        elif self.w >= 640 and self.h >= 480:
            self.size = 3
        else:
            self.size = 2

    def rank(self, config):
        """None if the configuration cannot apply, otherwise a sortable rank."""
        keys = dict.fromkeys(("locale", "sw", "w", "h", "size", "land", "tv", "night",
                              "density", "sdk"), 0)
        for part in filter(None, config.split("-")):
            if part in DENSITIES:
                value = DENSITIES[part]
                # Prefer the closest density at or above the display density.
                keys["density"] = (100000 if value == 65534 else
                                   50000 - (value - self.density) if value >= self.density
                                   else value)
            elif part in SIZES:
                if SIZES[part] > self.size:
                    return None
                keys["size"] = SIZES[part]
            elif part == "land":
                keys["land"] = 1
            elif part == "television":
                keys["tv"] = 1
            elif part == "notnight":
                keys["night"] = 1
            elif part in ("long", "ldltr"):
                continue
            elif re.fullmatch(r"sw\d+dp", part):
                if int(part[2:-2]) > self.sw:
                    return None
                keys["sw"] = int(part[2:-2])
            elif re.fullmatch(r"w\d+dp", part):
                if int(part[1:-2]) > self.w:
                    return None
                keys["w"] = int(part[1:-2])
            elif re.fullmatch(r"h\d+dp", part):
                if int(part[1:-2]) > self.h:
                    return None
                keys["h"] = int(part[1:-2])
            elif re.fullmatch(r"v\d+", part):
                if int(part[1:]) > self.sdk:
                    return None
                keys["sdk"] = int(part[1:])
            elif self.locale and part == self.locale:
                keys["locale"] = 1
            else:
                return None
        return tuple(keys.values())

    def select(self, values):
        ranked = [(self.rank(config), config) for config in values]
        ranked = [item for item in ranked if item[0] is not None]
        return max(ranked)[1] if ranked else None


class Package:
    """Parsed APK resource table with effective-value resolution."""

    def __init__(self, table, ids, device, framework=None):
        self.table, self.ids, self.device, self.framework = table, ids, device, framework

    def effective(self, kind, name, device=None, depth=0):
        values = self.table.get(kind, {}).get(name)
        if not values:
            return None
        config = (device or self.device).select(values)
        if config is None:
            return None
        return self.resolve(values[config], device, depth + 1)

    def resolve(self, value, device=None, depth=0):
        if not isinstance(value, str) or depth > 8:
            return value
        match = re.fullmatch(r"@(?:(android):)?(0x[0-9a-fA-F]{8}|[\w.-]+/[\w.-]+)", value)
        if not match:
            return value
        owner, target = self, match[2]
        if match[1] == "android" and self.framework:
            owner = self.framework
        if target.startswith("0x"):
            if target.lower().startswith("0x01") and self.framework:
                owner = self.framework
            target = owner.ids.get(target.lower())
            if target is None:
                return value
        kind, name = target.split("/", 1)
        resolved = owner.effective(kind, name, device, depth + 1)
        return value if resolved is None else resolved

    def text(self, value, locale=None):
        device = self.device if locale is None else Device(
            density=self.device.density, locale=locale)
        return self.resolve(value, device)


def compare_tables(stock, base, kinds=("bool", "integer", "dimen", "fraction", "color",
                                       "string", "array", "style")):
    """Changed/added framework values; localized strings are intentionally skipped."""
    changed, added, removed = [], [], []

    def relevant(kind, values):
        if kind != "string":
            return values
        return {c: v for c, v in values.items() if c in ("", "television")}

    for kind in kinds:
        ours, theirs = stock.table.get(kind, {}), base.table.get(kind, {})
        for name in sorted(set(ours) | set(theirs)):
            left, right = relevant(kind, ours.get(name, {})), relevant(kind, theirs.get(name, {}))
            row = {"type": kind, "name": name}
            if name not in theirs:
                added.append(dict(row, stock=left, effective=stock.effective(kind, name)))
            elif name not in ours:
                removed.append(kind + "/" + name)
            elif left != right:
                keys = sorted(k for k in set(left) | set(right) if left.get(k) != right.get(k))
                changed.append(dict(
                    row, stock={k: left.get(k) for k in keys}, aosp={k: right.get(k) for k in keys},
                    effective=stock.effective(kind, name),
                    aosp_effective=base.effective(kind, name)))
    return {"changed": changed, "added": added, "removed": removed}


class Node:
    def __init__(self, tag, indent):
        self.tag, self.indent, self.attrs, self.children = tag, indent, {}, []

    def iter(self, tag=None):
        if tag is None or self.tag == tag:
            yield self
        for child in self.children:
            yield from child.iter(tag)

    def get(self, name, default=None):
        return self.attrs.get(name, default)


ELEMENT = re.compile(r"^(\s*)E: (\S+) \(line=")
ATTRIBUTE = re.compile(r"^\s*A: (?:([^\s=\"]+?):)?([\w.-]+)(?:\(0x[0-9a-fA-F]+\))?=(.*)$")


def parse_xmltree(text):
    root, stack = None, []
    for line in text.splitlines():
        match = ELEMENT.match(line)
        if match:
            node = Node(match[2], len(match[1]))
            while stack and stack[-1].indent >= node.indent:
                stack.pop()
            if stack:
                stack[-1].children.append(node)
            elif root is None:
                root = node
            stack.append(node)
            continue
        match = ATTRIBUTE.match(line)
        if match and stack:
            value = re.sub(r' \(Raw: ".*"\)$', "", match[3]).strip()
            if len(value) > 1 and value[0] == '"' and value[-1] == '"':
                value = value[1:-1]
            stack[-1].attrs[match[2]] = value
    return root


# --------------------------------------------------------------------------
# DEX strings (static, never executed)
# --------------------------------------------------------------------------
def dex_strings(data, limit=400000):
    if data[:4] != b"dex\n" or len(data) < 0x70:
        return []
    count, offset = struct.unpack_from("<II", data, 0x38)
    if count > limit or offset + 4 * count > len(data):
        return []
    result = []
    for index in range(count):
        position = struct.unpack_from("<I", data, offset + 4 * index)[0]
        for _ in range(5):  # skip ULEB128 utf16 length
            if position >= len(data):
                break
            byte = data[position]
            position += 1
            if not byte & 0x80:
                break
        end = data.find(b"\0", position)
        if end != -1:
            result.append(data[position:end].decode("utf-8", errors="replace"))
    return result


INTERESTING = re.compile(
    r"^(persist|ro|sys|debug|media|const|service|init|vendor|ubootenv|tv|net|config)\.[\w.]{3,80}$|"
    r"^android\.(settings|intent\.action|intent\.category)\.[\w.]+$|"
    r"^(com|org|net|tv|cn|me)\.[a-z][\w]*(\.[\w]+){1,6}(/[\w.$]+)?$|"
    r"^(settings|wm|pm|am|input|setprop|getprop|svc) [\w .:/=-]{3,120}$|"
    r"^/(system|vendor|data|sys|dev|sdcard|product)/[\w./-]{3,100}$")
URL = re.compile(r"^(https?|wss?|mqtt|tcp)://([\w.-]+)", re.I)


def summarize_dex(apk):
    classes, facts, hosts = {}, set(), set()
    with zipfile.ZipFile(apk) as archive:
        for name in archive.namelist():
            if not re.fullmatch(r"classes\d*\.dex", name):
                continue
            for text in dex_strings(archive.read(name)):
                match = re.fullmatch(r"L((?:[\w-]+/){1,8})[\w$-]+;", text)
                if match:
                    prefix = ".".join(match[1].strip("/").split("/")[:3])
                    classes[prefix] = classes.get(prefix, 0) + 1
                elif URL.match(text):
                    hosts.add(URL.match(text)[2].lower())  # host only, never paths/queries
                elif INTERESTING.match(text) and not SENSITIVE.search(text):
                    facts.add(text[:160])
    noise = re.compile(r"^(androidx?|kotlinx?|java|javax|com\.google\.android\.(gms|material)|"
                       r"okhttp3|okio|org\.json|dalvik)\b")
    return {
        "class_prefixes": {k: v for k, v in sorted(classes.items(), key=lambda i: -i[1])
                           if not noise.match(k)},
        "strings": sorted(t for t in facts if not noise.match(t) or t.startswith("android."))[:400],
        "url_hosts": sorted(hosts)[:80]}


# --------------------------------------------------------------------------
# Image access
# --------------------------------------------------------------------------
def run(command, timeout=900):
    return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=timeout, check=False)


def extract(image, destination):
    destination.mkdir(parents=True)
    run(["debugfs", "-R", f"rdump / {destination}", str(image)])
    run(["chmod", "-R", "u+rwX", str(destination)])
    if not any(destination.iterdir()):
        raise ValueError("Filesystem extraction produced no files")
    return destination


class Tree:
    """Extracted filesystem. Symlinks are reported, never followed."""

    def __init__(self, root):
        self.root = Path(root)
        self.files, self.links = {}, {}
        for directory, names, files in os.walk(self.root, followlinks=False):
            for name in list(names) + files:
                path = Path(directory) / name
                key = "/" + str(path.relative_to(self.root))
                if path.is_symlink():
                    self.links[key] = os.readlink(path)
                elif path.is_file():
                    self.files[key] = path.stat().st_size

    def path(self, key):
        return self.root / key.lstrip("/")

    def text(self, key, limit=4 * 1024 * 1024):
        if key not in self.files or self.files[key] > limit:
            return ""
        return self.path(key).read_bytes().decode("utf-8", errors="replace")

    def match(self, *patterns):
        return sorted(k for k in self.files if any(fnmatch.fnmatch(k, p) for p in patterns))


def filesystem_facts(image, tree):
    wanted = {"Filesystem volume name", "Filesystem features", "Inode count", "Block count",
              "Free blocks", "Free inodes", "Block size", "Filesystem created", "Last mounted on",
              "Last mount time", "Last write time", "Filesystem state"}
    header = {}
    for line in run(["dumpe2fs", "-h", str(image)]).stdout.decode(errors="replace").splitlines():
        key, sep, value = line.partition(":")
        if sep and key.strip() in wanted:
            header[key.strip()] = value.strip()
    usage = {}
    for key, size in tree.files.items():
        top = key.split("/")[1] if key.count("/") > 1 else "(root files)"
        row = usage.setdefault(top, [0, 0])
        row[0] += size
        row[1] += 1
    largest = sorted(tree.files.items(), key=lambda i: -i[1])[:25]
    return {"superblock": header,
            "usage": {k: {"bytes": v[0], "files": v[1]}
                      for k, v in sorted(usage.items(), key=lambda i: -i[1][0])},
            "largest_files": [{"path": k, "bytes": v} for k, v in largest],
            "file_count": len(tree.files), "symlink_count": len(tree.links)}


class Aapt:
    def __init__(self, binary):
        self.binary = str(binary)

    def resources(self, apk):
        return parse_resources(run([self.binary, "dump", "resources", str(apk)])
                               .stdout.decode("utf-8", errors="replace"))

    def xml(self, apk, name):
        return parse_xmltree(run([self.binary, "dump", "xmltree", "--file", name, str(apk)])
                             .stdout.decode("utf-8", errors="replace"))


# --------------------------------------------------------------------------
# APK / UI facts
# --------------------------------------------------------------------------
ROLE_ACTIONS = {
    "android.intent.action.BOOT_COMPLETED": "boot_receiver",
    "android.intent.action.LOCKED_BOOT_COMPLETED": "boot_receiver",
    "android.view.InputMethod": "input_method",
    "android.service.dreams.DreamService": "screensaver",
    "android.service.wallpaper.WallpaperService": "live_wallpaper",
    "android.accessibilityservice.AccessibilityService": "accessibility",
    "android.service.notification.NotificationListenerService": "notification_listener",
}
UI_PERMISSIONS = re.compile(
    r"SYSTEM_ALERT_WINDOW|STATUS_BAR|WRITE_SETTINGS|WRITE_SECURE_SETTINGS|INSTALL_PACKAGES|"
    r"DELETE_PACKAGES|INJECT_EVENTS|READ_FRAME_BUFFER|CAPTURE|SET_PREFERRED_APPLICATIONS|"
    r"INTERNAL_SYSTEM_WINDOW|REBOOT|SHUTDOWN|MASTER_CLEAR|RECEIVE_BOOT|CHANGE_CONFIGURATION|"
    r"SET_ANIMATION_SCALE|SET_WALLPAPER|WRITE_EPG")


def manifest_facts(manifest, package):
    def attr(node, name):
        return package.text(node.get(name)) if node.get(name) is not None else None

    facts = {"package": manifest.get("package"), "version": attr(manifest, "versionName"),
             "shared_user": manifest.get("sharedUserId")}
    for node in manifest.iter("uses-sdk"):
        facts["min_sdk"], facts["target_sdk"] = node.get("minSdkVersion"), node.get("targetSdkVersion")
    application = next(manifest.iter("application"), None)
    if application is not None:
        facts["label"] = attr(application, "label")
        if application.get("label"):
            label_fa = package.text(application.get("label"), "fa")
            if label_fa != facts["label"]:
                facts["label_fa"] = label_fa
        theme = application.get("theme")
        if theme:
            owner = package.framework if theme.startswith("@0x01") else package
            facts["theme"] = owner.ids.get(theme[1:].lower(), theme) if owner else theme
        for name in ("persistent", "supportsRtl", "hardwareAccelerated", "largeHeap"):
            if application.get(name) is not None:
                facts[name] = application.get(name)
    roles, home, launch, kinds = set(), [], [], {}
    for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
        for node in manifest.iter(kind):
            kinds[kind] = kinds.get(kind, 0) + 1
            for intent in node.iter("intent-filter"):
                actions = {n.get("name") for n in intent.iter("action")}
                categories = {n.get("name") for n in intent.iter("category")}
                roles.update(ROLE_ACTIONS[a] for a in actions if a in ROLE_ACTIONS)
                if "android.intent.category.HOME" in categories:
                    home.append({"component": node.get("name"),
                                 "priority": int(intent.get("priority", "0"), 0),
                                 "enabled": package.text(node.get("enabled", "true")),
                                 "categories": sorted(c.rsplit(".", 1)[-1] for c in categories if c)})
                if "android.intent.action.MAIN" in actions:
                    for category in ("LAUNCHER", "LEANBACK_LAUNCHER"):
                        if "android.intent.category." + category in categories:
                            launch.append({"component": node.get("name"), "category": category,
                                           "orientation": node.get("screenOrientation")})
    facts.update(components=kinds)
    if roles:
        facts["roles"] = sorted(roles)
    if home:
        facts["home"] = home
    if launch:
        facts["launch"] = launch
    permissions = sorted({n.get("name", "") for n in manifest.iter("uses-permission")})
    facts["ui_permissions"] = [p.rsplit(".", 1)[-1] for p in permissions if UI_PERMISSIONS.search(p)]
    overlays = [n for n in manifest.iter("overlay")]
    if overlays:
        facts["overlay"] = {k: package.text(v) for k, v in overlays[0].attrs.items()}
    return facts


def scalar_resources(package, kinds, pattern=None):
    result = {}
    for kind in kinds:
        for name, values in sorted(package.table.get(kind, {}).items()):
            if pattern and not pattern.search(name):
                continue
            value = package.effective(kind, name)
            if value is None:  # locale- or device-specific only
                continue
            row = {"value": value}
            others = {c: v for c, v in values.items()
                      if c and not re.match(r"^[a-z]{2,3}(-r[A-Z]{2})?(-|$)", c)}
            if others and kind != "string":
                row["configs"] = dict(list(values.items())[:12])
            result.setdefault(kind, {})[name] = row if "configs" in row else value
    return result


def locales(package):
    found = set()
    for values in package.table.get("string", {}).values():
        for config in values:
            match = re.match(r"^(b\+[\w+]+|[a-z]{2,3}(?:-r[A-Z]{2})?)(?:-|$)", config)
            if match and match[1] != "car":
                found.add(match[1])
    total = len(package.table.get("string", {}))
    persian = sum(1 for v in package.table.get("string", {}).values() if "fa" in v)
    return {"count": len(found), "strings": total, "persian_strings": persian,
            "locales": sorted(found)}


def resource_file(package, reference):
    value = package.resolve(reference) if reference else None
    match = re.match(r"\(file\) (\S+)", value or "")
    return match[1] if match else None


def preference_screens(aapt, apk, package):
    screens = {}
    for name in sorted(package.table.get("xml", {})):
        path = resource_file(package, "@xml/" + name)
        root = aapt.xml(apk, path) if path else None
        if root is None or not root.tag.endswith("PreferenceScreen"):
            continue

        def convert(node):
            row = {"tag": node.tag.rsplit(".", 1)[-1]}
            for key in ("key", "title", "summary", "fragment", "defaultValue", "entries",
                        "entryValues", "enabled"):
                if node.get(key) is not None:
                    value = package.text(node.get(key))
                    row[key] = value[:300] if isinstance(value, str) else value
            title = node.get("title")
            if title:
                persian = package.text(title, "fa")
                if persian != row.get("title"):
                    row["title_fa"] = persian
            children = [convert(c) for c in node.children if c.tag != "intent"]
            for intent in node.children:
                if intent.tag == "intent":
                    row["intent"] = {k: package.text(v) for k, v in intent.attrs.items()}
            if children:
                row["children"] = children
            return row
        screens[name] = convert(root)
    return screens


def boot_animation(path):
    facts = {"bytes": path.stat().st_size}
    with zipfile.ZipFile(path) as archive:
        lines = archive.read("desc.txt").decode(errors="replace").splitlines()
        width, height, fps = (int(x) for x in lines[0].split()[:3])
        facts.update(width=width, height=height, fps=fps, parts=[])
        names = archive.namelist()
        facts["compressed_entries"] = sum(1 for i in archive.infolist() if i.compress_type)
        facts["audio"] = [n for n in names if n.lower().endswith((".wav", ".mp3", ".ogg"))]
        for line in lines[1:]:
            fields = line.split()
            if len(fields) < 4:
                continue
            frames = [n for n in names if n.startswith(fields[3].rstrip("/") + "/")
                      and re.search(r"\.(png|jpe?g|webp)$", n, re.I)]
            count, pause = int(fields[1]), int(fields[2])
            facts["parts"].append({"type": fields[0], "count": count, "pause_frames": pause,
                                   "path": fields[3], "frames": len(frames),
                                   "seconds_per_pass": round((len(frames) + pause) / max(fps, 1), 2),
                                   "extra": fields[4:]})
    return facts


UI_MODES = {"480p": (720, 480), "720p": (1280, 720), "1080p": (1920, 1080), "4k2k": (3840, 2160)}


def ui_resolution(trees):
    """UI framebuffer size declared by Amlogic's mesondisplay.cfg, if present."""
    for image, tree in trees.items():
        for key in tree.match("*/mesondisplay.cfg"):
            for line in tree.text(key).splitlines():
                fields = line.split("#")[0].split()
                if len(fields) >= 3 and fields[0] == "MBOX" and fields[2] in UI_MODES:
                    return UI_MODES[fields[2]], f"{image}:{key}"
    return None, None


def font_facts(tree):
    fonts = {k.rsplit("/", 1)[-1]: v for k, v in tree.files.items() if k.startswith("/fonts/")}
    facts = {"files": len(fonts), "bytes": sum(fonts.values()),
             "arabic_script_files": sorted(n for n in fonts if re.search(r"arab|naskh|kufi|persian|farsi|vazir|iran", n, re.I)),
             "all_files": sorted(fonts)}
    data = tree.text("/etc/fonts.xml")
    if data and "<!DOCTYPE" not in data.upper() and "<!ENTITY" not in data.upper():
        root = ET.fromstring(data)
        facts["named_families"] = [f.get("name") for f in root.iter("family") if f.get("name")]
        facts["default_family"] = facts["named_families"][0] if facts["named_families"] else None
        facts["fallback_languages"] = [
            {"lang": f.get("lang"), "variant": f.get("variant"),
             "files": [x.text.strip() for x in f.iter("font") if x.text]}
            for f in root.iter("family") if f.get("lang") and re.search(r"Arab|fa|Zh|Hans|ja|ko", f.get("lang"), re.I)]
        facts["missing_files"] = sorted({x.text.strip() for x in root.iter("font") if x.text}
                                        - set(fonts))
    return facts


def feature_facts(trees):
    features, removed = {}, set()
    for image, tree in trees.items():
        for key in tree.match("/etc/permissions/*.xml", "/etc/sysconfig/*.xml"):
            data = tree.text(key)
            if not data or "<!ENTITY" in data.upper():
                continue
            try:
                root = ET.fromstring(data)
            except ET.ParseError:
                continue
            for node in root.iter("feature"):
                features.setdefault(node.get("name"), []).append(f"{image}:{key}")
            removed.update(n.get("name") for n in root.iter("unavailable-feature"))
    return {"features": {k: sorted(set(v)) for k, v in sorted(features.items()) if k},
            "unavailable": sorted(removed)}


SCRIPT_UI = re.compile(
    r"\b(settings (put|delete)|wm (size|density|overscan)|pm (enable|disable|hide|grant|clear|"
    r"disable-user|uninstall|install)|am start|cmd (overlay|package)|input keyevent)\b|"
    r"\bsetprop\b.*(density|hwui|sf\.|hwc|display|hdmi|output|osd|screen|launcher|bootanim|"
    r"locale|language|timezone|firstboot)|"
    r"\bwrite /sys/.*(display|graphics|fb0|hdmi|amhdmitx|vpp|osd|video)|"
    r"^service (bootanim|surfaceflinger|bootvideo|hwcomposer|systemcontrol)", re.I)


def script_facts(trees):
    rows = []
    for image, tree in trees.items():
        for key in tree.match("/etc/init/*.rc", "/etc/init/*/*.rc", "/etc/*.sh", "/bin/*.sh",
                              "/xbin/*.sh", "/etc/init.d/*", "/usr/*.sh", "/etc/*.cfg", "/*.rc"):
            for number, line in enumerate(tree.text(key, 512 * 1024).splitlines(), 1):
                line = line.strip()
                if SCRIPT_UI.search(line) and not line.startswith("#") and not SENSITIVE.search(line):
                    rows.append({"file": f"{image}:{key}", "line": number, "text": line[:240]})
    return rows


# --------------------------------------------------------------------------
# Previews
# --------------------------------------------------------------------------
def contact_sheet(images, output, columns, cell):
    from PIL import Image, ImageDraw
    if not images:
        return None
    rows = -(-len(images) // columns)
    width, height = cell
    sheet = Image.new("RGB", (columns * width, rows * (height + 22)), (28, 30, 34))
    draw = ImageDraw.Draw(sheet)
    for index, (label, data) in enumerate(images):
        try:
            picture = Image.open(io.BytesIO(data)).convert("RGBA")
        except Exception:
            continue
        size = picture.size
        picture.thumbnail((width - 8, height - 8))
        x, y = (index % columns) * width, (index // columns) * (height + 22)
        sheet.paste(picture, (x + (width - picture.width) // 2, y + (height - picture.height) // 2),
                    picture)
        draw.text((x + 4, y + height + 4), f"{label} {size[0]}x{size[1]}"[:width // 6],
                  fill=(210, 214, 220))
    output.parent.mkdir(parents=True, exist_ok=True)
    sheet.save(output, "JPEG", quality=80, optimize=True)
    return output.name


def bitmap(package, archive, reference):
    path = resource_file(package, reference)
    if path and path.lower().endswith((".png", ".jpg", ".jpeg", ".webp")) and ".9." not in path:
        try:
            return archive.read(path)
        except KeyError:
            return None
    return None


def bitmap_dimensions(data):
    from PIL import Image
    try:
        with Image.open(io.BytesIO(data)) as picture:
            return picture.size
    except Exception:
        return None


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------
# fnmatch "*" also crosses directory separators.
ANALYSED = ("/app/*.apk", "/priv-app/*.apk", "/overlay/*.apk", "/framework/*.apk",
            "/operator/*.apk", "/preinstall/*.apk")
DEEP_PACKAGES = {
    "com.android.systemui", "com.android.tv.settings", "com.android.providers.settings",
    "com.google.android.tvlauncher", "com.google.android.leanbacklauncher",
    "com.google.android.leanbacklauncher.partnercustomizer", "com.luancher.apps",
    "com.hcy.myapplication", "com.google.android.tvrecommendations"}
VENDOR_UI = re.compile(r"^(com\.hcy|com\.luancher|com\.android\.smart|com\.charon|com\.droidlogic|"
                       r"com\.abupdate|com\.google\.android\.leanbacklauncher\.partnercustomizer|"
                       r"com\.google\.android\.atv\.widget|com\.google\.android\.landscape)")


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def audit(images, aapt, baseline, output, work, panel=None):
    trees, report = {}, {
        "scope": "Static, read-only UI audit. No device was tested and nothing was flashed.",
        "images": {}, "properties": {}}
    for name, path in images.items():
        trees[name] = Tree(extract(path, work / name.split(".")[0]))
        report["images"][name] = dict(filesystem_facts(path, trees[name]),
                                      bytes=path.stat().st_size, sha256=sha256(path))
        for key in trees[name].match("/build.prop", "/default.prop", "/etc/prop.default",
                                     "/etc/build.prop", "/*/build.prop"):
            report["properties"][f"{name}:{key}"] = classify_properties(trees[name].text(key))
    system = trees[SYSTEM]

    density = 320
    declared = [p["published"].get("display", {}).get("ro.sf.lcd_density")
                for p in report["properties"].values()]
    declared = [int(d) for d in declared if d and d.isdigit()]
    if declared:
        density = declared[0]
    detected, evidence = ui_resolution(trees)
    if panel:
        detected, evidence = panel, "command line"
    width, height = detected or (1920, 1080)
    device = Device(width, height, density=density)
    report["display"] = {
        "declared_density": declared, "ui_resolution": f"{width}x{height}",
        "ui_resolution_source": evidence or "assumption", "density_used": density,
        "dp_width": device.w, "dp_height": device.h, "smallest_width_dp": device.sw,
        "size_class": {v: k for k, v in SIZES.items()}[device.size]}

    # Framework versus AOSP 9 SDK framework.
    base = Package(*aapt.resources(baseline), device)
    framework_path = system.path("/framework/framework-res.apk")
    framework = Package(*aapt.resources(framework_path), device)
    if len(framework.table.get("bool", {})) < 50 or len(base.table.get("bool", {})) < 50:
        raise ValueError("Framework resource table could not be parsed")
    difference = compare_tables(framework, base)
    report["framework"] = {
        "sha256": sha256(framework_path),
        "resource_counts": {k: len(v) for k, v in sorted(framework.table.items())},
        "aosp_resource_counts": {k: len(v) for k, v in sorted(base.table.items())},
        "removed": difference["removed"], "locales": locales(framework),
        "stock_only_files": {k: sorted(set(framework.table.get(k, {})) - set(base.table.get(k, {})))
                             for k in ("drawable", "layout", "xml", "raw", "anim")}}
    parameters = {"framework_changed_vs_aosp9": difference["changed"],
                  "framework_added_vs_aosp9": difference["added"],
                  "framework_config": scalar_resources(
                      framework, ("bool", "integer", "dimen", "fraction", "string", "array"),
                      re.compile(r"^(config_|navigation_bar|status_bar|def_|overscan|toast_|"
                                 r"starting_surface|global_actions|default_)"))}

    # Every application plus overlays.
    apps, overlays, settings_tree, deep = [], [], {}, {}
    sheets = {"app-banners": [], "wallpapers": []}
    default_wallpaper = zipfile.ZipFile(framework_path)
    data = bitmap(framework, default_wallpaper, "@drawable/default_wallpaper")
    if data:
        sheets["wallpapers"].append(("framework default", data))
    for image, tree in trees.items():
        for key in tree.match(*ANALYSED):
            if key == "/framework/framework-res.apk":
                continue
            apk = tree.path(key)
            row = {"image": image, "path": key, "bytes": tree.files[key]}
            try:
                manifest = aapt.xml(apk, "AndroidManifest.xml")
                package = Package(*aapt.resources(apk), device, framework)
                if manifest is None:
                    raise ValueError("manifest")
                row.update(manifest_facts(manifest, package))
                info = locales(package)
                row["locale_count"], row["persian_strings"] = info["count"], info["persian_strings"]
                row["string_count"] = info["strings"]
                archive = zipfile.ZipFile(apk)
            except Exception as error:
                row["analysis_failed"] = type(error).__name__
                apps.append(row)
                continue
            if row.get("overlay") or "/overlay/" in key:
                row["resources"] = {
                    k: {n: values for n, values in sorted(v.items())}
                    for k, v in package.table.items() if k not in ("id", "attr")}
                overlays.append(row)
                continue
            apps.append(row)
            name = row["package"]
            if row.get("launch"):
                application = next(manifest.iter("application"))
                for attribute in ("banner", "icon", "logo"):
                    data = bitmap(package, archive, application.get(attribute))
                    if data:
                        sheets["app-banners"].append((name.rsplit(".", 2)[-1] + ":" + attribute, data))
                        break
            if name in DEEP_PACKAGES:
                pattern = None if name in ("com.android.providers.settings", "com.luancher.apps",
                                           "com.hcy.myapplication") else re.compile(
                    r"config|status_bar|navigation|volume|pip|recents|tv|launcher|home|row|card|"
                    r"banner|title|focus|scale|anim|duration|alpha|color|background|accent|theme|"
                    r"margin|padding|text_size|width|height|overscan|def_|wallpaper|column", re.I)
                deep[name] = {
                    "path": key, "locales": info,
                    "files": {k: sorted(package.table.get(k, {})) for k in ("layout", "xml", "raw")},
                    "resources": scalar_resources(
                        package, ("bool", "integer", "dimen", "fraction", "color", "array"), pattern)}
                if name in ("com.luancher.apps", "com.hcy.myapplication",
                            "com.google.android.leanbacklauncher.partnercustomizer",
                            "com.android.providers.settings"):
                    deep[name]["resources"].update(scalar_resources(package, ("string",)))
            if name == "com.android.tv.settings" or name.startswith("com.droidlogic"):
                settings_tree[name] = preference_screens(aapt, apk, package)
            if VENDOR_UI.match(name) or name in ("com.android.systemui", "com.android.tv.settings"):
                summary = summarize_dex(apk)
                if name in ("com.android.systemui", "com.android.tv.settings"):
                    summary["strings"] = [s for s in summary["strings"] if re.search(
                        r"droidlogic|amlogic|persist|^ro\.|^sys\.|^/sys|ubootenv", s)]
                deep.setdefault(name, {"path": key})["dex"] = summary
                pictures = []
                for entry in archive.infolist():
                    if (re.search(r"\.(png|jpe?g|webp)$", entry.filename, re.I)
                            and ".9." not in entry.filename and entry.file_size > 2000):
                        data = archive.read(entry)
                        size = bitmap_dimensions(data)
                        if size and size[0] >= 200:
                            pictures.append((size[0] * size[1], entry.filename.rsplit("/", 1)[-1], data))
                deep[name]["large_bitmaps"] = len(pictures)
                deep[name]["media_entries"] = [
                    {"name": e.filename, "bytes": e.file_size} for e in archive.infolist()
                    if re.search(r"\.(mp4|webm|mkv|gif|mp3|ogg|apk|xml\.gz|json)$", e.filename, re.I)][:40]
                pictures.sort(key=lambda item: -item[0])
                unique, seen = [], set()
                for _, label, data in pictures:
                    digest = hashlib.md5(data).digest()
                    if label not in seen and digest not in seen:
                        seen.update((label, digest))
                        unique.append((label, data))
                if VENDOR_UI.match(name) and unique:
                    sheets["vendor-" + name.rsplit(".", 1)[-1]] = unique[:16]

    parameters["overlays"] = overlays
    homes = [{"package": a["package"], "path": a["path"], **h} for a in apps for h in a.get("home", [])]
    report["home_candidates"] = sorted(homes, key=lambda h: -h["priority"])
    report["roles"] = {role: sorted(a["package"] for a in apps if role in a.get("roles", []))
                       for role in sorted({r for a in apps for r in a.get("roles", [])})}

    # Boot animation, media, fonts, features, scripts, input.
    report["boot_animations"], frames = {}, []
    for image, tree in trees.items():
        for key in tree.match("*bootanimation*.zip", "*shutdownanimation*.zip"):
            facts = boot_animation(tree.path(key))
            report["boot_animations"][f"{image}:{key}"] = facts
            with zipfile.ZipFile(tree.path(key)) as archive:
                names = [n for part in facts["parts"] for n in sorted(archive.namelist())
                         if n.startswith(part["path"].rstrip("/") + "/")
                         and re.search(r"\.(png|jpe?g|webp)$", n, re.I)]
                for index in sorted({round(i * (len(names) - 1) / 8) for i in range(9)} if names else []):
                    frames.append((names[index], archive.read(names[index])))
    sheets["bootanimation"] = frames[:18]
    report["media"] = {f"{image}:{k}": tree.files[k] for image, tree in trees.items()
                       for k in tree.match("/media/*") if "/audio/" not in k}
    report["boot_media_elsewhere"] = {f"{image}:{k}": tree.files[k] for image, tree in trees.items()
                                      for k in tree.match("*bootvideo*", "*.mp4", "*.bmp", "*logo*")}
    sounds = system.match("/media/audio/*/*")
    report["sounds"] = {kind: len([s for s in sounds if f"/{kind}/" in s])
                        for kind in ("alarms", "notifications", "ringtones", "ui")}
    report["fonts"] = font_facts(system)
    report["features"] = feature_facts(trees)
    report["ui_scripts"] = script_facts(trees)
    report["framework_jars"] = [Path(k).name for k in system.match("/framework/*.jar")]
    report["display_configs"] = {
        f"{image}:{k}": tree.text(k, 64 * 1024)[:6000] for image, tree in trees.items()
        for k in tree.match("*mesondisplay*", "*display*.cfg", "*/hdmi*.conf", "*hwc*.cfg")}
    report["input"] = {
        "keylayouts": {f"{image}": len(tree.match("*/keylayout/*.kl")) for image, tree in trees.items()},
        "vendor_remotes": {f"{image}:{k}": tree.files[k] for image, tree in trees.items()
                           for k in tree.match("*/keylayout/Vendor_0001*", "*remote*.conf",
                                               "*remote*.cfg", "*/idc/*.idc")}}
    # The remote definitions are short tables of scan codes; there is no personal data in them.
    report["input"]["definitions"] = {
        f"{image}:{k}": tree.text(k, 16 * 1024)[:6000] for image, tree in trees.items()
        for k in tree.match("*/keylayout/Vendor_0001*", "/etc/remote*.cfg", "/etc/remote*.conf")}
    report["boot_video_archives"] = {}
    for image, tree in trees.items():
        for key in tree.match("*bootvideo*.zip"):
            with zipfile.ZipFile(tree.path(key)) as archive:
                entries = [i for i in archive.infolist() if not i.is_dir()]
                report["boot_video_archives"][f"{image}:{key}"] = {
                    "entries": len(entries),
                    "sample": [{"name": i.filename[:120], "bytes": i.file_size} for i in entries[:12]]}
    report["preinstall"] = {f"{image}:{k}": tree.files[k] for image, tree in trees.items()
                            for k in tree.match("/preinstall/*")}
    report["preferred_apps"] = {
        f"{image}:{k}": tree.text(k)[:8000] for image, tree in trees.items()
        for k in tree.match("/etc/preferred-apps/*.xml")}

    previews = {}
    for name, pictures in sheets.items():
        if name == "bootanimation":
            made = contact_sheet(pictures, output / "previews" / f"{name}.jpg", 3, (480, 270))
        elif name == "app-banners":
            made = contact_sheet(pictures[:40], output / "previews" / f"{name}.jpg", 5, (260, 150))
        else:
            made = contact_sheet(pictures, output / "previews" / f"{name}.jpg", 4, (360, 210))
        if made:
            previews[name] = {"file": "previews/" + made, "pictures": len(pictures)}
    report["previews"] = previews

    for name, value in (("summary.json", report), ("ui-parameters.json", parameters),
                        ("apps.json", apps), ("settings-tree.json", settings_tree),
                        ("ui-packages.json", deep)):
        (output / name).write_text(json.dumps(value, indent=1, ensure_ascii=False, sort_keys=False) + "\n")
    return report


def download(directory, expected_path):
    """Fetch the user-selected public files through the existing verified downloader."""
    import firmware_intake
    expected = firmware_intake.load_expected(expected_path)
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    inputs = event.get("inputs") or {}
    for name in (SYSTEM,) + OPTIONAL:
        file_id = (inputs.get(name.split(".")[0] + "_file_id") or "").strip()
        if not file_id:
            if name == SYSTEM:
                raise ValueError("system_file_id is required")
            continue
        if not re.fullmatch(r"[A-Za-z0-9_-]{10,200}", file_id):
            raise ValueError("Invalid Drive file ID")
        firmware_intake.public_download(directory, expected, name, file_id)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    fetch = commands.add_parser("download")
    fetch.add_argument("--directory", type=Path, required=True)
    fetch.add_argument("--expected", type=Path, default=Path("config/stock-firmware.json"))
    inspect = commands.add_parser("audit")
    inspect.add_argument("--directory", type=Path, required=True)
    inspect.add_argument("--aapt2", type=Path, required=True)
    inspect.add_argument("--baseline", type=Path, required=True, help="AOSP API 28 android.jar")
    inspect.add_argument("--output", type=Path, required=True)
    inspect.add_argument("--work", type=Path, required=True)
    inspect.add_argument("--panel", help="UI resolution override, for example 1920x1080")
    args = parser.parse_args()
    if args.command == "download":
        try:
            download(args.directory, args.expected)
        except Exception:
            # Never print exception bodies that may contain Drive URLs or IDs.
            raise SystemExit("STOP: download or checksum verification failed.") from None
        return
    images = {n: args.directory / n for n in (SYSTEM,) + OPTIONAL if (args.directory / n).is_file()}
    if SYSTEM not in images:
        raise SystemExit("STOP: system.img is missing")
    args.output.mkdir(parents=True, exist_ok=True)
    panel = tuple(int(x) for x in args.panel.split("x")) if args.panel else None
    report = audit(images, Aapt(args.aapt2), args.baseline, args.output, args.work, panel)
    print(json.dumps({"display": report["display"], "home": report["home_candidates"][:6],
                      "previews": list(report["previews"])}, ensure_ascii=False))


if __name__ == "__main__":
    main()
