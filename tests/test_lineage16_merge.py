import json
import os
from pathlib import Path
import re
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).parents[1] / "tools"))
import apk_port  # noqa: E402
import dex_link  # noqa: E402
import lineage16_merge as merge  # noqa: E402
import lineage16_probe as probe  # noqa: E402


def dex(classes, refs=(), compact=False):
    """Tiny DEX: classes = {name: (super, [methods])}; refs = [(owner, method)]; all methods are ()V."""
    methods = sorted({(c, m) for c, (_, ms) in classes.items() for m in ms} | set(refs))
    types = sorted({"V"} | set(classes) | {s for s, _ in classes.values() if s} | {o for o, _ in methods})
    strings = sorted(set(types) | {m for _, m in methods} | {"V"})
    offsets = {}
    position = 0x70
    for key, size in (("strings", 4 * len(strings)), ("types", 4 * len(types)), ("protos", 12),
                      ("methods", 8 * len(methods)), ("classes", 32 * len(classes))):
        offsets[key], position = position, position + size
    data_off, data = position, bytearray(b"\0\0\0\0")
    base = data_off if compact else 0
    place = lambda blob: (data.extend(blob), data_off + len(data) - len(blob) - base)[1]
    string_at = [place(bytes([len(s)]) + s.encode() + b"\0") for s in strings]
    bodies = {}
    for name, (_, own) in classes.items():
        blob, last = bytearray([0, 0, 0, len(own)]), 0
        for index in sorted(methods.index((name, m)) for m in own):
            blob += bytes([index - last, 1, 0])
            last = index
        bodies[name] = place(bytes(blob))
    header = bytearray(0x70)
    header[:8] = b"cdex001\0" if compact else b"dex\n035\0"
    struct.pack_into("<III", header, 0x20, data_off + len(data), 0x70, 0x12345678)
    struct.pack_into("<14I", header, 0x38, len(strings), offsets["strings"], len(types), offsets["types"],
                     1, offsets["protos"], 0, 0, len(methods), offsets["methods"],
                     len(classes), offsets["classes"], len(data), data_off)
    body = struct.pack(f"<{len(strings)}I", *string_at)
    body += struct.pack(f"<{len(types)}I", *(strings.index(t) for t in types))
    body += struct.pack("<3I", strings.index("V"), types.index("V"), 0)
    for owner, name in methods:
        body += struct.pack("<HHI", types.index(owner), 0, strings.index(name))
    for name, (parent, _) in classes.items():
        body += struct.pack("<8I", types.index(name), 1, types.index(parent) if parent else 0xFFFFFFFF,
                            0, 0xFFFFFFFF, 0, bodies[name], 0)
    return bytes(header) + body + bytes(data)


class DexTests(unittest.TestCase):
    def test_dex_and_compact_dex_tables_match(self):
        classes = {"La/B;": ("Ljava/lang/Object;", ["run", "stop"])}
        for compact in (False, True):
            table = dex_link.Dex(dex(classes, compact=compact))
            self.assertEqual(table.classes["La/B;"][0], "Ljava/lang/Object;")
            self.assertEqual(table.classes["La/B;"][3], {("run", "()V"), ("stop", "()V")})

    def test_vdex_payloads_are_found(self):
        one = dex({"La/B;": (None, ["x"])})
        self.assertEqual(len(dex_link.embedded_dex(b"vdex019\0" + b"\0" * 12 + one + one)), 2)

    def test_only_regressions_against_stock_are_reported(self):
        stock = dex_link.Platform([dex_link.Dex(dex({"La/P;": (None, ["old"]), "La/F;": ("La/P;", ["own"]),
                                                     "La/Gone;": (None, [])}))])
        other = dex_link.Platform([dex_link.Dex(dex({"La/P;": (None, []), "La/F;": ("La/P;", ["own"])}))])
        app = dex_link.Dex(dex({"Lapp/M;": ("La/Gone;", ["go"])},
                               [("La/F;", "old"), ("La/F;", "own"), ("La/F;", "never")]))
        self.assertEqual(dex_link.missing_api([app], other, stock),
                         {"classes": ["La/Gone;"], "members": ["La/F;->old()V"]})

    def test_framework_resource_ids(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "a.apk")
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("classes.dex", b"\0" * 0x70 + bytes([0x14, 1]) + struct.pack("<I", 0x01050010) + b"\0" * 6)
                archive.writestr("resources.arsc", struct.pack("<HBBI", 8, 0, 1, 0x010800AA)
                                 + struct.pack("<HBBI", 8, 0, 16, 0x01000001) + b"\0" * 8)
            self.assertEqual(dex_link.framework_ids(path), {0x01050010, 0x010800AA})


class ProbeTests(unittest.TestCase):
    def test_duplicate_property_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            system, vendor, odm = (Path(directory, n) for n in ("s", "v", "o"))
            for root in (system, vendor, odm):
                (root / "etc/selinux").mkdir(parents=True)
            (system / "etc/selinux/plat_property_contexts").write_text(
                "# comment\nsys.a u:object_r:a:s0\nro.b u:object_r:b:s0 exact int\n")
            (vendor / "etc/selinux/vendor_property_contexts").write_text(
                "sys.a u:object_r:v:s0\nro.b u:object_r:b:s0\n")
            rows = probe.property_collisions(system, vendor, odm)
        self.assertEqual([(r["key"], r["match"]) for r in rows], [("sys.a", "prefix")])

    def test_link_follows_dependencies(self):
        lib = lambda needed=(), exports=(), imports=(): {
            "class": 32, "needed": list(needed), "exports": set(exports), "imports": set(imports)}
        elfs = {"/vendor/lib/hw/a.so": lib(["libb.so", "libgone.so"], (), ["one", "two", "lost"]),
                "/system/lib/libb.so": lib(["libc.so"], ["one"]), "/system/lib/libc.so": lib((), ["two"])}
        self.assertEqual(probe.link(elfs, ["/vendor/lib/hw/a.so"], ["/system/lib"]),
                         {"/vendor/lib/hw/a.so": {"libraries": ["libgone.so"], "symbols": ["lost"]}})

    def test_secret_properties_are_redacted(self):
        text = probe.redact("ro.fota.secret.id=abc\nro.adb.secure=0\nservice x /system/bin/x\n")
        self.assertNotIn("abc", text)
        self.assertIn("ro.adb.secure=0", text)
        self.assertIn("service x", text)


def arsc(strings, entries, utf8=True):
    """One package, one type 'bool'/'string' each; entries = [(type, key, kind, data)]."""
    def pool(items):
        blob, offsets = b"", []
        for item in items:
            offsets.append(len(blob))
            raw = item.encode() if utf8 else item.encode("utf-16-le")
            if utf8:
                size = bytes([len(item)]) if len(item) < 128 else bytes([0x80 | len(item) >> 8, len(item) & 255])
                blob += size * 2 + raw + b"\0"
            else:
                blob += struct.pack("<H", len(item)) + raw + b"\0\0"
        blob += b"\0" * (-len(blob) % 4)
        head = 28 + 4 * len(items)
        return struct.pack("<HHIIIIII", 1, 28, head + len(blob), len(items), 0, 0x100 if utf8 else 0, head, 0) \
            + struct.pack(f"<{len(items)}I", *offsets) + blob
    types = sorted({e[0] for e in entries})
    keys = [e[1] for e in entries]
    type_pool, key_pool = pool(types), pool(keys)
    body = b""
    for number, kind in enumerate(types, 1):
        rows = [e for e in entries if e[0] == kind]
        config = struct.pack("<I", 28) + b"\0" * 24
        header = 20 + len(config)
        data = b"".join(struct.pack("<HHIHBBI", 8, 0, keys.index(k), 8, 0, t, v) for _, k, t, v in rows)
        offsets = struct.pack(f"<{len(rows)}I", *(16 * i for i in range(len(rows))))
        body += struct.pack("<HHIBBHII", 0x201, header, header + len(offsets) + len(data), number, 0, 0,
                            len(rows), header + len(offsets)) + config + offsets + data
    head = 12 + 256 + 20
    package = struct.pack("<HHII", 0x200, head, head + len(type_pool) + len(key_pool) + len(body), 0x7F) + b"\0" * 256 \
        + struct.pack("<5I", head, len(types), head + len(type_pool), len(keys), 0) + type_pool + key_pool + body
    values = pool(strings)
    return struct.pack("<HHII", 2, 12, 12 + len(values) + len(package), 1) + values + package


class PortTests(unittest.TestCase):
    def code_dex(self, units):
        """A DEX whose only method runs the given 16-bit units."""
        blob = bytearray(dex({"La/B;": (None, ["go"])}))
        offset = len(blob)
        blob += struct.pack("<4HII", 1, 0, 0, 0, 0, len(units)) + struct.pack(f"<{len(units)}H", *units)
        table = dex_link.Dex(bytes(blob))
        body = struct.unpack_from("<I", blob, struct.unpack_from("<I", blob, 0x64)[0] + 24)[0]
        # class_data: 4 counts, then method step, flags, code offset (one byte each here).
        place = body + 6
        tail = struct.unpack_from("<I", blob, 0x64)[0]
        self.assertEqual(table.methods[0][1], "go")
        moved = bytearray(blob) + bytes(blob[body:place]) + bytes([offset & 0x7F | 0x80, offset >> 7])
        struct.pack_into("<I", moved, tail + 24, len(blob))
        struct.pack_into("<I", moved, 0x20, len(moved))
        return bytes(moved)

    def test_only_real_instructions_are_rewritten(self):
        # const v0, 0x01040104; const-wide v0, <same bytes as data>; switch and array payloads; return.
        units = [0x0014, 0x0104, 0x0104, 0x0018, 0x0014, 0x0104, 0x0104, 0x0000,
                 0x0200, 1, 0x0105, 0x0104, 0, 0, 0x0300, 4, 1, 0, 0x0106, 0x0104, 0x000E]
        code = apk_port.Code(self.code_dex(units))
        self.assertEqual([hex(v) for _, _, v in code.framework_constants()],
                         ["0x1040104", "0x1040105", "0x1040106"])
        offset = next(o for _, o, _ in code.framework_constants())
        struct.pack_into("<I", code.data, offset, 0x01040999)
        again = apk_port.Code(code.finish())
        self.assertEqual(next(v for _, _, v in again.framework_constants()), 0x01040999)
        self.assertEqual(again.finish(), bytes(again.data))

    def test_table_edits_are_in_place(self):
        for utf8 in (True, False):
            data = arsc(["com.a.phone.StatusBar", "shared"], [
                ("bool", "provisioned", 0x12, 0), ("integer", "timeout", 0x10, 60000),
                ("string", "bar", 3, 0), ("string", "one", 3, 1), ("string", "two", 3, 1),
                ("string", "link", 1, 0x01040104)], utf8)
            table = apk_port.Table(data)
            table.set_number("bool/provisioned", True)
            table.set_number("integer/timeout", 0x7FFFFFFF)
            table.set_string("string/bar", "com.a.tv.TvStatusBar")
            with self.assertRaises(ValueError):
                table.set_string("string/one", "x")
            with self.assertRaises(ValueError):
                table.set_string("string/bar", "far too long for the space that is there")
            with self.assertRaises(ValueError):
                table.set_number("integer/timeout", True)
            again = apk_port.Table(table.finish())
            self.assertEqual(len(again.data), len(data))
            self.assertEqual(again.get("bool/provisioned")[2], 0xFFFFFFFF)
            self.assertEqual(again.get("integer/timeout")[2], 0x7FFFFFFF)
            self.assertEqual(again.strings[again.get("string/bar")[2]][2], "com.a.tv.TvStatusBar")
            self.assertEqual(again.references, [("string/link", again.get("string/link")[0] + 4, 0x01040104)])

    def test_remap_changes_dex_and_table_and_drops_signature(self):
        with tempfile.TemporaryDirectory() as directory:
            source, target = Path(directory, "a.apk"), Path(directory, "b.apk")
            with zipfile.ZipFile(source, "w") as archive:
                archive.writestr("classes.dex", self.code_dex([0x0014, 0x0104, 0x0104, 0x000E]))
                archive.writestr("resources.arsc", arsc(["x"], [("string", "link", 1, 0x01040104)]))
                archive.writestr("META-INF/CERT.RSA", b"old")
                archive.writestr("META-INF/services/keep", b"yes")
            changes = apk_port.remap(source, target, {0x01040104: 0x01040107})
            self.assertEqual({(c[0], c[2], c[3]) for c in changes},
                             {("classes.dex", 0x01040104, 0x01040107), ("resources.arsc", 0x01040104, 0x01040107)})
            self.assertEqual(apk_port.scan(target, {0x01040104: 1}), [])
            self.assertEqual(len(apk_port.scan(target, {0x01040107: 1})), 2)
            with zipfile.ZipFile(target) as archive:
                self.assertEqual(archive.namelist(), ["classes.dex", "resources.arsc", "META-INF/services/keep"])

    def test_key_labels(self):
        self.assertEqual(probe.key_labels("key 116 POWER WAKE\n# key 1 NO\nkey usage 0x0c006F BRIGHTNESS_UP\n"
                                          "axis 0x00 X flat 128\n"), {"POWER", "WAKE", "BRIGHTNESS_UP", "X"})


class MergeTests(unittest.TestCase):
    """The merge definition against the committed facts of the real images."""

    @classmethod
    def setUpClass(cls):
        folder = merge.REVIEWED.parent
        cls.spec = json.loads(merge.SPEC.read_text())
        cls.apps = json.loads((folder / "apps.json").read_text())
        rows = [line.split("\t") for line in (folder / "files.txt").read_text().splitlines()]
        cls.files = {name: {r[1] for r in rows if r[0] == name} for name in ("system", "lineage", "vendor")}

    def test_every_listed_path_exists(self):
        for group in self.spec["remove"].values():
            for name in group:
                self.assertIn("/" + name, self.files["lineage"])
        for name in [*self.spec["carry_files"], *self.spec["carry_folders"], *self.spec["not_carried"],
                     *(f"{f}/{Path(f).name}.apk" for f in self.spec["carry_apps"])]:
            self.assertIn("/" + name, self.files["system"])
        for name in self.spec["in_place"]:
            self.assertIn("/" + name, self.files["lineage"])
        self.assertIn("/" + merge.KEYLAYOUT, self.files["vendor"])

    def test_one_package_name_each_and_one_launcher(self):
        removed = {"/" + n for group in self.spec["remove"].values() for n in group}
        wanted = {f"/{f}" for f in (*self.spec["carry_apps"], "priv-app/TvSettings")}
        kept = [a for a in self.apps if a["image"] == "lineage" and str(Path(a["path"]).parent) not in removed]
        added = [a for a in self.apps if a["image"] == "system" and str(Path(a["path"]).parent) in wanted]
        names = [a["package"] for a in kept + added]
        self.assertEqual(sorted(names), sorted(set(names)))
        self.assertEqual({a["package"] for a in kept + added if a.get("home")},
                         {"android", "com.google.android.tvlauncher", "com.android.tv.settings"})

    def test_shortcut_keys_reach_an_app_list(self):
        keys = set(re.findall(r'"KEYCODE_(F\d+)"', (merge.OVERLAY / "res/xml/global_keys.xml").read_text()))
        lists = set(re.findall(r'<string-array name="(f\d+)"', (merge.KEYS / "res/values/apps.xml").read_text()))
        self.assertEqual({k.lower() for k in keys}, lists)

    def test_bind_mounts_match_the_builder(self):
        text = (merge.FILES / "tvbox.rc").read_text()
        for source, target in re.findall(r"mount none /system/(\S+) /vendor/(\S+) bind", text):
            self.assertEqual(Path(source).parent.name, merge.BOX)
            self.assertIn("/" + target, self.files["vendor"])
        self.assertEqual(text.count("mount none"), 2)

    def test_properties(self):
        text = merge.set_properties("# a=b\nro.a=1\nro.b=2\nro.a=3\n", {"ro.a": "x", "ro.c": "y"})
        self.assertEqual(text, "# a=b\nro.a=x\nro.b=2\nro.c=y\n")
        self.assertEqual(merge.read_properties(text), {"ro.a": "x", "ro.b": "2", "ro.c": "y"})

    def test_keylayout(self):
        known = {b"F7", b"POWER", b"WAKE"}
        self.assertEqual(merge.fix_keylayout("key 116   POWER WAKE\nkey 65    YOUTUBE\n# YOUTUBE\n", known),
                         "key 116   POWER WAKE\nkey 65    F7\n# YOUTUBE\n")
        for text in ("key 116 POWER\n", "key 1 YOUTUBE\nkey 2 OTHER\n"):
            with self.assertRaises(ValueError):
                merge.fix_keylayout(text, known)

    def field_code(self, fields, strings, classes=()):
        """Three reads (field 0, 1, 2) over a bare field table at offset 16."""
        text, data = "Ljava/lang/String;", bytearray(0x60)
        struct.pack_into("<I", data, 0x54, 0x60)
        for name in fields:
            data += struct.pack("<HHI", 7, 9, strings.index(name))
        start = len(data)
        for index in range(len(fields)):
            data += struct.pack("<HH", 0x0062, index)
        dex = SimpleNamespace(fields=[("La/B;", n, text) for n in fields], strings=strings, classes=classes)
        walk = [(("La/C;", "go", "()V"), start + 4 * i, 0x62) for i in range(len(fields))]
        name_of = lambda i: strings[struct.unpack_from("<HHI", data, 0x60 + 8 * i)[2]]
        reads = lambda owner, name: [w for w, n in zip(walk, fields) if n == name]
        code = SimpleNamespace(dex=dex, data=data, instructions=lambda: walk, field_reads=reads)
        names = lambda: [name_of(struct.unpack_from("<H", data, w[1] + 2)[0]) for w in walk]
        return code, names, lambda: [name_of(i) for i in range(len(fields))]

    def test_missing_field_reads_use_an_existing_field(self):
        code, names, table = self.field_code(["DEVICE", "USER"], ["DEVICE", "MODEL", "USER"])
        self.assertEqual(apk_port.replace_field(code, "La/B;", "USER", ("GONE", "DEVICE", "MODEL")),
                         [("La/C;->go", "USER", "DEVICE")])
        self.assertEqual((names(), table()), (["DEVICE", "DEVICE"], ["DEVICE", "USER"]))

    def test_missing_field_is_renamed_and_the_table_stays_sorted(self):
        strings = ["DISPLAY", "MODEL", "TYPE", "USER_MODEL"]
        code, names, table = self.field_code(["DISPLAY", "TYPE", "USER_MODEL"], strings)
        self.assertEqual(apk_port.replace_field(code, "La/B;", "USER_MODEL", ("MODEL",)),
                         [("La/C;->go", "USER_MODEL", "MODEL")])
        self.assertEqual((names(), table()), (["DISPLAY", "TYPE", "MODEL"], ["DISPLAY", "MODEL", "TYPE"]))
        for wanted, classes in (("NOWHERE", ()), ("MODEL", ("La/B;",))):
            code, _, _ = self.field_code(["DISPLAY", "TYPE", "USER_MODEL"], strings, classes)
            with self.assertRaises(ValueError):
                apk_port.replace_field(code, "La/B;", "USER_MODEL", (wanted,))

    def test_image_edits_keep_existing_files_and_record_new_ones(self):
        with tempfile.TemporaryDirectory() as directory:
            root, work = Path(directory, "root"), Path(directory, "work")
            (root / "app/Old").mkdir(parents=True)
            (root / "app/Old/Old.apk").write_text("old")
            (root / "build.prop").write_text("ro.a=1\nro.b=2\n")
            work.mkdir()
            inode, modes = (root / "build.prop").stat().st_ino, {}
            image = merge.Image(root)
            image._finish = lambda path, mode: modes.setdefault(str(path.relative_to(root)), mode)
            image.text("build.prop", "ro.a=2\n", work)
            image.text("priv-app/New/New.apk", "new", work)
            image.remove("app/Old")
            self.assertEqual((root / "build.prop").read_text(), "ro.a=2\n")
            self.assertEqual((root / "build.prop").stat().st_ino, inode)
            self.assertEqual(modes, {"priv-app": 0o755, "priv-app/New": 0o755, "priv-app/New/New.apk": 0o644})
            self.assertEqual((image.changed, image.added, image.removed),
                             (["/build.prop"], ["/priv-app/New/New.apk"], ["/app/Old"]))
            self.assertFalse((root / "app/Old").exists())
            os.symlink("/", root / "escape")
            with self.assertRaises(ValueError):
                image.remove("escape/tmp")

    def test_paths_cannot_leave_the_image(self):
        for name in ("/etc/a", "../a", "a/../../b", ""):
            with self.assertRaises(ValueError):
                merge.safe(name)


if __name__ == "__main__":
    unittest.main()
