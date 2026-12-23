from pathlib import Path
import struct
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).parents[1] / "tools"))
import dex_link  # noqa: E402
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


if __name__ == "__main__":
    unittest.main()
