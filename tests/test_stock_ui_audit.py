import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile

SPEC = importlib.util.spec_from_file_location(
    "audit_stock_ui", Path(__file__).parents[1] / "tools" / "audit_stock_ui.py")
ui = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ui)

RESOURCES = '''Binary APK
Package name=android id=01
  type string id=04 entryCount=2
    resource 0x0104000a string/ok PUBLIC
      () "OK"
      (fa) "تأیید"
    resource 0x0104000b string/multi
      () "first
second"
  type dimen id=05 entryCount=3
    resource 0x0105019d dimen/status_bar_height
      () @dimen/status_bar_height_portrait
      (land) @dimen/status_bar_height_landscape
    resource 0x0105019e dimen/status_bar_height_landscape
      () 24.000000dp
      (television) 0.000000dp
    resource 0x0105019f dimen/status_bar_height_portrait
      () 24.500000dp
  type array id=07 entryCount=1
    resource 0x01070012 array/config_tilt
      () (array) size=4
        [-25, 70, 
         -20, 65]
  type style id=03 entryCount=1
    resource 0x01030225 style/Theme
      () (style) size=1 parent=style/Base (0x010303f7)
        windowElevation(0x01010490)=0.000000dp
  type ^attr-private id=11 entryCount=1
    resource 0x01110000 ^attr-private/x
      () (attr) type=string
'''


class ResourceTests(unittest.TestCase):
    def setUp(self):
        self.table, self.ids = ui.parse_resources(RESOURCES)
        self.package = ui.Package(self.table, self.ids, ui.Device())

    def test_values_are_parsed_and_normalized(self):
        self.assertEqual(self.table["string"]["multi"][""], "first\nsecond")
        self.assertEqual(self.table["array"]["config_tilt"][""], "(array) size=4 [-25, 70, -20, 65]")
        self.assertEqual(self.table["style"]["Theme"][""],
                         "(style) size=1 parent=style/Base windowElevation=0dp")
        self.assertEqual(self.ids["0x0105019f"], "dimen/status_bar_height_portrait")
        self.assertEqual(ui.normalize_value("0.200000%"), "20%")
        self.assertEqual(ui.normalize_value("1.000000%"), "100%")
        self.assertEqual(ui.normalize_value('"0.200000%"'), "0.200000%")
        self.assertEqual(ui.normalize_value("100.000000"), "100")

    def test_negative_dimensions_are_restored(self):
        self.assertEqual(ui.normalize_value("16777066.000000dp"), "-150dp")
        self.assertEqual(ui.normalize_value("131071.500000dp"), "-0.5dp")
        self.assertEqual(ui.normalize_value("100000.000000dp"), "100000dp")
        self.assertEqual(ui.normalize_value("74.500000dp"), "74.5dp")

    def test_effective_value_follows_references_and_television(self):
        self.assertEqual(self.package.effective("dimen", "status_bar_height"), "0dp")
        self.assertEqual(self.package.text("@string/ok"), "OK")
        self.assertEqual(self.package.text("@0x0104000a", "fa"), "تأیید")

    def test_app_resolves_framework_ids(self):
        app = ui.Package({}, {}, ui.Device(), self.package)
        self.assertEqual(app.resolve("@0x0104000a"), "OK")
        self.assertEqual(app.resolve("@android:string/ok"), "OK")
        self.assertEqual(app.resolve("@0x7f010000"), "@0x7f010000")

    def test_device_rank(self):
        device = ui.Device(density=320)
        self.assertEqual((device.w, device.h, device.size), (960, 540, 3))
        self.assertEqual(ui.Device(density=240).size, 4)
        self.assertEqual(device.select({"": 1, "sw600dp": 2, "land": 3, "television": 4}), "land")
        self.assertEqual(device.select({"": 1, "port": 2, "watch": 3, "fa": 4}), "")
        self.assertEqual(device.select({"mdpi": 1, "xhdpi": 2, "xxhdpi": 3}), "xhdpi")
        self.assertEqual(device.select({"mdpi": 1, "hdpi": 2}), "hdpi")
        self.assertIsNone(device.select({"v31": 1}))

    def test_720p_television_does_not_use_tablet_resources(self):
        device = ui.Device(1280, 720, density=213)
        self.assertEqual((device.w, device.h, device.sw, device.size), (961, 540, 540, 3))
        self.assertEqual(device.select({"": 1, "sw600dp": 2, "xlarge": 3}), "")
        self.assertEqual(device.select({"": 1, "sw600dp": 2, "large": 3}), "large")
        self.assertEqual(device.select({"hdpi": 1, "tvdpi": 2, "xhdpi": 3}), "tvdpi")

    def test_ui_resolution_comes_from_the_image(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "etc").mkdir()
            config = root / "etc" / "mesondisplay.cfg"
            config.write_text("# MBOX gxl 1080p\n\nMBOX gxl 720p\n")
            self.assertEqual(ui.ui_resolution({"vendor.img": ui.Tree(root)}),
                             ((1280, 720), "vendor.img:/etc/mesondisplay.cfg"))
            config.write_text("# nothing\n")
            self.assertEqual(ui.ui_resolution({"vendor.img": ui.Tree(root)}), (None, None))

    def test_framework_comparison(self):
        other, ids = ui.parse_resources(RESOURCES.replace(
            "(television) 0.000000dp", "(television) 8.000000dp").replace("config_tilt", "config_new"))
        result = ui.compare_tables(ui.Package(other, ids, ui.Device()), self.package)
        changed = {r["name"]: r for r in result["changed"]}
        self.assertEqual(changed["status_bar_height_landscape"]["stock"], {"television": "8dp"})
        self.assertEqual(changed["status_bar_height_landscape"]["aosp_effective"], "0dp")
        self.assertEqual([r["name"] for r in result["added"]], ["config_new"])
        self.assertEqual(result["removed"], ["array/config_tilt"])


class PropertyTests(unittest.TestCase):
    def test_sensitive_and_unknown_values_are_not_published(self):
        result = ui.classify_properties(
            "# comment\nro.sf.lcd_density=240\nro.fota.token=hunter2\nro.serialno=ABC\n"
            "ro.vendor.key=zzz\nvendor.misc.thing=private\npersist.sys.locale=fa-IR\nro.build.type=userdebug\n")
        self.assertEqual(result["published"]["display"], {"ro.sf.lcd_density": "240"})
        self.assertEqual(result["published"]["locale"], {"persist.sys.locale": "fa-IR"})
        self.assertEqual(result["names_only"], ["vendor.misc.thing"])
        self.assertEqual(result["redacted_keys"], ["ro.fota.token", "ro.serialno", "ro.vendor.key"])
        for secret in ("hunter2", "ABC", "zzz", "private"):
            self.assertNotIn(secret, repr(result))


class ManifestTests(unittest.TestCase):
    MANIFEST = '''N: android=http://schemas.android.com/apk/res/android (line=2)
  E: manifest (line=2)
    A: package="org.example.home" (Raw: "org.example.home")
      E: application (line=5)
        A: http://schemas.android.com/apk/res/android:label(0x01010001)=@0x0104000a
          E: activity (line=6)
            A: http://schemas.android.com/apk/res/android:name(0x01010003)=".Home" (Raw: ".Home")
              E: intent-filter (line=7)
                A: http://schemas.android.com/apk/res/android:priority(0x0101001c)=2
                  E: action (line=8)
                    A: http://schemas.android.com/apk/res/android:name(0x01010003)="android.intent.action.MAIN" (Raw: "android.intent.action.MAIN")
                  E: category (line=9)
                    A: http://schemas.android.com/apk/res/android:name(0x01010003)="android.intent.category.HOME" (Raw: "android.intent.category.HOME")
          E: activity (line=20)
            A: http://schemas.android.com/apk/res/android:name(0x01010003)=".Other" (Raw: ".Other")
'''

    def test_home_priority_and_label(self):
        table, ids = ui.parse_resources(RESOURCES)
        framework = ui.Package(table, ids, ui.Device())
        facts = ui.manifest_facts(ui.parse_xmltree(self.MANIFEST),
                                  ui.Package({}, {}, ui.Device(), framework))
        self.assertEqual(facts["label"], "OK")
        self.assertEqual(facts["label_fa"], "تأیید")
        self.assertEqual(facts["home"][0]["priority"], 2)
        self.assertEqual(facts["components"], {"activity": 2})


class FileTests(unittest.TestCase):
    def test_boot_animation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bootanimation.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("desc.txt", "1280 720 10\np 1 0 part0\np 0 5 part1\n")
                for index in range(20):
                    archive.writestr(f"part0/{index:03}.png", b"x")
                archive.writestr("part1/000.png", b"x")
            facts = ui.boot_animation(path)
        self.assertEqual((facts["width"], facts["height"], facts["fps"]), (1280, 720, 10))
        self.assertEqual([p["frames"] for p in facts["parts"]], [20, 1])
        self.assertEqual(facts["parts"][0]["seconds_per_pass"], 2)

    def test_dex_strings_only_publish_url_hosts(self):
        values = [b"https://example.org/path?token=1", b"persist.sys.locale", b"Lcom/hcy/app/Main;"]
        header, data = bytearray(0x70), b""
        header[:8] = b"dex\n035\0"
        struct.pack_into("<II", header, 0x38, len(values), 0x70)
        offsets, position = b"", 0x70 + 4 * len(values)
        for value in values:
            offsets += struct.pack("<I", position + len(data))
            data += bytes([len(value)]) + value + b"\0"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "a.apk"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("classes.dex", bytes(header) + offsets + data)
            result = ui.summarize_dex(path)
        self.assertEqual(result["url_hosts"], ["example.org"])
        self.assertEqual(result["strings"], ["persist.sys.locale"])
        self.assertEqual(result["class_prefixes"], {"com.hcy.app": 1})
        self.assertNotIn("token", repr(result))

    def test_symlinks_are_never_followed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "etc").mkdir()
            (root / "etc" / "host").symlink_to("/etc/passwd")
            (root / "vendor").symlink_to("/")
            (root / "build.prop").write_text("a=b\n")
            tree = ui.Tree(root)
        self.assertEqual(set(tree.files), {"/build.prop"})
        self.assertEqual(tree.links, {"/etc/host": "/etc/passwd", "/vendor": "/"})
        self.assertEqual(tree.text("/etc/host"), "")

    def test_ui_script_filter(self):
        self.assertTrue(ui.SCRIPT_UI.search("settings put global window_animation_scale 0"))
        self.assertTrue(ui.SCRIPT_UI.search("service bootanim /system/bin/bootanimation"))
        self.assertFalse(ui.SCRIPT_UI.search("chmod 0644 /data/file"))


if __name__ == "__main__":
    unittest.main()
