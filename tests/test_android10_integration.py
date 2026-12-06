import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
SPEC = importlib.util.spec_from_file_location('android10_audit', ROOT/'tools/audit_android10_compat.py')
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)


class Android10IntegrationTests(unittest.TestCase):
    def test_rc_facts_export_only_classpaths_and_structural_paths(self):
        data = (b'import /init.${ro.hardware}.rc\non init\n'
                b' export BOOTCLASSPATH /system/framework/core.jar:/apex/runtime/core.jar\n'
                b' export PASSWORD DO_NOT_EXPORT\n setprop private.token DO_NOT_EXPORT\n'
                b'service zygote /system/bin/app_process -Xzygote\n')
        facts = audit.rc_facts(data)
        self.assertEqual(facts['exports']['BOOTCLASSPATH'], ['/system/framework/core.jar', '/apex/runtime/core.jar'])
        self.assertEqual(facts['imports'], ['/init.${ro.hardware}.rc'])
        self.assertEqual(facts['services'], [{'name': 'zygote', 'executable': '/system/bin/app_process'}])
        self.assertNotIn('DO_NOT_EXPORT', json.dumps(facts))
        self.assertEqual(len(facts['sha256']), 64)

    def test_unsafe_debugfs_paths_never_start_a_subprocess(self):
        for path in ('/../secret', '/etc/a;quit', '/etc/has space', '/etc/a\nquit'):
            with self.assertRaises(ValueError):
                audit.fs(Path('not-opened'), path)
        with self.assertRaises(ValueError):
            audit.fs(Path('not-opened'), '/etc', command='write')

    def test_xml_entity_and_wrong_stock_boot_rejected(self):
        with self.assertRaises(ValueError):
            audit.xml(b'<!DOCTYPE a [<!ENTITY b "bad">]><a/>')
        with self.assertRaises(ValueError):
            audit.ramdisk_entries(b'not the pinned stock boot')
        self.assertIsNone(audit.elf(b'/apex/com.android.runtime/bin/linker'))

    @unittest.skipUnless((ROOT/'.cache/stock-firmware/boot.img').exists(), 'local stock boot absent')
    def test_real_stock_ramdisk_has_legacy_bootclasspath_without_mutating_input(self):
        path = ROOT/'.cache/stock-firmware/boot.img'
        before = path.read_bytes()
        entries = audit.ramdisk_entries(before)
        facts = audit.rc_facts(entries['init.environ.rc']['data'])
        self.assertIn('/system/framework/exoplayer.jar', facts['exports']['BOOTCLASSPATH'])
        self.assertNotIn(b'perform_apex_config', entries['init']['data'])
        self.assertEqual(path.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
