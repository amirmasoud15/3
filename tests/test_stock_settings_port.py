import importlib.util
import io
from pathlib import Path
import struct
import sys
import unittest
import zipfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from audit_stock_settings_port import dex_types, manifest_facts, apk_dex_facts, fs

class SettingsPortTests(unittest.TestCase):
    def test_manifest_extracts_shared_uid_and_library(self):
        facts=manifest_facts('''E: manifest (line=1)
 A: android:sharedUserId(0x0101000b)="android.uid.system" (Raw: "android.uid.system")
 E: uses-library
  A: android:name(0x01010003)="droidlogic"
 E: uses-permission
  A: android:name(0x01010003)="android.permission.WRITE_SECURE_SETTINGS"
''')
        self.assertEqual(facts['shared_user_id'],'android.uid.system')
        self.assertEqual(facts['uses_libraries'],['droidlogic'])
        self.assertEqual(facts['permissions'],['android.permission.WRITE_SECURE_SETTINGS'])

    def test_invalid_dex_rejected(self):
        with self.assertRaises(ValueError):dex_types(b'not-dex')
        data=bytearray(112);data[:8]=b'dex\n035\x00';struct.pack_into('<I',data,32,112)
        struct.pack_into('<II',data,56,2,111)
        with self.assertRaises(ValueError):dex_types(data)

    def test_empty_dex(self):
        data=bytearray(112);data[:8]=b'dex\n035\x00';struct.pack_into('<I',data,32,112)
        self.assertEqual(dex_types(data),(set(),set()))

    def test_unsafe_debugfs_path_rejected_before_command(self):
        for path in ('/x;cat /secret','/../build.prop','/bad name','relative'):
            with self.assertRaises(ValueError):fs(Path('/nonexistent'),path)

    def test_zip_without_dex_has_no_proven_runtime_dependencies(self):
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,'w') as z:z.writestr('AndroidManifest.xml',b'test')
        buf.seek(0)
        self.assertFalse(apk_dex_facts(buf)['reflection_and_runtime_dependencies_fully_resolved'])

if __name__=='__main__':unittest.main()
