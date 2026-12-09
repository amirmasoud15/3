from pathlib import Path
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import archive_stock_ui_base as a

class StockUiTests(unittest.TestCase):
    def test_parser_does_not_publish_raw_badging_or_properties(self):
        text="package: name='org.example.home' versionCode='1' versionName='TV'\nsdkVersion:'28'\napplication-label:'private'\nsecret=value\n"
        result=a.apk_facts(text)
        self.assertEqual(result,{'package':'org.example.home','version_name':'TV','min_sdk':'28'})
        self.assertNotIn('private',str(result));self.assertNotIn('secret',str(result))
    def test_wrong_image_is_rejected_before_asset_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);p=root/'bad';p.write_bytes(b'bad')
            with self.assertRaises(ValueError):a.archive(p,root/'assets')
            self.assertFalse((root/'assets').exists())
    def test_launcher_is_reversible_and_has_no_privileged_or_network_permissions(self):
        root=ET.parse(ROOT/'apps/stock-home/AndroidManifest.xml').getroot()
        self.assertFalse(root.findall('uses-permission'))
        self.assertNotIn('sharedUserId',str(root.attrib))
        self.assertFalse(root.findall('.//receiver'));self.assertFalse(root.findall('.//service'))
        android='{http://schemas.android.com/apk/res/android}'
        cats={e.get(android+'name') for e in root.findall('.//category')}
        self.assertIn('android.intent.category.HOME',cats)
        self.assertIn('android.intent.category.LEANBACK_LAUNCHER',cats)
        source=(ROOT/'apps/stock-home/src/org/arena/stockhome/HomeActivity.java').read_text()
        self.assertIn('setFocusable(true)',source)
        self.assertIn('Settings.ACTION_HOME_SETTINGS',source)
        for unsafe in ('Runtime.getRuntime','ProcessBuilder','setComponentEnabledSetting','setWifiEnabled','WebView','http://','https://'):
            self.assertNotIn(unsafe,source)

if __name__=='__main__':unittest.main()
