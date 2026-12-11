"""Host checks complement, but do not replace, actual Android instrumentation."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
APP=ROOT/'apps/orbit-home'
ANDROID='{http://schemas.android.com/apk/res/android}'

class OrbitHomeTests(unittest.TestCase):
    def test_unprivileged_reversible_home_and_android9_support(self):
        root=ET.parse(APP/'AndroidManifest.xml').getroot()
        self.assertEqual(root.get('package'),'org.arena.orbithome')
        self.assertEqual(root.findall('uses-permission'),[])
        self.assertIsNone(root.get(ANDROID+'sharedUserId'))
        self.assertEqual(root.find('uses-sdk').get(ANDROID+'minSdkVersion'),'28')
        application=root.find('application')
        self.assertEqual(application.findall('service'),[])
        self.assertEqual(application.findall('receiver'),[])
        categories={n.get(ANDROID+'name') for n in application.findall('.//category')}
        self.assertTrue({'android.intent.category.HOME','android.intent.category.LAUNCHER','android.intent.category.LEANBACK_LAUNCHER'}.issubset(categories))

    def test_background_inventory_bounded_cache_and_recycled_grid(self):
        source=(APP/'src/org/arena/orbithome/HomeActivity.java').read_text()
        for token in ('newSingleThreadExecutor','LruCache<String,Bitmap>(4096)','recycled instanceof Tile','token!=generation','shutdownNow','removeCallbacksAndMessages','setOnItemLongClickListener','Favorites.encode','Settings.ACTION_HOME_SETTINGS','com.android.tv.settings.MainSettings'):
            self.assertIn(token,source)
        for forbidden in ('Runtime.getRuntime','ProcessBuilder','Settings.Global.put','WifiManager','android.webkit'):
            self.assertNotIn(forbidden,source)

    def test_resources_parse(self):
        for path in (APP/'res').rglob('*.xml'):
            ET.parse(path)

    @unittest.skipUnless(shutil.which('javac') and shutil.which('java'),'JDK not installed; also executed in Android build workflow')
    def test_navigation_reachability_and_preferences_java(self):
        with tempfile.TemporaryDirectory() as tmp:
            sources=[APP/'src/org/arena/orbithome/FocusModel.java',APP/'src/org/arena/orbithome/Favorites.java',APP/'tests/ModelTest.java']
            subprocess.run(['javac','--release','8','-d',tmp,*map(str,sources)],check=True,capture_output=True)
            result=subprocess.run(['java','-cp',tmp,'ModelTest'],check=True,capture_output=True,text=True)
            self.assertIn('MODEL_CHECKS=',result.stdout)

if __name__=='__main__':unittest.main()
