import re
import subprocess
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT/'apps/network-settings'
ANDROID = '{http://schemas.android.com/apk/res/android}'


class NetworkSettingsSafetyTests(unittest.TestCase):
    def test_manifest_is_unprivileged_and_remote_launchable(self):
        manifest = ET.parse(APP/'AndroidManifest.xml').getroot()
        self.assertEqual({p.get(ANDROID+'name') for p in manifest.findall('uses-permission')},
                         {'android.permission.ACCESS_NETWORK_STATE'})
        self.assertEqual(manifest.find('uses-sdk').get(ANDROID+'targetSdkVersion'), '29')
        categories = {p.get(ANDROID+'name') for p in manifest.findall('.//category')}
        self.assertIn('android.intent.category.LEANBACK_LAUNCHER', categories)
        self.assertIn('android.intent.category.LAUNCHER', categories)
        self.assertEqual(manifest.find('application').get(ANDROID+'allowBackup'), 'false')

    def test_app_cannot_run_root_shell_or_silently_change_network(self):
        source = (APP/'src/org/arena/boxnetwork/NetworkActivity.java').read_text()
        for forbidden in ('Runtime.getRuntime', 'ProcessBuilder', 'setWifiEnabled(', 'setWifiApEnabled(',
                          'startTethering(', 'setGlobalSetting(', 'putInt(', 'putString(', 'requestNetwork(',
                          'bindProcessToNetwork(', 'addJavascriptInterface', 'http://', 'https://'):
            self.assertNotIn(forbidden, source)
        self.assertIn('Settings.ACTION_WIFI_SETTINGS', source)
        self.assertIn('android.settings.TETHER_SETTINGS', source)
        self.assertIn('android.settings.ETHERNET_SETTINGS', source)
        self.assertIn('ActivityNotFoundException | SecurityException', source)
        self.assertIn('unregisterNetworkCallback(callback)', source)
        self.assertIn('Intent.ACTION_CREATE_DOCUMENT', source)
        self.assertIn('getLinkProperties(network)', source)
        self.assertIn('network.equals(active)', source)

    def test_collector_shell_syntax_and_no_mutating_network_commands(self):
        path = ROOT/'tools/collect_box_network.sh'
        subprocess.run(['sh', '-n', str(path)], check=True)
        source = path.read_text()
        for forbidden in (r'\bsetprop\b', r'\bsetenforce\b', r'\binsmod\b', r'\brmmod\b',
                          r'\biptables\b', r'\bmount\b', r'\bdd\b', r'\breboot\b',
                          r'\bsvc\s+wifi', r'\bsu\s+-c', r'\bip\s+.*\b(add|del|flush|replace)\b'):
            self.assertIsNone(re.search(forbidden, source), forbidden)
        self.assertIn('umask 077', source)
        self.assertIn('set -C', source)
        self.assertIn('timeout 15', source)
        self.assertIn('logcat -b all -d -t 1800', source)
        self.assertNotIn('logcat -c', source)
        self.assertIn('dumpsys wifi', source)
        self.assertIn('dumpsys ethernet', source)
        self.assertIn(r'ro\.product\.wifichiptype', source)
        self.assertIn(r'persist\.vendor\.wifi_name', source)
        self.assertIn('/sys/module/dhd/parameters/firmware_path', source)
        self.assertIn('readlink -f', source)

    def test_collector_best_effort_redaction(self):
        source = (ROOT/'tools/collect_box_network.sh').read_text()
        function = source.split('redact() {', 1)[1].split('\n}', 1)[0]
        script = 'redact() {' + function + '\n}\nredact\n'
        result = subprocess.run(['sh', '-c', script], input=b'password=secret\npreSharedKey=secret\nPSK=secret\nidentity=user\nSSID=private-net\nstate=ENABLED\n',
                                stdout=subprocess.PIPE, check=True).stdout
        self.assertNotIn(b'secret', result)
        self.assertNotIn(b'identity=user', result)
        self.assertIn(b'state=ENABLED', result)
        self.assertIn(b'SSID=private-net', result)  # not falsely advertised as anonymous

    def test_build_script_syntax(self):
        subprocess.run(['bash', '-n', str(ROOT/'tools/build_network_settings.sh')], check=True)


if __name__ == '__main__':
    unittest.main()
