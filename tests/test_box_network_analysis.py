import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('analysis', ROOT/'tools/analyze_box_network.py')
analysis = importlib.util.module_from_spec(spec)
spec.loader.exec_module(analysis)


class NetworkAnalysisTests(unittest.TestCase):
    def test_absence_is_unknown_not_success(self):
        result = analysis.analyze({})
        self.assertIsNone(result['active_module'])
        self.assertIsNone(result['ethernet_link_up_in_snapshot'])
        self.assertIsNone(result['softap_hostapd_setup_failures'])
        self.assertFalse(result['fix_verified'])

    def test_warning_is_not_firmware_diagnosis(self):
        result = analysis.analyze({'hotspot-log.txt': analysis.MODULE_WARNING+'\n'+analysis.MODE_SHAPE})
        self.assertTrue(result['module_arg_softap_warning_observed'])
        self.assertIn('not simultaneous', result['advertised_wifi_modes'])
        self.assertFalse(result['sta_ap_concurrency_hardware_impossible'])
        self.assertFalse(result['firmware_failure_proven'])

    def test_summary_does_not_echo_private_data(self):
        private = 'SSID=private-example password=secret-example 192.0.2.44'
        result = str(analysis.analyze({'wifi-after.txt': private}))
        for token in ('private-example', 'secret-example', '192.0.2.44'):
            self.assertNotIn(token, result)

    def test_hostapd_counters_are_not_crashes(self):
        result = analysis.analyze({'wifi-after.txt':
            'mWifiLogProto.numSetupSoftApInterfaceFailureDueToHostapd=6\n'
            'mWifiLogProto.numHostapdCrashes=0\n'})
        self.assertEqual(result['softap_hostapd_setup_failures'], 6)
        self.assertEqual(result['hostapd_crashes'], 0)

    def test_default_transport_requires_matching_network(self):
        result = analysis.analyze({'connectivity-after.txt':
            'Active default network: 4\nNetworkAgentInfo{ ni{[type: WIFI[] network{3}\n'
            'NetworkAgentInfo{ ni{[type: Ethernet[] network{4}\n'})
        self.assertEqual(result['active_default_transport'], 'ETHERNET')

    def test_buffered_failure_and_ignored_parameters_are_separate_evidence(self):
        result = analysis.analyze({
            'hotspot-buffered.txt': "hostapd : Add interface 'wlan0'\n"
                'hostapd : nl80211: Could not configure driver mode\n',
            'kernel-after.txt': "wlan_mt76x8_sdio: unknown parameter 'ap' ignored\n",
            'hostapd-state.txt': 'stopped\nhostapd_wlan0.conf\n'})
        self.assertEqual(result['buffered_hostapd_driver_mode_failure_count'], 1)
        self.assertEqual(result['ignored_module_parameters'], ['ap'])
        self.assertTrue(result['hostapd_config_filename_observed'])
        self.assertTrue(result['hostapd_stopped_in_snapshot'])
        self.assertFalse(result['firmware_failure_proven'])
        self.assertFalse(result['fix_verified'])

    def test_iw_roles_do_not_mix_wiphys_or_frame_capabilities(self):
        text = ('phy#20\n Interface ap0\n addr private-mac\n type AP\n'
                'phy#18\n Interface wlan0\n ssid private-ssid\n type managed\n'
                'Wiphy phy20\n Supported interface modes:\n  * managed\n  * AP\n'
                ' Band 1:\nWiphy phy18\n Supported interface modes:\n  * IBSS\n'
                '  * managed\n Supported TX frame types:\n  * AP: 0x00\n')
        result = analysis.parse_iw_roles(text)
        self.assertEqual(result['ap0']['type'], 'AP')
        self.assertIn('AP', result['ap0']['supported_interface_modes'])
        self.assertNotIn('AP', result['wlan0']['supported_interface_modes'])
        self.assertNotIn('private-', str(result))
