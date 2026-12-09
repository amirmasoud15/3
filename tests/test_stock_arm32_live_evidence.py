import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class LiveARM32EvidenceTests(unittest.TestCase):
    def test_live_device_and_loaded_module_inventory_are_explicit(self):
        report = json.loads((ROOT / 'config/stock-arm32-live-device.json').read_text())
        self.assertEqual(report['active_dt_id'], 'gxlx2_p291_2g')
        self.assertEqual(report['architecture'], 'armv7l')
        names = report['loaded_module_names']
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(report['loaded_module_count'], len(names))
        self.assertTrue({'wlan_mt76x8_sdio', 'btmtksdio', 'mali', 'decoder_common', 'media_clock'}.issubset(names))
        self.assertFalse(report['ready_for_flash'])
        self.assertNotIn('known_dependencies', report)  # /proc/modules gives used-by, not imports.
        for name, identity in report['selected_module_identity'].items():
            self.assertIn(name, names)
            self.assertRegex(identity['sha256'], r'^[0-9a-f]{64}$')

    def test_source_candidates_are_pinned_not_claimed_compatible(self):
        report = json.loads((ROOT / 'config/stock-arm32-driver-sources.json').read_text())
        self.assertFalse(report['ready_for_flash'])
        for candidate in report['candidates']:
            self.assertRegex(candidate['commit'], r'^[0-9a-f]{40}$')
            self.assertTrue(candidate['caveat'])
        self.assertIn('0x7608', report['candidates'][0]['evidence'])


if __name__ == '__main__':
    unittest.main()
