"""Static control-flow counterexample, not an actual kernel parameter test."""
import json
from pathlib import Path
import unittest

from test_qtaguid_lifetime_model import Device, NameOnlyAccountingModel

ROOT = Path(__file__).resolve().parents[1]


class QtaguidPassiveEnablementBlockerTests(unittest.TestCase):
    def test_pausing_notifications_can_bypass_any_candidate_update_body(self):
        model = NameOnlyAccountingModel()
        device = Device('radio0')
        model.create(device)
        passive = True
        # Original outer notifier guard, not a change in iface_stat_update.
        if not passive:
            model.unregister(device)
        device.retired = True  # device teardown proceeds despite skipped callback
        passive = False
        self.assertFalse(passive)
        entry = model.lookup('radio0')
        self.assertTrue(entry.active)
        self.assertIs(entry.device, device)
        self.assertTrue(entry.device.retired)

    def test_candidate_record_keeps_passive_bypass_as_unresolved_enablement_gate(self):
        candidate = json.loads((ROOT / 'config/stock-arm32-qtaguid-detach-candidate.json').read_text())
        facts = candidate['additional_static_facts']
        self.assertTrue(facts['passive_parameter_is_root_writable'])
        self.assertTrue(facts['all_three_original_iface_notifiers_skip_unregister_when_passive'])
        self.assertTrue(any('passive' in issue for issue in candidate['does_not_solve']))
        self.assertFalse(candidate['kernel_feature_enabled'])
        self.assertFalse(candidate['lifecycle_fix_validated'])
        self.assertFalse(candidate['ready_for_flash'])


if __name__ == '__main__':
    unittest.main()
