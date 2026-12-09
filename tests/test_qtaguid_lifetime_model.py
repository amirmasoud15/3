"""Counterexample model of the pinned source, NOT a Linux runtime/UAF test.

The separate review records exact source identities and the original event
paths. This model deliberately keeps a device object allocated and marks it
retired, so the stale-reference observation itself performs no invalid read.
"""
from dataclasses import dataclass
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


@dataclass
class Device:
    name: str
    namespace: str = 'host'
    up: bool = True
    retired: bool = False


@dataclass
class Entry:
    saved_name: str
    device: Device
    active: bool = True


class NameOnlyAccountingModel:
    def __init__(self):
        self.entries = []

    def lookup(self, name):
        return next((entry for entry in self.entries if entry.saved_name == name), None)

    def create(self, device):
        entry = self.lookup(device.name)
        if entry is None:
            self.entries.append(Entry(device.name, device))
        else:
            entry.device = device
            entry.active = True

    def down(self, device):
        device.up = False
        # Reviewed stash_only path saves counters, leaving active/pointer intact.

    def rename(self, device, name):
        if device.up:
            raise ValueError('target dev_change_name rejects IFF_UP')
        device.name = name
        # Reviewed notifier has no NETDEV_CHANGENAME case.

    def unregister(self, device):
        entry = self.lookup(device.name)
        if entry is not None and entry.active:
            entry.active = False
            entry.device = None
        device.retired = True


class QtaguidLifetimeModelTests(unittest.TestCase):
    def test_normal_down_unregister_clears_cached_entry_in_model(self):
        model, device = NameOnlyAccountingModel(), Device('radio0')
        model.create(device)
        model.down(device)
        model.unregister(device)
        self.assertFalse(model.entries[0].active)
        self.assertIsNone(model.entries[0].device)

    def test_rename_while_up_is_not_used_as_an_impossible_counterexample(self):
        with self.assertRaises(ValueError):
            NameOnlyAccountingModel().rename(Device('radio0'), 'radio1')

    def test_down_rename_unregister_can_leave_old_name_active_in_model(self):
        model, device = NameOnlyAccountingModel(), Device('radio0')
        model.create(device)
        model.down(device)
        model.rename(device, 'radio1')
        model.unregister(device)
        entry = model.lookup('radio0')
        self.assertTrue(entry.active)
        self.assertIs(entry.device, device)
        self.assertTrue(entry.device.retired)
        # Do not actually dereference freed kernel memory or claim a board repro.

    def test_same_name_other_namespace_can_replace_device_identity_in_model(self):
        model = NameOnlyAccountingModel()
        host, container = Device('eth0'), Device('eth0', namespace='container')
        model.create(host)
        model.create(container)
        self.assertIs(model.lookup('eth0').device, container)
        model.unregister(host)
        self.assertFalse(model.lookup('eth0').active)
        self.assertFalse(container.retired)

    def test_review_remains_static_not_a_claimed_fix_or_runtime_reproduction(self):
        review = json.loads((ROOT / 'config/stock-arm32-qtaguid-lifetime-review.json').read_text())
        self.assertTrue(all(review['verified_source_facts'].values()))
        self.assertTrue(review['target_core_source']['rename_requires_interface_down'])
        self.assertFalse(review['fix_applied'])
        self.assertFalse(review['runtime_reproduced'])
        self.assertFalse(review['ready_for_flash'])


if __name__ == '__main__':
    unittest.main()
