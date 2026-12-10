"""Identity candidate applies cleanly and keeps coherent lookup invariants.

The candidate is a real QTAGUID source change: it keys interface lookups by
device identity (net_dev) while keeping name-based lookup for proc/control, so
two interfaces that share a name keep distinct rows and counters. This test only
verifies correct-context application and internal consistency. It does NOT build
the kernel, enable QTAGUID, validate namespace isolation, or flash. The actual
ARM32 object compile is produced separately by the qtaguid identity probe CI.
"""
import base64
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import audit_qtaguid_namespace as audit

QTAGUID_COMMIT = 'e02de2714d2e48feaa849547079f4dc9d2d1c264'
SOURCE_URL = ('https://api.github.com/repos/aosp-mirror/kernel_common/contents/'
              'net/netfilter/xt_qtaguid.c?ref=' + QTAGUID_COMMIT)


def restore_verified_source(target):
    target.parent.mkdir(parents=True, exist_ok=True)
    text = subprocess.run(['gh', 'api', SOURCE_URL, '--jq', '.content'],
                          capture_output=True, text=True, timeout=120).stdout
    target.write_bytes(base64.b64decode(text))
    return target


class QtaguidIdentityCandidateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.candidate = json.loads(
            (ROOT / 'ports/stock-arm32-droidspaces/qtaguid-identity-candidate.json').read_text())
        cls.source = None
        try:
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / 'xt_qtaguid.c'
                restore_verified_source(path)
                cls.source = path.read_text()
        except Exception:
            cls.source = None

    def _source(self):
        if self.source is None:
            self.skipTest('verified QTAGUID source not available (gh api)')
        return self.source

    def _apply(self, source):
        applied = source
        for edit in self.candidate:
            self.assertEqual(edit['file'], 'net/netfilter/xt_qtaguid.c')
            self.assertEqual(applied.count(edit['old']), 1, edit.get('reason', 'edit'))
            applied = applied.replace(edit['old'], edit['new'])
        return applied

    def test_candidate_edits_are_correct_context_and_apply_uniquely(self):
        applied = self._apply(self._source())
        self.assertNotEqual(applied, self._source())

    def test_no_single_argument_lookup_remains_after_candidate(self):
        applied = self._apply(self._source())
        for stale in ('get_iface_entry(ifname)', 'get_iface_entry(net_dev->name)',
                      'get_iface_entry(el_dev->name)', 'if_tag_stat_update(el_dev->name'):
            self.assertNotIn(stale, applied, 'stale lookup must be removed: ' + stale)
        self.assertEqual(applied.count('get_iface_entry(net_dev, ifname)'), 3)
        self.assertEqual(applied.count('get_iface_entry(net_dev, net_dev->name)'), 1)
        self.assertEqual(applied.count('get_iface_entry(el_dev, el_dev->name)'), 1)
        self.assertIn('iface_entry = get_iface_entry(net_dev, ifname);', applied)

    def test_modified_source_still_carries_gpl_header_and_seven_audited_functions(self):
        if shutil.which('cc') is None:
            self.skipTest('host C compiler cc not installed')
        applied = self._apply(self._source())
        self.assertIn('(C) 2011 Google, Inc', applied)
        self.assertIn('GNU General Public License version 2', applied)
        functions = audit.extract_functions(applied)
        for name in audit.FUNCTIONS:
            self.assertIn(name, functions, 'audited function body must still extract: ' + name)

    def test_candidate_is_not_an_enablement_or_runtime_claim(self):
        for edit in self.candidate:
            self.assertNotIn('CONFIG_NETFILTER_XT_MATCH_QTAGUID', edit['new'])
            self.assertNotIn('module_init', edit['new'])
            self.assertNotIn('register_pernet_subsys', edit['new'])


if __name__ == '__main__':
    unittest.main()
