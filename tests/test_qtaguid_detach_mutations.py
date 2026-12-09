"""Ensure the instrumented C checks actually reject relevant broken variants."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from test_qtaguid_detach_candidate import EDITS, PREAMBLE, MAIN


class QtaguidDetachMutationTests(unittest.TestCase):
    def test_harness_rejects_early_exit_wrong_device_eager_callback_and_zero_counters(self):
        compiler = shutil.which('cc')
        if not compiler:
            self.skipTest('host C compiler not installed')
        replacement = json.loads(EDITS.read_text())[0]['new']
        mutations = {
            'only_first_alias_detached': (
                '\t\t_iface_stat_set_active(entry, net_dev, false);',
                '\t\t_iface_stat_set_active(entry, net_dev, false);\n\t\tbreak;'),
            'wrong_device_same_name': (
                'if (!entry->active || entry->net_dev != net_dev)',
                'if (!entry->active)'),
            'callback_even_after_detach': (
                '\tspin_lock_bh(&iface_stat_list_lock);',
                '\tspin_lock_bh(&iface_stat_list_lock);\n\tstats = dev_get_stats(net_dev, &dev_stats);'),
            'unconditional_zero_counter_workaround': (
                '\t\t\tstats = dev_get_stats(net_dev, &dev_stats);',
                '\t\t{\n\t\t\tdev_stats = (struct rtnl_link_stats64){0};\n\t\t\tstats = &dev_stats;\n\t\t}'),
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, (old, new) in mutations.items():
                with self.subTest(mutation=name):
                    self.assertEqual(replacement.count(old), 1)
                    source, binary = root / (name + '.c'), root / name
                    mutated = replacement.replace(old, new)
                    # The zero-counter mutation no longer calls the callback;
                    # -Wno-unused-function keeps this a runtime assertion test.
                    source.write_text(PREAMBLE + mutated + MAIN)
                    built = subprocess.run([compiler, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                                            '-Wno-unused-function', str(source), '-o', str(binary)],
                                           capture_output=True, text=True)
                    self.assertEqual(built.returncode, 0, built.stderr)
                    ran = subprocess.run([str(binary)], capture_output=True, text=True, cwd=root)
                    self.assertNotEqual(ran.returncode, 0, 'Broken variant unexpectedly passed: ' + name)
                    self.assertIn('Assertion', ran.stderr)


if __name__ == '__main__':
    unittest.main()
