"""Execute actual edited notifier + detach bodies with host kernel-contract stubs.

This tests control flow/counters, not Linux callback concurrency, sysfs parameter
synchronization, namespace policy or any board driver resource lifetime.
"""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from test_qtaguid_detach_candidate import PREAMBLE

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / 'ports/stock-arm32-droidspaces/qtaguid-passive-cleanup-edits.json'

NOTIFIER_STUBS = r'''
struct notifier_block { int unused; };
#define NETDEV_UP 1
#define NETDEV_DOWN 2
#define NETDEV_UNREGISTER 3
#define NOTIFY_DONE 0
#define unlikely(value) (value)
#define IF_DEBUG(...) do { } while (0)
#define netdev_notifier_info_to_dev(ptr) ((struct net_device *)(ptr))
static bool module_passive;
static int creates;
static struct { uint64_t iface_events; } qtu_events;
static void atomic64_inc(uint64_t *value) { ++*value; }
static void iface_stat_create(struct net_device *dev, void *ifa) {
    (void)ifa;
    assert(!module_passive);
    assert(!dev->retired);
    ++creates;
}
'''

MAIN = r'''
static void retired_reader_check(void) {
    struct iface_stat *entry;
    struct rtnl_link_stats64 sample;
    spin_lock_bh(&iface_stat_list_lock);
    list_for_each_entry(entry, &iface_stat_list, list) {
        if (entry->active) {
            assert(entry->net_dev != NULL && !entry->net_dev->retired);
            dev_get_stats(entry->net_dev, &sample);
        }
    }
    spin_unlock_bh(&iface_stat_list_lock);
}
int main(void) {
    struct net_device dev = {.name="old0", .stats={101,13,202,17}};
    struct net_device other = {.name="old0", .stats={303,23,404,29}};
    struct iface_stat old = {.ifname="old0", .net_dev=&dev, .active=true};
    struct iface_stat alias = {.ifname="renamed0", .net_dev=&dev, .active=true};
    struct iface_stat same_name = {.ifname="old0", .net_dev=&other, .active=true};
    old.list = &alias; alias.list = &same_name; iface_stat_list = &old;
    old.totals_via_dev[IFS_TX] = (struct counters){7,3};
    old.totals_via_dev[IFS_RX] = (struct counters){11,5};

    module_passive = false;
    assert(iface_netdev_event_handler(NULL, NETDEV_DOWN, &dev) == NOTIFY_DONE);
    assert(dev.calls == 1 && old.active && alias.active);
    assert(old.last_known_valid && alias.last_known_valid);
    assert(old.last_known[IFS_TX].bytes == 101 && alias.last_known[IFS_RX].bytes == 202);
    assert(qtu_events.iface_events == 1);
    dev.name = "renamed0"; /* only model a rename after DOWN */

    module_passive = true;
    iface_netdev_event_handler(NULL, NETDEV_UP, &other);
    iface_netdev_event_handler(NULL, NETDEV_DOWN, &dev);
    iface_netdev_event_handler(NULL, 99, &dev);
    assert(dev.calls == 1 && other.calls == 0 && creates == 0);
    assert(qtu_events.iface_events == 1); /* optional tracking remains paused */
    assert(old.active && alias.active && same_name.active);
    dev.stats = (struct rtnl_link_stats64){505,31,606,37};

    /* Mandatory final snapshot and detach, even though accounting is passive. */
    iface_netdev_event_handler(NULL, NETDEV_UNREGISTER, &dev);
    assert(!old.active && !alias.active && old.net_dev == NULL && alias.net_dev == NULL);
    assert(!old.last_known_valid && !alias.last_known_valid);
    assert(dev.calls == 2 && other.calls == 0 && creates == 0);
    assert(old.totals_via_dev[IFS_TX].bytes == 512);
    assert(old.totals_via_dev[IFS_TX].packets == 34);
    assert(old.totals_via_dev[IFS_RX].bytes == 617);
    assert(old.totals_via_dev[IFS_RX].packets == 42);
    assert(alias.totals_via_dev[IFS_TX].bytes == 505);
    assert(alias.totals_via_dev[IFS_TX].packets == 31);
    assert(alias.totals_via_dev[IFS_RX].bytes == 606);
    assert(alias.totals_via_dev[IFS_RX].packets == 37);
    assert(same_name.active && same_name.net_dev == &other);
    assert(qtu_events.iface_events == 2);
    dev.retired = true;

    /* Repeated unregister after private teardown, both passive and resumed. */
    for (int n = 0; n < 128; ++n) {
        module_passive = (n & 1) != 0;
        iface_netdev_event_handler(NULL, NETDEV_UNREGISTER, &dev);
    }
    assert(dev.calls == 2 && old.totals_via_dev[IFS_TX].bytes == 512);
    assert(alias.totals_via_dev[IFS_RX].bytes == 606);
    retired_reader_check(); /* resumed reader cannot encounter this retired dev */
    assert(dev.calls == 2 && other.calls == 1);

    /* Passive from startup, no binding: no stats callback, including duplicates. */
    struct net_device absent = {.name="old0", .retired=true};
    module_passive = true;
    iface_netdev_event_handler(NULL, NETDEV_UNREGISTER, &absent);
    assert(absent.calls == 0 && same_name.active);

    /* Non-passive normal events still reach their original paths. */
    module_passive = false;
    iface_netdev_event_handler(NULL, NETDEV_UP, &other);
    assert(creates == 1);
    iface_netdev_event_handler(NULL, NETDEV_UNREGISTER, &other);
    assert(!same_name.active && same_name.net_dev == NULL && other.calls == 2);
    assert(same_name.totals_via_dev[IFS_TX].bytes == 303);
    assert(same_name.totals_via_dev[IFS_RX].bytes == 404);
    assert(iface_stat_list_lock == 0);
    return 0;
}
'''


class QtaguidPassiveCandidateTests(unittest.TestCase):
    def execute(self, notifier, expected_success):
        compiler = shutil.which('cc')
        if not compiler:
            self.skipTest('host C compiler not installed')
        detach = json.loads(MANIFEST.read_text())[0]['new']
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, binary = root / 'notifier.c', root / 'notifier'
            source.write_text(PREAMBLE + NOTIFIER_STUBS + detach + notifier + MAIN)
            # The kernel callback signature contains an unused notifier_block;
            # keep all other -Wextra checks and -Werror enabled.
            built = subprocess.run([compiler, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                                    '-Wno-unused-parameter', str(source), '-o', str(binary)],
                                   capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run([str(binary)], capture_output=True, text=True, cwd=root)
            if expected_success:
                self.assertEqual(ran.returncode, 0, ran.stderr)
            else:
                self.assertNotEqual(ran.returncode, 0, 'Unsafe notifier variant unexpectedly passed')
                self.assertIn('Assertion', ran.stderr)

    def test_actual_notifier_and_detach_preserve_passive_policy_but_always_retire(self):
        self.execute(json.loads(MANIFEST.read_text())[1]['new'], True)

    def test_original_passive_guard_is_rejected_by_same_executable_scenario(self):
        self.execute(json.loads(MANIFEST.read_text())[1]['old'], False)

    def test_overbroad_resume_of_up_down_events_is_rejected(self):
        notifier = json.loads(MANIFEST.read_text())[1]['new']
        old = 'if (unlikely(module_passive) && event != NETDEV_UNREGISTER)'
        self.assertEqual(notifier.count(old), 1)
        self.execute(notifier.replace(old, 'if (false)'), False)

    def test_combined_recipe_keeps_previous_detach_edit_exact_and_cannot_apply_twice(self):
        import sys
        sys.path.insert(0, str(ROOT / 'tools'))
        from apply_arm64_kernel_edits import apply
        edits = json.loads(MANIFEST.read_text())
        previous = json.loads((ROOT / 'ports/stock-arm32-droidspaces/qtaguid-lifetime-edits.json').read_text())
        self.assertEqual(edits[:1], previous)
        self.assertEqual(len(edits), 3)
        self.assertTrue(all(row['file'] == 'net/netfilter/xt_qtaguid.c' and row['count'] == 1 for row in edits))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / edits[0]['file']
            target.parent.mkdir(parents=True)
            target.write_text('\n'.join(row['old'] for row in edits))
            changes = apply(root, edits)
            self.assertEqual(len(changes), 3)
            self.assertEqual(changes[0]['new_sha256'], changes[1]['old_sha256'])
            self.assertEqual(changes[1]['new_sha256'], changes[2]['old_sha256'])
            expected = target.read_bytes()
            with self.assertRaisesRegex(ValueError, 'precondition mismatch'):
                apply(root, edits)
            self.assertEqual(target.read_bytes(), expected)


if __name__ == '__main__':
    unittest.main()
