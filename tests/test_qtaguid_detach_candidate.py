"""Execute the actual candidate replacement C function with instrumented contracts.

Not a Linux concurrency, namespace isolation, or board runtime test. list/lock/
driver-stats operations are host harness implementations, not kernel services.
"""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
EDITS = ROOT / 'ports/stock-arm32-droidspaces/qtaguid-lifetime-edits.json'

PREAMBLE = r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <stdint.h>
#define IFS_TX 0
#define IFS_RX 1
struct rtnl_link_stats64 { uint64_t tx_bytes, tx_packets, rx_bytes, rx_packets; };
struct net_device { const char *name; bool retired; int calls; struct rtnl_link_stats64 stats; };
struct counters { uint64_t bytes, packets; };
struct iface_stat {
    struct iface_stat *list;
    const char *ifname;
    struct net_device *net_dev;
    bool active, last_known_valid;
    struct counters totals_via_dev[2], last_known[2];
};
static struct iface_stat *iface_stat_list;
static int iface_stat_list_lock;
#define list_for_each_entry(entry, head, member) \
    for ((entry) = *(head); (entry) != NULL; (entry) = (entry)->member)
static void spin_lock_bh(int *lock) { assert(*lock == 0); *lock = 1; }
static void spin_unlock_bh(int *lock) { assert(*lock == 1); *lock = 0; }
static struct rtnl_link_stats64 *dev_get_stats(struct net_device *dev, struct rtnl_link_stats64 *out) {
    assert(iface_stat_list_lock == 1);
    assert(!dev->retired);
    ++dev->calls;
    *out = dev->stats;
    return out;
}
static void _iface_stat_set_active(struct iface_stat *entry, struct net_device *dev, bool activate) {
    assert(iface_stat_list_lock == 1);
    assert(entry->net_dev == dev);
    entry->active = activate;
    entry->net_dev = activate ? dev : NULL;
}
'''

MAIN = r'''
static void unchanged_totals(struct iface_stat *entry) {
    assert(entry->totals_via_dev[IFS_TX].bytes == 7);
    assert(entry->totals_via_dev[IFS_TX].packets == 3);
    assert(entry->totals_via_dev[IFS_RX].bytes == 11);
    assert(entry->totals_via_dev[IFS_RX].packets == 5);
}
static struct iface_stat binding(const char *name, struct net_device *dev) {
    struct iface_stat entry = {0};
    entry.ifname = name; entry.net_dev = dev; entry.active = true;
    entry.totals_via_dev[IFS_TX] = (struct counters){7,3};
    entry.totals_via_dev[IFS_RX] = (struct counters){11,5};
    return entry;
}
static void final_totals(struct iface_stat *entry, struct net_device *dev) {
    assert(!entry->active && entry->net_dev == NULL && !entry->last_known_valid);
    assert(entry->totals_via_dev[IFS_TX].bytes == 7 + dev->stats.tx_bytes);
    assert(entry->totals_via_dev[IFS_TX].packets == 3 + dev->stats.tx_packets);
    assert(entry->totals_via_dev[IFS_RX].bytes == 11 + dev->stats.rx_bytes);
    assert(entry->totals_via_dev[IFS_RX].packets == 5 + dev->stats.rx_packets);
}
int main(void) {
    struct net_device dev = {.name="radio0", .stats={101,13,202,17}};
    struct net_device other = {.name="radio0", .stats={900,90,800,80}};
    struct iface_stat first = binding("radio0", &dev);
    struct iface_stat collision = binding("radio0", &other);
    first.list = &collision;
    iface_stat_list = &first;

    /* DOWN: stash all four real counters, retain live binding and totals. */
    iface_stat_update(&dev, true);
    assert(dev.calls == 1 && other.calls == 0);
    assert(first.active && first.net_dev == &dev && first.last_known_valid);
    assert(first.last_known[IFS_TX].bytes == 101 && first.last_known[IFS_TX].packets == 13);
    assert(first.last_known[IFS_RX].bytes == 202 && first.last_known[IFS_RX].packets == 17);
    unchanged_totals(&first); unchanged_totals(&collision);
    assert(!collision.last_known_valid && collision.active);

    /* Rename while DOWN, then create a second historical-name binding.
     * Real create/tag name attribution remains an explicit separate gate. */
    dev.name = "radio1";
    struct iface_stat alias = binding("radio1", &dev);
    collision.list = &alias;
    dev.stats = (struct rtnl_link_stats64){303,23,404,29};
    iface_stat_update(&dev, false);
    assert(dev.calls == 2); /* one sample, not one callback per alias */
    final_totals(&first, &dev); final_totals(&alias, &dev);
    assert(collision.active && collision.net_dev == &other);
    unchanged_totals(&collision);

    /* Repeated UNREGISTER after private driver teardown must not read stats
     * or accumulate a second time. Same for an untracked retired device. */
    dev.retired = true;
    iface_stat_update(&dev, false);
    iface_stat_update(&dev, true);
    assert(dev.calls == 2);
    final_totals(&first, &dev); final_totals(&alias, &dev);
    struct net_device absent = {.name="radio0", .retired=true};
    iface_stat_update(&absent, false);
    assert(absent.calls == 0 && collision.active);

    /* Normal unregister, nonzero live counters retained, no zero workaround. */
    iface_stat_update(&other, false);
    final_totals(&collision, &other);
    assert(other.calls == 1 && iface_stat_list_lock == 0);
    iface_stat_list = NULL;
    iface_stat_update(&absent, false);
    assert(absent.calls == 0 && iface_stat_list_lock == 0);
    return 0;
}
'''


class QtaguidDetachCandidateTests(unittest.TestCase):
    def test_actual_replacement_c_preserves_counters_and_detaches_by_pointer(self):
        compiler = shutil.which('cc')
        if not compiler:
            self.skipTest('host C compiler not installed')
        edits = json.loads(EDITS.read_text())
        self.assertEqual(len(edits), 1)
        edit = edits[0]
        self.assertEqual(edit['file'], 'net/netfilter/xt_qtaguid.c')
        self.assertEqual(edit['count'], 1)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, binary = root / 'candidate.c', root / 'candidate'
            source.write_text(PREAMBLE + edit['new'] + MAIN)
            built = subprocess.run([compiler, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                                    str(source), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(ran.returncode, 0, ran.stderr)

    def test_source_edit_precondition_is_fail_closed_and_only_changes_update_function(self):
        import sys
        sys.path.insert(0, str(ROOT / 'tools'))
        from apply_arm64_kernel_edits import apply
        edits = json.loads(EDITS.read_text())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / edits[0]['file']
            target.parent.mkdir(parents=True)
            before, after = '/* unchanged prefix */\n', '\n/* unchanged suffix */'
            target.write_text(before + edits[0]['old'] + after)
            recorded = apply(root, edits)
            self.assertEqual(target.read_text(), before + edits[0]['new'] + after)
            self.assertNotEqual(recorded[0]['old_sha256'], recorded[0]['new_sha256'])
            with self.assertRaisesRegex(ValueError, 'precondition mismatch'):
                apply(root, edits)
            self.assertEqual(target.read_text(), before + edits[0]['new'] + after)


if __name__ == '__main__':
    unittest.main()
