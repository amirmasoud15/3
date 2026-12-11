"""Tests for the 4.9.113 native xt_qtaguid.c hardening edits in source-edits-4.9.113.json."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import audit_qtaguid_namespace as audit  # noqa: E402
import port_kernel_edits as port  # noqa: E402

LOS_PIE_COMMIT = '01f2925df36b70f0c250f9636ad811ee2d1e8bac'
LOS_PIE_SHA256 = 'dcd7328bfa94d4672687904bc1eac9d5240a2a8f919f279183536a3672a9ce2a'
SOURCE_URL = (
    'https://api.github.com/repos/LineageOS/android_kernel_amlogic_linux-4.9-pie/contents/'
    'net/netfilter/xt_qtaguid.c?ref=' + LOS_PIE_COMMIT
)


class Qtaguid49113EditsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        all_edits = json.loads((ROOT / 'ports/stock-arm32-droidspaces/source-edits-4.9.113.json').read_text())
        cls.qtaguid_edits = [e for e in all_edits if e['file'] == 'net/netfilter/xt_qtaguid.c']
        cls.los_source = None
        local = ROOT / '.cache/inspect/los_pie_qtaguid.c'
        if local.is_file() and hashlib.sha256(local.read_bytes()).hexdigest() == LOS_PIE_SHA256:
            cls.los_source = local.read_text()
            return
        try:
            text = subprocess.run(
                ['gh', 'api', SOURCE_URL, '-H', 'Accept: application/vnd.github.raw'],
                capture_output=True, text=True, timeout=60, check=True,
            ).stdout
            if hashlib.sha256(text.encode()).hexdigest() == LOS_PIE_SHA256:
                cls.los_source = text
        except Exception:
            cls.los_source = None

    def test_49113_qtaguid_edits_structure_and_const_safety(self):
        self.assertGreaterEqual(len(self.qtaguid_edits), 12)
        for edit in self.qtaguid_edits:
            self.assertEqual(edit.get('count', 1), 1)
            self.assertTrue(edit.get('reason'))
            self.assertNotEqual(edit['old'], edit['new'])
        joined_new = '\n'.join(edit['new'] for edit in self.qtaguid_edits)
        self.assertIn('const struct net_device *net_dev', joined_new)
        self.assertIn('get_iface_entry(NULL, net_dev->name) == NULL', joined_new)
        self.assertIn('event != NETDEV_UNREGISTER', joined_new)
        self.assertNotIn('register_pernet_subsys', joined_new)

    def test_49113_qtaguid_edits_apply_idempotently_and_pass_host_c_contracts(self):
        if self.los_source is None:
            self.skipTest('LineageOS 4.9-pie xt_qtaguid.c unavailable offline')
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            (tmp / 'Makefile').write_text('VERSION = 4\nPATCHLEVEL = 9\nSUBLEVEL = 113\n')
            target = tmp / 'net/netfilter/xt_qtaguid.c'
            target.parent.mkdir(parents=True)
            target.write_text(self.los_source)

            first = port.port(tmp, self.qtaguid_edits)
            self.assertFalse(first['blocking'])
            self.assertEqual(first['counts'], {'applied': len(self.qtaguid_edits)})

            second = port.port(tmp, self.qtaguid_edits)
            self.assertFalse(second['blocking'])
            self.assertEqual(second['counts'], {'already_applied': len(self.qtaguid_edits)})

            patched = target.read_text()

        for stale in (
            'get_iface_entry(ifname)',
            'get_iface_entry(net_dev->name)',
            'get_iface_entry(el_dev->name)',
            'if_tag_stat_update(el_dev->name',
        ):
            self.assertNotIn(stale, patched)
        self.assertEqual(patched.count('get_iface_entry(net_dev, ifname)'), 3)
        self.assertEqual(patched.count('get_iface_entry(el_dev, el_dev->name)'), 1)
        self.assertEqual(patched.count('event != NETDEV_UNREGISTER'), 3)

        compiler = shutil.which('cc')
        if not compiler:
            self.skipTest('Host C compiler unavailable')

        extracted = '\n'.join(
            audit.extract_function(patched, name)
            for name in (
                'get_iface_entry', '_iface_stat_set_active', 'iface_alloc',
                'iface_check_stats_reset_and_adjust', 'iface_stat_create',
                'iface_stat_update', 'get_dev_and_dir', 'iface_stat_update_from_skb',
                'account_for_uid', 'iface_netdev_event_handler',
            )
        )
        harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <stdlib.h>

typedef uint32_t __be32;
typedef unsigned int uid_t;
enum ifs_tx_rx { IFS_TX, IFS_RX };
struct list_head { struct list_head *next, *prev; };
#define LIST_HEAD_INIT(name) { &(name), &(name) }
#define LIST_HEAD(name) struct list_head name = LIST_HEAD_INIT(name)
static inline void list_add(struct list_head *newp, struct list_head *head) {
    newp->next = head->next; newp->prev = head;
    head->next->prev = newp; head->next = newp;
}
#define list_for_each_entry(pos, head, member) \
    for (pos = (typeof(pos))((char *)(head)->next - offsetof(typeof(*pos), member)); \
         &pos->member != (head); \
         pos = (typeof(pos))((char *)pos->member.next - offsetof(typeof(*pos), member)))

struct rb_root { int dummy; };
#define RB_ROOT ((struct rb_root){0})
typedef int spinlock_t;
static void spin_lock_init(spinlock_t *l) { *l = 0; }
static void spin_lock_bh(spinlock_t *l) { assert(*l == 0); *l = 1; }
static void spin_unlock_bh(spinlock_t *l) { assert(*l == 1); *l = 0; }
struct { struct { unsigned long n; } iface_events; } qtu_events_s;
static unsigned long qtu_events_iface_events;
static void atomic64_inc(void *p) { (void)p; qtu_events_iface_events++; }
#define qtu_events qtu_events_s
#define GFP_ATOMIC 0
static int module_passive = 0;
struct work_struct { int dummy; };
typedef void (*work_func_t)(struct work_struct *);
struct iface_stat_work { struct iface_stat *iface_entry; struct work_struct iface_work; };
static unsigned int proc_workers_scheduled = 0;
static void INIT_WORK(struct work_struct *w, work_func_t fn) { (void)w; (void)fn; }
static void schedule_work(struct work_struct *w) { (void)w; proc_workers_scheduled++; }
static void iface_create_proc_worker(struct work_struct *w) { (void)w; }

struct rtnl_link_stats64 { uint64_t tx_bytes, tx_packets, rx_bytes, rx_packets; };
struct net_device { const char *name; int namespace_label; int type; int *pcpu_refcnt; struct rtnl_link_stats64 stats; };
struct counters { uint64_t bytes, packets; };
struct data_counters { unsigned int bytes[2]; };
struct iface_stat {
    struct list_head list;
    char *ifname;
    bool active, last_known_valid;
    struct net_device *net_dev;
    spinlock_t tag_stat_list_lock;
    struct rb_root tag_stat_tree;
    struct counters totals_via_dev[2], last_known[2];
    struct data_counters totals_via_skb;
};
struct in_ifaddr { const char *ifa_label; __be32 ifa_local; struct in_ifaddr *ifa_next; };
struct in_device { struct in_ifaddr *ifa_list; };
struct sock { int unused; };
struct sk_buff { const struct net_device *dev; unsigned int len; struct sock *sk; };
struct xt_action_param { const struct net_device *in, *out; int hooknum, family; };
struct notifier_block { int dummy; };
#define NETDEV_UP 1
#define NETDEV_DOWN 2
#define NETDEV_UNREGISTER 6
#define NOTIFY_DONE 0
static struct net_device *netdev_notifier_info_to_dev(void *ptr) { return (struct net_device *)ptr; }
static const char *netdev_evt_str(unsigned long ev) { (void)ev; return ""; }

static LIST_HEAD(iface_stat_list);
static spinlock_t iface_stat_list_lock = 0;
static unsigned int allocations = 0;
static struct iface_stat *uid_sink_row = NULL;
static void trace(const char *fmt, ...) { (void)fmt; }
#define IF_DEBUG(...) do { if (0) trace(__VA_ARGS__); } while (0)
#define MT_DEBUG(...) IF_DEBUG(__VA_ARGS__)
#define pr_info(...) IF_DEBUG(__VA_ARGS__)
#define pr_err(...) IF_DEBUG(__VA_ARGS__)
#define pr_warn_once(...) IF_DEBUG(__VA_ARGS__)
#define unlikely(v) (v)
#define __this_cpu_read(v) (v)
#define BUG() abort()
#define BUG_ON(x) assert(!(x))
#define kzalloc(sz, fl) (allocations++, calloc(1, (sz)))
#define kmalloc(sz, fl) malloc(sz)
#define kfree(p) free(p)
#define kstrdup(s, fl) strdup(s)
static struct rtnl_link_stats64 *dev_get_stats(struct net_device *dev, struct rtnl_link_stats64 *out) { *out = dev->stats; return out; }
static struct in_device *in_dev_get(struct net_device *dev) { (void)dev; return NULL; }
static void in_dev_put(struct in_device *dev) { (void)dev; }
static int ipx_proto(const struct sk_buff *skb, struct xt_action_param *par) { (void)skb; (void)par; return 6; }
static void data_counters_update(struct data_counters *d, int set, enum ifs_tx_rx dir, int proto, int bytes) {
    assert(iface_stat_list_lock == 1); (void)set; (void)proto; d->bytes[dir] += (unsigned)bytes;
}
static struct iface_stat *get_iface_entry(const struct net_device *net_dev, const char *ifname);
static void if_tag_stat_update(const struct net_device *net_dev, const char *ifname, uid_t uid,
                               const struct sock *sk, enum ifs_tx_rx direction, int proto, int bytes) {
    (void)uid; (void)sk; (void)direction; (void)proto; (void)bytes;
    spin_lock_bh(&iface_stat_list_lock);
    uid_sink_row = get_iface_entry(net_dev, ifname);
    spin_unlock_bh(&iface_stat_list_lock);
}
''' + extracted + r'''
int main(void) {
    int ref = 1;
    struct net_device host = {.name="eth0", .namespace_label=1, .pcpu_refcnt=&ref, .stats={10,1,20,2}};
    struct net_device child = {.name="eth0", .namespace_label=2, .pcpu_refcnt=&ref, .stats={30,3,40,4}};
    struct in_ifaddr addr = {.ifa_label="eth0", .ifa_local=1};

    iface_stat_create(&host, &addr);
    struct iface_stat *host_row = (struct iface_stat *)((char *)iface_stat_list.next - offsetof(struct iface_stat, list));
    iface_stat_create(&child, &addr);
    struct iface_stat *child_row = (struct iface_stat *)((char *)iface_stat_list.next - offsetof(struct iface_stat, list));
    assert(allocations == 2 && proc_workers_scheduled == 1 && host_row != child_row);

    struct sk_buff pkt = {.dev=&host, .len=64};
    struct xt_action_param par = {.in=&host};
    iface_stat_update_from_skb(&pkt, &par);
    account_for_uid(&pkt, NULL, 10001, &par);
    assert(host_row->totals_via_skb.bytes[IFS_RX] == 64 && child_row->totals_via_skb.bytes[IFS_RX] == 0);
    assert(uid_sink_row == host_row);

    module_passive = 1;
    struct notifier_block nb = {0};
    iface_netdev_event_handler(&nb, NETDEV_UNREGISTER, &child);
    assert(!child_row->active && child_row->net_dev == NULL && child_row->totals_via_dev[IFS_RX].bytes == 40);
    assert(host_row->active && host_row->net_dev == &host);

    module_passive = 0;
    host.name = "renamed0";
    iface_stat_update_from_skb(&pkt, &par);
    assert(host_row->totals_via_skb.bytes[IFS_RX] == 128);
    iface_netdev_event_handler(&nb, NETDEV_UNREGISTER, &host);
    assert(!host_row->active && host_row->net_dev == NULL && host_row->totals_via_dev[IFS_RX].bytes == 20);
    assert(iface_stat_list_lock == 0);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / 'qtaguid49113.c'
            binp = Path(d) / 'qtaguid49113'
            src.write_text(harness)
            subprocess.run([compiler, '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
                            '-Wno-unused-parameter', str(src), '-o', str(binp)], check=True)
            subprocess.run([str(binp)], check=True)


if __name__ == '__main__':
    unittest.main()
