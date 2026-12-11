#!/usr/bin/env python3
"""Source-bound HOST counterexamples for QTAGUID name-only interface identity.

Executes actual extracted functions with instrumented host contracts. This is
not a Linux netns/packet/driver runtime test, nor a namespace fix. No kernel
build, activation, installation or hardware write is performed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from apply_arm64_kernel_edits import apply
from probe_arm32_external_drivers import build_environment, git_blob_sha

ROOT = Path(__file__).resolve().parents[1]
FUNCTIONS = (
    'get_iface_entry', '_iface_stat_set_active',
    'iface_check_stats_reset_and_adjust', 'iface_stat_create',
    'iface_stat_update', 'iface_stat_update_from_skb', 'account_for_uid',
)


def extract_function(text, name):
    # Pinned source only. A next-column-zero closing brace delimits these
    # ordinary functions; reject ambiguous definitions or missing boundaries.
    import re
    pattern = r'^static [^\n]+\b' + re.escape(name) + r'\('
    matches = list(re.finditer(pattern, text, re.MULTILINE))
    if len(matches) != 1:
        raise ValueError('Expected exactly one static function: ' + name)
    start = matches[0].start()
    end = text.find('\n}\n', matches[0].end())
    if end < 0:
        raise ValueError('Missing function boundary: ' + name)
    return text[start:end + 3]


def extract_functions(text):
    return '\n'.join(extract_function(text, name) for name in FUNCTIONS)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verified_source(path):
    review = json.loads((ROOT / 'config/stock-arm32-qtaguid-source-review.json').read_text())
    row = next(row for row in review['candidate']['files'] if row['path'] == 'net/netfilter/xt_qtaguid.c')
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
        raise ValueError('Expected regular pinned xt_qtaguid.c')
    data = path.read_bytes()
    if len(data) != row['bytes'] or sha(data) != row['sha256'] or git_blob_sha(data) != row['git_blob']:
        raise ValueError('Original QTAGUID source identity mismatch')
    return data, review['candidate'], row


PREAMBLE = r'''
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
struct rtnl_link_stats64 { uint64_t tx_bytes, tx_packets, rx_bytes, rx_packets; };
struct net_device { const char *name; int namespace_label; int type; int *pcpu_refcnt; struct rtnl_link_stats64 stats; };
struct counters { uint64_t bytes, packets; };
struct data_counters { unsigned int bytes[2]; };
struct iface_stat {
    struct iface_stat *list;
    const char *ifname;
    bool active, last_known_valid;
    struct net_device *net_dev;
    struct counters totals_via_dev[2], last_known[2];
    struct data_counters totals_via_skb;
};
struct in_ifaddr { const char *ifa_label; __be32 ifa_local; struct in_ifaddr *ifa_next; };
struct in_device { struct in_ifaddr *ifa_list; };
struct sock { int unused; };
struct sk_buff { const struct net_device *dev; unsigned int len; struct sock *sk; };
struct xt_action_param { const struct net_device *in, *out; int hooknum, family; };
static struct iface_stat *iface_stat_list;
static int iface_stat_list_lock;
static struct iface_stat pool[8];
static unsigned int allocations;
static struct iface_stat *uid_sink_row;
static const char *uid_sink_name;
static uid_t uid_sink_uid;
static unsigned int uid_sink_calls;
static void trace(const char *format, ...) { (void)format; }
#define IF_DEBUG(...) do { if (0) trace(__VA_ARGS__); } while (0)
#define MT_DEBUG(...) IF_DEBUG(__VA_ARGS__)
#define pr_info(...) IF_DEBUG(__VA_ARGS__)
#define pr_err(...) IF_DEBUG(__VA_ARGS__)
#define pr_warn_once(...) IF_DEBUG(__VA_ARGS__)
#define pr_err_ratelimited(...) IF_DEBUG(__VA_ARGS__)
#define unlikely(value) (value)
#define __this_cpu_read(value) (value)
#define BUG() abort()
#define list_for_each_entry(entry, head, member) \
    for ((entry) = *(head); (entry) != NULL; (entry) = (entry)->member)
static void spin_lock_bh(int *lock) { assert(*lock == 0); *lock = 1; }
static void spin_unlock_bh(int *lock) { assert(*lock == 1); *lock = 0; }
static struct rtnl_link_stats64 *dev_get_stats(struct net_device *dev, struct rtnl_link_stats64 *out) {
    *out = dev->stats; return out;
}
static struct in_device *in_dev_get(struct net_device *dev) { (void)dev; return NULL; }
static void in_dev_put(struct in_device *dev) { (void)dev; }
static struct iface_stat *iface_alloc(struct net_device *dev) {
    assert(iface_stat_list_lock == 1 && allocations < 8);
    struct iface_stat *entry = &pool[allocations++];
    memset(entry, 0, sizeof(*entry));
    entry->ifname = dev->name; entry->net_dev = dev; entry->active = true;
    entry->list = iface_stat_list; iface_stat_list = entry;
    return entry;
}
static int ipx_proto(const struct sk_buff *skb, struct xt_action_param *par) {
    (void)skb; (void)par; return 6;
}
static void data_counters_update(struct data_counters *data, int set,
                                 enum ifs_tx_rx direction, int proto, int bytes) {
    assert(iface_stat_list_lock == 1); (void)set; (void)proto;
    data->bytes[direction] += (unsigned int)bytes;
}
/* Instrument only the UID call boundary, NOT the actual tag tree or permission
 * implementation. The real account_for_uid function below passes a name here. */
static struct iface_stat *get_iface_entry(const char *ifname);
static void if_tag_stat_update(const char *name, uid_t uid, const struct sock *sk,
                               enum ifs_tx_rx direction, int proto, int bytes) {
    (void)sk; (void)direction; (void)proto; (void)bytes;
    uid_sink_name = name; uid_sink_uid = uid; ++uid_sink_calls;
    spin_lock_bh(&iface_stat_list_lock);
    uid_sink_row = get_iface_entry(name);
    spin_unlock_bh(&iface_stat_list_lock);
}
'''

MAIN = r'''
int main(void) {
    /* namespace_label is an instrumented host label, NOT struct net or setns. */
    struct net_device host = {.name="eth0", .namespace_label=1, .stats={101,11,202,22}};
    struct net_device child = {.name="eth0", .namespace_label=2, .stats={303,33,404,44}};
    struct in_ifaddr addr = {.ifa_label="eth0", .ifa_local=1};
    assert(host.namespace_label != child.namespace_label);
    iface_stat_create(&host, &addr);
    assert(allocations == 1 && iface_stat_list->net_dev == &host);
    struct iface_stat *first = iface_stat_list;
    iface_stat_create(&child, &addr);
    bool shared_row = allocations == 1;
    bool rebound = first->active && first->net_dev == &child;

    struct sk_buff packet = {.dev=&host, .len=64};
    struct xt_action_param par = {.in=&host};
    iface_stat_update_from_skb(&packet, &par);
    bool packet_wrong_binding = first->totals_via_skb.bytes[IFS_RX] == 64 && first->net_dev != &host;
    account_for_uid(&packet, NULL, 10001, &par);
    bool uid_name_only_sink = uid_sink_calls == 1 && uid_sink_uid == 10001 &&
                              strcmp(uid_sink_name, host.name) == 0 && uid_sink_row == first &&
                              uid_sink_row->net_dev != &host;
    iface_stat_update(&host, false);
    bool wrong_device_detached = !first->active;
    bool child_binding_preserved = first->active && first->net_dev == &child;
    assert(iface_stat_list_lock == 0);

    /* No collision: a retained old-name row misses packets under a new name. */
    memset(pool, 0, sizeof(pool)); allocations = 0; iface_stat_list = NULL;
    host.name = "before0"; addr.ifa_label = host.name;
    iface_stat_create(&host, &addr);
    first = iface_stat_list;
    host.name = "after0";
    iface_stat_update_from_skb(&packet, &par);
    bool renamed_packet_missed = first->net_dev == &host && first->active &&
                                 first->totals_via_skb.bytes[IFS_RX] == 0;
    iface_stat_update(&host, false);
    bool renamed_binding_detached = !first->active && first->net_dev == NULL;
    assert(iface_stat_list_lock == 0);
    printf("{\"same_name_devices_share_one_row\":%s,"
           "\"second_create_rebinds_active_row\":%s,"
           "\"packet_for_first_device_updates_other_binding\":%s,"
           "\"uid_call_boundary_discards_device_identity\":%s,"
           "\"unregister_first_device_detaches_other_binding\":%s,"
           "\"unregister_first_device_preserves_other_binding\":%s,"
           "\"renamed_device_packet_misses_old_row\":%s,"
           "\"renamed_device_binding_detached\":%s}\n",
           shared_row?"true":"false", rebound?"true":"false",
           packet_wrong_binding?"true":"false", uid_name_only_sink?"true":"false",
           wrong_device_detached?"true":"false", child_binding_preserved?"true":"false",
           renamed_packet_missed?"true":"false", renamed_binding_detached?"true":"false");
    return 0;
}
'''


def run_harness(functions):
    compiler = shutil.which('cc')
    if not compiler:
        raise ValueError('Host C compiler cc is required')
    text = PREAMBLE + functions + MAIN
    environment = build_environment(os.environ)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        source, binary = root / 'namespace-audit.c', root / 'namespace-audit'
        source.write_text(text)
        built = subprocess.run([compiler, '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
                                str(source), '-o', str(binary)], capture_output=True, text=True, timeout=30, env=environment)
        if built.returncode:
            raise ValueError('Host audit compile failed: ' + built.stderr[:4000])
        result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=10, cwd=root, env=environment)
        if result.returncode:
            raise ValueError('Host audit contract assertion failed: ' + result.stderr[:2000])
        return {'host_compile_passed': True, 'host_execution_passed': True,
                'harness_sha256': sha(text.encode()), 'extracted_functions_sha256': sha(functions.encode()),
                'observations': json.loads(result.stdout)}


def audit(source):
    data, candidate, row = verified_source(source)
    text = data.decode()
    original_functions = extract_functions(text)
    manifest_path = ROOT / 'ports/stock-arm32-droidspaces/qtaguid-passive-cleanup-edits.json'
    edits = json.loads(manifest_path.read_text())
    recorded_candidate = json.loads((ROOT / 'config/stock-arm32-qtaguid-passive-candidate.json').read_text())
    if sha(manifest_path.read_bytes()) != recorded_candidate['edits_sha256']:
        raise ValueError('Candidate recipe differs from recorded source review')
    evidence = json.loads((ROOT / recorded_candidate['immutable_ci_evidence']).read_text())
    if evidence['overall_run_conclusion'] != 'success' or not evidence['qtaguid-probe']['object_probe_passed']:
        raise ValueError('Expected successful immutable candidate compile evidence')
    if any(edit['file'] != 'net/netfilter/xt_qtaguid.c' for edit in edits):
        raise ValueError('Namespace audit only accepts edits to verified staged xt_qtaguid.c')
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        target = root / row['path']; target.parent.mkdir(parents=True); target.write_bytes(data)
        changes = apply(root, edits)
        current = target.read_text()
    if changes != evidence['qtaguid-probe']['candidate_lifetime_source_edits']:
        raise ValueError('Candidate source hash chain differs from actual compiled candidate')
    current_functions = extract_functions(current)
    unchanged = {name: extract_function(text, name) == extract_function(current, name)
                 for name in FUNCTIONS if name != 'iface_stat_update'}
    # Examine the actual tag-tree function too, but do not pretend the host
    # call-boundary stub above executed the real rbtree/permissions implementation.
    tag = extract_function(current, 'if_tag_stat_update')
    static_facts = {
        'tag_tree_lookup_still_name_only': 'iface_entry = get_iface_entry(ifname);' in tag,
        'global_proc_directory_is_in_init_net': 'proc_mkdir(module_procdirname, init_net.proc_net)' in current,
        'uid_conversion_uses_init_user_ns': 'make_kuid(&init_user_ns, uid_int)' in current,
    }
    fixture = ROOT / 'tests/fixtures/qtaguid-namespace-original.c'
    if extract_functions(fixture.read_text()) != original_functions:
        raise ValueError('Offline fixture differs from verified original functions')
    return {'scope': __doc__.strip(), 'repository': candidate['repository'], 'commit': candidate['commit'],
            'verified_original_file': row, 'combined_candidate_edits_sha256': sha(manifest_path.read_bytes()),
            'candidate_source_changes': changes,
            'candidate_compile_evidence': recorded_candidate['immutable_ci_evidence'],
            'candidate_compile_run_url': evidence['run_url'], 'functions_executed': list(FUNCTIONS),
            'identity_paths_unchanged_by_lifetime_candidate': unchanged,
            'static_facts_not_runtime_validation': static_facts,
            'original_source': run_harness(original_functions),
            'passive_cleanup_candidate': run_harness(current_functions),
            'limitations': ['Host namespace labels only, not real network namespaces or kernel scheduling.',
                           'Allocation, stats, locks, IP parsing and UID sink are instrumented contracts, not kernel implementations.',
                           'The actual UID call boundary is executed; real tag-tree/permission logic is examined statically only.',
                           'Counterexamples establish remaining identity hazards, not an observed board failure or a validated fix.'],
            'offline_fixture': {
                'path': str(fixture.relative_to(ROOT)), 'sha256': sha(fixture.read_bytes()),
                'license': 'GPL-2.0, original Google copyright header retained',
                'scope': 'Exact original selected function bodies only; fixture hash and selected-function hash are both checked. Full-source provenance is checked by the audit CLI, not reproduced by the offline fixture alone.'},
            'namespace_fix_applied': False, 'kernel_feature_enabled': False,
            'runtime_tested': False, 'ready_for_flash': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True, help='Original pinned xt_qtaguid.c, never an edited copy')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = audit(args.source)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
