# QTAGUID interface identity: source-bound counterexamples and next gates

## Scope

This is an engineering audit, **not a namespace patch or a device runtime test**.
The last successful ARM32 candidate remains run
https://github.com/amirmasoud15/3/actions/runs/48397773942 . QTAGUID is still not
enabled or linked into the kernel. No driver was installed/loaded and no flash
or other physical write was performed; `ready_for_flash=false`.

`tools/audit_qtaguid_namespace.py` verifies the original full `xt_qtaguid.c`
against the reviewed size, Git blob and SHA256 before extracting functions. It
applies the passive-cleanup candidate to a temporary copy and verifies the full
source-edit hash chain against that actual successful ARM32 build. It does not
modify the input source, the kernel tree, configuration or compiled kernel.

The audit compiles and executes seven **actual source functions** with host
contracts for allocation, lists, locks, stats, IP parsing and the UID call sink:
`get_iface_entry`, `_iface_stat_set_active`,
`iface_check_stats_reset_and_adjust`, `iface_stat_create`, `iface_stat_update`,
`iface_stat_update_from_skb`, and `account_for_uid`. The real UID/tag-tree
implementation is inspected statically, not executed by the sink stub. Device
namespace labels are host test labels, **not** Linux `struct net`, `setns`, or
real container interfaces. These distinctions apply to all results below.

Offline regression fixtures retain the original GPL-2.0/copyright header and
exact extracted function bodies. Both the fixture and selected-function hashes
are checked. A fixture alone does not reproduce the full-source provenance;
the source-bound CLI and read-only CI job perform that check against the public
pinned original file.

## Observed host-contract behaviors

The original source is Android common commit
`e02de2714d2e48feaa849547079f4dc9d2d1c264`.
The candidate is the exact three-edit passive-cleanup recipe already compiled
for ARM32. See `config/stock-arm32-qtaguid-namespace-audit.json`.

| Executed source scenario | Original | Passive-cleanup candidate |
|---|---|---|
| Create two distinct addressed devices named `eth0` | One row; second create replaces its active device pointer | Same unresolved behavior |
| Account a packet from the first device after that replacement | Its bytes update the row now bound to the second device | Same unresolved behavior |
| Pass that packet through `account_for_uid` | Device identity becomes just an interface-name argument at the instrumented UID sink | Same unresolved call-boundary behavior |
| Unregister the first device | Can deactivate the row bound to the other same-name device | Pointer-identity cleanup preserves the other binding |
| Rename a device while down, then account a packet under its new name without re-creation | Retained old-name row is not found | Same unresolved behavior |
| Unregister that renamed device | Old-name cached binding remains active | Pointer-identity cleanup retires it |

This confirms the cleanup improvement **and** its limits. It does not establish
full kernel scheduling behavior, a board panic, a permissions exploit or Android
stats equivalence. The audit is deliberately allowed to record unresolved
hazards as `true`; an all-green host test suite means the counterexamples were
reproduced, **not** that namespace accounting is fixed.

Static inspection also confirms that the actual tag-tree update still does a
name-only lookup, that the module-level proc directory is created under
`init_net.proc_net`, and that UID conversion uses `init_user_ns`. These facts
need a coherent Android/container policy; they are not automatically defects or
proof of an access-control bypass.

## Requirements before an identity patch is accepted

1. **Choose the ownership/visibility contract explicitly.** Decide whether host
   Android stats aggregate container traffic, whether each network namespace has
   a private view, and how identical names are represented without breaking
   Android's existing proc parsers. Do not silently restrict all tracking to
   `init_net` or hide container devices to make tests pass.
2. **Use device identity consistently.** Creation/reactivation, IPv4/IPv6
   events, packet counters, UID/tag updates and unregister must use compatible
   keys. Merely fixing unregister or adding a namespace check in one caller is
   insufficient. Existing in-flight updates on inactive entries are intentional
   source behavior and cannot simply be dropped without a replacement policy.
3. **Separate history from live bindings.** Define reset/rename/reuse semantics,
   including multiple historical names referring to one device, so a final
   device snapshot is not double-counted. Preserve all four nonzero counters.
4. **Prove namespace ownership and destruction.** A cached bare `struct net *`
   can become stale; using only a namespace inode number risks reuse; retaining
   a namespace reference forever for permanent history can prevent teardown.
   A per-net state/lifetime design needs explicit destruction and reader rules,
   not a cosmetic namespace field.
5. **Preserve UID/permission semantics.** Keep real kernel kuid/kgid mappings and
   the original permission checks unless a separately reviewed policy requires
   change. Namespace-local root must not gain host-wide access just because the
   interface key changes. Current code uses initial-user-namespace conversion;
   no blanket permission relaxation or hardcoded UID substitution is acceptable.
6. **Test real concurrency after compile preflight.** Required cases include
   same names in two namespaces, rename/reuse, IPv4/IPv6 address churn, concurrent
   stats readers and tagging, passive toggles, duplicate unregister, namespace
   teardown, allocation/initialization failure rollback, and driver-private stats
   teardown. Use kernel stress/lockdep/KASAN where feasible, then compare real
   Android traffic accounting and Droidspaces behavior with a recovery plan.

No identity/lifetime design has passed these gates yet. The next safe code step
is a coherent binding/history prototype with explicit namespace ownership, not
an isolated name-to-pointer substitution that drops traffic or leaks namespaces.

## Reproduction

With the five reviewed original files prepared (see the pinned source-review
manifest), run:

```sh
python3 tools/audit_qtaguid_namespace.py \
  --source .cache/arm32-verified-source/qtaguid/net/netfilter/xt_qtaguid.c \
  --output /path/to/qtaguid-namespace-audit.json
python3 -m unittest discover -s tests -p test_qtaguid_namespace_audit.py -v
```

The dedicated `QTAGUID source-bound host identity audit (not kernel runtime)` CI
workflow fetches only verified public source blobs, runs offline regressions,
repeats the original/candidate host audit and compares its result to the recorded
report. It has read-only repository permissions and does not rebuild/enable the
kernel or publish driver binaries.

Active module-filename build coverage remains **26/28 = 92.9%**. This audit does
not increase that metric. Project-completion and hardware-functionality
percentages remain unknown.


## Completed host-CI checkpoint

https://github.com/amirmasoud15/3/actions/runs/48410301802 completed successfully
from recipe `3372d3d`. The five public source blobs were verified, host C
counterexamples were reproduced, and the CI job passed its parsed-JSON equality
assertion against the committed audit report. Provenance and committed-report
SHA256: `config/qtaguid-audits/48410301802.json`. An independent artifact download
failed at the external blob-storage endpoint; no separate byte-for-byte artifact
verification is claimed. This was not another ARM32 kernel build and did not
apply a namespace fix.

## QTAGUID binding/history prototype (host-only, not a namespace fix)

A host-only C model separates live binding identity (device cookie + generation)
from history rows. Experiments: `experimental/qtaguid-ledger/`. Host prototype
probe: `tools/probe_qtaguid_ledger.py`; report `config/stock-arm32-qtaguid-ledger-prototype.json`.
Eight offline tests exercise same-name isolation, rename/reset counter
conservation, drain/close ordering, capacity/overflow rejection, generation reuse
and 131072 randomized transitions per mode. This proves finite model invariants
only, **not** Linux namespace lifetime, UID permissions, Android proc/HAL
compatibility or any kernel integration. `ready_for_flash=false`; coverage stays
26/28 = 92.9%.

## Binding/history design model is now a complete, CI-enforced oracle (all six gates)

The host-only C model in `experimental/qtaguid-ledger/` plus the offline tests in
`tests/test_qtaguid_ledger_prototype.py` now enforce a complete invariant set
covering the six pre-patch gates from the plan:
1. Namespace ownership/visibility: same names in two live namespaces stay
   isolated by epoch and device cookie (cross_namespace).
2. Consistent device identity across create/reactivation/packet/UID/tag/unregister
   expressed as one binding key + generation; old tickets finish in their acquired
   history row after rename or detach (identity, teardown).
3. History separated from live bindings: rename checkpoints the old row and starts
   a fresh one; explicit resets and 131072 randomized transitions conserve all four
   counters and never double-count (history, conservation).
4. Namespace ownership/destruction: stale epochs, reused bindings and closed
   namespaces never resurrect a binding; drain refuses new work and close refuses
   to erase live bindings or pending tickets; the manager epoch never wraps
   (teardown, generations, limits).
5. Permission semantics are explicitly out of scope for the model and must be
   preserved by any real patch (init_user_ns conversion, original permission
   checks, no blanket relaxation).
6. Concurrency is modeled as serialized transitions with atomic, non-partial
   failure on capacity/overflow/decreasing-raw and rejected duplicate ticket
   completion (limits, generations).

The model is enforced in CI by `qtaguid-identity-model.yml`, which regenerates
`config/stock-arm32-qtaguid-ledger-prototype.json` and asserts parsed-JSON equality
with the committed report; it uploads the report as a NOT-KERNEL artifact. This
proves finite design invariants only, **not** Linux namespace lifetime, UID
permissions, Android proc/HAL compatibility or any kernel integration.
`ready_for_flash=false`; coverage stays 26/28 = 92.9%.

### Next unambiguous gate before any real patch
- Decide the ownership/visibility contract explicitly (gate 1): aggregation vs
  per-namespace private view, and how identical names are represented.
- Map each model invariant onto the exact `xt_qtaguid.c` paths (create, packet,
  tag/UID, unregister, proc) as one coherent edit set; run ARM32 compile/ld/name
  preflight, then the six gates plus real netns/board runtime before any enable.

## QTAGUID identity candidate: device-keyed interface lookups (real source step)

A real-source candidate now exists in
`ports/stock-arm32-droidspaces/qtaguid-identity-candidate.json` (8 correct-context
edits) that keys interface lookups by **device identity** (`net_dev`) while keeping
name-based lookup for proc/control paths. It maps the host ledger model's binding
invariant onto the actual `xt_qtaguid.c` paths: `get_iface_entry`, `iface_stat_create`,
`iface_stat_create_ipv6`, `iface_stat_update`, `iface_stat_update_from_skb`,
`if_tag_stat_update` and the `account_for_uid` call. Two interfaces that share a name
now keep distinct rows and counters, and a renamed device is still found by pointer.

This is a *design step*, not a finished fix. It deliberately does **not** decide the
ownership/visibility contract, add a per-net namespace list, handle stale-net
teardown, or relax permissions. `config/stock-arm32-qtaguid-identity-candidate.json`
records the resolved hazards and the gates still open. Offline tests:
`tests/test_qtaguid_identity_candidate.py`. The actual ARM32 object compile is run by
the `stock-arm32-droidspaces-kernel.yml` qtaguid-identity probe and recorded in
`reports/stock-arm32/qtaguid-identity-probe.json` (committed as
`config/stock-arm32-qtaguid-identity-probe.json`).

`ready_for_flash=false`; coverage stays 26/28 = 92.9%.
