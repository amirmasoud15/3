# ARM32 external-driver engineering: actual results

## Current verified checkpoint: all four external source probes pass

**Completed successful run:** https://github.com/amirmasoud15/3/actions/runs/48397773942 . The complete ARM32 kernel build, stock-layout whole-boot fit, and all Bluetooth/Mali/media/Android MT7668 source probes passed. There are **32 actual external ARM32 module files**, corresponding by filename to **26/28 active stock module names (92.9%)**. The two uncovered active names are `tb_detect` and `hdr10_tmo_alg`.

Android Wi-Fi `wlan_mt76x8_sdio.ko` is 1,941,436 bytes, SHA256 `0dcd32d36ed9c3603c96110ec0fdb97ca345871a0e9ed1254a5d1414bdefa49c`; all **182** versioned imports match the exact build's kernel exports. No missing exports or undefined link diagnostics were recorded. Bluetooth, Mali and all 29 media modules also passed their static CRC/link checks. Whole-boot static fit leaves 5,136,384 bytes spare; this is not a boot test.

**92.9% is a build-filename coverage metric, not project completion or working hardware percentage.** Android vendor/HAL behavior, firmware, STA+hotspot, suspend/resume, GPU/codec output, board boot and recovery remain untested. QTAGUID original source, a narrow detach candidate and a passive mandatory-cleanup extension now pass isolated real-object compile and symbol-name preflights, but is not enabled, linked into the kernel or runtime validated. `ready_for_flash=false`; no physical partition was written.

Immutable probe metadata: `config/arm32-probes/48397773942.json`. Reproduce the percentage without binaries:

```sh
python3 tools/arm32_driver_coverage.py --build-report config/arm32-probes/48397773942.json --output /path/to/coverage.json
```

The following sections retain the prior failed probes and exact corrective work as engineering history; their earlier counts and pending states are superseded by this checkpoint.

## Completed probe, not a hardware release

Run https://github.com/amirmasoud15/3/actions/runs/48367160823 built the complete native ARM32 kernel and passed the stock-layout boot-size fit check. It then compiled external sources against that exact configured output:

| Family | Actual result | Static module CRC/link checks |
|---|---|---|
| Bluetooth, exact stock release-string candidate | `btmtksdio.ko` built | Pass |
| Mali Utgard API900 / meson_bu | `mali.ko` built | Pass |
| Companion media source, GXLX/GXLX2 listed | 29 modules built, including decoder, encoder, demux and media-clock modules | Pass, including sibling-module exports |
| MT7668 Wi-Fi, experimental LibreELEC port | Failed on two misleading-indentation diagnostics in `nic/nic.c` | Not reached |

There are **31 external module files compiled**, corresponding by filename to **25 of 28 active stock module names**. This is a source/build-coverage observation, **not 25 working hardware features or a compatibility percentage**. The remaining active names are `wlan_mt76x8_sdio`, `tb_detect`, and `hdr10_tmo_alg`.

Static CRC checking compares newly rebuilt imports against the new kernel plus exports of modules built in the same family. It neither makes old stock binaries compatible nor checks every Android ioctl, shared buffer, firmware command, electrical reset or power-state transition. Old stock modules remain CRC-incompatible with the separately audited build 48357927694.

## Changes supported by actual failures

- Bluetooth: supply the real generated target `autoconf.h` required by the upstream Makefile. Do not force its MediaTek-only two-argument wakeup-source API backport into the target kernel; use the target configuration and existing one-argument source path instead. Wakeup functionality was not stubbed out.
- Media: reject the `media-pie` candidate after real DMA allocator and V4L private-data API failures; pin the companion media tree instead. Do not suppress incompatible pointer/integer checks or invent compatibility structures.
- Wi-Fi: preserve a verified upstream internal dangling example-config symlink during safe extraction. After reaching actual compilation, correct only the extra indentation of queue insertion and pointer clearing outside a single-statement `if`. The source edit is exact-context checked, whitespace-only and locally verified against the hash-pinned source. All compiler checks remain enabled. Retry outcome is not yet known.

The completed 31-module probe snapshot is preserved independently of the mutable latest build report in `config/arm32-probes/48367160823.json`.

Pins, blob/archive hashes, make variables and source edits: `ports/stock-arm32-droidspaces/external-probes.json`. Curated discovery/results: `config/stock-arm32-driver-sources.json`. Latest CI metadata (may advance after this snapshot): `config/stock-arm32-kernel-build.json`.

## Remaining algorithm and platform gaps

The pinned Khadas `tb_modules` tree supplies a GPL wrapper but links an already-built ARM32 `tbff_fwalg_20190319.o_shipped`; complete algorithm source was not present. A searched HDR10 algorithm directory supplies only Kconfig/Makefile, not an implementation. The target kernel has a built-in HDR tone-mapping implementation, but that alone does not establish behavioral equivalence to the stock `hdr10_tmo_alg` module. Neither algorithm has been silently replaced with a dummy or removed from the required hardware parity scope.

Even after all source probes pass: inspect Android Wi-Fi/vendor command compatibility (the current Wi-Fi candidate is not an approved Android replacement), firmware and device-tree/reset/pinctrl contracts; validate a recovery path; then conduct explicitly authorized boot, GPU, codec/HDR, display/audio, Bluetooth remote, suspend/resume and STA+hotspot tests on the board. Droidspaces runtime and Android accounting also remain unverified.

No external module is installed, loaded or packaged for flashing by these probes. No physical partition was written. **`ready_for_flash=false`; stock hardware equivalence is not established.**

## Android Wi-Fi follow-up

The LibreELEC candidate subsequently failed in run 48369117088 on undefined `abd123` DFS identifiers and two real address-of-pointer `memcpy` overreads. It is not the current replacement candidate. Do not switch off DFS or compiler checking just to pass this source.

The current pinned candidate is `khadas/android_hardware_wifi_mtk_drivers_mt7668@43357a9d8d9bc2f44b89a0ef5775f5e6f122d766`, built from its original `drv_wlan/MT6632/wlan` directory with original SDIO and chip-family settings. It matches SDIO 037a:7608 and the stock module name, and contains Android vendor command registration. This is better platform provenance, not proof of stock equivalence.

Two shared memory-copy bugs are repaired: C array parameters decay to pointers, so copy from `au2XSTS` / `ucBssId`, not `&au2XSTS` / `&ucBssId`. The transfer lengths and destinations are unchanged. A compiled-and-executed C regression checks the actual replacement statements copy the caller's 24-byte PFMU data and six-byte MAC, with `-O2 -Wall -Wextra -Werror`. This is not a kernel/hardware test.

Run https://github.com/amirmasoud15/3/actions/runs/48378583575 rebuilt and CRC/link-checked the same 31 Bluetooth/Mali/media modules, but the Android Wi-Fi candidate stopped at two queue-lookup indentation warnings promoted to errors. Unique-context whitespace-only corrections are now pinned and verified on the actual source. Retry https://github.com/amirmasoud15/3/actions/runs/48381117231 passed these earlier compilation sites and recorded the next API mismatches described below; Wi-Fi is still not counted as built.

Vendor make processes now receive an explicit build-environment allowlist: fetch credentials such as GH_TOKEN and Actions runtime tokens are not passed to make. This is a reduction in inherited secrets, not a filesystem or network sandbox. The metadata publication step refreshes the clean checkout before generating its report; this avoids the previously observed stale-file rebase conflict.

Additional public-object preflight (`config/stock-arm32-algorithm-evidence.json`) verifies the TB candidate's Git blobs and ARM32 object architecture. Its three unresolved object imports are `printk`, `__gnu_mcount_nc` and `__aeabi_unwind_cpp_pr1`; the last is absent from the precisely identified reference kernel export table. This rules out blindly linking that prebuilt object. It is not repaired by supplying a dummy unwind function.

### cfg80211 API adaptation after actual run 48381117231

The three successful driver families again passed compile/CRC/link checks. Wi-Fi reached old `IEEE80211_BAND_*` names, the obsolete boolean `cfg80211_scan_done` argument and an always-false comparison of embedded FIFO storage against NULL. These are now addressed with exact, precondition-checked source edits:

- Map old band names to the real `NL80211_BAND_*` enums for kernels >= 4.7; no invented numeric constants.
- Introduce a small versioned adapter: kernels >= 4.8 get a real, zero-initialized `struct cfg80211_scan_info` with the caller's actual `aborted` value. Route all five existing STA/P2P call sites through it. Older kernels retain their original boolean call. No pointer cast, dummy callback or omitted notification.
- Remove only the impossible address-of-embedded-FIFO NULL comparison. Keep the existing checked `kfifo_alloc` return value and its real failure cleanup.

Executable host C tests check both scan completion states on old/new API models, including zero TSF fields; the full kernel compile remains the authority on actual header/API compatibility. Diagnostics now retain initial causes as well as final failures, instead of hiding first errors behind repeated later messages.

The next full native build is https://github.com/amirmasoud15/3/actions/runs/48383170419 . It completed with the later WMM errors described below. At that checkpoint the local suite had **460 tests, 57 skipped, no failures**. No board execution or partition write occurred.

## WMM, input-validation and progress-report follow-up

Run 48383170419 no longer reported the previous cfg80211/band failures, but stopped on two misleading-indentation errors in WMM information-element processing. Those assignments were reindented without changing any non-whitespace bytes or their original length-check/break semantics.

Run https://github.com/amirmasoud15/3/actions/runs/48385890747 used make `--keep-going` to compile other independent files after a failure, while preserving make's nonzero result and refusing module approval on any failure. The 31 Bluetooth/Mali/media modules again passed their checks. Wi-Fi exposed embedded-array address comparisons in three further files. These are repaired without disabling `-Werror`:

- Validate testmode payload presence and length through the six-byte MAC before accessing it. NULL, negative and truncated inputs are rejected; no demand for optional C tail padding.
- Validate the complete peer-update structure and its embedded 50-byte supported-rate list before peer state changes. Existing cfg80211 callers pass the complete update structure. Return the update structure size, not the unrelated add structure size.
- Remove impossible NULL tests on embedded arrays, retaining the valid-input HT capability update scopes and the hotspot blacklist call/rejection path. These edits do not claim a review or correction of the whole capability-negotiation protocol.
- Keep the real scheduled-scan match-array pointer check; remove only the impossible separate NULL comparison on an indexed array element.

Executable C regressions test zero/negative/truncated/complete testmode payloads, complete MAC bytes without tail padding, and peer-update/rate-list boundaries. Next build: https://github.com/amirmasoud15/3/actions/runs/48388566064 ; it subsequently completed successfully; the newer current checkpoint repeats that success. At the preceding checkpoint the local suite had **474 tests, 57 skipped, no failures**.

### What the percentage actually means

`python3 tools/arm32_driver_coverage.py --output /path/to/coverage.json` derives active **filename** coverage from one identified build report. A failed family, a partial `.ko`, or a missing/failed CRC or link check cannot increase the count. The denominator is the recorded 28 active stock names, not the total number of built files. At run 48385890747 the result remains **25/28 = 89.3% filename-build coverage**. `hardware_functionality_percent` and `project_completion_percent` are explicitly unknown (`null`), never inferred from compilation. See `config/stock-arm32-driver-coverage.json`.

### Android accounting discovery, not integration

Five real GPL Android-common 4.9 QTAGUID implementation/header files have now been found, pinned and Git-blob verified. They have **not** been installed into the kernel source or compile/runtime validated. `config/stock-arm32-qtaguid-source-review.json` records the pins and the remaining review.

The examined Droidspaces non-GKI patch unconditionally substitutes zero for live device counters in one proc display path. It is not blindly accepted as stock-equivalent accounting. Correct net-device lifetime handling, same interface names across network namespaces, UID/tag permission checks and live/accumulated statistics must be reviewed and tested before restoring this driver. No feature is claimed from merely finding source.

### Isolated QTAGUID compile and lifetime review

Recipe `3d429aa` starts an isolated real-source object probe in run
https://github.com/amirmasoud15/3/actions/runs/48391365563 . It completed successfully: both ELF32 EM_ARM objects compiled, the relocatable
link passed, and all 72 imported symbol names are present in the actual
`vmlinux`. The four baseline build-file hashes stayed identical and all staged
source files were removed. This does not restore the driver. The original bool-only, non-unloadable driver is **not**
misrepresented as an external `.ko`: no Kconfig/Makefile edits or feature
activation are performed. The probe compiles the two explicit built-in object
targets, combines them with a relocatable link and checks import names against
the actual ARM32 `vmlinux`. This is not a full kernel link, CRC validation or
runtime accounting test. It checks that `.config`, `vmlinux`, `Module.symvers`
and `zImage` retain their SHA256 hashes and removes the temporarily staged five
source files even on compile failure.

`config/stock-arm32-qtaguid-lifetime-review.json` records a separate pinned-source
review and a possible stale-reference sequence: addressed interface up → down
(the stash-only path retains active state) → rename while DOWN → unregister
under its new name. The reviewed name-only lookup can then miss the old entry;
the notifier has no rename case. The target kernel rejects renaming an UP
interface, so that impossible shortcut is explicitly excluded. A separate model
also demonstrates why identical interface names in different namespaces are not
safe device identities. These are static counterexamples, **not** a reproduced
board panic, a complete Linux event simulation or a validated fix.

The host regression model includes a normal down/unregister control case and
retains `fix_applied=false`, `runtime_reproduced=false` and
`ready_for_flash=false`. No speculative lifetime patch or unconditional
zero-live-counter workaround has been applied. UID/tag permissions, namespace
semantics, rename/unregister concurrency and real live/accumulated counters
remain integration gates.

Completed-checkpoint regression suite: **491 tests, 57 skipped, no failures**.
The discovery manifest retains its original pre-compile review scope; the
immutable run snapshot above is the authority for the later isolated compile.

## Candidate pointer-identity detach repair (not integrated)

The next isolated probe is run
https://github.com/amirmasoud15/3/actions/runs/48394795220 , recipe `ab9a305`;
it completed successfully. Both real ARM32 objects and the relocatable link
passed; all 72 imported names are present in `vmlinux`. The source edit hashes
match the reviewed candidate, all four baseline hashes are unchanged and staged
sources were removed. Immutable evidence: `config/arm32-probes/48394795220.json`. The original successful unmodified
source result remains preserved in `config/arm32-probes/48391365563.json`.

`ports/stock-arm32-droidspaces/qtaguid-lifetime-edits.json` contains exactly one
precondition-checked replacement of `iface_stat_update`. The five original
source files still have to pass their pinned blob/size/SHA256 checks **before**
this candidate edit is applied to temporarily staged sources. It changes neither
Kconfig nor Makefiles; QTAGUID remains absent from the built kernel image.

The candidate scans all active bindings for **cached net_device pointer identity**
under the existing `iface_stat_list_lock`, instead of looking up the notifier's
current interface name. Thus unregister can clear old-name aliases without
retiring a different device that happens to have the same name. It samples real
driver statistics once for all matching entries: DOWN stashes all four counters;
UNREGISTER accumulates all four and clears the matching active pointers. It
does not zero live counters or change the proc formatter/UID permission paths.

A second issue motivates deferring that stats callback until an active pointer
match is found. In the pinned target `net/core/dev.c`,
`rollback_registered_many` calls the initial `NETDEV_UNREGISTER` before
`ndo_uninit`, but `netdev_wait_allrefs` can later rebroadcast `NETDEV_UNREGISTER`.
The original QTAGUID update calls `dev_get_stats` even when no entry exists or
an entry is already inactive. The candidate avoids that callback after detach;
merely holding a net_device reference would not establish driver-private stats
lifetime. This is a source-order observation, not a reproduced device crash or
a proof covering every notifier/driver implementation.

Host tests compile and execute the **actual replacement C function** with
instrumented list/lock/stats contracts. They cover normal unregister,
DOWN/rename/unregister, multiple cached aliases, a distinct same-name device,
untracked devices, repeated notifications after simulated private teardown,
four nonzero counters, one sample per event and no repeated accumulation.
Mutation tests verify that the checks reject stopping after the first alias,
ignoring device identity, eagerly calling stats again and zeroing counters.
Separate fault-injection tests cover compile failure, timeout, staged-source
cleanup, token filtering, disallowed build-graph edits and image-hash changes.
These harness services are not the Linux scheduler, real spinlocks or a netns
runtime test.

**Still unresolved:** name-only create/reactivation and packet/tag accounting,
namespace proc visibility and permission policy, rename counter attribution,
possible duplicate totals across historical aliases, other callback ordering
and locking, and actual Android accounting/concurrent teardown stress. The
candidate only narrows cached-pointer detach hazards; it is not a complete
lifetime or accounting fix. See
`config/stock-arm32-qtaguid-detach-candidate.json`. No feature activation,
physical write or flash is authorized/performed; `ready_for_flash=false`.

Further enablement blocker found during review: the original root-writable
`passive` parameter makes all three interface notifiers return before handling
UNREGISTER. Pausing, removing a tracked device, then resuming can therefore
bypass the candidate detach function entirely. This candidate does not change
those guards. A mandatory-cleanup-versus-passive-accounting policy and real
parameter/event synchronization tests are still required; a successful isolated
compile must not be taken as permission to enable this driver.

Candidate-checkpoint full regression suite: **503 tests, 57 skipped, no failures**.
The earlier original-source and historical counterexample snapshots are retained
unchanged; the candidate compile is not runtime validation of those hazards.

## Passive-mode mandatory-cleanup candidate (not integrated)

Recipe `2d7388d` in
https://github.com/amirmasoud15/3/actions/runs/48397773942 extends the preceding
candidate; it completed successfully. Both real ARM32 objects and the
relocatable link passed, all 72 imported names are present in the actual
`vmlinux`, the three source-edit hashes match the reviewed chain, and all four
baseline hashes stayed unchanged. Staged sources were removed. Evidence:
`config/arm32-probes/48397773942.json`. It uses the combined,
exact-context `qtaguid-passive-cleanup-edits.json` recipe. The first edit is the
unchanged pointer-identity detach candidate, the second changes only the real
net_device notifier's passive guard, and the third documents the policy in the
original passive-parameter comment. Historical source/compile snapshots remain
unchanged.

**Policy:** passive continues to suppress UP/DOWN/other optional interface work,
proc output and packet/control tracking through their original paths. A real
net_device UNREGISTER must still take the mandatory final snapshot and retire
all matching cached pointers under the existing reader lock. No active match
means no driver stats callback. The final raw device snapshot can include
traffic while passive; this is explicitly **not a promise to freeze counters**.
It avoids silently discarding/zeroing the four final counters. Equivalent
Android accounting behavior is still an integration gate.

The IPv4/IPv6 *address* notifiers are unchanged. Mandatory device retirement
belongs to the checked net_device notifier registration, not to optional
address notifications. The UNREGISTER condition cannot be suppressed by either
observed passive value; this does not establish synchronization of all other
parameter/event paths.

Executable host C tests run the actual notifier and detach replacement bodies
together, including DOWN → pause → rename → UNREGISTER → resume, two pointer
aliases, an unrelated same-name device, passive-at-startup untracked teardown,
normal active events, all four final counters, and 128 duplicate notifications
with alternating passive values after simulated teardown. The same harness
rejects both the original unsafe guard and an overbroad change that resumes UP
or DOWN handling while passive. These tests use instrumented services, not real
kernel spinlocks, sysfs parameter writes, netns churn or board drivers.

`config/stock-arm32-qtaguid-passive-candidate.json` records the chained original
and edited source hashes, policy and remaining gates. The earlier record of the
passive bypass is historical evidence for the preceding candidate, not a claim
that this new candidate is runtime validated. Name-only reactivation, namespace
attribution/visibility, historical-alias counter duplication, UID/tag permissions,
callback/parameter concurrency and initialization rollback remain unresolved.
QTAGUID is still not enabled or linked into the kernel; `ready_for_flash=false`.

Passive-cleanup checkpoint: **513 tests, 57 skipped, no failures**. Active
module-filename build coverage remains **26/28 = 92.9%**; neither isolated
QTAGUID objects nor extra tests increase that count. Project-completion and
hardware-functionality percentages remain unknown, not inferred from builds.


## Source-bound namespace identity audit (no new kernel change)

The namespace follow-up now executes seven actual original-source function
bodies and their counterparts from the ARM32-compiled passive-cleanup candidate
with explicit host contracts. It reproduces same-name creation rebinding,
packet attribution to the other cached binding, device-identity loss at the UID
call boundary, and packet misses after a retained old name. It also confirms
that the candidate fixes the separate wrong-device/old-name detach behaviors in
these host scenarios. This is stronger source-bound evidence than the earlier
Python counterexample model, but **not a real Linux netns or board test**.

Tool: `tools/audit_qtaguid_namespace.py`. Results/provenance:
`config/stock-arm32-qtaguid-namespace-audit.json`. Exact original GPL function
fixtures allow offline regressions; the read-only dedicated host CI job verifies
the full pinned source and its candidate hash chain before repeating the audit.
No kernel input was changed, so this does not trigger or claim another ARM32
kernel build.

Before changing keys, the design must resolve Android proc visibility,
consistent live-device identity across creation/packet/tag paths, historical
counter attribution and namespace destruction. A bare namespace pointer, a
reusable namespace inode number, or a permanent namespace reference is not by
itself a safe fix. Dropping container traffic or bypassing UID permissions is
not an accepted shortcut. Detailed gates and reproduction:
`docs/stock-arm32-qtaguid-namespace-plan.md`.

Filename-build coverage remains **26/28 = 92.9%**; project/hardware percentages
remain unknown. No namespace fix has been applied and QTAGUID remains disabled
and absent from the kernel image; `ready_for_flash=false`.


The dedicated source-bound host audit completed successfully in
https://github.com/amirmasoud15/3/actions/runs/48410301802 (recipe `3372d3d`),
including the in-CI JSON equality assertion against the committed audit report.
Independent artifact download was unsuccessful; no separate byte-for-byte
artifact verification is claimed. CI evidence:
`config/qtaguid-audits/48410301802.json`. This confirms reproduction of the
recorded counterexamples, not resolution of namespace accounting or hardware
validation.

Namespace-audit checkpoint full regression suite: **521 tests, 57 skipped, no
failures**. Successful counterexample tests are not fixed-namespace claims.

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
