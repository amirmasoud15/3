# ARM32 external-driver engineering: actual results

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

The next full native build is https://github.com/amirmasoud15/3/actions/runs/48383170419 . Its result is not known at this checkpoint. Local suite: **460 tests, 57 skipped, no failures**. No board execution or partition write occurred.
