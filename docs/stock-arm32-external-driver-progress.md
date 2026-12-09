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

Pins, blob/archive hashes, make variables and source edits: `ports/stock-arm32-droidspaces/external-probes.json`. Curated discovery/results: `config/stock-arm32-driver-sources.json`. Latest CI metadata (may advance after this snapshot): `config/stock-arm32-kernel-build.json`.

## Remaining algorithm and platform gaps

The pinned Khadas `tb_modules` tree supplies a GPL wrapper but links an already-built ARM32 `tbff_fwalg_20190319.o_shipped`; complete algorithm source was not present. A searched HDR10 algorithm directory supplies only Kconfig/Makefile, not an implementation. The target kernel has a built-in HDR tone-mapping implementation, but that alone does not establish behavioral equivalence to the stock `hdr10_tmo_alg` module. Neither algorithm has been silently replaced with a dummy or removed from the required hardware parity scope.

Even after all source probes pass: inspect Android Wi-Fi/vendor command compatibility (the current Wi-Fi candidate is not an approved Android replacement), firmware and device-tree/reset/pinctrl contracts; validate a recovery path; then conduct explicitly authorized boot, GPU, codec/HDR, display/audio, Bluetooth remote, suspend/resume and STA+hotspot tests on the board. Droidspaces runtime and Android accounting also remain unverified.

No external module is installed, loaded or packaged for flashing by these probes. No physical partition was written. **`ready_for_flash=false`; stock hardware equivalence is not established.**
