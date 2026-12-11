# Stock-derived S905L3/P291 ARM32 kernel — build/static-fit candidate

## Executed result

- Successful build and boot fit: https://github.com/amirmasoud15/3/actions/runs/48349364813
- Recipe commit: `ec9d87acea0506ce847468aa0942938dafcd5742`.
- Upstream kernel: `LineageOS/android_kernel_amlogic_linux-4.9` at `f90a00481e81b9ac4ebeabb8e706a87e25249890` (4.9.337). This is **not the exact stock 4.9.113 source**.
- Droidspaces reference: `ravindu644/Droidspaces-OSS` at `0fbda4015a33543162269fd229e08634934d2297`.
- Architecture verified against the built vmlinux: **ELF32, little-endian, EM_ARM**, not an ARM64 kernel running 32-bit Android.
- zImage: **9,967,232 bytes**; SHA256 `b8c7c9128576cd69b1456e6bfebe3b33f0e019623be6682d87bc6874f2429741`.
- Reconstructed whole boot usage (including padding): **11,636,736 bytes** of **16,777,216 bytes**, leaving **5,140,480 bytes**. Nothing was truncated or repartitioned.
- Original ramdisk, multi-DTB contents, uImage load/entry addresses and Android boot load addresses retained. The privately reconstructed image was read back and then deleted in CI. No stock/private ramdisk, DT or complete boot is published.
- In-tree modules compiled; matching module binaries are **not included in this public candidate**. `Module.symvers` is symbol metadata, not loadable modules.

## Actual extracted-config comparison

Stock authority is pinned by both boot and embedded-config SHA256. The extracted stock config contains **4,516 symbols**.

| Compared against stock | Shared symbols | Equal shared | Changed shared | Stock-only | Source-only |
|---|---:|---:|---:|---:|---:|
| Expanded upstream meson64_a32 default | 4,054 | 3,806 | 248 | 462 | 282 |
| Stock-fed olddefconfig after GXLX table recovery | 4,498 | 4,497 | 1 | 18 | 62 |
| Actual final container build configuration | 4,500 | 4,482 | 18 | 16 | 97 |

Percent equality only within shared symbols is respectively 93.883%, 99.978%, and 99.600%. **These percentages do not establish equal source, working hardware, or module ABI compatibility.** Stock-only/source-only entries are not counted as equal. Reports include individual symbols and string-value hashes. Public configs redact arbitrary strings and must not substitute for the original extracted build input.

## Applied compatibility work

The workflow starts from the verified embedded **stock config**, not the upstream defconfig. It resolves and asserts the requested applicable 4.9 namespace, cgroup, resource-controller, seccomp, overlay, device and networking options, plus ARM32, Binder and SELinux assertions.

- Recovered GXLX pinctrl numeric tables through the existing bounded stock-table tool; original DT left unchanged. This is not proof of board pin behavior.
- Explicit vendor reset and video/analog-clock providers selected; no dummy linker stubs or driver deletions.
- Frame-pointer unwinder selected because this source prohibits its EABI unwinder together with function-graph tracing. Stock's original combination cannot simply be copied. The vendor `AMLOGIC_USER_FAULT` diagnostic option becomes disabled by this tree's unwinder choice; this is an explicit remaining config difference, not hardware parity.
- Bounded unsigned-long workqueue-mask expression correction for modern GCC.
- Equivalent GNU assembler section-flag syntax for processor tables and ARM32 decompressor; allocation/execution flags retained.
- Droidspaces cgroup noprefix aliases adapted to this tree's `kernel/cgroup.c`, including creation failure rollback and mirrored removal of dynamic aliases.
- Droidspaces qtaguid panic patch reviewed but inapplicable: this source has no xt_qtaguid driver. Stock Android network-accounting parity remains unverified.

Exact source edits, requested feature fragment and semantic mappings are in `ports/stock-arm32-droidspaces/`. CI writes redacted source-edit hashes, extraction provenance and effective config checks.

## Not flash-ready / remaining gates

**No physical device was written or tested.** This is a successfully compiled and statically size-checked candidate, not a verified board port or a promise of full Droidspaces support.

Before any installation plan: validate boot console/recovery, active board DT, RAM/eMMC, HDMI/audio/video, Wi-Fi/BT/remote and suspend; inventory external proprietary modules and rebuild/package compatible modules; check Android accounting/Binder/security integration, root and SELinux policy, cgroup mounts and actual Droidspaces containers. Existing stock modules must not be assumed compatible with 4.9.337. Namespaces/config support does not establish that future systemd releases work; newer systemd versions require additional backports on 4.9.

Public candidate and reports are under `deliverables/stock-arm32/` at publication commit `0ee0a8b`. Only the standalone zImage and an explicit allowlist of non-private reports were published. **The zImage is not a boot partition image and must not be flashed directly.**
