# S905L3/P291 stock-functionality device port

## Goal and source tracking

Preserve all observed stock hardware/userspace functionality while adding applicable Droidspaces container support. This is a development goal, **not an achieved 100% compatibility claim**.

The GitHub integration rejected creation of an upstream fork with HTTP 403. No separate fork exists. Instead this repository tracks `kernel/stock-arm32-source` as an exact Git submodule pin and tracks bounded, reviewed source changes under `ports/stock-arm32-droidspaces/`. The source is related 4.9.337, not the exact 4.9.113 stock tree. Looking up the stock short SHA `209e59b9` in the selected upstream repository returned no commit; that does not prove it is unavailable everywhere.

Do not mistake the unmodified submodule for a finished port. The workflow applies the separate overlays, reconstructs GXLX pinctrl tables from the verified original stock authority and starts the configuration from the embedded stock config. It validates requested options and whole-boot fit for each build.

## Changes in this follow-up

- Moved the independent vendor `AMLOGIC_USER_FAULT` diagnostic out of the mutually exclusive ARM unwinder choice, preserving it alongside frame-pointer unwinding and function-graph tracing. This avoids accepting a lost stock diagnostic merely to get a successful link.
- Added collection of actual built ARM32 relocatable `.ko` files, their SHA256 and allowlisted modinfo (including vermagic/dependencies). An archive contains only these newly built modules; not raw boot/config/DT/ramdisk or the private dump.
- Compared newly built module names against the recorded 62-file stock vendor inventory. A name match is not ABI compatibility. Missing vendor counterparts remain blockers rather than being treated as covered by a successful kernel build.
- Added explicit unresolved compatibility gates in `ports/stock-arm32-droidspaces/compatibility-gates.json`.
- Added a read-only on-device evidence script. It collects kernel release, board DT ID if readable, loaded module names/dependencies, module versions, hashes of available module files, and peripheral driver IDs. It does not request root, reboot, mount, flash, export raw partitions/config/DT or collect accounts, serials or MAC addresses. Transferring the script creates only a temporary script file on the device; diagnostics themselves do not change device settings.

Previous public candidate and comparison URLs remain pinned to their previous publication commits. A rebuild is not automatically approved for flashing, and its module archive must not be blindly copied into vendor.

## Evidence needed from the physical device

Exit recovery via **Reboot system now**, not wipe/factory reset, and use the currently working stock/reference Android environment. If the current OS is a replacement system, identify that when sharing evidence: the running kernel/modules may still be stock, but it must not be assumed.

Windows CMD, one line (network ADB must already be enabled):

```cmd
curl.exe -fL "https://raw.githubusercontent.com/amirmasoud15/3/arena/f2a80eb2-3/tools/collect_stock_kernel_evidence.sh" -o stock-kernel-evidence.sh && adb connect 192.168.1.19:5555 && adb push stock-kernel-evidence.sh /data/local/tmp/stock-kernel-evidence.sh && adb shell sh /data/local/tmp/stock-kernel-evidence.sh > stock-kernel-evidence.txt
```

The report is saved on the PC. Permission errors mean incomplete evidence, not absent hardware. Review it before sharing. This does not upload the user's `/ddbr` backup or make it public. No need to decompress the full physical backup for this collection.

## Gates still blocking a stock-equivalence claim

1. Exact active DT and peripheral driver identification.
2. Source and ABI compatibility of active proprietary/vendor GPU, video, Wi-Fi and BT modules; never force-load or just edit vermagic.
3. Android qtaguid accounting compatibility; its driver is absent in this related source.
4. Reset register behavior and GXLX pinctrl runtime validation.
5. Review of unrelated-board default drivers against their actual probe/DT behavior; do not assume enabled means harmless or disable blindly.
6. Controlled board testing: recovery/rollback, boot, RAM/eMMC, HDMI, audio, GPU, video decode, Ethernet, Wi-Fi/AP concurrency, BT, remote, USB, thermal, suspend/resume and stability.
7. Actual Droidspaces/root/SELinux/cgroup/storage/network testing. nftables core alone is not a complete nft backend; future systemd versions may need backports.

SD-update and ADB-sideload menu entries alone do not prove custom ZIP signature acceptance, RAM-only boot or SD-card boot. Do not write to internal boot until the recovery/rollback method is validated.
