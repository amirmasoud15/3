# Stock-derived ARM32 device port source

`stock-arm32-source` is a Git submodule pinned to the exact upstream commit used by the build recipe. A new GitHub fork was requested but the integration returned HTTP 403, so no fork was created. Work is tracked in this repository, not falsely attributed to a fork.

Initialize with `git submodule update --init kernel/stock-arm32-source`. The pinned upstream checkout alone is NOT the device port: apply the bounded changes in `ports/stock-arm32-droidspaces/` and GXLX recovery exactly as `.github/workflows/stock-arm32-droidspaces-kernel.yml` does. That workflow verifies the same source tarball by SHA256 and uses the embedded stock config as input. Do not use the upstream default config as a replacement.

To obtain the same revision without cloning the ~1 GB upstream history, use `tools/fetch_arm32_kernel_source.sh`. It downloads the pinned codeload archive, verifies the recorded SHA-256 plus the reviewed `pinctrl-meson-gxl.c` hash, and unpacks into git-ignored `.cache/arm32-kernel/src`. Details and limitations: `docs/stock-arm32-kernel-source.fa.md`.

No claim of 100% stock equivalence is made. Exact stock source, external module ABI compatibility and physical device validation remain open gates. The submodule pin plus public overlays record source changes without copying hundreds of megabytes or publishing any private boot/ramdisk/DT/dump.

## Clean LineageOS 4.9.113 base for the Android 10/P291 work

A separate upstream submodule is available at `lineageos-4.9-android10/`, pinned to `LineageOS/android_kernel_amlogic_linux-4.9-pie@01f2925df36b70f0c250f9636ad811ee2d1e8bac` (Makefile version 4.9.113). Initialize it with `git submodule update --init kernel/lineageos-4.9-android10`. It is an unmodified upstream baseline, not a LineageOS 17.1 branch checkout or a completed GXLX2 device port. The branch selection rationale and remaining gates are in `docs/lineageos-4.9-kernel-baseline.fa.md`.
