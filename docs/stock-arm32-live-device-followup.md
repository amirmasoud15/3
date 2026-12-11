# Live P291 evidence: narrowed device-port requirements

The user provided output of the read-only collection script. This is live evidence supplied by the user, not an agent-executed board test. A curated non-secret summary is in `config/stock-arm32-live-device.json`.

## Established by that report

- Running release `4.9.113`, architecture `armv7l`, platform `p291`, DT ID `gxlx2_p291_2g`.
- 28 loaded modules, including `wlan_mt76x8_sdio`, `btmtksdio`, `mali`, and the external Amlogic media/codec chain.
- Wi-Fi SDIO `037a:7608`, driver `wlan`; Bluetooth SDIO `037a:7668`, driver `btmtk_sdio`.
- Bluetooth module version `v0.0.1.13_2020092401` and srcversion; Mali srcversion and selected module SHA256 values.

This is stronger than an inventory of 62 available `.ko` files, but loading a module does not establish complete peripheral functionality. `/proc/modules` column four lists consumers/used-by, not the module's own direct imported dependencies. Likewise, Mali srcversion does not identify its userspace GPU API revision.

The reported running release lacks the suffix of the earlier audited original boot (`4.9.113-g209e59b9-dirty`). We must not silently equate those exact binaries. No new backup provenance/hash exercise is requested; analysis of the actual installed modules is the immediate next requirement.

## Source discovery already executed

The full recursive pinned kernel tree was inspected (GitHub returned `truncated: false`). No paths for the named MediaTek vendor drivers or matching external Mali/decoder module sources were found. Core DRM files named malidp are not a replacement for the loaded vendor `mali.ko`.

Pinned external candidates are recorded in `config/stock-arm32-driver-sources.json`:

1. `chewitt/MT7668` at `45794d38d1eb69fb5c120287c8fcf41c91731dbd`: its SDIO source explicitly matches `037a:7608` to MT7668 driver data. This is a relevant candidate, **not proof of matching stock driver version or Android firmware/vendor-command/suspend/AP behavior**. Its README describes an Android-to-LibreELEC port attempt.
2. `LineageOS/android_hardware_amlogic_kernel-modules_media-pie` at `87c3bf3e7f9fc152d023c4b555874dd38a816c89`: Makefiles include the named H.264/H.264 MVC and media clock module families, with other decoders and stream input present. Exact GXLX, ABI, firmware and userspace equivalence remain unverified.
3. `feryw/mt7668-bluetooth-mod` at `0b3cfd4b7d7a39ee33b590a5d380f63924a93940`: discovered source contains btmtk_sdio.c. Device ID table/version correspondence has not yet been accepted as matching the actual loaded Bluetooth module.

No external candidate has been blindly substituted, claimed compiled, or installed. Exact stock Mali source/API revision is still unresolved.

## Next evidence: actual module binaries, privately

Only the installed `/vendor/lib/modules/*.ko` files are needed for the immediate ELF/vermagic/imported-symbol/CRC inspection; not a full raw dump, not the entire backup, and no decompression of `/ddbr`.

Copying modules to the PC and creating a ZIP is read-only with respect to the device. Do not upload that ZIP to a public repository/release. User-provided binaries should be kept in ignored private analysis storage; only a curated metadata/compatibility report may enter Git.

A filename match or a matching device table is insufficient. Check ELF32 EM_ARM, actual vermagic, modversion CRCs against the new build, imported symbols and each vendor interface. Do not force-load, rename vermagic or emulate missing functions with stubs to make loading appear successful.

Until this chain is resolved and board/rollback/Droidspaces tests pass, `ready_for_flash` remains false.
