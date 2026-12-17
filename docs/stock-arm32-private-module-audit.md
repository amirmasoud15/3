# Installed stock modules: private ZIP analysis

The user supplied `p291-modules.zip` through their connected Drive. The connector downloaded it into ignored `google_drive/` storage. Neither the ZIP nor module binaries are published, uploaded to Actions, executed or loaded. No Drive sharing permissions were changed. Parsing was offline/in memory, without expanding the entire archive to disk.

## Verified results

- ZIP contains 62 `.ko` files; every one parses as relocatable little-endian ELF32 EM_ARM.
- All 28 names in the user-reported loaded-module list are present.
- SHA256 of `wlan_mt76x8_sdio.ko`, `btmtksdio.ko`, and `mali.ko` matches the user's preceding live-device report.
- Stock module vermagic uses the generic string `4.9.y SMP preempt mod_unload modversions ARMv7`. This is not the exact `uname -r`, nor proof of version/ABI compatibility.
- Actual ARM32 `__versions` CRC records and undefined symbol tables were parsed. All 28 active modules have one or more CRC mismatches against the **previously published candidate's** `Module.symvers`.

## Precise reference and limits

The comparison reference is publication `0ee0a8b`, source recipe `ec9d87acea0506ce847468aa0942938dafcd5742`, kernel SHA256 `b8c7c9128576cd69b1456e6bfebe3b33f0e019623be6682d87bc6874f2429741`, build https://github.com/amirmasoud15/3/actions/runs/48349364813 . This is the original comparison reference; an exact newer-build comparison has now also been completed (below).

Latest follow-up build https://github.com/amirmasoud15/3/actions/runs/48357927694 succeeded, including its boot fit and inventory of seven newly built in-tree modules. Those modules are DDR window, AUCPU, GSPCA, Atheros and LCD modules, **not the active MediaTek, Mali and external codec chain**. Its complete `Module.symvers` was retrieved from that exact run with a checked manifest and audited independently. Its SHA256 is `a097ef767b7537f102476a7cddfa3dcf098ababd002d0438bd10f9d021584f30`, byte-identical to the earlier published reference. All **28/28 active stock modules still have CRC mismatches** against this exact newer build. See `config/stock-arm32-module-abi-latest.json` and `config/arm32-builds/48357927694/`.

| Active stock module | Versioned symbols | CRC mismatches in available reference exports | Symbols absent from reference Module.symvers |
|---|---:|---:|---:|
| wlan_mt76x8_sdio | 200 | 110 | 2 |
| btmtksdio | 122 | 75 | 1 |
| mali | 207 | 88 | 1 |
| decoder_common | 191 | 60 | 17 |

Every one of these requires stock `module_layout` CRC `0x81942506`; reference candidate exports `0xedae8030`. Wi-Fi also references `cfg80211_connect_bss`, absent from the reference symbol table. The old EABI unwind helper `__aeabi_unwind_cpp_pr1` is absent from the frame-pointer reference build. These are concrete reasons not to treat the published zImage as a drop-in stock replacement.

**Missing from the reference symbol table does not automatically mean missing from an entire possible runtime:** some media symbols are normally supplied by other external vendor modules. The report distinguishes missing exports from actual CRC differences in exports that are available. It does not mislabel all module-to-module references as absent kernel functionality.

CRC mismatch is a module version-check/ABI blocker; editing vermagic, substituting CRC numbers, force-loading, or implementing dummy stubs does not establish safe structure layouts, callbacks or runtime semantics. Matching CRCs alone would not establish complete hardware compatibility either.

## Artifacts and next engineering work

- `tools/audit_stock_module_abi.py`: read-only reproducible binary parser/comparator.
- `config/stock-arm32-module-abi-assessment.json`: curated per-active-module counts and reference identity; metadata only.
- Detailed import/CRC data stays in ignored `.cache/` analysis storage.
- Source discovery pins are in `config/stock-arm32-driver-sources.json`.

External-source probe run https://github.com/amirmasoud15/3/actions/runs/48363738860 compiled the API900 Mali candidate as actual ARM32 `mali.ko`. Bluetooth preparation/configuration, media API mismatches and Wi-Fi archive preparation prevented overall success; none was installed or loaded. The pinned retry fixes are recorded in `ports/stock-arm32-droidspaces/external-probes.json`.

Next: complete compile/link probes, inspect firmware/userspace contracts and then establish a controlled runtime test plan. A rebuilt module matching the new kernel CRCs does not make old stock binaries compatible. Preserve a validated recovery path before board tests. No installation or 100% compatibility claim is made.
