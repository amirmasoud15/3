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

## Follow-up: video-module CPU dispatch and vendor module metadata

The same user-provided ZIP was re-read in the current offline audit (archive SHA-256 `b13f400329b1b3b9220d5ed3611459f90a24a02e2066964e913b306ab02a5092`). It remains in ignored Drive storage; no binary was loaded or copied into a release. A new SHA-256 check against user-supplied live-device evidence matched exactly for `wlan_mt76x8_sdio.ko` (`3141c9680ce23c0ef178aa76b031e03057bf9a8df761068c695b8d6cff7c9b0d`), `btmtksdio.ko` (`1d07495ec062deb5e1e5b3819bf41d9fd29fde4947e4978a78a5c2d461218992`), and `mali.ko` (`3e68b4a723030620b6471b4d359bc8d55585eb0ab68587e631fc66d5d0008a47`). This directly establishes those three ZIP members match the reported live files, but does not establish the archive's video modules match live-device hashes (no such hashes were provided).

- `vpu.ko` (SHA-256 `5c585fe465c3f88c3022f00d9859ae3f4644b533c0ba68507fa077284f235082`) is ARM32/ARMv7. Its local `vpu_init` disassembly compares CPU ID `0x2A` and branches to the acceptance path. The pinned ARM64 media source allow-list contains `0x22`, `0x28`, `0x26`, `0x29`, `0x2B`, but not `0x2A`. This is a source-vs-supplied-binary regression for GXLX2 HEVC encoder registration. The ZIP module's exact SHA was not matched to a per-device live hash, so do not claim it is the exact loaded `vpu.ko` from the factory vendor partition.
- `decoder_common.ko` (SHA-256 `8a8fbf753ab09af048a36eaf1b4607205a9b53fa297af60427f414f6ea28d7d5`) has a special GXLX2 (`0x2A`) branch in `hevc_wait_ddr`: after the newer-ID test, GXLX2 chooses the older DMC wait mask. The candidate source's `hevc_wait_ddr` simply adds bit 8 for `>= G12A` and lacks that exception. This proves a code-path difference, not its runtime effect on P291.
- `encoder.ko` (SHA-256 `b628369ad4bb22f90d465dd4c85f9acefa5b0f4f02eae7fcfb1563a293d2f515`) behaves differently by feature: its stock `select_ucode` routes IDs above `0x27`, including `0x2A`, to the G12A microcode index. The current external source does the same. Therefore a numeric `>= G12A` test is not globally wrong; comparisons must be validated per function.
- The supplied stock ZIP also carries meaningful `modules.dep` entries (e.g. H.264 decoder, encoder, and `vpu.ko` dependencies) and 208 `modules.alias` lines, including the SDIO aliases for WLAN/BT. The ARM64 vendor builder currently writes empty dependency lists and a comment-only alias file. Static stock-hardware inventory shows `/vendor/etc/init/hw/init.amlogic.media.rc` exists with explicit module-path entries, and the builder's RC reconciliation only comments out `insmod` commands for absent modules; this makes explicit RC loading a plausible path that does not consume `modules.dep`. However, the inventory records file names and module paths, not the RC command text/order, and does not show the candidate image's effective init behavior. Missing alias/dependency metadata is therefore a proven metadata regression, but auto-load/runtime impact is still unresolved rather than established.

Next: compare only the remaining CPU-dispatch sites with matching stock-module functions, keeping ARM32 binary evidence separate from ARM64 ABI/runtime claims. Do not transfer stock modules into the ARM64 build. A rebuilt module matching the new kernel CRCs does not make old stock binaries compatible. Preserve a validated recovery path before board tests. No installation or 100% compatibility claim is made.
