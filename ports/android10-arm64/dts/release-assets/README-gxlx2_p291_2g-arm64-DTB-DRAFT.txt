P291 / GXLX2 ARM64 device tree — STATIC DRAFT — NOT FOR FLASH

This is the best-supported factory-derived ARM64 DTB draft from the current static
review. It is not proven safe or bootable. It is published separately for review;
it does not replace the DTB inside the existing boot candidate.

Files in this release:
- gxlx2_p291_2g-arm64-dtb-DRAFT-UNTESTED.dtb: standalone FDT, 60,332 bytes.
- gxlx2_p291_2g-arm64-dtb-DRAFT-UNTESTED.dts: source used to generate the FDT.
- gxlx2_p291_2g-arm64-dtb-DRAFT-UNTESTED.json: provenance, hashes, and explicit limitations.
- gxlx2_p291_2g-arm64-dtb-static-verification.json: structural validation results.

SHA-256 (DTB): ae0d1b0a0d3fa42b95aa310f36d30323db90b0bbabb8ff8f41155ac47393dcbd

The factory usable-memory interval and selected register/ranges/reserved-pool
properties pass the static validator. The DTB compiler reported 45 legacy warnings
and no errors. Board-specific IRQ, clock/reset, secure-memory/loader, and full driver
integration remain unverified. No device was written or tested; ready_for_flash=false.
