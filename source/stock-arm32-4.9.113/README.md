# Edited Linux 4.9.113 GXLX2 + Droidspaces Source Snapshot

- Base upstream tree: `LineageOS/android_kernel_amlogic_linux-4.9-pie@01f2925df36b70f0c250f9636ad811ee2d1e8bac` (`4.9.113`)
- Kernel modified/backported/generated files in `kernel/`: **129**
- External module edited/overlay sets in `external-modules/`: **6**

To apply all edited kernel files cleanly onto an unpacked upstream `4.9.113` tree:

```bash
python3 tools/prepare_49113_edited_source.py materialize \
  --edited-dir source/stock-arm32-4.9.113 \
  --kernel /path/to/unpacked-4.9.113-pie
```

Full ready-to-compile ~58,000-file source archives are also attached to the corresponding GitHub Release.
