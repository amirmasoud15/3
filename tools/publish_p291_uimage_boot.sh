#!/usr/bin/env bash
set -Eeuo pipefail
REPO=${GITHUB_REPOSITORY:-amirmasoud15/3}
SOURCE_TAG=p291-lineage17.1-arm64-boot-4.9.337-36
WORK=.cache/p291-uimage-release
mkdir -p "$WORK"
gh release download "$SOURCE_TAG" --repo "$REPO" --dir "$WORK" --pattern boot.img
python3 tools/build_p291_uimage_boot.py --boot "$WORK/boot.img" --output-dir "$WORK/out"
TAG="p291-lineage17.1-arm64-uimage-zimage-label-4.9.337-${GITHUB_RUN_NUMBER}"
gh release create "$TAG" \
  "$WORK/out/boot-uimage.img" \
  "$WORK/out/SHA256SUMS" \
  "$WORK/out/uimage-report.json" \
  --title "P291 ARM64 uImage with zImage label (4.9.337)" \
  --notes "Phase 1 gzip-compressed ARM64 Image.gz wrapped in a legacy U-Boot uImage. The uImage name field and temporary input filename are zImage; this is a label only, not an ARM32 zImage conversion. Android header parameters, ramdisk, and DTB component preserved and readback verified. Static validation only; not device tested."
echo "Release: https://github.com/$REPO/releases/tag/$TAG" | tee -a "$GITHUB_STEP_SUMMARY"
