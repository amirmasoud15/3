#!/usr/bin/env bash
set -Eeuo pipefail

REPO=${GITHUB_REPOSITORY:-amirmasoud15/3}
BOOT_TAG=p291-lineage17.1-arm64-boot-4.9.337-36
SOURCE_TAG=android10-arm64-boot-vendor-p291-30m-from-49338197758
WORK=${RUNNER_TEMP:-/tmp}/p291-clean-vendor
mkdir -p "$WORK" .cache/p291-vendor/{downloads,images,report,modules}
REPORT="$PWD/.cache/p291-vendor/report/audit-vendor.json"
export GH_REPO="$REPO"

# Fetch only the assets needed by this stage.
gh release download "$BOOT_TAG" --repo "$REPO" --dir .cache/p291-vendor/downloads \
  --pattern modules.tar.gz --pattern modules.json
# Download the standalone release string when present; Phase 1 did not originally attach it,
# so the script validates and materializes it from the release's modules.json as a fallback.
if ! gh release download "$BOOT_TAG" --repo "$REPO" --dir .cache/p291-vendor/downloads --pattern kernel.release; then
  echo "kernel.release asset absent/unavailable; deriving it from Phase 1 modules.json metadata"
fi
gh release download "$SOURCE_TAG" --repo "$REPO" --dir .cache/p291-vendor/downloads \
  --pattern vendor-ARM64-EXPERIMENTAL.img.xz \
  --pattern system-lineage17.1-arm64-avS-aonly-UNTESTED.img.xz

# The Phase 1 release was published without a kernel.release asset. Use its signed-within-release
# modules.json metadata as the source of truth, and emit the canonical kernel.release locally.
python3 - "$PWD/.cache/p291-vendor/downloads/modules.json" "$PWD/.cache/p291-vendor/downloads/kernel.release" <<'PY'
import json,pathlib,sys
report=json.loads(pathlib.Path(sys.argv[1]).read_text())
release=report.get('kernel_release')
if release!='4.9.337' or report.get('module_count')!=11 or report.get('mismatches'):
    raise SystemExit('Phase 1 module report does not attest 11 matching 4.9.337 modules')
path=pathlib.Path(sys.argv[2])
if path.exists():
    downloaded=path.read_text().strip()
    if downloaded!=release: raise SystemExit('Downloaded kernel.release disagrees with Phase 1 module metadata')
else:
    path.write_text(release+'\n')
PY
KREL=$(cat .cache/p291-vendor/downloads/kernel.release)

mkdir -p .cache/p291-vendor/modules
 tar -xzf .cache/p291-vendor/downloads/modules.tar.gz -C .cache/p291-vendor/modules
count=$(find .cache/p291-vendor/modules -maxdepth 1 -type f -name '*.ko' | wc -l)
test "$count" -eq 11

xz -dc .cache/p291-vendor/downloads/vendor-ARM64-EXPERIMENTAL.img.xz > .cache/p291-vendor/images/vendor.img
xz -dc .cache/p291-vendor/downloads/system-lineage17.1-arm64-avS-aonly-UNTESTED.img.xz > .cache/p291-vendor/images/system.img
for name in vendor system; do
  magic=$(head -c4 ".cache/p291-vendor/images/$name.img" | od -An -tx1 | tr -d ' \n')
  if [[ "$magic" == 3aff26ed ]]; then
    simg2img ".cache/p291-vendor/images/$name.img" ".cache/p291-vendor/images/$name.raw.img"
    mv ".cache/p291-vendor/images/$name.raw.img" ".cache/p291-vendor/images/$name.img"
  fi
done

python3 tools/p291_clean_vendor.py \
  --vendor .cache/p291-vendor/images/vendor.img \
  --system .cache/p291-vendor/images/system.img \
  --modules .cache/p291-vendor/modules \
  --kernel-release "$KREL" \
  --audit "$REPORT"

# Repair only if the initial read-only check reports an issue, then require a clean read-only pass.
set +e
PATH="/usr/sbin:/sbin:$PATH" e2fsck -fn .cache/p291-vendor/images/vendor.img > .cache/p291-vendor/report/e2fsck-initial.txt 2>&1
initial=$?
set -e
if [[ $initial -ne 0 ]]; then
  set +e
  PATH="/usr/sbin:/sbin:$PATH" e2fsck -fy .cache/p291-vendor/images/vendor.img > .cache/p291-vendor/report/e2fsck-repair.txt 2>&1
  repair=$?
  set -e
  if [[ $repair -gt 3 ]]; then cat .cache/p291-vendor/report/e2fsck-repair.txt; exit "$repair"; fi
fi
set +e
PATH="/usr/sbin:/sbin:$PATH" e2fsck -fn .cache/p291-vendor/images/vendor.img > .cache/p291-vendor/report/e2fsck-final.txt 2>&1
final=$?
set -e
cat .cache/p291-vendor/report/e2fsck-final.txt
[[ $final -eq 0 ]] || { echo "Read-only e2fsck failed with exit $final" >&2; exit "$final"; }
python3 tools/finalize_p291_vendor_audit.py "$REPORT" .cache/p291-vendor/images/vendor.img "$initial" "$final"
cp .cache/p291-vendor/images/vendor.img .cache/p291-vendor/vendor.img
sha256sum .cache/p291-vendor/vendor.img "$REPORT" > .cache/p291-vendor/SHA256SUMS

TAG="p291-lineage17.1-arm64-vendor-${KREL}-${GITHUB_RUN_NUMBER}"
gh release create "$TAG" \
  .cache/p291-vendor/vendor.img "$REPORT" .cache/p291-vendor/SHA256SUMS \
  --title "P291 LineageOS 17.1 ARM64 clean vendor (4.9.337)" \
  --notes "Clean vendor image matched to the Phase 1 P291 ARM64 4.9.337 boot/modules release and LineageOS 17.1 system image. Stale modules removed, fresh module vermagic verified, vendor ELF dependencies audited, and read-only e2fsck passed. Static checks only; not device tested."
echo "Release: https://github.com/$REPO/releases/tag/$TAG" | tee -a "$GITHUB_STEP_SUMMARY"
