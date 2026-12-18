#!/usr/bin/env bash
# Assemble the P291 Armbian uEnv.txt USB boot bundle from published immutable assets.
set -Eeuo pipefail
IFS=$'\n\t'
REPO=${GITHUB_REPOSITORY:-amirmasoud15/3}
BASE_TAG=p291-arm64-usb-chainload-4.9.337-r4
BASE_PACKAGE=p291-arm64-usb-chainload-4.9.337-r4
OK_TAG=p291-kernel-ok-test-r1
OK_PACKAGE=p291-kernel-ok-test-r1
RELEASE_TAG=p291-armbian-uenv-boot-4.9.337-r1
PACKAGE=p291-armbian-uenv-boot-4.9.337-r1
WORK=${WORK_DIR:-.cache/p291-armbian-uenv-boot}
[[ $WORK == /* ]] || WORK="$PWD/$WORK"
INPUT=$WORK/input
BASE=$WORK/base
OK=$WORK/ok
PKG=$WORK/$PACKAGE
DIST=${DIST_DIR:-$WORK/dist}
fail() { echo "::error title=Armbian uEnv bundle validation failed::$*" >&2; exit 1; }
trap 'status=$?; echo "::error title=Armbian uEnv bundle failed::line ${BASH_LINENO[0]}: ${BASH_COMMAND} (exit ${status})" >&2; exit "$status"' ERR
need() { command -v "$1" >/dev/null 2>&1 || fail "missing command: $1"; }
for cmd in gh sha256sum tar python3; do need "$cmd"; done
[[ ${GITHUB_REF:-refs/heads/arena/fdde1362-3} == refs/heads/arena/fdde1362-3 ]] || fail "run only on arena/fdde1362-3"
rm -rf "$WORK"
mkdir -p "$INPUT/r4" "$INPUT/ok" "$BASE" "$OK" "$PKG/logs" "$DIST"
gh release download "$BASE_TAG" --repo "$REPO" --dir "$INPUT/r4" \
  --pattern "$BASE_PACKAGE.tar.gz" --clobber
gh release download "$OK_TAG" --repo "$REPO" --dir "$INPUT/ok" \
  --pattern "$OK_PACKAGE.tar.gz" --clobber
mkdir -p "$INPUT/r4" "$INPUT/ok"
tar -xzf "$INPUT/r4/$BASE_PACKAGE.tar.gz" -C "$BASE"
tar -xzf "$INPUT/ok/$OK_PACKAGE.tar.gz" -C "$OK"
find_file() {
  local root=$1 name=$2 found
  found=$(find "$root" -type f -name "$name" -print -quit)
  [[ -n $found && -s $found ]] || fail "required release payload missing: $name"
  printf '%s' "$found"
}
# Copy payloads byte-for-byte from their source releases; never rebuild or modify them.
for name in Image gxlx2_p291_2g.dtb uInitrd aml_autoscript s905_autoscript u-boot.ext; do
  cp "$(find_file "$BASE" "$name")" "$PKG/$name"
done
cp "$PKG/Image" "$PKG/zImage"
cp "$(find_file "$OK" uInitrd-ok)" "$PKG/uInitrd-ok"
: > "$PKG/logs/.keep"
cat > "$PKG/boot.ini" <<'EOF_BOOT'
ODROIDN2-UBOOT-CONFIG

# set load addresses
setenv env_addr 0x10400000
setenv kernel_addr 0x11000000
setenv initrd_addr 0x15000000
setenv dtb_addr 0x1000000

if test "${devtype}" = ""; then setenv devtype "mmc"; fi

# load uEnv.txt
load ${devtype} ${devnum} ${env_addr} uEnv.txt && env import -t ${env_addr} ${filesize}
setenv bootargs ${APPEND}

# Load kernel, dtb
load ${devtype} ${devnum} ${kernel_addr} ${LINUX}
load ${devtype} ${devnum} ${initrd_addr} ${INITRD}
load ${devtype} ${devnum} ${dtb_addr} ${FDT}
fdt addr ${dtb_addr}

# boot
booti ${kernel_addr} ${initrd_addr} ${dtb_addr}
EOF_BOOT
cat > "$PKG/uEnv.txt" <<'EOF_ENV'
LINUX=/Image
INITRD=/uInitrd-ok
FDT=/gxlx2_p291_2g.dtb
APPEND=console=ttyS0,115200n8 console=tty0 earlycon=aml_uart,0xc81004c0 no_console_suspend ignore_loglevel loglevel=8 keep_bootcon panic=30 fbcon=map:0 androidboot.hardware=amlogic androidboot.selinux=permissive androidboot.dtbo_idx=0 ramoops.pstore_en=1 ramoops.record_size=0x10000 ramoops.console_size=0x40000 logo=osd0,loaded,0x3d800000,720p50hz vout=720p50hz,enable hdmimode=720p50hz
# After KERNEL OK verification, change only INITRD=/uInitrd to boot the full Android ramdisk.
EOF_ENV
cat > "$PKG/README_UENV.txt" <<'EOF_README'
Test first as-is with INITRD=/uInitrd-ok; expect a green HDMI screen or KERNEL_OK.txt on USB.
Once KERNEL OK is confirmed, change only INITRD=/uInitrd in uEnv.txt to boot full Android on eMMC.
This bundle does not modify eMMC; Android boot behavior has not been hardware-tested here.
EOF_README
! grep -q $'\r' "$PKG/boot.ini" && ! grep -q $'\r' "$PKG/uEnv.txt" || fail "boot files must use Unix LF line endings"
# Record file sizes and SHA-256s, plus the exact boot configuration text, in a deterministic audit.
python3 - "$PKG" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
records = {}
for p in sorted(x for x in root.rglob('*') if x.is_file() and x.name != 'audit-uenv-boot.json'):
    rel = p.relative_to(root).as_posix()
    data = p.read_bytes()
    records[rel] = {'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
audit = {
    'files': records,
    'boot_ini': (root / 'boot.ini').read_text(encoding='utf-8'),
    'uEnv_txt': (root / 'uEnv.txt').read_text(encoding='utf-8'),
}
(root / 'audit-uenv-boot.json').write_text(json.dumps(audit, indent=2, sort_keys=True) + '\n', encoding='utf-8', newline='\n')
PY
(
  cd "$PKG"
  find . -type f ! -name SHA256SUMS ! -name audit-uenv-boot.json -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
  sha256sum -c SHA256SUMS
)
for name in boot.ini uEnv.txt Image zImage uInitrd-ok uInitrd gxlx2_p291_2g.dtb aml_autoscript s905_autoscript u-boot.ext logs/.keep README_UENV.txt audit-uenv-boot.json SHA256SUMS; do
  [[ -s "$PKG/$name" ]] || fail "package output missing or empty: $name"
done
[[ -f "$PKG/logs/.keep" ]] || fail "logs/.keep missing"
rm -f "$DIST/$PACKAGE.tar.gz" "$DIST/SHA256SUMS"
tar --sort=name --owner=0 --group=0 --numeric-owner -czf "$DIST/$PACKAGE.tar.gz" -C "$WORK" "$PACKAGE"
(cd "$DIST" && sha256sum "$PACKAGE.tar.gz" > SHA256SUMS)
if [[ ${GITHUB_ACTIONS:-false} == true ]]; then
  if gh release view "$RELEASE_TAG" --repo "$REPO" >/dev/null 2>&1; then
    gh release upload "$RELEASE_TAG" --repo "$REPO" --clobber "$DIST/$PACKAGE.tar.gz" "$DIST/SHA256SUMS"
  else
    gh release create "$RELEASE_TAG" --repo "$REPO" "$DIST/$PACKAGE.tar.gz" "$DIST/SHA256SUMS" \
      --title "P291 Armbian uEnv USB boot bundle (4.9.337 r1)" \
      --notes "Standalone Armbian boot.ini + uEnv.txt USB bundle. Defaults to the safe KERNEL OK initramfs; Android ramdisk is included for the user-directed switch. eMMC is not modified. Hardware testing is not claimed."
  fi
fi
echo "Built $DIST/$PACKAGE.tar.gz"
