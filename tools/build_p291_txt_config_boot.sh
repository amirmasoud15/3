#!/usr/bin/env bash
# Package a stock-U-Boot, text-configurable s905_autoscript using the verified r4 payload.
# This script does not compile or alter Image, uInitrd, or the DTB.
set -Eeuo pipefail
IFS=$'\n\t'

REPO=${GITHUB_REPOSITORY:-amirmasoud15/3}
BASE_TAG=p291-arm64-usb-chainload-4.9.337-r4
RELEASE_TAG=p291-txt-config-boot-r1
PACKAGE_NAME=p291-txt-config-boot-r1
BASE_PACKAGE=p291-arm64-usb-chainload-4.9.337-r4
WORK=${WORK_DIR:-.cache/p291-txt-config-boot}
[[ $WORK == /* ]] || WORK="$PWD/$WORK"
INPUT=$WORK/input
BASE_DIR=$WORK/base
PKG=$WORK/$PACKAGE_NAME
DIST=${DIST_DIR:-$WORK/dist}

fail() { echo "ERROR: $*" >&2; exit 1; }
trap 'status=$?; echo "::error title=Package builder failed::line ${BASH_LINENO[0]}: ${BASH_COMMAND} (exit ${status})" >&2; exit "$status"' ERR
need() { command -v "$1" >/dev/null 2>&1 || fail "missing required command: $1"; }
for cmd in gh python3 sha256sum mkimage tar; do need "$cmd"; done
[[ ${GITHUB_REF:-refs/heads/arena/fdde1362-3} == refs/heads/arena/fdde1362-3 ]] || fail "run only on arena/fdde1362-3"

rm -rf "$WORK"
mkdir -p "$INPUT" "$BASE_DIR" "$DIST"
gh release download "$BASE_TAG" --repo "$REPO" --dir "$INPUT" \
  --pattern "$BASE_PACKAGE.tar.gz" --pattern audit-usb-boot.json --pattern SHA256SUMS
(
  cd "$INPUT"
  sha256sum -c SHA256SUMS
)
tar -tzf "$INPUT/$BASE_PACKAGE.tar.gz" > "$WORK/r4-files.list"
grep -Fxq "$BASE_PACKAGE/Image" "$WORK/r4-files.list" || fail "r4 package lacks Image"
grep -Fxq "$BASE_PACKAGE/uInitrd" "$WORK/r4-files.list" || fail "r4 package lacks uInitrd"
grep -Fxq "$BASE_PACKAGE/gxlx2_p291_2g.dtb" "$WORK/r4-files.list" || fail "r4 package lacks P291 DTB"
tar -xzf "$INPUT/$BASE_PACKAGE.tar.gz" -C "$BASE_DIR"
[[ -d "$BASE_DIR/$BASE_PACKAGE" ]] || fail "unexpected r4 archive layout"
mv "$BASE_DIR/$BASE_PACKAGE" "$PKG"

# Pin the important r4 payload bytes and prove they remain unchanged after packaging.
PRESERVED="$WORK/preserved-r4-assets.sha256"
(
  cd "$PKG"
  sha256sum Image uInitrd gxlx2_p291_2g.dtb aml_autoscript u-boot.ext > "$PRESERVED"
)
for file in Image zImage uImage uImage-raw uInitrd gxlx2_p291_2g.dtb aml_autoscript u-boot.ext; do
  [[ -s "$PKG/$file" ]] || fail "r4 payload is missing $file"
done
[[ -d "$PKG/logs" && -f "$PKG/logs/.keep" ]] || fail "r4 logs/.keep placeholder missing"

cat > "$PKG/s905_autoscript.cmd" <<'EOF_SCRIPT'
setenv kernel_file Image
setenv dtb_file gxlx2_p291_2g.dtb
setenv initrd_file uInitrd
setenv boot_cmd booti
setenv kernel_addr 0x01080000
setenv fdt_addr 0x04000000
setenv ramdisk_addr 0x05000000
setenv extra_args
usb start
if fatload usb 0 0x06000000 boot_config.txt; then
  env import -t 0x06000000 ${filesize}
fi
setenv bootargs console=ttyS0,115200n8 console=tty0 earlycon=aml_uart,0xc81004c0 no_console_suspend ignore_loglevel loglevel=8 keep_bootcon panic=30 androidboot.hardware=amlogic androidboot.selinux=permissive androidboot.dtbo_idx=0 ramoops.pstore_en=1 ramoops.record_size=0x10000 ramoops.console_size=0x40000 logo=osd0,loaded,0x3d800000,720p50hz vout=720p50hz,enable hdmimode=720p50hz ${extra_args}
if fatload usb 0 ${kernel_addr} ${kernel_file}; then
  if fatload usb 0 ${fdt_addr} ${dtb_file}; then
    if fatload usb 0 ${ramdisk_addr} ${initrd_file}; then
      if test "${boot_cmd}" = "bootm"; then
        bootm ${kernel_addr} ${ramdisk_addr} ${fdt_addr}
      else
        booti ${kernel_addr} ${ramdisk_addr} ${fdt_addr}
      fi
    fi
  fi
fi
echo 'Could not load configured kernel, DTB, or initrd from USB 0'
EOF_SCRIPT
mkimage -A arm -O linux -T script -C none -d "$PKG/s905_autoscript.cmd" "$PKG/s905_autoscript" >/dev/null
[[ -s "$PKG/s905_autoscript" ]] || fail "mkimage did not create s905_autoscript"
mkimage -l "$PKG/s905_autoscript" > "$WORK/mkimage-s905-autoscript.txt"
grep -Eiq 'script' "$WORK/mkimage-s905-autoscript.txt" || fail "compiled file is not a U-Boot script"
grep -Eiq 'ARM' "$WORK/mkimage-s905-autoscript.txt" || fail "compiled script is not marked for ARM"
for required in \
  'setenv kernel_file Image' \
  'setenv dtb_file gxlx2_p291_2g.dtb' \
  'setenv initrd_file uInitrd' \
  'setenv boot_cmd booti' \
  'setenv kernel_addr 0x01080000' \
  'setenv fdt_addr 0x04000000' \
  'setenv ramdisk_addr 0x05000000' \
  'setenv extra_args' \
  'usb start' \
  'fatload usb 0 0x06000000 boot_config.txt' \
  'env import -t 0x06000000 ${filesize}' \
  'if test "${boot_cmd}" = "bootm"; then' \
  'bootm ${kernel_addr} ${ramdisk_addr} ${fdt_addr}' \
  'booti ${kernel_addr} ${ramdisk_addr} ${fdt_addr}'; do
  grep -Fq "$required" "$PKG/s905_autoscript.cmd" || fail "script missing required content: $required"
done
! grep -Eiq 'root=/dev/sda1|u-boot\.ext' "$PKG/s905_autoscript.cmd" || fail "script must not depend on u-boot.ext or USB root"

cat > "$PKG/boot_config.txt" <<'EOF_CONFIG'
# Edit only the active key=value lines. Keep the format exactly as written.
kernel_file=Image
boot_cmd=booti
dtb_file=gxlx2_p291_2g.dtb
initrd_file=uInitrd
kernel_addr=0x01080000
fdt_addr=0x04000000
ramdisk_addr=0x05000000
extra_args=

# Ready-to-use alternatives: uncomment the selected pair and replace the active
# kernel_file and boot_cmd values above; leave the other settings unchanged.
# zImage (uncompressed ARM64 Image; booti):
# kernel_file=zImage
# boot_cmd=booti
# gzip uImage (legacy ARM64 uImage; bootm):
# kernel_file=uImage
# boot_cmd=bootm
# uncompressed uImage-raw (legacy ARM64 uImage; bootm):
# kernel_file=uImage-raw
# boot_cmd=bootm
EOF_CONFIG
! grep -q $'\r' "$PKG/boot_config.txt" || fail "boot_config.txt must use Unix LF line endings"
! grep -Eq '^[[:space:]]*[^#[:space:]][^=]*[[:space:]]+=' "$PKG/boot_config.txt" || fail "boot_config.txt must not contain spaces before '='"
! grep -Eq '^[[:space:]]*[^#[:space:]][^=]*=[[:space:]]+' "$PKG/boot_config.txt" || fail "boot_config.txt must not contain spaces after '='"

rm -f "$PKG/USB_BOOT_README.txt"
cat > "$PKG/README_TXT_CONFIG.txt" <<'EOF_README'
P291 stock-U-Boot text-config boot selection

Copy the package contents to the root of one FAT32 USB partition. The root
s905_autoscript is a U-Boot ARM script compiled for 32-bit ARM, so stock Amlogic
U-Boot can run it directly; it does not call or require u-boot.ext. It reads
/boot_config.txt from USB 0, imports its key=value settings, loads the selected
kernel plus the existing P291 DTB and uInitrd, then uses bootm only when
boot_cmd=bootm; otherwise it uses booti.

To switch kernel format, edit boot_config.txt in Notepad. Keep one active setting
per key, use exactly key=value with no spaces around '=', and save as plain text
with Unix LF line endings (not a rich-text document). The ready-to-use zImage,
uImage, and uImage-raw examples are commented below the active default. Uncomment
the selected kernel_file and boot_cmd pair, and leave the other settings alone.
extra_args may contain additional kernel command-line parameters; do not add
root=/dev/sda1.

When testing directly with stock U-Boot, remove or rename u-boot.ext on the USB
root before booting. That prevents the Armbian helper U-Boot from replacing the
stock U-Boot path. The root s905_autoscript itself has zero dependency on
u-boot.ext. Keep u-boot.ext elsewhere if it is needed for recovery.

This release reuses the verified r4 Image, zImage, uImage, uImage-raw, uInitrd,
DTB, aml_autoscript, u-boot.ext, and logs/.keep bytes without rebuilding Image,
uInitrd, or DTB. Android partitions stay on eMMC. This is a static test package,
not hardware-validated; use UART and the existing /logs/ logger when testing.
EOF_README

# Refresh the inherited audit to distinguish the r4 base assets from this config-driven boot script.
python3 - "$PKG" "$BASE_TAG" "$WORK/mkimage-s905-autoscript.txt" <<'PY_AUDIT_REFRESH'
import hashlib,json,pathlib,sys
pkg=pathlib.Path(sys.argv[1]); base_tag=sys.argv[2]; listing=pathlib.Path(sys.argv[3]).read_text(errors='replace')
def record(path):
 p=pkg/path
 return {'path':path,'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}
audit_path=pkg/'audit-usb-boot.json'; audit=json.loads(audit_path.read_text())
audit['package']='p291-txt-config-boot-r1'
audit['source']['base_usb_chainload_release_tag']=base_tag
audit['outputs']['stock_u_boot_script']=record('s905_autoscript')
audit['outputs']['stock_u_boot_script_source']=record('s905_autoscript.cmd')
audit['outputs']['boot_config_txt']=record('boot_config.txt')
audit['outputs']['README_TXT_CONFIG']=record('README_TXT_CONFIG.txt')
audit['default_boot_script']={'architecture':'arm','format':'U-Boot legacy script','mkimage_command':'mkimage -A arm -O linux -T script -C none','mkimage_l_output':listing,'config_file':'/boot_config.txt','config_import':'env import -t 0x06000000 ${filesize}','usb_device':'usb 0','fallback_defaults':{'kernel_file':'Image','dtb_file':'gxlx2_p291_2g.dtb','initrd_file':'uInitrd','boot_cmd':'booti','kernel_addr':'0x01080000','fdt_addr':'0x04000000','ramdisk_addr':'0x05000000','extra_args':''},'bootargs_base':'console=ttyS0,115200n8 console=tty0 earlycon=aml_uart,0xc81004c0 no_console_suspend ignore_loglevel loglevel=8 keep_bootcon panic=30 androidboot.hardware=amlogic androidboot.selinux=permissive androidboot.dtbo_idx=0 ramoops.pstore_en=1 ramoops.record_size=0x10000 ramoops.console_size=0x40000 logo=osd0,loaded,0x3d800000,720p50hz vout=720p50hz,enable hdmimode=720p50hz','boot_cmd_supported_values':['bootm','booti default'],'u_boot_ext_dependency':False}
files=[]
for p in sorted(pkg.rglob('*')):
 if p.is_file() and p.name not in ('audit-usb-boot.json','SHA256SUMS'):
  files.append(record(p.relative_to(pkg).as_posix()))
audit['package_files']=files
audit['hardware_tested']=False
audit['warning']='Static stock-U-Boot text-config package. Image, uInitrd, and DTB are reused byte-for-byte from r4 and not rebuilt; hardware/runtime compatibility is untested.'
audit_path.write_text(json.dumps(audit,indent=2)+'\n')
PY_AUDIT_REFRESH

# Verify preservation and refresh the package-internal manifest.
(
  cd "$PKG"
  sha256sum -c "$PRESERVED"
  find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
)
mkdir -p "$DIST"
rm -f "$DIST/$PACKAGE_NAME.tar.gz" "$DIST/audit-usb-boot.json" "$DIST/s905_autoscript" "$DIST/s905_autoscript.cmd" "$DIST/boot_config.txt" "$DIST/README_TXT_CONFIG.txt" "$DIST/SHA256SUMS"
tar -C "$WORK" -czf "$DIST/$PACKAGE_NAME.tar.gz" "$PACKAGE_NAME"
cp "$PKG/audit-usb-boot.json" "$DIST/audit-usb-boot.json"
cp "$PKG/s905_autoscript" "$PKG/s905_autoscript.cmd" "$PKG/boot_config.txt" "$PKG/README_TXT_CONFIG.txt" "$DIST/"
(
  cd "$DIST"
  sha256sum "$PACKAGE_NAME.tar.gz" audit-usb-boot.json s905_autoscript s905_autoscript.cmd boot_config.txt README_TXT_CONFIG.txt > SHA256SUMS
)

[[ ${GITHUB_ACTIONS:-false} == true ]] || { echo "Built locally in $DIST (release publishing runs only in GitHub Actions)."; exit 0; }
if gh release view "$RELEASE_TAG" --repo "$REPO" >/dev/null 2>&1; then
  gh release upload "$RELEASE_TAG" --repo "$REPO" --clobber \
    "$DIST/$PACKAGE_NAME.tar.gz" "$DIST/audit-usb-boot.json" "$DIST/s905_autoscript" "$DIST/s905_autoscript.cmd" \
    "$DIST/boot_config.txt" "$DIST/README_TXT_CONFIG.txt" "$DIST/SHA256SUMS"
else
  gh release create "$RELEASE_TAG" --repo "$REPO" \
    "$DIST/$PACKAGE_NAME.tar.gz" "$DIST/audit-usb-boot.json" "$DIST/s905_autoscript" "$DIST/s905_autoscript.cmd" \
    "$DIST/boot_config.txt" "$DIST/README_TXT_CONFIG.txt" "$DIST/SHA256SUMS" \
    --title "P291 Text-Config Stock U-Boot USB Boot (r1)" \
    --notes "A stock 32-bit ARM U-Boot-compatible s905_autoscript imports /boot_config.txt from FAT32 USB. Reuses the verified r4 kernel, initrd, and DTB byte-for-byte. See README_TXT_CONFIG.txt; not hardware-tested."
fi
echo "Published release: https://github.com/$REPO/releases/tag/$RELEASE_TAG"
