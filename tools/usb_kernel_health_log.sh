#!/usr/bin/env bash
# Read-only kernel/system snapshot; writes one plain-text log to USB /boot only.
# It does not mount, format, flash, or write to eMMC.
set -u
umask 077

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

command -v findmnt >/dev/null 2>&1 || fail 'findmnt is required'
command -v lsblk >/dev/null 2>&1 || fail 'lsblk is required'
mountpoint -q /boot || fail '/boot is not a mounted filesystem'

# Resolve the mounted /boot block device, then require its parent disk to report USB.
boot_src=$(findmnt -rn -o SOURCE --target /boot 2>/dev/null || true)
[ -n "$boot_src" ] || fail 'could not identify the /boot source'
case "$boot_src" in
  /dev/*) boot_dev=$(readlink -f -- "$boot_src" 2>/dev/null || true) ;;
  *) boot_dev='' ;;
esac
if [ -z "$boot_dev" ] || [ ! -b "$boot_dev" ]; then
  mm=$(findmnt -rn -o MAJ:MIN --target /boot 2>/dev/null || true)
  [ -n "$mm" ] || fail "cannot resolve /boot block device (source: $boot_src)"
  sys_path=$(readlink -f "/sys/dev/block/$mm" 2>/dev/null || true)
  [ -n "$sys_path" ] || fail 'cannot resolve /boot block device through sysfs'
  boot_dev="/dev/${sys_path##*/}"
fi
[ -b "$boot_dev" ] || fail "/boot is not backed by a block device: $boot_dev"
[ "$(lsblk -dnro TYPE "$boot_dev" 2>/dev/null | tr -d '[:space:]')" = part ] \
  || fail "/boot source is not a disk partition: $boot_dev"
parent=$(lsblk -dnro PKNAME "$boot_dev" 2>/dev/null | tr -d '[:space:]')
[ -n "$parent" ] || fail "cannot identify parent disk for $boot_dev"
transport=$(lsblk -dnro TRAN "/dev/$parent" 2>/dev/null | tr -d '[:space:]')
[ "$transport" = usb ] || fail "/boot parent is not positively identified as USB (TRAN='$transport', disk=/dev/$parent); refusing to write"

stamp=$(date -u +%Y%m%dT%H%M%SZ)
log="/boot/KERNEL-HEALTH-${stamp}-$$.log"
[ ! -e "$log" ] || fail "log already exists: $log"

# All output after this point is shown on the terminal and saved as plain text.
exec > >(tee -a "$log") 2>&1

section() { printf '\n\n===== %s =====\n' "$1"; }
run_if() {
  local label=$1; shift
  section "$label"
  if command -v "$1" >/dev/null 2>&1; then "$@" 2>&1 || printf '[command exited %s]\n' "$?"
  else printf '[not available: %s]\n' "$1"
  fi
}

printf 'USB kernel-health snapshot\nUTC: %s\nLog: %s\n/boot source: %s\nUSB parent: /dev/%s\n' \
  "$(date -u --iso-8601=seconds 2>/dev/null || date -u)" "$log" "$boot_src" "$parent"
printf 'This is a post-boot snapshot; it does not prove Android init or capture failures before this script runs.\n'

section 'Kernel identity and boot time'
uname -a
printf 'architecture: '; uname -m
printf 'uptime: '; cat /proc/uptime
printf 'load: '; cat /proc/loadavg
cat /proc/version
printf '\ncommand line:\n'; cat /proc/cmdline

section 'Device tree identity'
for f in /sys/firmware/devicetree/base/model /sys/firmware/devicetree/base/compatible; do
  if [ -r "$f" ]; then printf '%s: ' "$f"; tr '\000' '\n' < "$f"; fi
done

section 'CPU and memory'
if command -v lscpu >/dev/null 2>&1; then lscpu 2>&1 || true; else cat /proc/cpuinfo; fi
cat /proc/meminfo

section 'Kernel configuration highlights'
config="/boot/config-$(uname -r)"
if [ -r /proc/config.gz ] && command -v zcat >/dev/null 2>&1; then
  zcat /proc/config.gz 2>/dev/null | grep -E '^(CONFIG_(64BIT|ARM64|COMPAT|SMP|PREEMPT|MODULES|DEVTMPFS|USB|USB_STORAGE|MMC|EXT4_FS|FB|FRAMEBUFFER_CONSOLE|DRM|SERIAL_AMBA_PL011|AMLOGIC|ANDROID|PSTORE|RAMOOPS))=' || true
elif [ -r "$config" ]; then
  grep -E '^(CONFIG_(64BIT|ARM64|COMPAT|SMP|PREEMPT|MODULES|DEVTMPFS|USB|USB_STORAGE|MMC|EXT4_FS|FB|FRAMEBUFFER_CONSOLE|DRM|SERIAL_AMBA_PL011|AMLOGIC|ANDROID|PSTORE|RAMOOPS))=' "$config" || true
else
  printf 'Kernel .config not available in /proc/config.gz or %s\n' "$config"
fi

run_if 'Loaded kernel modules' lsmod
run_if 'Block devices (read-only inventory)' lsblk -e7 -o NAME,MAJ:MIN,SIZE,TYPE,FSTYPE,RO,TRAN,MOUNTPOINTS
run_if 'Mounted filesystems' findmnt -rn -o SOURCE,TARGET,FSTYPE,OPTIONS
run_if 'Filesystem space' df -hT
run_if 'Failed systemd units' systemctl --failed --no-pager
run_if 'Current-boot kernel journal' journalctl -b -k --no-pager
run_if 'Kernel ring buffer (dmesg)' dmesg -T

section 'USB boot/log destination verification'
printf 'log_file=%s\nboot_partition=%s\nboot_parent_disk=/dev/%s\nboot_transport=%s\n' \
  "$log" "$boot_dev" "$parent" "$transport"
printf 'No block-device write/flash/mount command was issued by this script.\n'
sync -f /boot 2>/dev/null || true
printf '\nEND OF SNAPSHOT\nSaved to USB: %s\n' "$log"
