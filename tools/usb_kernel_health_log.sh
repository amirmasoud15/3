#!/usr/bin/env bash
# Read-only kernel/system snapshot; writes a plain-text log to a separately mounted USB.
# It refuses the current root/boot disks and never mounts, formats, or flashes a device.
set -u
umask 077

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[ "$#" -eq 1 ] || fail "usage: $0 /mount/point/of/second-USB"
command -v findmnt >/dev/null 2>&1 || fail 'findmnt is required'
command -v lsblk >/dev/null 2>&1 || fail 'lsblk is required'
command -v readlink >/dev/null 2>&1 || fail 'readlink is required'

log_dir=$(realpath -e -- "$1" 2>/dev/null) || fail "log mount path does not exist: $1"
mountpoint -q "$log_dir" || fail "log path is not a mount point: $log_dir"

# Resolve a mount's block device through MAJ:MIN, including UUID-based mounts.
mount_block_device() {
  local path=$1 mm sys_path dev
  mm=$(findmnt -rn -o MAJ:MIN --target "$path" 2>/dev/null || true)
  [ -n "$mm" ] || return 1
  sys_path=$(readlink -f "/sys/dev/block/$mm" 2>/dev/null || true)
  [ -n "$sys_path" ] || return 1
  dev="/dev/${sys_path##*/}"
  [ -b "$dev" ] || return 1
  printf '%s\n' "$dev"
}

root_dev=$(mount_block_device /) || fail 'cannot resolve root filesystem block device'
boot_dev=$(mount_block_device /boot) || fail 'cannot resolve /boot block device'
target_dev=$(mount_block_device "$log_dir") || fail 'log mount is not backed by a block device'
boot_src=$(findmnt -rn -o SOURCE --target /boot 2>/dev/null || true)

for dev in "$root_dev" "$boot_dev" "$target_dev"; do
  [ "$(lsblk -dnro TYPE "$dev" 2>/dev/null | tr -d '[:space:]')" = part ] \
    || fail "expected a partition-backed mount, got $dev"
done

root_parent=$(lsblk -dnro PKNAME "$root_dev" 2>/dev/null | tr -d '[:space:]')
boot_parent=$(lsblk -dnro PKNAME "$boot_dev" 2>/dev/null | tr -d '[:space:]')
log_parent=$(lsblk -dnro PKNAME "$target_dev" 2>/dev/null | tr -d '[:space:]')
[ -n "$root_parent" ] && [ -n "$boot_parent" ] && [ -n "$log_parent" ] \
  || fail 'cannot identify parent disk for root, /boot, or log USB'
[ "$log_parent" != "$root_parent" ] && [ "$log_parent" != "$boot_parent" ] \
  || fail "log target is not a separate physical USB from root/boot (disk=/dev/$log_parent)"
transport=$(lsblk -dnro TRAN "/dev/$log_parent" 2>/dev/null | tr -d '[:space:]')
[ "$transport" = usb ] \
  || fail "log target is not positively identified as USB (TRAN='$transport', disk=/dev/$log_parent); refusing to write"

stamp=$(date -u +%Y%m%dT%H%M%SZ)
log="$log_dir/KERNEL-HEALTH-${stamp}-$$.log"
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

printf 'USB kernel-health snapshot\nUTC: %s\nLog: %s\n/boot source: %s\nroot disk: /dev/%s\nlog USB: %s (disk /dev/%s)\n' \
  "$(date -u --iso-8601=seconds 2>/dev/null || date -u)" "$log" "$boot_src" "$root_parent" "$log_dir" "$log_parent"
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
printf 'log_file=%s\nlog_partition=%s\nlog_parent_disk=/dev/%s\nlog_transport=%s\n' \
  "$log" "$target_dev" "$log_parent" "$transport"
printf 'No block-device write/flash/mount command was issued by this script.\n'
sync -f "$log_dir" 2>/dev/null || true
printf '\nEND OF SNAPSHOT\nSaved to USB: %s\n' "$log"
