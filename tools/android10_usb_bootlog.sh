#!/system/bin/sh
# Android 10 early-boot collector. Run as root with --mount-fat32 to mount only
# /dev/block/sda1 as vfat at /mnt/usb-bootlog, or pass an already-mounted path
# resolving to that device. It never formats/repartitions or writes raw blocks.
set -u

fail() { echo "p291-usb-bootlog: ERROR: $*" >&2; exit 1; }

mount_fat32=0
if [ "$#" -eq 1 ] && [ "$1" = "--mount-fat32" ]; then
  mount_fat32=1
  mount_dir=/mnt/usb-bootlog
elif [ "$#" -eq 1 ]; then
  mount_dir=$1
else
  fail "usage: $0 --mount-fat32 | /mnt/media_rw/<mounted-sda1>"
fi
case "$mount_dir" in
  /*) ;;
  *) fail "mountpoint must be an absolute path" ;;
esac
case "$mount_dir" in
  *[!A-Za-z0-9_./-]*) fail "mountpoint may contain only letters, digits, _, ., /, and -" ;;
esac
[ "$(id -u 2>/dev/null)" = 0 ] || fail "must run as root"

# Snapshot pstore immediately into volatile /dev (normally tmpfs), before
# waiting for vold/USB. Never remove the kernel's source pstore records.
spool_dir="/dev/P291-BOOTLOG-SPOOL-$$"
mkdir "$spool_dir" 2>/dev/null || fail "cannot create early pstore spool in /dev"
if [ -d /sys/fs/pstore ]; then
  for file in /sys/fs/pstore/*; do
    [ -f "$file" ] || continue
    name=${file##*/}
    case "$name" in *[!A-Za-z0-9_.-]*) continue ;; esac
    cat "$file" > "$spool_dir/$name" 2>/dev/null || echo "Could not read $file" >> "$spool_dir/READ-ERRORS.txt"
  done
else
  echo "/sys/fs/pstore is not mounted/available at service start" > "$spool_dir/STATUS.txt"
fi

# In init-service mode, mount exactly the configured FAT32 USB partition. Never
# format it; -t vfat makes a wrong filesystem fail closed. The manual mode only
# accepts an already-mounted path backed by this same block device.
[ -b /dev/block/sda1 ] || {
  if [ "$mount_fat32" -eq 0 ]; then fail "/dev/block/sda1 is not a block device"; fi
}
command -v readlink >/dev/null 2>&1 || fail "readlink is required to verify vold aliases"
usb_real=$(readlink -f /dev/block/sda1 2>/dev/null || true)
[ -n "$usb_real" ] || { [ "$mount_fat32" -eq 1 ] || fail "cannot resolve /dev/block/sda1"; }
[ "$mount_fat32" -eq 0 ] || mkdir -p "$mount_dir" 2>/dev/null || fail "cannot create USB mountpoint"
tries=0
while [ "$tries" -lt 120 ]; do
  if [ -z "$usb_real" ] && [ -b /dev/block/sda1 ]; then usb_real=$(readlink -f /dev/block/sda1 2>/dev/null || true); fi
  mounted_source=$(awk -v dst="$mount_dir" '$2==dst {print $1; exit}' /proc/mounts 2>/dev/null)
  if [ -n "$mounted_source" ]; then
    mounted_real=$(readlink -f "$mounted_source" 2>/dev/null || true)
    if [ -n "$mounted_real" ] && [ "$mounted_real" = "$usb_real" ]; then break; fi
    fail "mountpoint $mount_dir is occupied by a different block device"
  fi
  if [ "$mount_fat32" -eq 1 ] && [ -b /dev/block/sda1 ]; then
    mount -t vfat -o rw,nosuid,nodev,noexec,umask=0077 /dev/block/sda1 "$mount_dir" 2>/dev/null || true
  fi
  tries=$((tries + 1))
  sleep 1
done
[ "$tries" -lt 120 ] || fail "USB FAT32 partition /dev/block/sda1 did not become available at $mount_dir"
[ -d "$mount_dir" ] && [ -w "$mount_dir" ] || fail "verified USB mountpoint is not writable"

stamp=$(date -u +%Y%m%dT%H%M%SZ 2>/dev/null || date +%Y%m%dT%H%M%S)
out="$mount_dir/P291-BOOTLOG-$stamp-$$"
mkdir "$out" 2>/dev/null || fail "cannot create unique log directory on USB"
umask 077

{
  echo "GXLX2 P291 Android boot diagnostic"
  echo "UTC: $stamp"
  echo "USB source: /dev/block/sda1"
  echo "USB mount: $mount_dir"
  echo "uname: $(uname -a 2>&1)"
  echo "uptime: $(cat /proc/uptime 2>&1)"
  echo "boot_completed: $(getprop sys.boot_completed 2>&1)"
  echo "cmdline: $(cat /proc/cmdline 2>&1)"
  echo "device tree compatible: $(tr '\000' ' ' < /sys/firmware/devicetree/base/compatible 2>/dev/null)"
} > "$out/boot-context.txt"

# Persist the early pstore snapshot to the USB without deleting the source.
mkdir "$out/pstore" 2>/dev/null || true
for file in "$spool_dir"/*; do
  [ -f "$file" ] || continue
  name=${file##*/}
  case "$name" in *[!A-Za-z0-9_.-]*) continue ;; esac
  cp "$file" "$out/pstore/$name" 2>/dev/null || echo "Could not persist $file" >> "$out/pstore/READ-ERRORS.txt"
done
rm -rf "$spool_dir"

# Start continuous streams after the USB mount is verified. Keep them separate
# so early kernel output is not lost if Android logd is not ready yet.
if command -v dmesg >/dev/null 2>&1; then
  dmesg -w > "$out/dmesg-follow.txt" 2>&1 &
  dmesg_pid=$!
else
  echo "dmesg unavailable" > "$out/dmesg-follow.txt"
  dmesg_pid=
fi
if command -v logcat >/dev/null 2>&1; then
  logcat -b all -v threadtime -f "$out/logcat-threadtime.txt" 2> "$out/logcat-stderr.txt" &
  logcat_pid=$!
else
  echo "logcat unavailable" > "$out/logcat-threadtime.txt"
  logcat_pid=
fi

cleanup() {
  [ -z "${dmesg_pid:-}" ] || kill "$dmesg_pid" 2>/dev/null || true
  [ -z "${logcat_pid:-}" ] || kill "$logcat_pid" 2>/dev/null || true
  sync 2>/dev/null || true
}
trap cleanup INT TERM

{
  echo "collector_started_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date)"
  echo "dmesg_pid=${dmesg_pid:-unavailable}"
  echo "logcat_pid=${logcat_pid:-unavailable}"
  echo "pstore_files=$(ls /sys/fs/pstore 2>/dev/null | tr '\n' ' ')"
  echo "Capture is active; do not unplug USB while logs are being written."
} >> "$out/boot-context.txt"
sync 2>/dev/null || true

# Remain alive so init can supervise this service and both child collectors.
# If either stream exits, record it and wait for the other; init/service restart
# policy is deliberately left to the integration .rc file.
while :; do
  alive=0
  if [ -n "${dmesg_pid:-}" ] && kill -0 "$dmesg_pid" 2>/dev/null; then alive=1; fi
  if [ -n "${logcat_pid:-}" ] && kill -0 "$logcat_pid" 2>/dev/null; then alive=1; fi
  [ "$alive" -eq 1 ] || break
  sync 2>/dev/null || true
  sleep 5
done
{
  echo "collector_streams_stopped_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date)"
  echo "dmesg_status=$(kill -0 "${dmesg_pid:-0}" 2>/dev/null; echo $?)"
  echo "logcat_status=$(kill -0 "${logcat_pid:-0}" 2>/dev/null; echo $?)"
} >> "$out/boot-context.txt"
sync 2>/dev/null || true
exit 0
