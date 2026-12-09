#!/system/bin/sh
# Read-only diagnostics. No su, mount, sysctl writes, reboot or flashing.
# Output excludes serials, MAC addresses, account data, raw DT and raw boot/config.
section() { printf '\n=== %s ===\n' "$1"; }
section release
uname -r
uname -m
section platform
getprop ro.board.platform
getprop ro.hardware
section board_dt_id
for f in /proc/device-tree/amlogic-dt-id /sys/firmware/devicetree/base/amlogic-dt-id; do
    if [ -r "$f" ]; then tr -d '\000' < "$f"; printf '\n'; break; fi
done
section loaded_modules_name_size_refs_dependencies
if [ -r /proc/modules ]; then awk '{print $1, $2, $3, $4}' /proc/modules; else echo UNREADABLE; fi
section module_identity
for d in /sys/module/*; do
    [ -d "$d" ] || continue
    if [ -r "$d/version" ] || [ -r "$d/srcversion" ]; then
        printf '%s' "${d##*/}"
        for f in version srcversion; do
            if [ -r "$d/$f" ]; then printf ' %s=' "$f"; tr -d '\n' < "$d/$f"; fi
        done
        printf '\n'
    fi
done
section available_module_hashes
for d in /vendor/lib/modules /system/lib/modules /vendor_dlkm/lib/modules /odm/lib/modules; do
    if [ -d "$d" ]; then find "$d" -type f -name '*.ko' -exec sha256sum '{}' \;; fi
done
section sdio_driver_ids
for f in /sys/bus/sdio/devices/*/uevent; do
    [ -r "$f" ] || continue
    grep -E '^(DRIVER|SDIO_ID|SDIO_CLASS|MODALIAS)=' "$f"
done
section usb_driver_ids
for f in /sys/bus/usb/devices/*/uevent; do
    [ -r "$f" ] || continue
    grep -E '^(DRIVER|PRODUCT|TYPE|INTERFACE|MODALIAS)=' "$f"
done
section end
printf '%s\n' 'Read-only collection completed. Permission errors mean missing evidence, not missing hardware.'
