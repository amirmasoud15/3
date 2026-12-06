#!/system/bin/sh
# READ-ONLY network diagnostics. Run using Android adb shell, not Armbian.
# Writes only a new private text report under /data/local/tmp; no network changes.
set -u
umask 077
if [ ! -r /system/build.prop ] || [ ! -d /sys/class/net ]; then
    echo 'Run on Android, not on the Armbian recovery system.' >&2
    exit 1
fi
BASE=/data/local/tmp
OUT="$BASE/box-network-$(date +%Y%m%d-%H%M%S)-$$.txt"
# New file only; never truncate an existing path or symlink.
set -C
exec 3>"$OUT" || exit 1
set +C
redact() {
    # Best effort only: SSIDs, MACs, addresses and identifiers may remain.
    sed -E '/[Pp]re[Ss]hared[Kk]ey|[Pp]assword|[Pp]assphrase|[Pp][Ss][Kk]|[Ii]dentity|[Cc]redential|[Tt]oken/ c\[REDACTED sensitive-looking line]'
}
section() {
    printf '\n=== %s ===\n' "$1" >&3
    shift
    if command -v timeout >/dev/null 2>&1; then
        timeout 15 "$@" 2>&1 | redact >&3
    else
        printf 'Skipped: timeout utility missing; bounded collection required.\n' >&3
    fi
}
printf '%s\n' 'PRIVATE Android network diagnostic — read-only, no automatic fix.' \
 'Contains local addresses, SSIDs, MACs and logs. Review before sharing; do not publish.' \
 'Permission denied is an observation, not proof of missing hardware. Root is not enabled by this script.' >&3
section 'Execution identity' id
section 'Interfaces' ip -details link
section 'Addresses' ip address
section 'Routes and rules' ip route show table all
section 'Routing policy' ip rule
section 'Loaded kernel modules' cat /proc/modules
printf '\n=== Network-related service properties ===\n' >&3
getprop 2>/dev/null | grep -Ei '^\[(init\.svc\..*(wifi|wlan|supplicant|hostapd|netd)|wifi\.[a-zA-Z0-9_.]+|wlan\.[a-zA-Z0-9_.]+|ro\.hardware|ro\.vndk\.version|ro\.product\.wifichiptype|persist\.vendor\.wifi_name)\]' | redact >&3
for FILE in /sys/class/net/*/operstate /sys/class/net/*/carrier /sys/class/net/*/device/uevent; do
    [ -r "$FILE" ] && section "$FILE" cat "$FILE"
done
for LINK in /sys/class/net/*/device/driver/module; do
    [ -L "$LINK" ] && section "$LINK" readlink -f "$LINK"
done
for FILE in /sys/module/dhd/parameters/firmware_path /sys/module/dhd/parameters/nvram_path /sys/module/bcmdhd/parameters/firmware_path /sys/module/bcmdhd/parameters/nvram_path; do
    [ -r "$FILE" ] && section "$FILE" cat "$FILE"
done
section 'Ethernet framework service' dumpsys ethernet
section 'Wi-Fi framework and SoftAP state' dumpsys wifi
section 'Connectivity and tethering framework' dumpsys connectivity
section 'Tethering service if registered' dumpsys tethering
section 'Wi-Fi vendor HAL registration' sh -c 'lshal 2>&1 | grep -Ei "wifi|supplicant|hostapd"'
section 'Available Wi-Fi shell syntax (help only)' cmd wifi help
section 'Recent network-related Android logs' sh -c 'logcat -b all -d -t 1800 2>&1 | grep -Ei "wifi|wlan|wificond|hostapd|supplicant|SoftAp|tether|Ethernet|DhcpClient|IpClient|avc:.*denied"'
section 'Recent kernel network messages if permitted' sh -c 'dmesg 2>&1 | grep -Ei "wlan|wifi|firmware|sdio|hostap|eth[0-9]|stmmac|dwmac|avc:.*denied" | tail -n 160'
exec 3>&-
printf 'Saved private report: %s\n' "$OUT"
printf '%s\n' 'No radios, routes, tethering, ADB, SELinux, init files or partitions were changed.'
