#!/system/bin/sh
# Opens the pairing screen, watches a Bluetooth remote pair, and says where it stops.
# Run as root on the box. Changes no system file. Pairing keys are never printed, and
# addresses are shortened.
conf=${1:-/data/misc/bluedroid/bt_config.conf}
out=${2:-/data/local/tmp/bt-report.txt}
rounds=${3:-40}
pause=${4:-3}
wanted='Bluetooth remote'
sample=bf01fb9d4ef3bc36d874f5394138684c

[ "$(id -u)" = 0 ] || { echo "STOPPED: root is needed"; exit 1; }
: > "$out" && chmod 644 "$out" || { echo "STOPPED: $out cannot be written"; exit 1; }
say() { echo "$*"; echo "$*" >> "$out"; }
short() { sed 's/\(\([0-9A-Fa-f][0-9A-Fa-f]:\)\{3\}\)\([0-9A-Fa-f][0-9A-Fa-f]:\)\{2\}[0-9A-Fa-f][0-9A-Fa-f]/\1xx:xx:xx/g'; }

# One section of the file is one device; its name can come after its keys.
finish() {
    [ -n "$device" ] && [ -n "$title" ] || return
    names="$names  $title (type $kind)
"
    [ "$title" = "$wanted" ] || return
    seen=yes
    [ -n "$keys" ] && paired=yes
    [ -n "$known" ] && weak=yes
}
read_devices() {
    names= seen=no paired=no weak=no device= title= kind= keys= known=
    [ -r "$conf" ] || return
    while IFS= read -r line; do
        case $line in
        \[*) finish; device= title= kind=? keys= known=
             case $line in \[*:*:*:*:*:*\]) device=1 ;; esac ;;
        "Name = "*) title=${line#Name = } ;;
        "DevType = "*) kind=${line#DevType = } ;;
        "LE_KEY_PENC = $sample"*) keys=1 known=1 ;;
        "LinkKey = "*|LE_KEY_*) keys=1 ;;
        esac
    done < "$conf"
    finish
}
state() { dumpsys bluetooth_manager 2>/dev/null | sed -n 's/^  state: *//p' | head -n 1; }

start=$(date '+%m-%d %H:%M:%S.000')
say "== driver"
say "library: $(getprop persist.vendor.bt_vendor)   module: $(getprop persist.vendor.btmodule)"
say "loaded: $(lsmod 2>/dev/null | grep -E '^(btmtksdio|wlan_mt76x8_sdio)' | cut -d' ' -f1 | tr '\n' ' ')"
say "device: $(ls -l /dev/stpbt 2>&1)"
say "services: bluetooth $(getprop init.svc.vendor.bluetooth-1-0), wifi_preload $(getprop init.svc.wifi_preload)"
say "== before"
say "bluetooth_on: $(settings get global bluetooth_on)   location_mode: $(settings get secure location_mode)   state: $(state)"
read_devices
say "remote known: $seen   paired: $paired   sample key: $weak"
before=$paired

say "== pairing"
am start -n com.hcy.myapplication/.PairActivity 2>&1 | short >> "$out"
echo
echo ">>> NOW: hold LEFT and RIGHT on the remote together for 10 seconds,"
echo ">>> until its red light keeps flashing, then release. Keep it near the box."
echo
round=0 ever_seen=$seen ever_paired=no ever_weak=$weak on=no
while [ "$round" -lt "$rounds" ]; do
    round=$((round + 1))
    sleep "$pause"
    [ "$(state)" = ON ] && on=yes
    read_devices
    [ "$seen" = yes ] && ever_seen=yes
    [ "$weak" = yes ] && ever_weak=yes
    if [ "$paired" = yes ] && { [ "$before" = no ] || [ "$round" -ge 10 ]; }; then
        ever_paired=yes
        break
    fi
    printf .
done
echo
if [ "$ever_paired" = yes ]; then
    echo ">>> PAIRED. Press OK and the arrows a few times, then leave the remote alone."
    round=0
    while [ "$round" -lt 10 ]; do round=$((round + 1)); sleep "$pause"; done
fi
keyboard=$(dumpsys input 2>/dev/null | grep -c "$wanted")
read_devices
say "state: $(state)   remote seen: $ever_seen   paired: $ever_paired   still paired: $paired"
say "sample key: $ever_weak   input device: $keyboard"
say "devices found:"
say "$names"

{
    echo "== bluetooth service"
    dumpsys bluetooth_manager 2>&1 | grep -vi "key" | head -n 90
    echo "== input"
    dumpsys input 2>/dev/null | grep -A 12 "$wanted" | head -n 40
    echo "== kernel"
    dmesg 2>/dev/null | grep -iE "btmtk|stpbt|\[bt|uhid|7545" | tail -n 60
    echo "== log"
    logcat -d -v time -b main,system,crash -T "$start" 2>&1 |
        grep -iE "bluetooth|bt_|btif|btm_|bta_|smp|hci|hidhost|gatt|RemotePair|PairActivity|\[BT\]|uhid|Encryption Key|sample LTK" |
        tail -n 700
} | short >> "$out"
broken=$(sed -n 's/^Bluetooth crashed \([0-9]*\) time.*/\1/p' "$out" | head -n 1)

if [ "$on" = no ]; then
    say "RESULT 1: Bluetooth itself does not start (crashes: ${broken:-0})"
elif [ "$ever_seen" = no ]; then
    say "RESULT 2: Bluetooth works, but no '$wanted' was found (crashes: ${broken:-0})"
elif [ "$ever_paired" = no ]; then
    say "RESULT 3: the remote is found, but pairing fails"
elif [ "$ever_weak" = yes ]; then
    say "RESULT 4: paired with the sample key, which LineageOS deletes"
elif [ "$paired" = no ]; then
    say "RESULT 5: paired, but the pairing was lost"
elif [ "$keyboard" = 0 ]; then
    say "RESULT 6: paired, but its buttons are not connected"
else
    say "RESULT 7: paired and connected"
fi
echo "Full report: $out"
