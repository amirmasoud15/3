#!/system/bin/sh
# Gives a box that already runs this LineageOS 16 image the corrected remote buttons,
# without flashing again. Run as root on the box; it replaces three files in /system.
here=${0%/*}
sys=${1:-/system}
stop() { echo "STOPPED: $1"; exit 1; }

[ "$(id -u)" = 0 ] || stop "root is needed"
[ -f "$sys/overlay/tvbox-framework.apk" ] && [ -d "$sys/tvbox" ] || stop "this is not the LineageOS 16 TV image"
while read -r sum name; do
    set -- $(sha256sum "$here/$name")
    [ "$1" = "$sum" ] || stop "$name is damaged; nothing was changed"
done < "$here/SHA256SUMS"

block=
while read -r device folder rest; do
    [ "$folder" = "$sys" ] && block=$device
done < /proc/mounts
[ -n "$block" ] || stop "$sys is not a mounted partition"
blockdev --setrw "$block"
mount -o remount,rw "$sys" || stop "$sys cannot be made writable; nothing was changed"

# A new file is renamed over the old one, because running apps still use the old overlay.
put() {
    cp "$here/$1" "$2.new" && chown 0:0 "$2.new" && chmod 644 "$2.new" &&
        chcon u:object_r:system_file:s0 "$2.new" && cmp "$here/$1" "$2.new" && mv -f "$2.new" "$2" ||
        { rm -f "$2.new"; stop "$2 could not be written"; }
}
app=$sys/app/TvBoxRemote
mkdir -p "$app" && chown 0:0 "$app" && chmod 755 "$app" && chcon u:object_r:system_file:s0 "$app" ||
    stop "$app could not be made"
put TvBoxRemote.apk "$app/TvBoxRemote.apk"
put tvbox-framework.apk "$sys/overlay/tvbox-framework.apk"
put Vendor_7545_Product_0180.kl "$sys/tvbox/Vendor_7545_Product_0180.kl"
rm -rf "$sys/app/TvBoxKeys"
sync
mount -o remount,ro "$sys" 2>/dev/null
echo "DONE: restart the box now"
