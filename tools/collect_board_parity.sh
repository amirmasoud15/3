#!/system/bin/sh
# READ ONLY: observations, NOT a hardware qualification test. No root request.
# Prints to stdout only; run from a host with:
#   adb shell sh < tools/collect_board_parity.sh > board-parity-PRIVATE.txt
# Review before sharing. Never publish a report automatically.
set -u
printf '%s\n' 'BOARD PARITY OBSERVATIONS -- NOT A PASS/FAIL CERTIFICATE' \
  'No install, module load, radio toggle, suspend, partition read or write.' \
  'Missing permission is not proof that a device or driver is absent.'
section() { printf '\n=== %s ===\n' "$1"; }
bounded() {
  if command -v timeout >/dev/null 2>&1; then
    timeout 15 "$@" 2>&1
  else
    printf '%s\n' 'SKIPPED: timeout missing; do not run unbounded service queries.'
  fi
}
section 'Running kernel -- an Armbian result does NOT qualify stock Android'
uname -srm
section 'Allowlisted Android build and ABI fields only'
if command -v getprop >/dev/null 2>&1; then
  for KEY in ro.build.version.sdk ro.product.cpu.abilist ro.hardware ro.board.platform ro.vndk.version; do
    printf '%s=' "$KEY"; getprop "$KEY"
  done
else
  printf '%s\n' 'Android property service unavailable; Linux/Armbian observation only.'
fi
section 'Active DT selection -- no raw DT, bootargs, MAC or serial dump'
for BASE in /sys/firmware/devicetree/base /proc/device-tree; do
  [ -d "$BASE" ] || continue
  for NAME in amlogic-dt-id compatible model; do
    printf '%s=' "$NAME"
    if [ -r "$BASE/$NAME" ]; then
      head -c 256 "$BASE/$NAME" | tr '\000' '\n'
      printf '\n'
    else
      printf '%s\n' 'UNAVAILABLE'
    fi
  done
  break
done
section 'Loaded module names -- presence is NOT functionality'
if [ -r /proc/modules ]; then awk '{print $1}' /proc/modules | head -n 100; fi
section 'Selected device nodes -- existence only, never opened'
for NODE in /dev/mali /dev/ion /dev/fb0 /dev/graphics/fb0 /dev/stpbt /dev/stpbtfwlog /dev/amstream_hevc /dev/amstream_vbuf /dev/tee0 /dev/binder /dev/hwbinder /dev/vndbinder; do
  if [ -e "$NODE" ]; then printf 'PRESENT %s\n' "$NODE"; else printf 'NOT_VISIBLE %s\n' "$NODE"; fi
done
section 'Display GPU strings -- no app/window inventory'
if command -v dumpsys >/dev/null 2>&1; then
  bounded dumpsys SurfaceFlinger | grep -E '(^[[:space:]]*GLES:|EGL_VENDOR|EGL_VERSION|GL_VENDOR|GL_RENDERER|GL_VERSION)' | head -n 30
fi
section 'Audio card enumeration only -- no recording or playback'
if [ -r /proc/asound/cards ]; then head -c 4096 /proc/asound/cards; fi
section 'Thermal observations -- no governors or trip points changed'
for ZONE in /sys/class/thermal/thermal_zone*; do
  [ -d "$ZONE" ] || continue
  printf '%s ' "${ZONE##*/}"
  for NAME in type temp; do
    if [ -r "$ZONE/$NAME" ]; then
      printf '%s=' "$NAME"; head -c 96 "$ZONE/$NAME"; printf ' '
    fi
  done
  printf '\n'
done
section 'Network link state only -- no addresses, credentials, traffic or toggles'
for IFACE in /sys/class/net/*; do
  [ -d "$IFACE" ] || continue
  printf '%s ' "${IFACE##*/}"
  if [ -r "$IFACE/operstate" ]; then head -c 32 "$IFACE/operstate"; fi
  printf '\n'
done
printf '\n%s\n' 'END -- hardware, HAL, suspend and Android10 parity remain unqualified.'
