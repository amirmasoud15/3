#!/usr/bin/env bash
# Build only a non-privileged TV launcher preview APK; never modifies firmware or opens a device.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
SDK=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
: "${SDK:?Set ANDROID_HOME to an Android SDK}"
TOOLS="$SDK/build-tools/35.0.0"
ANDROID="$SDK/platforms/android-35/android.jar"
OUTPUT=${1:-"$ROOT/deliverables/stock-home-preview-v0.1.apk"}
test -f "$ANDROID"
test ! -e "$OUTPUT"
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT
mkdir -p "$WORK/classes" "$WORK/dex" "$(dirname -- "$OUTPUT")"
"$TOOLS/aapt2" link -o "$WORK/base.apk" -I "$ANDROID" \
  --manifest "$ROOT/apps/stock-home/AndroidManifest.xml"
mapfile -t SOURCES < <(find "$ROOT/apps/stock-home/src" -name '*.java' -type f | sort)
javac --release 8 -encoding UTF-8 -classpath "$ANDROID" -d "$WORK/classes" "${SOURCES[@]}"
jar cf "$WORK/classes.jar" -C "$WORK/classes" .
"$TOOLS/d8" --lib "$ANDROID" --min-api 23 --output "$WORK/dex" "$WORK/classes.jar"
python3 - "$WORK" <<'PY'
from pathlib import Path
import sys
import zipfile
work = Path(sys.argv[1])
with zipfile.ZipFile(work/'base.apk', 'a', zipfile.ZIP_DEFLATED) as archive:
    for path in sorted((work/'dex').glob('*.dex')):
        archive.write(path, path.name)
PY
"$TOOLS/zipalign" -p -f 4 "$WORK/base.apk" "$WORK/aligned.apk"
# Development-only signing key, confined to temporary build files and deleted.
keytool -genkeypair -keystore "$WORK/test.jks" -storepass android -keypass android \
  -alias home-test -keyalg RSA -keysize 2048 -validity 3650 \
  -dname 'CN=Stock Home Preview Development Test' >/dev/null 2>&1
"$TOOLS/apksigner" sign --ks "$WORK/test.jks" --ks-key-alias home-test \
  --ks-pass pass:android --key-pass pass:android --out "$WORK/signed.apk" "$WORK/aligned.apk"
"$TOOLS/apksigner" verify --verbose "$WORK/signed.apk"
"$TOOLS/aapt2" dump badging "$WORK/signed.apk"
# Publish only after compiling, alignment and signature verification succeed.
cp -n -- "$WORK/signed.apk" "$OUTPUT"
sha256sum "$OUTPUT"
