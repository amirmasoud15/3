#!/usr/bin/env bash
# Build resource-only static Android 10 overlay; no firmware or device is opened.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
SDK=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
: "${SDK:?Set ANDROID_HOME to an Android SDK}"
TOOLS="$SDK/build-tools/35.0.0"
ANDROID="$SDK/platforms/android-35/android.jar"
OUTPUT=${1:-"$ROOT/deliverables/mt7668-network-overlay.apk"}
test -f "$ANDROID"
test ! -e "$OUTPUT"
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT
mkdir -p "$(dirname -- "$OUTPUT")"
"$TOOLS/aapt2" compile --dir "$ROOT/overlays/mt7668-network/res" -o "$WORK/res.zip"
"$TOOLS/aapt2" link -o "$WORK/base.apk" -I "$ANDROID" \
  --manifest "$ROOT/overlays/mt7668-network/AndroidManifest.xml" "$WORK/res.zip"
"$TOOLS/zipalign" -p -f 4 "$WORK/base.apk" "$WORK/aligned.apk"
# Development-only signing key, confined to temporary build files and deleted.
keytool -genkeypair -keystore "$WORK/test.jks" -storepass android -keypass android \
  -alias network-test -keyalg RSA -keysize 2048 -validity 3650 \
  -dname 'CN=Box Network Overlay Development Test' >/dev/null 2>&1
"$TOOLS/apksigner" sign --ks "$WORK/test.jks" --ks-key-alias network-test \
  --ks-pass pass:android --key-pass pass:android --out "$WORK/signed.apk" "$WORK/aligned.apk"
"$TOOLS/apksigner" verify --verbose "$WORK/signed.apk"
"$TOOLS/aapt2" dump badging "$WORK/signed.apk"
# Publish only after compiling, alignment and signature verification succeed.
cp -n -- "$WORK/signed.apk" "$OUTPUT"
sha256sum "$OUTPUT"
