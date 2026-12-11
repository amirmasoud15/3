#!/usr/bin/env bash
# Native Java TV Home; no Gradle, feeds, permissions or UI dependencies.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
SDK=${ANDROID_HOME:?Set ANDROID_HOME}
OUTPUT=${1:?Specify a new output APK}
KEY=${2:?Specify the PUBLIC AOSP development test key}
CERT=${3:?Specify the matching development certificate}
TOOLS="$SDK/build-tools/35.0.0"
ANDROID="$SDK/platforms/android-29/android.jar"
test ! -e "$OUTPUT"; test -f "$KEY"; test -f "$CERT"
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT
mkdir -p "$WORK/classes" "$WORK/dex" "$WORK/tests" "$(dirname -- "$OUTPUT")"
javac --release 8 -d "$WORK/tests" "$ROOT/apps/tv-home/src/org/arena/tvhome/Navigation.java" "$ROOT/apps/tv-home/tests/NavigationTest.java"
java -cp "$WORK/tests" NavigationTest
"$TOOLS/aapt2" link -o "$WORK/base.apk" -I "$ANDROID" --manifest "$ROOT/apps/tv-home/AndroidManifest.xml"
mapfile -t SOURCES < <(find "$ROOT/apps/tv-home/src" -type f -name '*.java' | sort)
javac --release 8 -encoding UTF-8 -classpath "$ANDROID" -d "$WORK/classes" "${SOURCES[@]}"
jar cf "$WORK/classes.jar" -C "$WORK/classes" .
"$TOOLS/d8" --lib "$ANDROID" --min-api 28 --output "$WORK/dex" "$WORK/classes.jar"
python3 - "$WORK" <<'PY'
import sys,zipfile
from pathlib import Path
p=Path(sys.argv[1])
with zipfile.ZipFile(p/'base.apk','a',zipfile.ZIP_DEFLATED) as z:z.write(p/'dex/classes.dex','classes.dex')
PY
"$TOOLS/zipalign" -p -f 4 "$WORK/base.apk" "$WORK/aligned.apk"
"$TOOLS/apksigner" sign --key "$KEY" --cert "$CERT" --out "$OUTPUT" "$WORK/aligned.apk"
"$TOOLS/apksigner" verify --verbose "$OUTPUT"
"$TOOLS/zipalign" -c -p 4 "$OUTPUT"
sha256sum "$OUTPUT"
