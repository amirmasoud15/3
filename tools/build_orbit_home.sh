#!/usr/bin/env bash
# Dependency-free Android build + pure Java navigation/preferences tests.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
SDK=${ANDROID_HOME:?Set ANDROID_HOME}
OUT=${1:?New output directory required}
KEY=${2:?Development signing key required}
CERT=${3:?Matching development certificate required}
TOOLS="$SDK/build-tools/35.0.0"
ANDROID="$SDK/platforms/android-29/android.jar"
test ! -e "$OUT"; test -f "$KEY"; test -f "$CERT"
mkdir -p "$OUT"
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT
mkdir -p "$WORK/tests"
javac --release 8 -encoding UTF-8 -d "$WORK/tests" "$ROOT/apps/orbit-home/src/org/arena/orbithome/FocusModel.java" "$ROOT/apps/orbit-home/src/org/arena/orbithome/Favorites.java" "$ROOT/apps/orbit-home/tests/ModelTest.java"
java -cp "$WORK/tests" ModelTest | tee "$OUT/MODEL-TESTS.txt"
compile_apk() {
  local name=$1 manifest=$2 sources=$3 resources=${4:-}
  local stage="$WORK/$name"
  mkdir -p "$stage/classes" "$stage/dex"
  local -a options=()
  if [ -n "$resources" ]; then
    "$TOOLS/aapt2" compile --dir "$resources" -o "$stage/resources.zip"
    options+=("$stage/resources.zip")
  fi
  "$TOOLS/aapt2" link -o "$stage/base.apk" -I "$ANDROID" --manifest "$manifest" "${options[@]}"
  mapfile -t java_sources < <(find "$sources" -type f -name '*.java' | sort)
  javac --release 8 -encoding UTF-8 -classpath "$ANDROID" -d "$stage/classes" "${java_sources[@]}"
  jar cf "$stage/classes.jar" -C "$stage/classes" .
  "$TOOLS/d8" --lib "$ANDROID" --min-api 28 --output "$stage/dex" "$stage/classes.jar"
  python3 - "$stage" <<'PY'
import sys,zipfile
from pathlib import Path
p=Path(sys.argv[1])
with zipfile.ZipFile(p/'base.apk','a',zipfile.ZIP_DEFLATED) as z:
    for dex in sorted((p/'dex').glob('*.dex')):z.write(dex,dex.name)
PY
  "$TOOLS/zipalign" -p -f 4 "$stage/base.apk" "$stage/aligned.apk"
  "$TOOLS/apksigner" sign --key "$KEY" --cert "$CERT" --out "$OUT/$name.apk" "$stage/aligned.apk"
  "$TOOLS/apksigner" verify --verbose --print-certs "$OUT/$name.apk" > "$OUT/$name-signature.txt"
  "$TOOLS/zipalign" -c -p 4 "$OUT/$name.apk"
}
compile_apk Orbit-TV-1.0-rc1 "$ROOT/apps/orbit-home/AndroidManifest.xml" "$ROOT/apps/orbit-home/src" "$ROOT/apps/orbit-home/res"
compile_apk instrumentation "$ROOT/apps/orbit-home/instrumentation/AndroidManifest.xml" "$ROOT/apps/orbit-home/instrumentation"
"$TOOLS/aapt2" dump permissions "$OUT/Orbit-TV-1.0-rc1.apk" > "$OUT/APK-PERMISSIONS.txt"
if grep -q uses-permission "$OUT/APK-PERMISSIONS.txt"; then echo 'Unexpected permission'; exit 1; fi
