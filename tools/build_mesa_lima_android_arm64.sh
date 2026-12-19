#!/usr/bin/env bash
# Build and verify Android/Bionic Mesa Gallium lima+KMSRO, then package it.
# Host: Linux x86_64. Requires NDK r26d+ and standard Mesa build host tools.
set -Eeuo pipefail
IFS=$'\n\t'

: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to an installed Android NDK r26d+}"
NDK=$(cd "$ANDROID_NDK_HOME" && pwd)
HOST_TAG=${NDK_HOST_TAG:-linux-x86_64}
TOOL="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin"
READELF="$TOOL/llvm-readelf"
NM="$TOOL/llvm-nm"
API=33
MESA_TAG=${MESA_TAG:-mesa-25.3.4}
WORK=${WORK:-"$PWD/.cache/mesa-lima-android-arm64"}
SRC="$WORK/mesa"
BUILD="$WORK/build"
STAGE="$WORK/stage"
PKG="$WORK/package"
ARCHIVE="$WORK/mesa-lima-android-arm64.tar.gz"
REPORT="$WORK/verification.txt"

fail() { echo "::error title=Mesa Android build failed::$*" >&2; exit 1; }
trap 'status=$?; echo "::error title=Mesa Android command failed::line ${BASH_LINENO[0]}: ${BASH_COMMAND} (exit ${status})" >&2; exit "$status"' ERR
for c in git meson ninja pkg-config python3 file strings tar sha256sum; do
  command -v "$c" >/dev/null 2>&1 || fail "missing host tool: $c"
done
for c in aarch64-linux-android${API}-clang aarch64-linux-android${API}-clang++; do
  [[ -x "$TOOL/$c" ]] || fail "missing NDK tool: $TOOL/$c"
done
[[ -x "$TOOL/llvm-ar" && -x "$TOOL/llvm-strip" && -x "$READELF" && -x "$NM" ]] || \
  fail "NDK llvm-ar/llvm-strip/llvm-readelf/llvm-nm missing under $TOOL"

rm -rf "$WORK"
mkdir -p "$WORK" "$WORK/empty-pkgconfig"
git clone --depth 1 --branch "$MESA_TAG" \
  https://gitlab.freedesktop.org/mesa/mesa.git "$SRC"

cat > "$WORK/android-aarch64.ini" <<EOF_CROSS
[binaries]
c = '$TOOL/aarch64-linux-android${API}-clang'
cpp = ['$TOOL/aarch64-linux-android${API}-clang++', '-static-libstdc++']
ar = '$TOOL/llvm-ar'
strip = '$TOOL/llvm-strip'
pkg-config = ['/usr/bin/env', 'PKG_CONFIG_LIBDIR=$WORK/empty-pkgconfig', '/usr/bin/pkg-config']

[host_machine]
system = 'android'
cpu_family = 'aarch64'
cpu = 'armv8'
endian = 'little'
EOF_CROSS

run_logged() {
  local label=$1; shift
  local log="$WORK/$label.log"
  echo "===== $label: $*"
  if "$@" >"$log" 2>&1; then
    cat "$log"
  else
    cat "$log"
    local detail
    detail=$(grep -E '(^FAILED:|error:|fatal error:|undefined reference|Error:)' "$log" | tail -n 12 | cut -c1-500 | tr '\n' ';')
    [[ -n "$detail" ]] || detail=$(tail -n 8 "$log" | cut -c1-500 | tr '\n' ';')
    echo "::error title=$label failed::$detail" >&2
    return 1
  fi
}

# In Mesa 25.3.4, kmsro is not a user-selectable Gallium driver; enabling
# lima causes Mesa to enable its KMSRO support implicitly. "meson" is the
# kernel DRM driver, not a Gallium driver.
run_logged meson-setup meson setup "$BUILD" "$SRC" \
  --cross-file "$WORK/android-aarch64.ini" \
  --prefix "$STAGE" --libdir lib64 --buildtype release \
  -Dplatforms=android \
  -Dplatform-sdk-version="$API" \
  -Dandroid-stub=true \
  -Dandroid-libbacktrace=disabled \
  -Dgallium-drivers=lima \
  -Dvulkan-drivers= \
  -Degl=enabled -Dgles1=enabled -Dgles2=enabled -Dgbm=enabled \
  -Degl-lib-suffix=_mesa -Dgles-lib-suffix=_mesa \
  -Dallow-fallback-for=libdrm
run_logged meson-compile meson compile -C "$BUILD"
run_logged meson-install meson install -C "$BUILD"

find_one() {
  local base=$1 name=$2 p
  p=$(find "$base" \( -type f -o -type l \) -name "$name" -print -quit)
  [[ -n "$p" && -s "$p" ]] || fail "Mesa install did not produce $name"
  printf '%s\n' "$p"
}
DRI=$(find_one "$STAGE" libgallium_dri.so)
EGL=$(find_one "$STAGE" libEGL_mesa.so)
GLES1=$(find_one "$STAGE" libGLESv1_CM_mesa.so)
GLES2=$(find_one "$STAGE" libGLESv2_mesa.so)
GBM=$(find "$STAGE" \( -type f -o -type l \) \
  \( -name 'libgbm.so*' -o -name 'libgbm_mesa.so*' \) -print -quit)
if [[ -z "$GBM" || ! -s "$GBM" ]]; then
  candidates=$(find "$STAGE" -type f -print | grep -Ei 'gbm|egl|gles|gallium' | paste -sd ',' - || true)
  fail "Mesa install did not produce a GBM shared library; related installed files: ${candidates:-none}"
fi

# Fail closed: no ELF rewriting. Android libdrm's upstream Meson build emits
# an unversioned SONAME; Mesa must therefore record the same unversioned NEEDED.
mkdir -p "$PKG/lib64/dri" "$PKG/lib64/egl"
install -m 0644 "$DRI" "$PKG/lib64/dri/libgallium_dri.so"
install -m 0644 "$EGL" "$PKG/lib64/egl/libEGL_mesa.so"
install -m 0644 "$GLES1" "$PKG/lib64/egl/libGLESv1_CM_mesa.so"
install -m 0644 "$GLES2" "$PKG/lib64/egl/libGLESv2_mesa.so"
GBM_BASE=${GBM##*/}
install -m 0644 "$GBM" "$PKG/lib64/$GBM_BASE"
if [[ "$GBM_BASE" != libgbm.so ]]; then
  ln -s "$GBM_BASE" "$PKG/lib64/libgbm.so"
fi
ln -s libgallium_dri.so "$PKG/lib64/dri/lima_dri.so"
ln -s libgallium_dri.so "$PKG/lib64/dri/meson_dri.so"
ln -s libgallium_dri.so "$PKG/lib64/dri/libgallium_dri.so.0"
ln -s libEGL_mesa.so "$PKG/lib64/egl/libEGL_mesa.so.1"
ln -s libGLESv1_CM_mesa.so "$PKG/lib64/egl/libGLESv1_CM_mesa.so.1"
ln -s libGLESv2_mesa.so "$PKG/lib64/egl/libGLESv2_mesa.so.2"

# Verify machine, Android/Bionic-shaped dependencies, and exact libdrm ABI.
: > "$REPORT"
for f in \
  "$PKG/lib64/dri/libgallium_dri.so" \
  "$PKG/lib64/egl/libEGL_mesa.so" \
  "$PKG/lib64/egl/libGLESv1_CM_mesa.so" \
  "$PKG/lib64/egl/libGLESv2_mesa.so" \
  "$PKG/lib64/libgbm.so"; do
  {
    echo "===== file $f"
    file "$f"
    echo "===== llvm-readelf -h $f"
    "$READELF" -h "$f"
    echo "===== llvm-readelf -d $f"
    "$READELF" -d "$f"
  } | tee -a "$REPORT"
  "$READELF" -h "$f" | grep -q 'AArch64' || fail "not AArch64 ELF: $f"
  if "$READELF" -d "$f" | grep -Eq 'libc\.so\.6|libdrm\.so\.2'; then
    fail "glibc or versioned libdrm dependency in $f; refusing to patch SONAME/NEEDED"
  fi
done

DRI_DYN=$("$READELF" -d "$PKG/lib64/dri/libgallium_dri.so")
echo "$DRI_DYN" | grep -q 'Shared library: \[libdrm.so\]' || \
  fail "libgallium_dri.so must need unversioned libdrm.so; refusing patchelf workaround"
strings "$PKG/lib64/dri/libgallium_dri.so" | grep -Ei 'lima|kmsro' | sort -u | tee -a "$REPORT"
strings "$PKG/lib64/dri/libgallium_dri.so" | grep -qi lima || fail "lima strings absent"
strings "$PKG/lib64/dri/libgallium_dri.so" | grep -qi kmsro || fail "kmsro strings absent"

{
  echo '===== DRI dynamic symbols'
  "$NM" -D "$PKG/lib64/dri/libgallium_dri.so" | grep -E '__driDriverGetExtensions_(lima|kmsro)|__driDriverGetExtensions' || true
  echo '===== EGL dynamic symbols'
  "$NM" -D "$PKG/lib64/egl/libEGL_mesa.so" | grep -E ' egl(GetDisplay|Initialize|GetProcAddress)$' || true
  echo '===== GLES1 dynamic symbols'
  "$NM" -D "$PKG/lib64/egl/libGLESv1_CM_mesa.so" | grep -E ' gl(AlphaFunc|Clear)$' || true
  echo '===== GLES2 dynamic symbols'
  "$NM" -D "$PKG/lib64/egl/libGLESv2_mesa.so" | grep -E ' gl(BindBuffer|Clear)$' || true
} | tee -a "$REPORT"
for pair in \
  "$PKG/lib64/egl/libEGL_mesa.so|eglGetDisplay" \
  "$PKG/lib64/egl/libGLESv1_CM_mesa.so|glAlphaFunc" \
  "$PKG/lib64/egl/libGLESv2_mesa.so|glBindBuffer"; do
  lib=${pair%%|*}; symbol=${pair#*|}
  "$NM" -D "$lib" | grep -Eq "[[:space:]]${symbol}$" || fail "required exported symbol missing: $symbol in $lib"
done

# Do not ship GloDroid's wrapper/gralloc, and do not rename/patch SONAMEs.
[[ ! -e "$PKG/lib64/libgbm_mesa_wrapper.so" ]] || fail "unexpected wrapper in package"
[[ ! -e "$PKG/lib64/libminigbm_gralloc_gbm_mesa.so" ]] || fail "unexpected minigbm gralloc in package"
(
  cd "$WORK"
  tar --sort=name --owner=0 --group=0 --numeric-owner -czf "$ARCHIVE" package
  sha256sum "$ARCHIVE" > "$ARCHIVE.sha256"
)
echo "===== archive contents"
tar -tzf "$ARCHIVE"
echo "===== archive checksum"
cat "$ARCHIVE.sha256"
echo "===== full verification report: $REPORT"
cat "$REPORT"
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
  {
    echo '## Mesa Lima/KMSRO Android arm64 build verification'
    echo
    echo 'The complete `file`, ELF header/dynamic dependency, Gallium string, and exported-symbol checks follow.'
    echo
    echo '```text'
    cat "$REPORT"
    echo '```'
    echo
    archive_sha=$(cut -d' ' -f1 "$ARCHIVE.sha256")
    echo "Package: \`mesa-lima-android-arm64.tar.gz\`; SHA-256: $archive_sha."
  } >> "$GITHUB_STEP_SUMMARY"
fi
echo "PACKAGE=$ARCHIVE"
