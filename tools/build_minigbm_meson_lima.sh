#!/usr/bin/env bash
set -Eeuo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=${WORK:-"$ROOT/.cache/minigbm-meson-lima"}
SRC="$WORK/src"
OUT="$WORK/out"
PKG="$WORK/package"
REPORT="$WORK/verification.txt"
ARCHIVE="$WORK/minigbm-meson-lima-arm64.tar.gz"
NDK=${ANDROID_NDK_HOME:?ANDROID_NDK_HOME must point to Android NDK r26d+}
API=33
HOST_TAG=linux-x86_64
TOOL="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin"
CXX="$TOOL/aarch64-linux-android${API}-clang++"
CC="$TOOL/aarch64-linux-android${API}-clang"
READELF="$TOOL/llvm-readelf"
NM="$TOOL/llvm-nm"
PATCH="$ROOT/tools/patches/minigbm-v0.8.1-lima-meson-kmsro.patch"
FORK_COMMIT=d21424b973e6efc47506add8c2bd3684381e450c

rm -rf "$WORK"
mkdir -p "$SRC" "$OUT" "$PKG" "$WORK/stubs/log" "$WORK/stubs/cutils"
git clone --quiet --depth 1 --branch minigbm-v0.8.1 https://github.com/glodroid/glodroid_forks.git "$SRC"
test "$(git -C "$SRC" rev-parse HEAD)" = "$FORK_COMMIT"
git -C "$SRC" apply --check "$PATCH"
git -C "$SRC" apply "$PATCH"

# Small compile-time Android header shims; libcutils itself is provided by a
# matching Bionic shim below. Android logging resolves through NDK liblog.
cat > "$WORK/stubs/log/log.h" <<'EOF'
#pragma once
#include <android/log.h>
#define ALOGE(...) __android_log_print(ANDROID_LOG_ERROR, "MESAGBM-GRALLOC", __VA_ARGS__)
#define ALOGW(...) __android_log_print(ANDROID_LOG_WARN, "MESAGBM-GRALLOC", __VA_ARGS__)
#define ALOGI(...) __android_log_print(ANDROID_LOG_INFO, "MESAGBM-GRALLOC", __VA_ARGS__)
#define ALOGD(...) __android_log_print(ANDROID_LOG_DEBUG, "MESAGBM-GRALLOC", __VA_ARGS__)
EOF
cat > "$WORK/stubs/cutils/properties.h" <<'EOF'
#pragma once
#ifdef __cplusplus
extern "C" {
#endif
int property_get(const char *key, char *value, const char *default_value);
#ifdef __cplusplus
}
#endif
EOF
cat > "$WORK/stubs/cutils/log.h" <<'EOF'
#pragma once
#include <android/log.h>
EOF
cat > "$WORK/property_stub.c" <<'EOF'
#include <stdlib.h>
#include <string.h>
int property_get(const char *key, char *value, const char *default_value) {
 const char *v = getenv(key);
 if (!v) v = default_value ? default_value : "";
 size_t n = strlen(v); memcpy(value, v, n + 1); return (int)n;
}
EOF
"$CC" -fPIC -shared "$WORK/property_stub.c" -Wl,-soname,libcutils.so -o "$OUT/libcutils.so"

# Build libdrm for Bionic using the NDK cross toolchain. Mesa GBM comes from
# the previously verified Mesa Actions artifact, matching this target ABI.
DEPS=${MINIGBM_DEPS:?Set MINIGBM_DEPS to a directory containing libgbm_mesa.so}
GBM=$(find "$DEPS" -maxdepth 3 \( -type f -o -type l \) \( -name 'libgbm_mesa.so' -o -name 'libgbm_mesa.so.1' \) -print -quit)
test -n "$GBM" && test -s "$GBM"
install -m 0644 "$GBM" "$OUT/libgbm_mesa.so"
python3 -m pip install --quiet 'meson>=1.4,<2' ninja
LIBDRM_SRC="$WORK/libdrm-src"
git clone --quiet https://github.com/waydroid/android_external_libdrm.git "$LIBDRM_SRC"
git -C "$LIBDRM_SRC" checkout --quiet 6bfcfc725fbe0ece0918535556d61ee567b1ffff
cat > "$WORK/android-cross.ini" <<EOF
[binaries]
c = '$CC'
cpp = '$CXX'
ar = '$TOOL/llvm-ar'
strip = '$TOOL/llvm-strip'
pkg-config = '/usr/bin/false'
[host_machine]
system = 'android'
cpu_family = 'aarch64'
cpu = 'aarch64'
endian = 'little'
[properties]
c_args = ['-D__ANDROID_API__=$API']
cpp_args = ['-D__ANDROID_API__=$API']
EOF
meson setup "$WORK/libdrm-build" "$LIBDRM_SRC" --cross-file "$WORK/android-cross.ini" \
  --prefix="$OUT" --libdir=lib64 --buildtype=release -Dtests=false -Dman-pages=disabled \
  -Dintel=disabled -Dradeon=disabled -Damdgpu=disabled -Dnouveau=disabled \
  -Dvmwgfx=disabled -Dudev=false -Dvalgrind=disabled -Dinstall-test-programs=false
meson compile -C "$WORK/libdrm-build"
meson install -C "$WORK/libdrm-build"
DRM="$OUT/lib64/libdrm.so"
test -s "$DRM" && cp -L "$DRM" "$OUT/libdrm.so"

cd "$SRC"
INCLUDES=(-I"$WORK/stubs" -I"$OUT/include" -I"$OUT/include/libdrm" -I. -Igbm_mesa_driver -Icros_gralloc -Iexternal)
CORE_OBJECTS=()
for source in drv.c drv_helpers.c drv_array_helpers.c gbm.c gbm_helpers.c minigbm_helpers.c; do
  object="$OUT/${source%.c}.o"
  "$CC" -std=c11 -O2 -fPIC -D_GNU_SOURCE -D__ANDROID__ -DDRV_EXTERNAL -DHAS_DMABUF_SYSTEM_HEAP "${INCLUDES[@]}" -c "$source" -o "$object"
  CORE_OBJECTS+=("$object")
done
# The target is the GloDroid module's two backend sources plus minigbm's shared
# core C implementation (the same core normally supplied by Soong defaults).
"$CXX" -std=c++17 -O2 -fPIC -fvisibility=default -D__ANDROID__ -DDRV_EXTERNAL -DHAS_DMABUF_SYSTEM_HEAP \
  "${INCLUDES[@]}" -shared gbm_mesa_driver/gbm_mesa_driver.cpp gbm_mesa_driver/gbm_mesa_internals.cpp \
  "${CORE_OBJECTS[@]}" -L"$OUT/lib64" -L"$OUT" -Wl,-rpath,'$ORIGIN' -Wl,--no-undefined \
  -Wl,-soname,libminigbm_gralloc_gbm_mesa.so -static-libstdc++ \
  -Wl,--no-as-needed -l:libgbm_mesa.so -ldrm -lcutils -llog -lm -ldl \
  -o "$PKG/libminigbm_gralloc_gbm_mesa.so"

{
 echo '===== file'
 file "$PKG/libminigbm_gralloc_gbm_mesa.so" "$OUT/libdrm.so" "$OUT/libgbm_mesa.so"
 echo '===== ELF header'
 "$READELF" -h "$PKG/libminigbm_gralloc_gbm_mesa.so"
 echo '===== dynamic section'
 "$READELF" -d "$PKG/libminigbm_gralloc_gbm_mesa.so"
 echo '===== NEEDED entries'
 "$READELF" -d "$PKG/libminigbm_gralloc_gbm_mesa.so" | grep 'Shared library'
 echo '===== exported gbm_mesa symbols'
 "$NM" -D --defined-only "$PKG/libminigbm_gralloc_gbm_mesa.so" | grep 'gbm_mesa' || true
 echo '===== all dynamic exports'
 "$NM" -D --defined-only "$PKG/libminigbm_gralloc_gbm_mesa.so"
} | tee "$REPORT"
file "$PKG/libminigbm_gralloc_gbm_mesa.so" | grep -q 'ARM aarch64' || { echo 'wrong ELF architecture' >&2; exit 1; }
DYN=$("$READELF" -d "$PKG/libminigbm_gralloc_gbm_mesa.so")
grep -Fq 'Library soname: [libminigbm_gralloc_gbm_mesa.so]' <<<"$DYN" || { echo 'wrong SONAME' >&2; exit 1; }
for dep in libgbm_mesa.so libdrm.so libcutils.so liblog.so libc.so libm.so libdl.so; do
 grep -Fq "Shared library: [$dep]" <<<"$DYN" || { echo "missing NEEDED $dep" >&2; exit 1; }
done
if grep -Eq 'libc\.so\.6|libdrm\.so\.2|libc\+\+_shared\.so' <<<"$DYN"; then
 echo 'forbidden glibc, versioned libdrm, or shared C++ runtime dependency' >&2
 exit 1
fi
"$NM" -D --defined-only "$PKG/libminigbm_gralloc_gbm_mesa.so" | grep -q '_Z.*gbm_mesa' || { echo 'no gbm_mesa C++ exports found' >&2; exit 1; }
(cd "$PKG" && sha256sum libminigbm_gralloc_gbm_mesa.so > SHA256SUMS)
cp "$PKG/SHA256SUMS" "$WORK/minigbm-meson-lima-arm64.sha256"
cp "$REPORT" "$PKG/verification.txt"
tar -C "$WORK" --sort=name --owner=0 --group=0 --numeric-owner -czf "$ARCHIVE" package
(cd "$WORK" && sha256sum "${ARCHIVE##*/}" > "${ARCHIVE##*/}.sha256")
echo "ARCHIVE=$ARCHIVE"
echo "SHA256=$(cut -d' ' -f1 "$ARCHIVE.sha256")"
