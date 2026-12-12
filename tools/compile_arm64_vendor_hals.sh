#!/usr/bin/env bash
set -euo pipefail

# Cross-compile native ELF64 AArch64 Android 10 (API 29) Vendor HALs & Libraries
# for Amlogic GXLX2 (p291) using AOSP Q std::__1 C++ ABI + VNDK-29 link libraries,
# and stage Khadas official 64-bit Mali-450 r8p0 + media/wifi prebuilts.
#
# Usage:
#   compile_arm64_vendor_hals.sh --ndk-dir <path> --work-dir <path> --output-dir <path>
#   compile_arm64_vendor_hals.sh --print-manifest

PRINT_MANIFEST=0
NDK_DIR="${ANDROID_NDK_HOME:-}"
WORK_DIR=""
OUT_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ndk-dir) NDK_DIR="$2"; shift 2 ;;
    --work-dir) WORK_DIR="$2"; shift 2 ;;
    --output-dir) OUT_DIR="$2"; shift 2 ;;
    --print-manifest) PRINT_MANIFEST=1; shift ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

# Pinned reproducible upstream commits (LineageOS 17.1 / Android 10 + Waydroid VNDK-29 + Khadas Pie)
CORE_REPO="LineageOS/android_system_core"
CORE_SHA="6d27634866be5b646a8cea1f9abeae902fd831e5"

LIBHW_REPO="LineageOS/android_hardware_libhardware"
LIBHW_SHA="8caddb38009ef6f4fd650795637891698e34bb3d"

HWIF_REPO="LineageOS/android_hardware_interfaces"
HWIF_SHA="02951860e9c95f19384fa07522925537d8c17a18"

LIBHIDL_REPO="waydroid/android_system_libhidl"
LIBHIDL_SHA="6f7041ff93a9185fafd1669796487919232beff9"

LIBHWBINDER_REPO="LineageOS/android_system_libhwbinder"
LIBHWBINDER_SHA="dd80f3ae33f33e970886d13ae3533bb9d52356c1"

TOOLS_HIDL_REPO="LineageOS/android_system_tools_hidl"
TOOLS_HIDL_SHA="1c96782efb59203b6f4d07b87c8db7716bc60bd7"

FWNATIVE_REPO="LineageOS/android_frameworks_native"
FWNATIVE_SHA="cff66a74a4940821634fa4a07b3e6da550a41076"

SYSMEDIA_REPO="LineageOS/android_system_media"
SYSMEDIA_SHA="662835bf9c7e7c548ffcb7b60a212b38b66527bb"

LIBCXX_REPO="LineageOS/android_external_libcxx"
LIBCXX_SHA="0dfca9975f466d77ebb15f4d3cf4442b15384ae4"

LIBCXXABI_REPO="memediatek/android_external_libcxxabi"
LIBCXXABI_SHA="263e839685e2dc102be58873537f5c19ab9af135"

VNDK29_REPO="waydroid/android_prebuilts_vndk_v29"
VNDK29_SHA="49d609027aa69c026b1a97c14cb72efcca860d70"

GRALLOC_REPO="khadas/android_hardware_amlogic_gralloc"
GRALLOC_SHA="a52979c5da5ab557248c09d9c00dcde4d8118677"

GPU_REPO="khadas/android_vendor_amlogic_gpu-lib"
GPU_SHA="2050bfb93a04e1a8b315f6da63042e94bb8722b5"

MEMTRACK_REPO="khadas/android_hardware_amlogic_memtrack"
MEMTRACK_SHA="78cbdbe11f49338682893148f3eb2266bcebb600"

POWER_REPO="khadas/android_hardware_amlogic_power"
POWER_SHA="56a5a025452477d666099af526aa616848501cef"

LIGHTS_REPO="khadas/android_hardware_amlogic_lights"
LIGHTS_SHA="03a98beabfc6c10053e3d0b8501dcca47359f989"

IR_REPO="khadas/android_hardware_amlogic_consumerir"
IR_SHA="8acf52d2698d6490eca05f546600053dd4133dd7"

AMLSYS_REPO="khadas/android_vendor_amlogic_system"
AMLSYS_SHA="a0f53e84769c3f246f07cb5b7fdd17a56a32c3e2"

AMLPRE_REPO="khadas/android_vendor_amlogic_prebuilt"
AMLPRE_SHA="7638f6ac344c874b012649636f997d6b4ca264f1"

STAGEFRIGHT_REPO="khadas/android_vendor_amlogic_prebuilt_libstagefrighthw"
STAGEFRIGHT_SHA="36f225acb68bb68cfc40fee88e7532240ee92635"

LIBMEDIA_REPO="khadas/android_vendor_amlogic_prebuilt_libmedia"
LIBMEDIA_SHA="dee2f32cb05e13a9485ca39d39bb4d1c14cb0d55"

AUDIO_REPO="khadas/android_hardware_amlogic_audio"
AUDIO_SHA="d071b8f2c5bafd987f8f74da47ed643c883cd8db"

if [[ "$PRINT_MANIFEST" == "1" ]]; then
  cat <<JSON
{
  "pinned_sources": {
    "system_core": "${CORE_REPO}@${CORE_SHA}",
    "libhardware": "${LIBHW_REPO}@${LIBHW_SHA}",
    "hardware_interfaces": "${HWIF_REPO}@${HWIF_SHA}",
    "system_libhidl": "${LIBHIDL_REPO}@${LIBHIDL_SHA}",
    "system_libhwbinder": "${LIBHWBINDER_REPO}@${LIBHWBINDER_SHA}",
    "tools_hidl": "${TOOLS_HIDL_REPO}@${TOOLS_HIDL_SHA}",
    "frameworks_native": "${FWNATIVE_REPO}@${FWNATIVE_SHA}",
    "system_media": "${SYSMEDIA_REPO}@${SYSMEDIA_SHA}",
    "external_libcxx": "${LIBCXX_REPO}@${LIBCXX_SHA}",
    "external_libcxxabi": "${LIBCXXABI_REPO}@${LIBCXXABI_SHA}",
    "vndk_v29": "${VNDK29_REPO}@${VNDK29_SHA}",
    "amlogic_gralloc": "${GRALLOC_REPO}@${GRALLOC_SHA}",
    "amlogic_gpu_lib": "${GPU_REPO}@${GPU_SHA}",
    "amlogic_memtrack": "${MEMTRACK_REPO}@${MEMTRACK_SHA}",
    "amlogic_power": "${POWER_REPO}@${POWER_SHA}",
    "amlogic_lights": "${LIGHTS_REPO}@${LIGHTS_SHA}",
    "amlogic_consumerir": "${IR_REPO}@${IR_SHA}",
    "amlogic_system": "${AMLSYS_REPO}@${AMLSYS_SHA}",
    "amlogic_prebuilt": "${AMLPRE_REPO}@${AMLPRE_SHA}",
    "amlogic_stagefrighthw": "${STAGEFRIGHT_REPO}@${STAGEFRIGHT_SHA}",
    "amlogic_libmedia": "${LIBMEDIA_REPO}@${LIBMEDIA_SHA}",
    "amlogic_audio": "${AUDIO_REPO}@${AUDIO_SHA}"
  },
  "compiled_targets": [
    "lib64/libamgralloc_ext.so",
    "lib64/hw/gralloc.amlogic.so",
    "lib64/hw/gralloc.default.so",
    "lib64/hw/android.hardware.graphics.mapper@2.0-impl-2.1.so",
    "lib64/hw/android.hardware.graphics.allocator@2.0-impl.so",
    "bin/hw/android.hardware.graphics.allocator@2.0-service",
    "lib64/hw/memtrack.amlogic.so",
    "lib64/hw/android.hardware.memtrack@1.0-impl.so",
    "bin/hw/android.hardware.memtrack@1.0-service",
    "lib64/hw/power.amlogic.so",
    "lib64/hw/android.hardware.power@1.0-impl.so",
    "bin/hw/android.hardware.power@1.0-service",
    "lib64/hw/lights.default.so",
    "lib64/hw/android.hardware.light@2.0-impl.so",
    "bin/hw/android.hardware.light@2.0-service",
    "lib64/hw/consumerir.amlogic.so",
    "lib64/hw/android.hardware.ir@1.0-impl.so",
    "bin/hw/android.hardware.ir@1.0-service",
    "lib64/libge2d.so",
    "lib64/libdroidaudiospdif.so",
    "bin/hw/android.hardware.configstore@1.1-service"
  ],
  "prebuilt_targets": [
    "lib64/egl/libGLES_mali.so",
    "lib64/libwifi-hal-common-ext.so",
    "lib64/libnano.so",
    "lib64/libhbgdecode.so"
  ]
}
JSON
  exit 0
fi

if [[ -z "$NDK_DIR" || -z "$WORK_DIR" || -z "$OUT_DIR" ]]; then
  echo "Usage: $0 --ndk-dir <path> --work-dir <path> --output-dir <path>" >&2
  exit 2
fi

TOOLCHAIN_BIN="$NDK_DIR/toolchains/llvm/prebuilt/linux-x86_64/bin"
CC="$TOOLCHAIN_BIN/aarch64-linux-android29-clang"
CXX="$TOOLCHAIN_BIN/aarch64-linux-android29-clang++"
STRIP="$TOOLCHAIN_BIN/aarch64-linux-android-strip"
[[ -x "$STRIP" ]] || STRIP="$TOOLCHAIN_BIN/llvm-strip"
READELF="$TOOLCHAIN_BIN/llvm-readelf"
[[ -x "$CXX" ]] || { echo "Missing NDK C++ compiler at $CXX" >&2; exit 1; }
[[ -x "$STRIP" ]] || STRIP="$TOOLCHAIN_BIN/llvm-strip"

SRC_DIR="$WORK_DIR/src"
BUILD_DIR="$WORK_DIR/build"
GEN_DIR="$BUILD_DIR/hidl-gen-out"
OVL="$OUT_DIR/vendor_overlay"
OPT_OVL="$OUT_DIR/optional_media_overlay"
mkdir -p "$SRC_DIR" "$BUILD_DIR" "$GEN_DIR" \
  "$OVL/lib64/hw" "$OVL/lib64/egl" "$OVL/bin/hw" "$OPT_OVL/lib64"

fetch_repo() {
  local name="$1" repo="$2" sha="$3"
  local dest="$SRC_DIR/$name"
  local stamp="$dest/.sha_$sha"
  if [[ -f "$stamp" ]]; then
    return 0
  fi
  rm -rf "$dest"
  mkdir -p "$dest"
  local url="https://codeload.github.com/${repo}/tar.gz/${sha}"
  echo "[fetch] $repo @ ${sha:0:12} -> $dest"
  curl -fsSL "$url" | tar -xz --strip-components=1 -C "$dest"
  touch "$stamp"
}

fetch_repo system_core "$CORE_REPO" "$CORE_SHA"
fetch_repo libhardware "$LIBHW_REPO" "$LIBHW_SHA"
fetch_repo hardware_interfaces "$HWIF_REPO" "$HWIF_SHA"
fetch_repo system_libhidl "$LIBHIDL_REPO" "$LIBHIDL_SHA"
fetch_repo system_libhwbinder "$LIBHWBINDER_REPO" "$LIBHWBINDER_SHA"
fetch_repo tools_hidl "$TOOLS_HIDL_REPO" "$TOOLS_HIDL_SHA"
fetch_repo frameworks_native "$FWNATIVE_REPO" "$FWNATIVE_SHA"
fetch_repo system_media "$SYSMEDIA_REPO" "$SYSMEDIA_SHA"
fetch_repo external_libcxx "$LIBCXX_REPO" "$LIBCXX_SHA"
fetch_repo external_libcxxabi "$LIBCXXABI_REPO" "$LIBCXXABI_SHA"
fetch_repo vndk29 "$VNDK29_REPO" "$VNDK29_SHA"
fetch_repo aml_gralloc "$GRALLOC_REPO" "$GRALLOC_SHA"
fetch_repo aml_gpu "$GPU_REPO" "$GPU_SHA"
fetch_repo aml_memtrack "$MEMTRACK_REPO" "$MEMTRACK_SHA"
fetch_repo aml_power "$POWER_REPO" "$POWER_SHA"
fetch_repo aml_lights "$LIGHTS_REPO" "$LIGHTS_SHA"
fetch_repo aml_ir "$IR_REPO" "$IR_SHA"
fetch_repo aml_system "$AMLSYS_REPO" "$AMLSYS_SHA"
fetch_repo aml_prebuilt "$AMLPRE_REPO" "$AMLPRE_SHA"
fetch_repo aml_stagefright "$STAGEFRIGHT_REPO" "$STAGEFRIGHT_SHA"
fetch_repo aml_libmedia "$LIBMEDIA_REPO" "$LIBMEDIA_SHA"
fetch_repo aml_audio "$AUDIO_REPO" "$AUDIO_SHA"

# ==============================================================================
# Step 1: Build host `hidl-gen` tool (LineageOS 17.1) for authentic Q HIDL headers
# ==============================================================================
HIDL_HOST_BUILD="$BUILD_DIR/hidl-host"
HIDL_GEN_BIN="$HIDL_HOST_BUILD/hidl-gen"
if [[ ! -x "$HIDL_GEN_BIN" ]]; then
  echo "[host] Building hidl-gen..."
  mkdir -p "$HIDL_HOST_BUILD/gen" "$HIDL_HOST_BUILD/obj"

  # GCC host compatibility: guard Clang-only diagnose_if attribute in libbase logging.h
  python3 - "$SRC_DIR/system_core/base/include/android-base/logging.h" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
s = p.read_text(encoding='utf-8')
old = '#define OSTREAM_STRING_POINTER_USAGE_WARNING \\\n    __attribute__((diagnose_if(true, "Unexpected logging of string pointer", "warning")))'
new = '#ifdef __clang__\n#define OSTREAM_STRING_POINTER_USAGE_WARNING \\\n    __attribute__((diagnose_if(true, "Unexpected logging of string pointer", "warning")))\n#else\n#define OSTREAM_STRING_POINTER_USAGE_WARNING\n#endif'
if old in s:
    p.write_text(s.replace(old, new), encoding='utf-8')
PY

  # Bison 3.8+ compatibility for hidl-gen_y.yy (matches LineageOS 18.1 parser directives)
  # and explicit YYSTYPE/YYLTYPE aliases for flex %option bison-bridge/bison-locations
  python3 - "$SRC_DIR/tools_hidl/hidl-gen_y.yy" "$HIDL_HOST_BUILD/gen/hidl-gen_y.yy" \
            "$SRC_DIR/tools_hidl/hidl-gen_l.ll" "$HIDL_HOST_BUILD/gen/hidl-gen_l.ll" <<'PY'
import sys
from pathlib import Path
y_src = Path(sys.argv[1]).read_text(encoding='utf-8')
y_src = y_src.replace('%pure-parser\n', '')
y_src = y_src.replace('%error-verbose\n', '%define parse.error verbose\n%locations\n')
Path(sys.argv[2]).write_text(y_src, encoding='utf-8')

l_src = Path(sys.argv[3]).read_text(encoding='utf-8')
inc = '#include "hidl-gen_y.h"\n'
if inc in l_src and 'using YYSTYPE' not in l_src:
    l_src = l_src.replace(
        inc,
        inc + 'using YYSTYPE = yy::parser::semantic_type;\n'
              'using YYLTYPE = yy::parser::location_type;\n',
        1,
    )
Path(sys.argv[4]).write_text(l_src, encoding='utf-8')
PY

  bison -d --defines="$HIDL_HOST_BUILD/gen/hidl-gen_y.h" \
    -o "$HIDL_HOST_BUILD/gen/hidl-gen_y.cpp" \
    "$HIDL_HOST_BUILD/gen/hidl-gen_y.yy"
  flex --header-file="$HIDL_HOST_BUILD/gen/hidl-gen_l.h" \
    -o "$HIDL_HOST_BUILD/gen/hidl-gen_l.cpp" \
    "$HIDL_HOST_BUILD/gen/hidl-gen_l.ll"

  # Minimal host liblog shim so libbase logging builds standalone on Ubuntu glibc
  cat > "$HIDL_HOST_BUILD/host_liblog_shim.c" <<'EOF'
#include <stdarg.h>
#include <stdio.h>
int __android_log_buf_write(int bufID, int prio, const char *tag, const char *msg) {
    (void)bufID; (void)prio;
    return fprintf(stderr, "[%s] %s\n", tag ? tag : "hidl", msg ? msg : "");
}
int __android_log_is_loggable(int prio, const char *tag, int default_prio) {
    (void)prio; (void)tag; (void)default_prio;
    return 1;
}
int __android_log_write(int prio, const char *tag, const char *msg) {
    return __android_log_buf_write(0, prio, tag, msg);
}
void __android_log_assert(const char *cond, const char *tag, const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "ASSERT(%s) [%s]: ", cond ? cond : "", tag ? tag : "");
    va_start(ap, fmt);
    if (fmt) vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}
EOF

  HOST_INC=(
    "-I$HIDL_HOST_BUILD/gen"
    "-I$SRC_DIR/tools_hidl"
    "-I$SRC_DIR/tools_hidl/utils/include"
    "-I$SRC_DIR/tools_hidl/utils/include/hidl-util"
    "-I$SRC_DIR/tools_hidl/hashing/include"
    "-I$SRC_DIR/tools_hidl/host_utils/include"
    "-I$SRC_DIR/tools_hidl/host_utils/include/hidl-util"
    "-I$SRC_DIR/system_core/base/include"
    "-I$SRC_DIR/system_core/liblog/include"
    "-I$SRC_DIR/system_core/include"
  )

  gcc -O2 -c "$HIDL_HOST_BUILD/host_liblog_shim.c" -o "$HIDL_HOST_BUILD/obj/host_log.o"

  HOST_SRCS=(
    "$SRC_DIR/system_core/base/errors_unix.cpp"
    "$SRC_DIR/system_core/base/file.cpp"
    "$SRC_DIR/system_core/base/logging.cpp"
    "$SRC_DIR/system_core/base/stringprintf.cpp"
    "$SRC_DIR/system_core/base/strings.cpp"
    "$SRC_DIR/system_core/base/threads.cpp"
    "$SRC_DIR/tools_hidl/utils/FQName.cpp"
    "$SRC_DIR/tools_hidl/utils/FqInstance.cpp"
    "$SRC_DIR/tools_hidl/hashing/Hash.cpp"
    "$SRC_DIR/tools_hidl/host_utils/Formatter.cpp"
    "$SRC_DIR/tools_hidl/host_utils/StringHelper.cpp"
    "$SRC_DIR/tools_hidl/Annotation.cpp"
    "$SRC_DIR/tools_hidl/ArrayType.cpp"
    "$SRC_DIR/tools_hidl/CompoundType.cpp"
    "$SRC_DIR/tools_hidl/ConstantExpression.cpp"
    "$SRC_DIR/tools_hidl/DeathRecipientType.cpp"
    "$SRC_DIR/tools_hidl/DocComment.cpp"
    "$SRC_DIR/tools_hidl/EnumType.cpp"
    "$SRC_DIR/tools_hidl/HandleType.cpp"
    "$SRC_DIR/tools_hidl/HidlTypeAssertion.cpp"
    "$SRC_DIR/tools_hidl/Interface.cpp"
    "$SRC_DIR/tools_hidl/Location.cpp"
    "$SRC_DIR/tools_hidl/MemoryType.cpp"
    "$SRC_DIR/tools_hidl/Method.cpp"
    "$SRC_DIR/tools_hidl/NamedType.cpp"
    "$SRC_DIR/tools_hidl/PointerType.cpp"
    "$SRC_DIR/tools_hidl/FmqType.cpp"
    "$SRC_DIR/tools_hidl/RefType.cpp"
    "$SRC_DIR/tools_hidl/ScalarType.cpp"
    "$SRC_DIR/tools_hidl/Scope.cpp"
    "$SRC_DIR/tools_hidl/StringType.cpp"
    "$SRC_DIR/tools_hidl/Type.cpp"
    "$SRC_DIR/tools_hidl/TypeDef.cpp"
    "$SRC_DIR/tools_hidl/VectorType.cpp"
    "$SRC_DIR/tools_hidl/Coordinator.cpp"
    "$SRC_DIR/tools_hidl/generateCpp.cpp"
    "$SRC_DIR/tools_hidl/generateCppAdapter.cpp"
    "$SRC_DIR/tools_hidl/generateCppImpl.cpp"
    "$SRC_DIR/tools_hidl/generateDependencies.cpp"
    "$SRC_DIR/tools_hidl/generateJava.cpp"
    "$SRC_DIR/tools_hidl/generateVts.cpp"
    "$SRC_DIR/tools_hidl/AST.cpp"
    "$SRC_DIR/tools_hidl/main.cpp"
    "$HIDL_HOST_BUILD/gen/hidl-gen_y.cpp"
    "$HIDL_HOST_BUILD/gen/hidl-gen_l.cpp"
  )

  HOST_OBJS=("$HIDL_HOST_BUILD/obj/host_log.o")
  idx=0
  for src in "${HOST_SRCS[@]}"; do
    obj="$HIDL_HOST_BUILD/obj/s_${idx}.o"
    g++ -std=c++17 -O2 -D__STDC_LIMIT_MACROS -D__STDC_CONSTANT_MACROS \
      -include cstring -include cstdint \
      -Wno-deprecated-declarations -Wno-unused-result -Wno-attributes \
      "${HOST_INC[@]}" -c "$src" -o "$obj"
    HOST_OBJS+=("$obj")
    idx=$((idx + 1))
  done

  g++ -std=c++17 -O2 "${HOST_OBJS[@]}" -lcrypto -lssl -lpthread -o "$HIDL_GEN_BIN"
  echo "[host] hidl-gen ready: $HIDL_GEN_BIN"
fi

# Generate authentic C++ HIDL headers for all required Android 10 HAL packages
HIDL_ROOTS=(
  "-r" "android.hardware:$SRC_DIR/hardware_interfaces"
  "-r" "android.hidl:$SRC_DIR/system_libhidl/transport"
)
for pkg in \
  android.hidl.base@1.0 \
  android.hidl.safe_union@1.0 \
  android.hidl.manager@1.0 \
  android.hidl.manager@1.1 \
  android.hidl.manager@1.2 \
  android.hidl.allocator@1.0 \
  android.hidl.memory@1.0 \
  android.hidl.memory.token@1.0 \
  android.hardware.graphics.common@1.0 \
  android.hardware.graphics.common@1.1 \
  android.hardware.graphics.common@1.2 \
  android.hardware.graphics.mapper@2.0 \
  android.hardware.graphics.mapper@2.1 \
  android.hardware.graphics.allocator@2.0 \
  android.hardware.memtrack@1.0 \
  android.hardware.power@1.0 \
  android.hardware.light@2.0 \
  android.hardware.ir@1.0 \
  android.hardware.configstore@1.0 \
  android.hardware.configstore@1.1; do
  "$HIDL_GEN_BIN" -o "$GEN_DIR" -L c++-headers "${HIDL_ROOTS[@]}" "$pkg"
done
echo "[hidl] Generated C++ headers in $GEN_DIR"

# ==============================================================================
# Step 2: Prepare Android 10 VNDK-29 link libraries & AOSP std::__1 C++ flags
# ==============================================================================
VNDK_SP="$SRC_DIR/vndk29/arm64/arch-arm64-armv8-a/shared/vndk-sp"
VNDK_CORE="$SRC_DIR/vndk29/arm64/arch-arm64-armv8-a/shared/vndk-core"

LINK_LIB_DIR="$BUILD_DIR/vndk29-link"
mkdir -p "$LINK_LIB_DIR"
cp -f "$VNDK_SP"/*.so "$VNDK_CORE"/*.so "$LINK_LIB_DIR/"

COMMON_INC=(
  "-I$GEN_DIR"
  "-I$SRC_DIR/libhardware/include"
  "-I$SRC_DIR/system_core/include"
  "-I$SRC_DIR/system_core/base/include"
  "-I$SRC_DIR/system_core/libcutils/include"
  "-I$SRC_DIR/system_core/libutils/include"
  "-I$SRC_DIR/system_core/libsystem/include"
  "-I$SRC_DIR/system_core/liblog/include"
  "-I$SRC_DIR/system_core/libsync/include"
  "-I$SRC_DIR/system_core/libion"
  "-I$SRC_DIR/system_core/libion/include"
  "-I$SRC_DIR/system_core/libion/kernel-headers"
  "-I$SRC_DIR/system_core/libgrallocusage/include"
  "-I$SRC_DIR/system_libhidl/base/include"
  "-I$SRC_DIR/system_libhidl/transport/include"
  "-I$SRC_DIR/system_libhwbinder/include"
  "-I$SRC_DIR/frameworks_native/include"
  "-I$SRC_DIR/frameworks_native/libs/nativewindow/include"
  "-I$SRC_DIR/frameworks_native/libs/nativebase/include"
  "-I$SRC_DIR/frameworks_native/libs/arect/include"
  "-I$SRC_DIR/frameworks_native/libs/ui/include"
  "-I$SRC_DIR/system_media/audio/include"
)

COMMON_CFLAGS=(
  "-O2" "-fPIC" "-DANDROID" "-D__ANDROID_VNDK__"
  "-DPAGE_SIZE=4096" "-DPAGE_SHIFT=12"
  "-Wno-unused-parameter" "-Wno-deprecated-declarations" "-Wno-macro-redefined" "-Wno-c++11-narrowing"
  "-Wno-inconsistent-missing-override" "-Wno-unused-function" "-Wno-sign-compare"
)
# Critical: compile with AOSP 10 platform libc++ headers (std::__1) instead of NDK std::__ndk1
COMMON_CXXFLAGS=(
  "-std=c++17"
  "-fno-rtti"
  "-nostdinc++"
  "-isystem" "$SRC_DIR/external_libcxx/include"
  "-isystem" "$SRC_DIR/external_libcxxabi/include"
  "-D_LIBCPP_SUPPORT_XLOCALE_POSIX_L_FALLBACK_H"
  "-Wno-register"
  "${COMMON_CFLAGS[@]}"
)
COMMON_LDFLAGS=(
  "-nostdlib++"
  "-L$LINK_LIB_DIR" "-Wl,-rpath-link,$LINK_LIB_DIR"
  "-Wl,--allow-shlib-undefined"
)
CXX_STDLIB=("-l:libc++.so")

finalize_elf64() {
  local path="$1"
  local hdr needed
  hdr="$("$READELF" -h "$path")"
  echo "$hdr" | grep -q "ELF64" || { echo "FAIL not ELF64: $path"; exit 1; }
  echo "$hdr" | grep -q "AArch64" || { echo "FAIL not AArch64: $path"; exit 1; }
  needed="$("$READELF" -d "$path")"
  if echo "$needed" | grep -q "libc++_shared\.so"; then
    echo "FAIL unexpected NDK libc++_shared.so in $path" >&2
    exit 1
  fi
  "$STRIP" --strip-unneeded "$path"
  echo "[ok] ELF64 AArch64: $path ($(stat -c%s "$path") bytes)"
}

# ==============================================================================
# Step 3: Build Amlogic Vendor Libraries & Gralloc / HALs (native ELF64)
# ==============================================================================

# 3.1 libamgralloc_ext.so
echo "[build] libamgralloc_ext.so"
"$CXX" "${COMMON_CXXFLAGS[@]}" "${COMMON_INC[@]}" \
  -I"$SRC_DIR/aml_gralloc" -I"$SRC_DIR/aml_gralloc/amlogic" \
  -DUSE_BUFFER_USAGE=1 -DGRALLOC_USE_GRALLOC1_API=1 -DLOG_TAG=\"gralloc\" \
  -shared -Wl,-soname,libamgralloc_ext.so \
  "$SRC_DIR/aml_gralloc/amlogic/am_gralloc_ext.cpp" \
  "$SRC_DIR/aml_gralloc/gralloc_buffer_priv.cpp" \
  "${COMMON_LDFLAGS[@]}" "${CXX_STDLIB[@]}" -llog -lcutils -lutils \
  -o "$OVL/lib64/libamgralloc_ext.so"
finalize_elf64 "$OVL/lib64/libamgralloc_ext.so"

# 3.2 gralloc.amlogic.so (Mali-450 r8p0 gralloc1 + ION DMA heap)
echo "[build] gralloc.amlogic.so"
GRALLOC_FLAGS=(
  "-DLOG_TAG=\"gralloc\""
  "-DPLATFORM_SDK_VERSION=29"
  "-DUSE_BUFFER_USAGE=1"
  "-DGRALLOC_AML_EXTEND"
  "-DBOARD_RESOLUTION_RATIO=1080"
  "-DGPU_FORMAT_LIMIT=1"
  "-DMALI_GPU_SUPPORT_AFBC_BASIC=0"
  "-DMALI_GPU_SUPPORT_AFBC_SPLITBLK=0"
  "-DMALI_GPU_SUPPORT_AFBC_WIDEBLK=0"
  "-DMALI_GPU_SUPPORT_AFBC_TILED_HEADERS=0"
  "-DMALI_GPU_USE_YUV_AFBC_WIDEBLK=0"
  "-DMALI_DISPLAY_VERSION=0"
  "-DMALI_VIDEO_VERSION=0"
  "-DGRALLOC_USE_GRALLOC1_API=1"
  "-DGRALLOC_DISP_W=0"
  "-DGRALLOC_DISP_H=0"
  "-DDISABLE_FRAMEBUFFER_HAL=1"
  "-DGRALLOC_USE_ION_DMA_HEAP=1"
  "-DGRALLOC_USE_ION_COMPOUND_PAGE_HEAP=0"
  "-DGRALLOC_INIT_AFBC=0"
  "-DGRALLOC_32_BITS"
  "-DGRALLOC_FB_SWAP_RED_BLUE=1"
  "-DGRALLOC_ARM_NO_EXTERNAL_AFBC=0"
  "-DGRALLOC_LIBRARY_BUILD=1"
)
"$CXX" "${COMMON_CXXFLAGS[@]}" "${GRALLOC_FLAGS[@]}" "${COMMON_INC[@]}" \
  -I"$SRC_DIR/aml_gralloc" \
  -shared -Wl,-soname,gralloc.amlogic.so \
  "$SRC_DIR/aml_gralloc/amlogic/am_gralloc_internal.cpp" \
  "$SRC_DIR/aml_gralloc/ion_wrapper.cpp" \
  "$SRC_DIR/aml_gralloc/mali_gralloc_module.cpp" \
  "$SRC_DIR/aml_gralloc/framebuffer_device.cpp" \
  "$SRC_DIR/aml_gralloc/gralloc_buffer_priv.cpp" \
  "$SRC_DIR/aml_gralloc/gralloc_vsync_default.cpp" \
  "$SRC_DIR/aml_gralloc/mali_gralloc_bufferaccess.cpp" \
  "$SRC_DIR/aml_gralloc/mali_gralloc_bufferallocation.cpp" \
  "$SRC_DIR/aml_gralloc/mali_gralloc_bufferdescriptor.cpp" \
  "$SRC_DIR/aml_gralloc/mali_gralloc_ion.cpp" \
  "$SRC_DIR/aml_gralloc/mali_gralloc_formats.cpp" \
  "$SRC_DIR/aml_gralloc/mali_gralloc_reference.cpp" \
  "$SRC_DIR/aml_gralloc/mali_gralloc_debug.cpp" \
  "$SRC_DIR/aml_gralloc/mali_gralloc_public_interface.cpp" \
  "$SRC_DIR/aml_gralloc/mali_gralloc_private_interface.cpp" \
  "${COMMON_LDFLAGS[@]}" "${CXX_STDLIB[@]}" \
  -lhardware -llog -lcutils -lGLESv1_CM -lsync -lutils -lutilscallstack -lion \
  -o "$OVL/lib64/hw/gralloc.amlogic.so"
finalize_elf64 "$OVL/lib64/hw/gralloc.amlogic.so"

# 3.3 gralloc.default.so (safety fallback)
echo "[build] gralloc.default.so"
"$CXX" "${COMMON_CXXFLAGS[@]}" "${COMMON_INC[@]}" -I"$SRC_DIR/libhardware/modules/gralloc" \
  -DLOG_TAG=\"gralloc\" -shared -Wl,-soname,gralloc.default.so \
  "$SRC_DIR/libhardware/modules/gralloc/gralloc.cpp" \
  "$SRC_DIR/libhardware/modules/gralloc/framebuffer.cpp" \
  "$SRC_DIR/libhardware/modules/gralloc/mapper.cpp" \
  "${COMMON_LDFLAGS[@]}" "${CXX_STDLIB[@]}" -lhardware -llog -lcutils \
  -o "$OVL/lib64/hw/gralloc.default.so"
finalize_elf64 "$OVL/lib64/hw/gralloc.default.so"

# 3.4 android.hardware.graphics.mapper@2.0-impl-2.1.so (CRITICAL 64-bit passthrough HAL!)
echo "[build] android.hardware.graphics.mapper@2.0-impl-2.1.so"
MAPPER_INC=(
  "-I$SRC_DIR/hardware_interfaces/graphics/mapper/2.0/utils/hal/include"
  "-I$SRC_DIR/hardware_interfaces/graphics/mapper/2.0/utils/passthrough/include"
  "-I$SRC_DIR/hardware_interfaces/graphics/mapper/2.1/utils/hal/include"
  "-I$SRC_DIR/hardware_interfaces/graphics/mapper/2.1/utils/passthrough/include"
  "-I$SRC_DIR/hardware_interfaces/graphics/common/1.0/utils/include"
)
"$CXX" "${COMMON_CXXFLAGS[@]}" "${COMMON_INC[@]}" "${MAPPER_INC[@]}" -DLOG_TAG=\"MapperHal\" \
  -shared -Wl,-soname,android.hardware.graphics.mapper@2.0-impl-2.1.so \
  "$SRC_DIR/hardware_interfaces/graphics/mapper/2.1/default/passthrough.cpp" \
  "${COMMON_LDFLAGS[@]}" "${CXX_STDLIB[@]}" \
  -l:android.hardware.graphics.mapper@2.0.so -l:android.hardware.graphics.mapper@2.1.so \
  -l:android.hardware.graphics.common@1.0.so -l:android.hardware.graphics.common@1.1.so \
  -lbase -lcutils -lhardware -lhidlbase -lhidltransport -llog -lsync -lutils \
  -o "$OVL/lib64/hw/android.hardware.graphics.mapper@2.0-impl-2.1.so"
finalize_elf64 "$OVL/lib64/hw/android.hardware.graphics.mapper@2.0-impl-2.1.so"

# 3.5 android.hardware.graphics.allocator@2.0-impl.so + -service
echo "[build] android.hardware.graphics.allocator@2.0"
ALLOC_INC=(
  "-I$SRC_DIR/hardware_interfaces/graphics/allocator/2.0/utils/hal/include"
  "-I$SRC_DIR/hardware_interfaces/graphics/allocator/2.0/utils/passthrough/include"
  "-I$SRC_DIR/hardware_interfaces/graphics/mapper/2.0/utils/passthrough/include"
)
"$CXX" "${COMMON_CXXFLAGS[@]}" "${COMMON_INC[@]}" "${ALLOC_INC[@]}" -DLOG_TAG=\"AllocatorHal\" \
  -shared -Wl,-soname,android.hardware.graphics.allocator@2.0-impl.so \
  "$SRC_DIR/hardware_interfaces/graphics/allocator/2.0/default/passthrough.cpp" \
  "${COMMON_LDFLAGS[@]}" "${CXX_STDLIB[@]}" \
  -l:android.hardware.graphics.allocator@2.0.so -l:android.hardware.graphics.mapper@2.0.so \
  -lbase -lcutils -lhardware -lhidlbase -lhidltransport -llog -lutils \
  -o "$OVL/lib64/hw/android.hardware.graphics.allocator@2.0-impl.so"
finalize_elf64 "$OVL/lib64/hw/android.hardware.graphics.allocator@2.0-impl.so"

"$CXX" "${COMMON_CXXFLAGS[@]}" "${COMMON_INC[@]}" "${ALLOC_INC[@]}" -DLOG_TAG=\"android.hardware.graphics.allocator@2.0-service\" \
  "$SRC_DIR/hardware_interfaces/graphics/allocator/2.0/default/service.cpp" \
  "${COMMON_LDFLAGS[@]}" "${CXX_STDLIB[@]}" \
  -l:android.hardware.graphics.allocator@2.0.so -lhidlbase -lhidltransport -lutils -llog \
  -o "$OVL/bin/hw/android.hardware.graphics.allocator@2.0-service"
finalize_elf64 "$OVL/bin/hw/android.hardware.graphics.allocator@2.0-service"

# 3.6 memtrack.amlogic.so + android.hardware.memtrack@1.0-{impl.so,service}
echo "[build] memtrack.amlogic.so + android.hardware.memtrack@1.0"
"$CC" "${COMMON_CFLAGS[@]}" "${COMMON_INC[@]}" -DLOG_TAG=\"memtrack\" \
  -shared -Wl,-soname,memtrack.amlogic.so \
  "$SRC_DIR/aml_memtrack/memtrack_aml.c" \
  "${COMMON_LDFLAGS[@]}" -llog -lhardware \
  -o "$OVL/lib64/hw/memtrack.amlogic.so"
finalize_elf64 "$OVL/lib64/hw/memtrack.amlogic.so"

"$CXX" "${COMMON_CXXFLAGS[@]}" "${COMMON_INC[@]}" -DLOG_TAG=\"android.hardware.memtrack@1.0-impl\" \
  -shared -Wl,-soname,android.hardware.memtrack@1.0-impl.so \
  "$SRC_DIR/hardware_interfaces/memtrack/1.0/default/Memtrack.cpp" \
  "${COMMON_LDFLAGS[@]}" "${CXX_STDLIB[@]}" \
  -l:android.hardware.memtrack@1.0.so -lhardware -lhidlbase -lhidltransport -llog -lutils \
  -o "$OVL/lib64/hw/android.hardware.memtrack@1.0-impl.so"
finalize_elf64 "$OVL/lib64/hw/android.hardware.memtrack@1.0-impl.so"

"$CXX" "${COMMON_CXXFLAGS[@]}" "${COMMON_INC[@]}" -DLOG_TAG=\"android.hardware.memtrack@1.0-service\" \
  "$SRC_DIR/hardware_interfaces/memtrack/1.0/default/service.cpp" \
  "${COMMON_LDFLAGS[@]}" "${CXX_STDLIB[@]}" \
  -l:android.hardware.memtrack@1.0.so -lhidlbase -lhidltransport -llog -lutils \
  -o "$OVL/bin/hw/android.hardware.memtrack@1.0-service"
finalize_elf64 "$OVL/bin/hw/android.hardware.memtrack@1.0-service"

# 3.7 power.amlogic.so + android.hardware.power@1.0-{impl.so,service}
echo "[build] power.amlogic.so + android.hardware.power@1.0"
"$CXX" "${COMMON_CXXFLAGS[@]}" "${COMMON_INC[@]}" -DLOG_TAG=\"PowerHAL\" \
  -shared -Wl,-soname,power.amlogic.so \
  "$SRC_DIR/aml_power/power.cpp" \
  "${COMMON_LDFLAGS[@]}" "${CXX_STDLIB[@]}" -llog -lcutils -lhardware \
  -o "$OVL/lib64/hw/power.amlogic.so"
finalize_elf64 "$OVL/lib64/hw/power.amlogic.so"

"$CXX" "${COMMON_CXXFLAGS[@]}" "${COMMON_INC[@]}" -DLOG_TAG=\"android.hardware.power@1.0-impl\" \
  -shared -Wl,-soname,android.hardware.power@1.0-impl.so \
  "$SRC_DIR/hardware_interfaces/power/1.0/default/Power.cpp" \
  "${COMMON_LDFLAGS[@]}" "${CXX_STDLIB[@]}" \
  -l:android.hardware.power@1.0.so -lhardware -lhidlbase -lhidltransport -llog -lutils \
  -o "$OVL/lib64/hw/android.hardware.power@1.0-impl.so"
finalize_elf64 "$OVL/lib64/hw/android.hardware.power@1.0-impl.so"

"$CXX" "${COMMON_CXXFLAGS[@]}" "${COMMON_INC[@]}" -DLOG_TAG=\"android.hardware.power@1.0-service\" \
  "$SRC_DIR/hardware_interfaces/power/1.0/default/service.cpp" \
  "${COMMON_LDFLAGS[@]}" "${CXX_STDLIB[@]}" \
  -l:android.hardware.power@1.0.so -lhidlbase -lhidltransport -llog -lutils \
  -o "$OVL/bin/hw/android.hardware.power@1.0-service"
finalize_elf64 "$OVL/bin/hw/android.hardware.power@1.0-service"

# 3.8 lights.default.so + android.hardware.light@2.0-{impl.so,service}
echo "[build] lights.default.so + android.hardware.light@2.0"
"$CC" "${COMMON_CFLAGS[@]}" "${COMMON_INC[@]}" -DLOG_TAG=\"lights\" \
  -include stdlib.h -Wno-implicit-function-declaration \
  -shared -Wl,-soname,lights.default.so \
  "$SRC_DIR/aml_lights/lights.c" \
  "${COMMON_LDFLAGS[@]}" -llog -lhardware \
  -o "$OVL/lib64/hw/lights.default.so"
finalize_elf64 "$OVL/lib64/hw/lights.default.so"

"$CXX" "${COMMON_CXXFLAGS[@]}" "${COMMON_INC[@]}" -DLOG_TAG=\"android.hardware.light@2.0-impl\" \
  -shared -Wl,-soname,android.hardware.light@2.0-impl.so \
  "$SRC_DIR/hardware_interfaces/light/2.0/default/Light.cpp" \
  "${COMMON_LDFLAGS[@]}" "${CXX_STDLIB[@]}" \
  -l:android.hardware.light@2.0.so -lhardware -lhidlbase -lhidltransport -llog -lutils \
  -o "$OVL/lib64/hw/android.hardware.light@2.0-impl.so"
finalize_elf64 "$OVL/lib64/hw/android.hardware.light@2.0-impl.so"

"$CXX" "${COMMON_CXXFLAGS[@]}" "${COMMON_INC[@]}" -DLOG_TAG=\"android.hardware.light@2.0-service\" \
  "$SRC_DIR/hardware_interfaces/light/2.0/default/service.cpp" \
  "${COMMON_LDFLAGS[@]}" "${CXX_STDLIB[@]}" \
  -l:android.hardware.light@2.0.so -lhidlbase -lhidltransport -llog -lutils \
  -o "$OVL/bin/hw/android.hardware.light@2.0-service"
finalize_elf64 "$OVL/bin/hw/android.hardware.light@2.0-service"

# 3.9 consumerir.amlogic.so + android.hardware.ir@1.0-{impl.so,service}
echo "[build] consumerir.amlogic.so + android.hardware.ir@1.0"
"$CXX" "${COMMON_CXXFLAGS[@]}" "${COMMON_INC[@]}" -DLOG_TAG=\"ConsumerIrHal\" \
  -shared -Wl,-soname,consumerir.amlogic.so \
  "$SRC_DIR/aml_ir/consumerir.cpp" \
  "${COMMON_LDFLAGS[@]}" "${CXX_STDLIB[@]}" -llog -lcutils -lhardware \
  -o "$OVL/lib64/hw/consumerir.amlogic.so"
finalize_elf64 "$OVL/lib64/hw/consumerir.amlogic.so"

"$CXX" "${COMMON_CXXFLAGS[@]}" "${COMMON_INC[@]}" -DLOG_TAG=\"android.hardware.ir@1.0-impl\" \
  -shared -Wl,-soname,android.hardware.ir@1.0-impl.so \
  "$SRC_DIR/hardware_interfaces/ir/1.0/default/ConsumerIr.cpp" \
  "${COMMON_LDFLAGS[@]}" "${CXX_STDLIB[@]}" \
  -l:android.hardware.ir@1.0.so -lhardware -lhidlbase -lhidltransport -llog -lutils \
  -o "$OVL/lib64/hw/android.hardware.ir@1.0-impl.so"
finalize_elf64 "$OVL/lib64/hw/android.hardware.ir@1.0-impl.so"

"$CXX" "${COMMON_CXXFLAGS[@]}" "${COMMON_INC[@]}" -DLOG_TAG=\"android.hardware.ir@1.0-service\" \
  "$SRC_DIR/hardware_interfaces/ir/1.0/default/service.cpp" \
  "${COMMON_LDFLAGS[@]}" "${CXX_STDLIB[@]}" \
  -l:android.hardware.ir@1.0.so -lhidlbase -lhidltransport -llog -lutils \
  -o "$OVL/bin/hw/android.hardware.ir@1.0-service"
finalize_elf64 "$OVL/bin/hw/android.hardware.ir@1.0-service"

# 3.10 libge2d.so (Amlogic 2D blitter library)
echo "[build] libge2d.so"
"$CC" "${COMMON_CFLAGS[@]}" "${COMMON_INC[@]}" \
  -Wno-implicit-function-declaration \
  -I"$SRC_DIR/aml_system/libge2d/v2" \
  -I"$SRC_DIR/aml_system/libge2d/v2/include" \
  -I"$SRC_DIR/aml_system/libge2d/v2/kernel-headers" \
  -shared -Wl,-soname,libge2d.so \
  "$SRC_DIR/aml_system/libge2d/v2/ge2d_port.c" \
  "$SRC_DIR/aml_system/libge2d/v2/aml_ge2d.c" \
  "$SRC_DIR/aml_system/libge2d/v2/IONmem.c" \
  "$SRC_DIR/aml_system/libge2d/v2/dmabuf.c" \
  "${COMMON_LDFLAGS[@]}" -llog -lion \
  -o "$OVL/lib64/libge2d.so"
finalize_elf64 "$OVL/lib64/libge2d.so"

# 3.11 libdroidaudiospdif.so
echo "[build] libdroidaudiospdif.so"
"$CXX" "${COMMON_CXXFLAGS[@]}" "${COMMON_INC[@]}" \
  -I"$SRC_DIR/aml_system/libdroidaudiospdif" \
  -shared -Wl,-soname,libdroidaudiospdif.so \
  "$SRC_DIR/aml_system/libdroidaudiospdif/BitFieldParser.cpp" \
  "$SRC_DIR/aml_system/libdroidaudiospdif/FrameScanner.cpp" \
  "$SRC_DIR/aml_system/libdroidaudiospdif/AC3FrameScanner.cpp" \
  "$SRC_DIR/aml_system/libdroidaudiospdif/DTSFrameScanner.cpp" \
  "$SRC_DIR/aml_system/libdroidaudiospdif/SPDIFEncoder.cpp" \
  "${COMMON_LDFLAGS[@]}" "${CXX_STDLIB[@]}" -lcutils -llog \
  -o "$OVL/lib64/libdroidaudiospdif.so"
finalize_elf64 "$OVL/lib64/libdroidaudiospdif.so"

# 3.12 android.hardware.configstore@1.1-service (standalone, no libhwminijail runtime dependency)
echo "[build] android.hardware.configstore@1.1-service"
cat > "$BUILD_DIR/configstore_service_main.cpp" <<'EOF'
#define LOG_TAG "android.hardware.configstore@1.1-service"
// Single translation unit avoids duplicate explicit template specializations of
// hidl_enum_values across hidl-gen headers under C++17 / newer LLD.
#include "SurfaceFlingerConfigs.cpp"
#include <hidl/HidlTransportSupport.h>

using android::OK;
using android::sp;
using android::status_t;
using android::hardware::configureRpcThreadpool;
using android::hardware::joinRpcThreadpool;
using android::hardware::configstore::V1_1::ISurfaceFlingerConfigs;
using android::hardware::configstore::V1_1::implementation::SurfaceFlingerConfigs;

int main() {
    configureRpcThreadpool(10, true);
    sp<ISurfaceFlingerConfigs> surfaceFlingerConfigs = new SurfaceFlingerConfigs;
    status_t status = surfaceFlingerConfigs->registerAsService();
    LOG_ALWAYS_FATAL_IF(status != OK, "Could not register ISurfaceFlingerConfigs");
    joinRpcThreadpool();
    return 0;
}
EOF
"$CXX" "${COMMON_CXXFLAGS[@]}" "${COMMON_INC[@]}" \
  -I"$SRC_DIR/hardware_interfaces/configstore/1.1/default" \
  -DLOG_TAG=\"android.hardware.configstore@1.1-service\" \
  -DPRESENT_TIME_OFFSET_FROM_VSYNC_NS=0 \
  "$BUILD_DIR/configstore_service_main.cpp" \
  "${COMMON_LDFLAGS[@]}" "${CXX_STDLIB[@]}" \
  -l:android.hardware.configstore@1.0.so -l:android.hardware.configstore@1.1.so \
  -lbase -lhidlbase -lhidltransport -llog -lutils \
  -o "$OVL/bin/hw/android.hardware.configstore@1.1-service"
finalize_elf64 "$OVL/bin/hw/android.hardware.configstore@1.1-service"

# ==============================================================================
# Step 4: Stage Khadas Official 64-bit Prebuilts (Mali-450 r8p0 + Wifi + Media)
# ==============================================================================
echo "[stage] Mali-450 r8p0 64-bit userspace driver (khadas/android_vendor_amlogic_gpu-lib@khadas-vims-pie)"
MALI_PRE="$SRC_DIR/aml_gpu/mali450_ion/libGLES_mali_default_8a_64-p-r8p0gralloc1.so"
cp -f "$MALI_PRE" "$OVL/lib64/egl/libGLES_mali.so"
finalize_elf64 "$OVL/lib64/egl/libGLES_mali.so"
echo "[stage] libGLES_mali.so DT_NEEDED:"
"$READELF" -d "$OVL/lib64/egl/libGLES_mali.so" | grep NEEDED || true

if [[ -f "$SRC_DIR/aml_prebuilt/multiwifi/lib64/libwifi-hal-common-ext.so" ]]; then
  cp -f "$SRC_DIR/aml_prebuilt/multiwifi/lib64/libwifi-hal-common-ext.so" "$OVL/lib64/libwifi-hal-common-ext.so"
  finalize_elf64 "$OVL/lib64/libwifi-hal-common-ext.so"
fi

stage_optional_elf64() {
  local src="$1"
  local bn hdr
  bn="$(basename "$src")"
  if [[ ! -f "$src" || ! -s "$src" ]]; then
    echo "[skip-opt] empty/missing: $bn"
    return 0
  fi
  hdr="$("$READELF" -h "$src" 2>/dev/null || true)"
  if ! echo "$hdr" | grep -q "ELF64" || ! echo "$hdr" | grep -q "AArch64"; then
    echo "[skip-opt] non-ELF64 in upstream lib64: $bn"
    return 0
  fi
  cp -f "$src" "$OPT_OVL/lib64/$bn"
  finalize_elf64 "$OPT_OVL/lib64/$bn"
}

for so in "$SRC_DIR/aml_stagefright"/lib64/*.so \
          "$SRC_DIR/aml_libmedia"/codec/lib64/*.so \
          "$SRC_DIR/aml_libmedia"/libavenhancements/vendor/lib64/*.so; do
  if [[ -e "$so" ]]; then
    stage_optional_elf64 "$so"
  fi
done
for extra_so in \
  "$SRC_DIR/aml_audio/bt_voice/nano/64/libnano.so" \
  "$SRC_DIR/aml_audio/bt_voice/hbg/lib64/libhbgdecode.so"; do
  if [[ -e "$extra_so" ]]; then
    stage_optional_elf64 "$extra_so"
  fi
done

# Generate hal-build-manifest.json
python3 - "$OVL" "$OPT_OVL" "$OUT_DIR/hal-build-manifest.json" <<'PY'
import hashlib, json, sys
from pathlib import Path

ovl = Path(sys.argv[1])
opt_ovl = Path(sys.argv[2])
out_manifest = Path(sys.argv[3])

def scan_tree(root):
    items = []
    for p in sorted(root.rglob('*')):
        if p.is_file():
            data = p.read_bytes()
            rel = p.relative_to(root).as_posix()
            items.append({
                'path': rel,
                'size_bytes': len(data),
                'sha256': hashlib.sha256(data).hexdigest(),
                'is_elf64': data[:5] == b'\x7fELF\x02',
            })
    return items

core_files = scan_tree(ovl)
opt_files = scan_tree(opt_ovl)

out_manifest.write_text(json.dumps({
    'core_count': len(core_files),
    'optional_media_count': len(opt_files),
    'all_elf64': all(f['is_elf64'] for f in core_files + opt_files),
    'core_files': core_files,
    'optional_media_files': opt_files,
}, indent=2) + '\n', encoding='utf-8')
print(f"Wrote {out_manifest} ({len(core_files)} core + {len(opt_files)} optional ELF64 artifacts)")
PY
