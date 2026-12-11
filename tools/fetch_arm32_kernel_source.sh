#!/usr/bin/env bash
# Fetch, verify and unpack the pinned 4.9 ARM32-reference kernel tree.
#
# Read-only by design: this script only downloads over HTTPS and writes files
# under --output. It never mounts, flashes, touches /dev, /sys or /proc, and it
# never talks to the device. The extracted tree is a reference for ARM32
# (AArch32) driver work, not a board-approved or stock-equivalent kernel.
set -euo pipefail

REPOSITORY=LineageOS/android_kernel_amlogic_linux-4.9
COMMIT=f90a00481e81b9ac4ebeabb8e706a87e25249890
URL="https://codeload.github.com/${REPOSITORY}/tar.gz/${COMMIT}"
# Recorded in ports/android10-arm64/driver-stages.json and
# ports/android10-arm64/kernel-link-evidence.json; the same value the CI
# workflow verifies before it builds anything.
ARCHIVE_SHA256=eb2e344d533892434a0f6571d494856083d11a6f0da83bdd4294699dde7cf3c0
# Recorded in ports/android10-arm64/board/port.json. Hashing one GXL source
# file proves the unpacked tree is the exact reviewed revision, not just a
# tarball with the right commit in its name.
GXL_FILE=drivers/amlogic/pinctrl/pinctrl-meson-gxl.c
GXL_SHA256=194562c7325f4a57500de5f3e4e14dfa166acfaca48cd69f710d830e64212cea
EXPECTED_VERSION='4.9.337'
A32_DEFCONFIG=arch/arm/configs/meson64_a32_defconfig

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
die_usage() { usage >&2; printf 'ERROR: %s\n' "$*" >&2; exit 2; }

usage() {
    cat <<EOF
Fetch and verify the pinned Linux 4.9 ARM32-reference source tree.

  repository : ${REPOSITORY}
  commit     : ${COMMIT}
  version    : ${EXPECTED_VERSION}
  archive    : sha256 ${ARCHIVE_SHA256}

Usage:
  fetch_arm32_kernel_source.sh [--output DIR] [--archive FILE]

Options:
  -o, --output DIR   Destination directory (default: .cache/arm32-kernel).
                     The archive is kept at DIR/source.tar.gz and the tree is
                     unpacked into DIR/src.
  -a, --archive FILE Use an already downloaded tarball instead of the network.
                     Its SHA256 is still verified before anything is unpacked.
  -h, --help         Show this text and exit.

Notes:
  * The default output directory is git-ignored on purpose: the tree is ~800 MB
    and must never be committed.
  * A successful run only proves the archive and one reviewed source file match
    the recorded hashes. It does not prove buildability, stock behaviour,
    hardware support or flash safety.
  * No toolchain is required here; building needs the ARM32 cross compiler and
    the bounded edits applied by .github/workflows/stock-arm32-droidspaces-kernel.yml.
EOF
}

output=.cache/arm32-kernel
archive_arg=

while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        -o|--output)
            [ "$#" -ge 2 ] || die_usage '--output requires a directory'
            output=$2; shift 2 ;;
        -a|--archive)
            [ "$#" -ge 2 ] || die_usage '--archive requires a file'
            archive_arg=$2; shift 2 ;;
        *) die_usage "unknown argument: $1" ;;
    esac
done

[ -n "$output" ] || die 'empty output path'
[ -L "$output" ] && die 'refusing a symlinked output directory'
mkdir -p "$output"
output=$(cd "$output" && pwd -P)
case "$output" in
    /) die 'refusing to use / as output' ;;
    /dev/*|/sys/*|/proc/*) die 'output must be a regular working directory' ;;
esac

# --- archive -----------------------------------------------------------------
if [ -n "$archive_arg" ]; then
    [ -f "$archive_arg" ] || die "archive not found: $archive_arg"
    archive=$archive_arg
    printf 'Using supplied archive: %s\n' "$archive"
else
    archive=$output/source.tar.gz
    if [ -f "$archive" ] && [ "$(sha256sum "$archive" | cut -d' ' -f1)" = "$ARCHIVE_SHA256" ]; then
        printf 'Reusing verified archive: %s\n' "$archive"
    else
        command -v curl >/dev/null 2>&1 || die 'curl is required to download the archive'
        tmp=$archive.part
        rm -f "$tmp"
        printf 'Downloading %s\n' "$URL"
        curl -fL --retry 3 --connect-timeout 30 -o "$tmp" "$URL" \
            || { rm -f "$tmp"; die 'download failed'; }
        mv "$tmp" "$archive"
    fi
fi

printf 'Verifying archive SHA256\n'
actual=$(sha256sum "$archive" | cut -d' ' -f1)
[ "$actual" = "$ARCHIVE_SHA256" ] \
    || die "archive SHA256 mismatch: expected ${ARCHIVE_SHA256}, got ${actual}"

# --- unpack ------------------------------------------------------------------
src=$output/src
if [ -f "$src/Makefile" ]; then
    printf 'Reusing existing tree: %s\n' "$src"
else
    [ -d "$src" ] && [ -n "$(ls -A "$src" 2>/dev/null)" ] \
        && die "refusing to unpack into non-empty directory: $src"
    mkdir -p "$src"
    printf 'Unpacking archive\n'
    tar -xzf "$archive" --strip-components=1 -C "$src" \
        || die 'unpack failed'
fi

# --- verification ------------------------------------------------------------
[ -f "$src/Makefile" ] || die 'unpacked tree has no Makefile'
version=$(sed -n 's/^VERSION = \(.*\)$/\1/p' "$src/Makefile")
patchlevel=$(sed -n 's/^PATCHLEVEL = \(.*\)$/\1/p' "$src/Makefile")
sublevel=$(sed -n 's/^SUBLEVEL = \(.*\)$/\1/p' "$src/Makefile")
[ "$version.$patchlevel.$sublevel" = "$EXPECTED_VERSION" ] \
    || die "unexpected kernel version: $version.$patchlevel.$sublevel"

[ -f "$src/$GXL_FILE" ] || die "missing reviewed source file: $GXL_FILE"
gxl_actual=$(sha256sum "$src/$GXL_FILE" | cut -d' ' -f1)
[ "$gxl_actual" = "$GXL_SHA256" ] \
    || die "reviewed source file hash mismatch: $GXL_FILE"

[ -f "$src/$A32_DEFCONFIG" ] || die "missing AArch32 defconfig: $A32_DEFCONFIG"
[ -f "$src/arch/arm/Kconfig" ] || die 'missing arch/arm: not an ARM32-capable tree'

printf '\nOK\n'
printf '  repository  : %s\n' "$REPOSITORY"
printf '  commit      : %s\n' "$COMMIT"
printf '  version     : %s\n' "$version.$patchlevel.$sublevel"
printf '  tree        : %s\n' "$src"
printf '  a32 config  : %s\n' "$A32_DEFCONFIG"
printf '  archive sha : %s\n' "$ARCHIVE_SHA256"
printf '\nThis is the 4.9 reference source, not the exact stock 4.9.113 tree and\n'
printf 'not a boot-tested board kernel. Building ARM32 requires a cross compiler\n'
printf 'and the reviewed edits applied by the stock-arm32 workflow.\n'
