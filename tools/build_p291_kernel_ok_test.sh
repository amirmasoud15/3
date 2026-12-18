#!/usr/bin/env bash
# Build a tiny initramfs-only KERNEL OK package using immutable r4 kernel/DTB assets.
set -Eeuo pipefail
IFS=$'\n\t'

REPO=${GITHUB_REPOSITORY:-amirmasoud15/3}
BASE_TAG=p291-arm64-usb-chainload-4.9.337-r4
BASE_PACKAGE=p291-arm64-usb-chainload-4.9.337-r4
RELEASE_TAG=p291-kernel-ok-test-r1
PACKAGE_NAME=p291-kernel-ok-test-r1
WORK=${WORK_DIR:-.cache/p291-kernel-ok-test}
[[ $WORK == /* ]] || WORK="$PWD/$WORK"
INPUT=$WORK/input
BASE_DIR=$WORK/base
PKG=$WORK/$PACKAGE_NAME
ROOTFS=$WORK/rootfs
DIST=${DIST_DIR:-$WORK/dist}

fail() { echo "ERROR: $*" >&2; exit 1; }
trap 'status=$?; echo "::error title=KERNEL OK builder failed::line ${BASH_LINENO[0]}: ${BASH_COMMAND} (exit ${status})" >&2; exit "$status"' ERR
need() { command -v "$1" >/dev/null 2>&1 || fail "missing required command: $1"; }
for cmd in gh sha256sum mkimage tar cpio gzip aarch64-linux-gnu-gcc aarch64-linux-gnu-readelf; do need "$cmd"; done
[[ ${GITHUB_REF:-refs/heads/arena/fdde1362-3} == refs/heads/arena/fdde1362-3 ]] || fail "run only on arena/fdde1362-3"

rm -rf "$WORK"
mkdir -p "$INPUT" "$BASE_DIR" "$DIST" "$ROOTFS" "$PKG"
gh release download "$BASE_TAG" --repo "$REPO" --dir "$INPUT" \
  --pattern "$BASE_PACKAGE.tar.gz" --pattern audit-usb-boot.json --pattern SHA256SUMS
(
  cd "$INPUT"
  sha256sum -c SHA256SUMS
)
tar -tzf "$INPUT/$BASE_PACKAGE.tar.gz" > "$WORK/r4-files.list"
for file in Image zImage uImage gxlx2_p291_2g.dtb; do
  grep -Fxq "$BASE_PACKAGE/$file" "$WORK/r4-files.list" || fail "r4 archive lacks $file"
done
tar -xzf "$INPUT/$BASE_PACKAGE.tar.gz" -C "$BASE_DIR"
BASE=$BASE_DIR/$BASE_PACKAGE
[[ -d $BASE ]] || fail "unexpected r4 archive layout"

# Reuse the exact r4 kernel/DTB bytes; this test never builds or edits these payloads.
for file in Image zImage uImage gxlx2_p291_2g.dtb; do
  [[ -s "$BASE/$file" ]] || fail "r4 payload is empty or missing: $file"
  cp "$BASE/$file" "$PKG/$file"
done
sha256sum "$BASE/Image" "$BASE/zImage" "$BASE/uImage" "$BASE/gxlx2_p291_2g.dtb" > "$WORK/r4-inputs.sha256"
(
  cd "$PKG"
  sha256sum -c "$WORK/r4-inputs.sha256"
)

cat > "$WORK/init.c" <<'EOF_C'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <linux/fb.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/klog.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#ifndef SYSLOG_ACTION_READ_ALL
#define SYSLOG_ACTION_READ_ALL 3
#endif
#ifndef SYSLOG_ACTION_SIZE_BUFFER
#define SYSLOG_ACTION_SIZE_BUFFER 10
#endif

static const char banner[] = "=== KERNEL OK: P291 ARM64 4.9.337 BOOTED ===\n";

static void write_all(int fd, const void *data, size_t len) {
    const char *p = (const char *)data;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        p += n;
        len -= (size_t)n;
    }
}

static void make_dir(const char *path, mode_t mode) {
    if (mkdir(path, mode) < 0 && errno != EEXIST) { /* best effort */ }
}

static void say_to(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) return;
    write_all(fd, text, strlen(text));
    close(fd);
}

static void announce(void) {
    say_to("/dev/console", banner);
    say_to("/dev/tty0", banner);
    say_to("/dev/ttyS0", banner);
}

static void heartbeat(unsigned long seconds) {
    char line[96];
    int n = snprintf(line, sizeof(line), "KERNEL OK: alive (%lu seconds)\n", seconds);
    if (n <= 0) return;
    say_to("/dev/tty0", line);
    say_to("/dev/ttyS0", line);
}

static void ensure_node(const char *path, mode_t mode, dev_t device) {
    struct stat st;
    if (stat(path, &st) == 0) return;
    (void)mknod(path, mode, device);
}

static void mount_early_filesystems(void) {
    make_dir("/proc", 0555);
    make_dir("/sys", 0555);
    make_dir("/dev", 0755);
    make_dir("/dev/pts", 0755);
    make_dir("/mnt", 0755);
    (void)mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    (void)mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    (void)mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755");
    ensure_node("/dev/console", S_IFCHR | 0600, makedev(5, 1));
    ensure_node("/dev/tty0", S_IFCHR | 0600, makedev(4, 0));
    ensure_node("/dev/ttyS0", S_IFCHR | 0600, makedev(4, 64));
}

static uint32_t component_mask(struct fb_bitfield f, unsigned int bpp) {
    if (f.length == 0 || f.length > 31 || f.offset >= bpp || f.offset + f.length > bpp)
        return 0;
    return ((1u << f.length) - 1u) << f.offset;
}

static void paint_green(void) {
    int fd = open("/dev/fb0", O_RDWR | O_CLOEXEC);
    if (fd < 0) return;
    struct fb_var_screeninfo v;
    struct fb_fix_screeninfo f;
    if (ioctl(fd, FBIOGET_VSCREENINFO, &v) < 0 || ioctl(fd, FBIOGET_FSCREENINFO, &f) < 0 ||
        (v.bits_per_pixel != 16 && v.bits_per_pixel != 24 && v.bits_per_pixel != 32) ||
        f.smem_len == 0 || f.line_length == 0) {
        close(fd);
        return;
    }
    unsigned int bytes = v.bits_per_pixel / 8;
    uint32_t green = component_mask(v.green, v.bits_per_pixel);
    if (!green) { close(fd); return; }
    uint8_t *fb = mmap(NULL, f.smem_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (fb == MAP_FAILED) { close(fd); return; }
    for (unsigned int y = 0; y < v.yres; ++y) {
        uint64_t row = (uint64_t)(y + v.yoffset) * f.line_length;
        for (unsigned int x = 0; x < v.xres; ++x) {
            uint64_t off = row + (uint64_t)(x + v.xoffset) * bytes;
            if (off + bytes > f.smem_len) break;
            for (unsigned int k = 0; k < bytes; ++k)
                fb[off + k] = (uint8_t)((green >> (8 * k)) & 0xffu);
        }
    }
    (void)msync(fb, f.smem_len, MS_SYNC);
    munmap(fb, f.smem_len);
    close(fd);
}

static int mount_usb_once(void) {
    static const char *patterns[] = {
        "/dev/sd[a-z][0-9]*", "/dev/block/sd[a-z][0-9]*", "/dev/sd[a-z]", NULL
    };
    make_dir("/mnt/usb", 0755);
    for (size_t i = 0; patterns[i]; ++i) {
        glob_t g;
        memset(&g, 0, sizeof(g));
        if (glob(patterns[i], 0, NULL, &g) != 0) { globfree(&g); continue; }
        for (size_t j = 0; j < g.gl_pathc; ++j) {
            struct stat st;
            if (stat(g.gl_pathv[j], &st) < 0 || !S_ISBLK(st.st_mode)) continue;
            if (mount(g.gl_pathv[j], "/mnt/usb", "vfat", MS_NOSUID | MS_NODEV,
                      "utf8,umask=000") == 0) {
                globfree(&g);
                return 1;
            }
        }
        globfree(&g);
    }
    return 0;
}

static void append_proc(int out, const char *label, const char *path) {
    char buffer[4096];
    int n = snprintf(buffer, sizeof(buffer), "\n--- %s ---\n", label);
    if (n > 0) write_all(out, buffer, (size_t)n);
    int in = open(path, O_RDONLY | O_CLOEXEC);
    if (in < 0) {
        const char missing[] = "(unavailable)\n";
        write_all(out, missing, sizeof(missing) - 1);
        return;
    }
    for (;;) {
        ssize_t got = read(in, buffer, sizeof(buffer));
        if (got <= 0) break;
        write_all(out, buffer, (size_t)got);
    }
    close(in);
}

static void save_kernel_ok(void) {
    int out = open("/mnt/usb/KERNEL_OK.txt", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (out >= 0) {
        write_all(out, banner, sizeof(banner) - 1);
        append_proc(out, "proc/version", "/proc/version");
        append_proc(out, "proc/cmdline", "/proc/cmdline");
        append_proc(out, "proc/partitions", "/proc/partitions");
        close(out);
    }
    int size = klogctl(SYSLOG_ACTION_SIZE_BUFFER, NULL, 0);
    if (size < 4096) size = 65536;
    if (size > 4 * 1024 * 1024) size = 4 * 1024 * 1024;
    char *buffer = malloc((size_t)size);
    if (buffer) {
        int got = klogctl(SYSLOG_ACTION_READ_ALL, buffer, size);
        int logfd = open("/mnt/usb/KERNEL_OK_dmesg.txt", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (logfd >= 0) {
            if (got > 0) write_all(logfd, buffer, (size_t)got);
            close(logfd);
        }
        free(buffer);
    }
    sync();
}

int main(void) {
    mount_early_filesystems();
    unsigned long seconds = 0;
    announce();
    paint_green();
    int mounted = 0;
    for (unsigned int i = 0; i < 15; ++i) {
        if (mount_usb_once()) { mounted = 1; break; }
        if (i % 5 == 0) heartbeat(seconds);
        sleep(1);
        ++seconds;
        announce();
        paint_green();
    }
    if (mounted) {
        say_to("/dev/console", "KERNEL OK: USB mounted; writing KERNEL_OK.txt and dmesg\n");
        save_kernel_ok();
    } else {
        say_to("/dev/console", "KERNEL OK: USB not found in 15s; continuing without USB files\n");
    }

    for (;;) {
        announce();
        paint_green();
        if (seconds % 5 == 0) heartbeat(seconds);
        if (mounted && seconds % 2 == 0) sync();
        sleep(1);
        ++seconds;
    }
    return 0;
}
EOF_C

mkdir -p "$ROOTFS/dev" "$ROOTFS/proc" "$ROOTFS/sys" "$ROOTFS/mnt" "$ROOTFS/tmp"
if ! aarch64-linux-gnu-gcc -static -Os -s -Wall -Wextra -Werror -o "$ROOTFS/init" "$WORK/init.c" > "$WORK/init-compile.log" 2>&1; then
  compiler_details=$(tr '\n' ';' < "$WORK/init-compile.log")
  echo "::error title=Static AArch64 compilation failed::$compiler_details" >&2
  fail "static AArch64 /init compilation failed"
fi
aarch64-linux-gnu-readelf -l "$ROOTFS/init" > "$WORK/init-program-headers.txt"
! grep -q 'INTERP' "$WORK/init-program-headers.txt" || fail "init has a dynamic interpreter; static binary required"
chmod 0755 "$ROOTFS/init"
(
  cd "$ROOTFS"
  find . -print0 | sort -z | cpio --null -o --format=newc --owner=0:0 > "$WORK/initramfs.cpio"
)
gzip -n -9 -c "$WORK/initramfs.cpio" > "$WORK/initramfs.cpio.gz"
mkimage -A arm64 -O linux -T ramdisk -C gzip -n "uInitrd-ok" \
  -d "$WORK/initramfs.cpio.gz" "$PKG/uInitrd-ok" >/dev/null
mkimage -l "$PKG/uInitrd-ok" > "$WORK/mkimage-uInitrd-ok.txt"
grep -Eiq 'AArch64|ARM64' "$WORK/mkimage-uInitrd-ok.txt" || fail "uInitrd-ok header is not AArch64"
grep -Eiq 'RAMDisk|ramdisk' "$WORK/mkimage-uInitrd-ok.txt" || fail "uInitrd-ok header is not a ramdisk"
grep -Eiq 'gzip' "$WORK/mkimage-uInitrd-ok.txt" || fail "uInitrd-ok header is not gzip"

cat > "$PKG/s905_autoscript.cmd" <<'EOF_SCRIPT'
setenv kernel_file uImage
setenv dtb_file gxlx2_p291_2g.dtb
setenv initrd_file uInitrd-ok
setenv boot_cmd bootm
setenv kernel_addr 0x08000000
setenv fdt_addr 0x09000000
setenv ramdisk_addr 0x0a000000
setenv extra_args fbcon=map:0
usb start
if fatload usb 0 0x06000000 boot_config.txt; then
  env import -t 0x06000000 ${filesize}
fi
setenv bootargs console=ttyS0,115200n8 console=tty0 earlycon=aml_uart,0xc81004c0 no_console_suspend ignore_loglevel loglevel=8 keep_bootcon panic=30 androidboot.hardware=amlogic androidboot.selinux=permissive androidboot.dtbo_idx=0 ramoops.pstore_en=1 ramoops.record_size=0x10000 ramoops.console_size=0x40000 logo=osd0,loaded,0x3d800000,720p50hz vout=720p50hz,enable hdmimode=720p50hz ${extra_args}
if fatload usb 0 ${kernel_addr} ${kernel_file}; then
  if fatload usb 0 ${fdt_addr} ${dtb_file}; then
    if fatload usb 0 ${ramdisk_addr} ${initrd_file}; then
      if test "${boot_cmd}" = "bootm"; then
        bootm ${kernel_addr} ${ramdisk_addr} ${fdt_addr}
      else
        booti ${kernel_addr} ${ramdisk_addr} ${fdt_addr}
      fi
    fi
  fi
fi
echo 'Could not load KERNEL OK test inputs from USB 0'
EOF_SCRIPT
mkimage -A arm -O linux -T script -C none -d "$PKG/s905_autoscript.cmd" "$PKG/s905_autoscript" >/dev/null
mkimage -l "$PKG/s905_autoscript" > "$WORK/mkimage-s905-autoscript.txt"
grep -Eiq 'ARM' "$WORK/mkimage-s905-autoscript.txt" || fail "s905_autoscript is not compiled for stock ARM U-Boot"
grep -Eiq 'script' "$WORK/mkimage-s905-autoscript.txt" || fail "s905_autoscript is not a U-Boot script image"
! grep -Eiq 'u-boot\.ext|root=/dev/sda1' "$PKG/s905_autoscript.cmd" || fail "stock script must not depend on u-boot.ext or USB root"

cat > "$PKG/boot_config.txt" <<'EOF_CONFIG'
# KERNEL OK isolated boot test. Keep the key=value format; no spaces around '='.
kernel_file=uImage
boot_cmd=bootm
dtb_file=gxlx2_p291_2g.dtb
initrd_file=uInitrd-ok
kernel_addr=0x08000000
fdt_addr=0x09000000
ramdisk_addr=0x0a000000
extra_args=fbcon=map:0
EOF_CONFIG
! grep -q $'\r' "$PKG/boot_config.txt" || fail "boot_config.txt must use Unix LF line endings"

for file in Image zImage uImage gxlx2_p291_2g.dtb uInitrd-ok s905_autoscript s905_autoscript.cmd boot_config.txt; do
  [[ -s "$PKG/$file" ]] || fail "required output missing: $file"
done
(
  cd "$PKG"
  sha256sum Image zImage uImage gxlx2_p291_2g.dtb uInitrd-ok s905_autoscript s905_autoscript.cmd boot_config.txt > SHA256SUMS
  sha256sum -c SHA256SUMS
)
mkdir -p "$DIST"
rm -f "$DIST/$PACKAGE_NAME.tar.gz" "$DIST/SHA256SUMS"
tar -C "$WORK" -czf "$DIST/$PACKAGE_NAME.tar.gz" "$PACKAGE_NAME"
(
  cd "$DIST"
  sha256sum "$PACKAGE_NAME.tar.gz" > SHA256SUMS
)

[[ ${GITHUB_ACTIONS:-false} == true ]] || { echo "Built locally in $DIST (release publishing runs only in GitHub Actions)."; exit 0; }
if gh release view "$RELEASE_TAG" --repo "$REPO" >/dev/null 2>&1; then
  gh release upload "$RELEASE_TAG" --repo "$REPO" --clobber \
    "$DIST/$PACKAGE_NAME.tar.gz" "$DIST/SHA256SUMS"
else
  gh release create "$RELEASE_TAG" --repo "$REPO" \
    "$DIST/$PACKAGE_NAME.tar.gz" "$DIST/SHA256SUMS" \
    --title "P291 ARM64 KERNEL OK USB test (r1)" \
    --notes "Minimal standalone initramfs test for the clean P291 4.9.337 ARM64 kernel and r4 DTB. Green framebuffer and repeated console banner indicate /init ran; KERNEL_OK.txt and KERNEL_OK_dmesg.txt are written to a detected FAT32 USB. Android userspace is omitted, eMMC is never mounted or modified. Hardware testing is not claimed."
fi
echo "Published release: https://github.com/$REPO/releases/tag/$RELEASE_TAG"
