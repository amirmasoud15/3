/*
 * Static ELF64 AArch64 Android 10 First-Stage Init (init_first_stage)
 * for Amlogic GXLX2 (p291) Linux 4.9.113 + AOSP 10 ARM64 (aosp10-v222 / SAR or non-SAR).
 *
 * Responsibilities:
 *   1. Mount /dev, /dev/pts, /proc, /sys, /sys/fs/selinux, /mnt, /apex, /debug_ramdisk.
 *   2. Create core character device nodes (/dev/kmsg, /dev/null, /dev/random, /dev/urandom,
 *      /dev/ptmx, /dev/tty, /dev/ttyS0).
 *   3. Read DT fstab (/proc/device-tree/firmware/android/fstab/<part>) with /fstab.amlogic fallback.
 *   4. Trigger block uevents and create /dev/block/<dev> + by-name/<part> nodes from /sys/dev/block.
 *   5. Mount /system, /vendor, /odm, /product early before second-stage init.
 *   6. Auto-detect SAR (/system/system/bin/init -> SwitchRoot) vs non-SAR (/system/bin/init).
 *   7. Hand off to /system/bin/init selinux_setup with INIT_STARTED_AT set.
 *   8. Also supports watchdogd multi-call invocation (/sbin/watchdogd -> ../init).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/watchdog.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define AID_SYSTEM 1000
#define AID_READPROC 3009
#define MAX_FSTAB_ENTRIES 16
#define BLOCK_WAIT_TIMEOUT_MS 15000
#define BLOCK_POLL_STEP_MS 50

struct fstab_entry {
    char name[64];
    char mount_point[128];
    char blk_device[256];
    char fs_type[64];
    unsigned long mount_flags;
    char fs_options[256];
    bool nofail;
    bool logical;
    bool wait_flag;
};

#ifndef FIRST_STAGE_HOST_TEST
static int g_kmsg_fd = -1;
#endif

static void safe_copy(char *dst, size_t dst_sz, const char *src) {
    if (dst_sz == 0) return;
    size_t n = strnlen(src, dst_sz - 1);
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static bool join_path2(char *dst, size_t dst_sz, const char *a, const char *b) {
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la + 1 + lb + 1 > dst_sz) return false;
    memcpy(dst, a, la);
    dst[la] = '/';
    memcpy(dst + la + 1, b, lb + 1);
    return true;
}

static bool join_path3(char *dst, size_t dst_sz, const char *a, const char *b, const char *c) {
    size_t la = strlen(a);
    size_t lb = strlen(b);
    size_t lc = strlen(c);
    if (la + 1 + lb + 1 + lc + 1 > dst_sz) return false;
    memcpy(dst, a, la);
    dst[la] = '/';
    memcpy(dst + la + 1, b, lb);
    dst[la + 1 + lb] = '/';
    memcpy(dst + la + 1 + lb + 1, c, lc + 1);
    return true;
}

#ifndef FIRST_STAGE_HOST_TEST
static void klog_open(void) {
    if (g_kmsg_fd >= 0) return;
    g_kmsg_fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (g_kmsg_fd < 0) {
        g_kmsg_fd = open("/dev/kmsg_debug", O_WRONLY | O_CLOEXEC);
    }
}

static void klog(int level, const char *fmt, ...) {
    char buf[512];
    int prefix_len = snprintf(buf, sizeof(buf), "<%d>init_first_stage[arm64]: ", level);
    if (prefix_len < 0) prefix_len = 0;

    va_list ap;
    va_start(ap, fmt);
    int msg_len = vsnprintf(buf + prefix_len, sizeof(buf) - (size_t)prefix_len - 2, fmt, ap);
    va_end(ap);
    if (msg_len < 0) msg_len = 0;

    size_t total = (size_t)prefix_len + (size_t)msg_len;
    if (total >= sizeof(buf) - 1) total = sizeof(buf) - 2;
    if (total == 0 || buf[total - 1] != '\n') {
        buf[total++] = '\n';
    }
    buf[total] = '\0';

    if (g_kmsg_fd >= 0) {
        ssize_t unused = write(g_kmsg_fd, buf, total);
        (void)unused;
    } else {
        ssize_t unused = write(STDERR_FILENO, buf, total);
        (void)unused;
    }
}
#endif /* !FIRST_STAGE_HOST_TEST */

static int mkdir_p(const char *path, mode_t mode) {
    char tmp[PATH_MAX];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
    return 0;
}

static bool read_file_trimmed(const char *path, char *out, size_t out_sz) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, out, out_sz - 1);
    close(fd);
    if (n <= 0) {
        out[0] = '\0';
        return false;
    }
    out[n] = '\0';
    while (n > 0 && (out[n - 1] == '\0' || out[n - 1] == '\n' ||
                     out[n - 1] == '\r' || out[n - 1] == ' ' || out[n - 1] == '\t')) {
        out[--n] = '\0';
    }
    return n > 0;
}

static void write_str_file(const char *path, const char *val) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return;
    size_t len = strlen(val);
    ssize_t unused = write(fd, val, len);
    (void)unused;
    close(fd);
}

static void parse_mount_flags_str(const char *flags_str,
                                  unsigned long *out_flags,
                                  char *out_data,
                                  size_t out_data_sz) {
    *out_flags = 0;
    out_data[0] = '\0';
    if (!flags_str || !flags_str[0]) return;

    char copy[256];
    safe_copy(copy, sizeof(copy), flags_str);
    char *saveptr = NULL;
    for (char *tok = strtok_r(copy, ",", &saveptr); tok != NULL;
         tok = strtok_r(NULL, ",", &saveptr)) {
        while (*tok == ' ' || *tok == '\t') tok++;
        if (strcmp(tok, "ro") == 0) {
            *out_flags |= MS_RDONLY;
        } else if (strcmp(tok, "rw") == 0) {
            *out_flags &= ~((unsigned long)MS_RDONLY);
        } else if (strcmp(tok, "nosuid") == 0) {
            *out_flags |= MS_NOSUID;
        } else if (strcmp(tok, "nodev") == 0) {
            *out_flags |= MS_NODEV;
        } else if (strcmp(tok, "noexec") == 0) {
            *out_flags |= MS_NOEXEC;
        } else if (strcmp(tok, "noatime") == 0) {
            *out_flags |= MS_NOATIME;
        } else if (strcmp(tok, "nodiratime") == 0) {
            *out_flags |= MS_NODIRATIME;
        } else if (strcmp(tok, "relatime") == 0) {
            *out_flags |= MS_RELATIME;
        } else if (strcmp(tok, "sync") == 0) {
            *out_flags |= MS_SYNCHRONOUS;
        } else if (strcmp(tok, "defaults") == 0 || strcmp(tok, "") == 0) {
            continue;
        } else {
            size_t cur = strlen(out_data);
            size_t tlen = strlen(tok);
            if (cur + tlen + 2 < out_data_sz) {
                if (cur > 0) out_data[cur++] = ',';
                memcpy(out_data + cur, tok, tlen + 1);
            }
        }
    }
}

static void parse_fsmgr_flags_str(const char *fsmgr_str, struct fstab_entry *entry) {
    entry->nofail = false;
    entry->logical = false;
    entry->wait_flag = false;
    if (!fsmgr_str || !fsmgr_str[0]) return;

    char copy[256];
    safe_copy(copy, sizeof(copy), fsmgr_str);
    char *saveptr = NULL;
    for (char *tok = strtok_r(copy, ",", &saveptr); tok != NULL;
         tok = strtok_r(NULL, ",", &saveptr)) {
        while (*tok == ' ' || *tok == '\t') tok++;
        if (strcmp(tok, "nofail") == 0) entry->nofail = true;
        else if (strcmp(tok, "logical") == 0) entry->logical = true;
        else if (strcmp(tok, "wait") == 0) entry->wait_flag = true;
    }
}

static size_t parse_dt_fstab(const char *dt_fstab_dir,
                             struct fstab_entry *entries,
                             size_t max_entries) {
    DIR *dir = opendir(dt_fstab_dir);
    if (!dir) return 0;

    size_t count = 0;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL && count < max_entries) {
        if (de->d_name[0] == '.') continue;
        if (strcmp(de->d_name, "compatible") == 0 ||
            strcmp(de->d_name, "name") == 0 ||
            strcmp(de->d_name, "phandle") == 0) {
            continue;
        }

        char sub[PATH_MAX];
        if (!join_path2(sub, sizeof(sub), dt_fstab_dir, de->d_name)) continue;
        struct stat st;
        if (stat(sub, &st) != 0 || !S_ISDIR(st.st_mode)) continue;

        char status_path[PATH_MAX], status_val[64];
        if (join_path2(status_path, sizeof(status_path), sub, "status") &&
            read_file_trimmed(status_path, status_val, sizeof(status_val))) {
            if (strcmp(status_val, "okay") != 0 && strcmp(status_val, "ok") != 0) {
                continue;
            }
        }

        char dev_path[PATH_MAX], type_path[PATH_MAX], mnt_path[PATH_MAX], mgr_path[PATH_MAX];
        if (!join_path2(dev_path, sizeof(dev_path), sub, "dev") ||
            !join_path2(type_path, sizeof(type_path), sub, "type") ||
            !join_path2(mnt_path, sizeof(mnt_path), sub, "mnt_flags") ||
            !join_path2(mgr_path, sizeof(mgr_path), sub, "fsmgr_flags")) {
            continue;
        }

        struct fstab_entry e;
        memset(&e, 0, sizeof(e));
        safe_copy(e.name, sizeof(e.name), de->d_name);
        if (strcmp(de->d_name, "system") == 0) {
            safe_copy(e.mount_point, sizeof(e.mount_point), "/system");
        } else {
            e.mount_point[0] = '/';
            safe_copy(e.mount_point + 1, sizeof(e.mount_point) - 1, de->d_name);
        }
        if (!read_file_trimmed(dev_path, e.blk_device, sizeof(e.blk_device))) continue;
        if (!read_file_trimmed(type_path, e.fs_type, sizeof(e.fs_type))) {
            safe_copy(e.fs_type, sizeof(e.fs_type), "ext4");
        }

        char mnt_flags[256] = {0};
        char mgr_flags[256] = {0};
        read_file_trimmed(mnt_path, mnt_flags, sizeof(mnt_flags));
        read_file_trimmed(mgr_path, mgr_flags, sizeof(mgr_flags));
        parse_mount_flags_str(mnt_flags, &e.mount_flags, e.fs_options, sizeof(e.fs_options));
        parse_fsmgr_flags_str(mgr_flags, &e);
        entries[count++] = e;
    }
    closedir(dir);

    /* Ensure /system is mounted before /vendor, /odm, /product */
    for (size_t i = 0; i < count; i++) {
        if (strcmp(entries[i].mount_point, "/system") == 0 && i != 0) {
            struct fstab_entry tmp = entries[0];
            entries[0] = entries[i];
            entries[i] = tmp;
            break;
        }
    }
    return count;
}

static size_t parse_text_fstab(const char *fstab_path,
                               struct fstab_entry *entries,
                               size_t max_entries) {
    FILE *fp = fopen(fstab_path, "r");
    if (!fp) return 0;

    size_t count = 0;
    char line[512];
    while (fgets(line, sizeof(line), fp) != NULL && count < max_entries) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0' || *p == '#' || *p == '\n') continue;

        char *cols[5] = {0};
        int ncol = 0;
        char *saveptr = NULL;
        for (char *tok = strtok_r(p, " \t\r\n", &saveptr);
             tok != NULL && ncol < 5;
             tok = strtok_r(NULL, " \t\r\n", &saveptr)) {
            cols[ncol++] = tok;
        }
        if (ncol < 4) continue;

        const char *mp = cols[1];
        if (strcmp(mp, "/system") != 0 && strcmp(mp, "/vendor") != 0 &&
            strcmp(mp, "/odm") != 0 && strcmp(mp, "/product") != 0) {
            continue;
        }

        struct fstab_entry e;
        memset(&e, 0, sizeof(e));
        safe_copy(e.name, sizeof(e.name), mp + 1);
        safe_copy(e.blk_device, sizeof(e.blk_device), cols[0]);
        safe_copy(e.mount_point, sizeof(e.mount_point), mp);
        safe_copy(e.fs_type, sizeof(e.fs_type), cols[2]);
        parse_mount_flags_str(cols[3], &e.mount_flags, e.fs_options, sizeof(e.fs_options));
        if (ncol >= 5) parse_fsmgr_flags_str(cols[4], &e);
        entries[count++] = e;
    }
    fclose(fp);
    return count;
}

static void trigger_block_uevents_in_dir(const char *dir_path) {
    DIR *dir = opendir(dir_path);
    if (!dir) return;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char uevent[PATH_MAX];
        if (join_path3(uevent, sizeof(uevent), dir_path, de->d_name, "uevent")) {
            write_str_file(uevent, "add\n");
        }
    }
    closedir(dir);
}

static void populate_block_nodes_from_sysfs(const char *sys_dev_block, const char *dev_block_root) {
    DIR *dir = opendir(sys_dev_block);
    if (!dir) return;

    char by_name[PATH_MAX];
    char plat_by_name[PATH_MAX];
    if (!join_path2(by_name, sizeof(by_name), dev_block_root, "by-name") ||
        !join_path2(plat_by_name, sizeof(plat_by_name), dev_block_root, "platform/d0074000.emmc/by-name")) {
        closedir(dir);
        return;
    }
    mkdir_p(dev_block_root, 0755);
    mkdir_p(by_name, 0755);
    mkdir_p(plat_by_name, 0755);

    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char uevent_path[PATH_MAX];
        if (!join_path3(uevent_path, sizeof(uevent_path), sys_dev_block, de->d_name, "uevent")) continue;
        FILE *fp = fopen(uevent_path, "r");
        if (!fp) continue;

        int major_num = -1, minor_num = -1;
        char devname[128] = {0};
        char partname[128] = {0};
        char line[256];
        while (fgets(line, sizeof(line), fp) != NULL) {
            size_t len = strlen(line);
            while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';
            if (strncmp(line, "MAJOR=", 6) == 0) major_num = atoi(line + 6);
            else if (strncmp(line, "MINOR=", 6) == 0) minor_num = atoi(line + 6);
            else if (strncmp(line, "DEVNAME=", 8) == 0) safe_copy(devname, sizeof(devname), line + 8);
            else if (strncmp(line, "PARTNAME=", 9) == 0) safe_copy(partname, sizeof(partname), line + 9);
        }
        fclose(fp);

        if (major_num < 0 || minor_num < 0 || !devname[0]) continue;
        const char *base_dev = strrchr(devname, '/');
        base_dev = base_dev ? base_dev + 1 : devname;

        char node_path[PATH_MAX];
        if (!join_path2(node_path, sizeof(node_path), dev_block_root, base_dev)) continue;
        if (access(node_path, F_OK) != 0) {
            if (mknod(node_path, S_IFBLK | 0600, makedev((unsigned int)major_num, (unsigned int)minor_num)) != 0) {
                /* best-effort if CAP_MKNOD unavailable in host unit tests */
            }
        }

        const char *alias = partname[0] ? partname : base_dev;
        char link_direct[PATH_MAX], link_byname[PATH_MAX], link_plat[PATH_MAX];
        if (join_path2(link_direct, sizeof(link_direct), dev_block_root, alias) &&
            strcmp(alias, base_dev) != 0 && access(link_direct, F_OK) != 0) {
            if (symlink(node_path, link_direct) != 0) {}
        }
        if (join_path2(link_byname, sizeof(link_byname), by_name, alias) &&
            access(link_byname, F_OK) != 0) {
            if (symlink(node_path, link_byname) != 0) {}
        }
        if (join_path2(link_plat, sizeof(link_plat), plat_by_name, alias) &&
            access(link_plat, F_OK) != 0) {
            if (symlink(node_path, link_plat) != 0) {}
        }
    }
    closedir(dir);
}

#ifndef FIRST_STAGE_HOST_TEST

static uint64_t boot_clock_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static bool wait_for_fstab_devices(const struct fstab_entry *entries, size_t count) {
    trigger_block_uevents_in_dir("/sys/class/block");
    for (int elapsed = 0; elapsed <= BLOCK_WAIT_TIMEOUT_MS; elapsed += BLOCK_POLL_STEP_MS) {
        populate_block_nodes_from_sysfs("/sys/dev/block", "/dev/block");
        bool all_ready = true;
        for (size_t i = 0; i < count; i++) {
            if (entries[i].nofail) continue;
            if (access(entries[i].blk_device, F_OK) != 0) {
                all_ready = false;
                break;
            }
        }
        if (all_ready) return true;
        if (elapsed % 1000 == 0) {
            trigger_block_uevents_in_dir("/sys/class/block");
        }
        struct timespec ts = {0, BLOCK_POLL_STEP_MS * 1000000L};
        nanosleep(&ts, NULL);
    }
    return false;
}

static void switch_root_to(const char *new_root) {
    static const char *const move_dirs[] = {
        "/dev", "/proc", "/sys", "/mnt", "/apex", "/debug_ramdisk"
    };
    klog(6, "SAR layout detected, switching root to %s", new_root);
    for (size_t i = 0; i < sizeof(move_dirs) / sizeof(move_dirs[0]); i++) {
        char dst[PATH_MAX];
        if (snprintf(dst, sizeof(dst), "%s%s", new_root, move_dirs[i]) >= (int)sizeof(dst)) continue;
        mkdir_p(dst, 0755);
        if (mount(move_dirs[i], dst, NULL, MS_MOVE, NULL) != 0) {
            klog(3, "MS_MOVE %s -> %s failed: %s", move_dirs[i], dst, strerror(errno));
        }
    }
    if (chdir(new_root) != 0) {
        klog(3, "chdir(%s) failed: %s", new_root, strerror(errno));
        return;
    }
    if (mount(new_root, "/", NULL, MS_MOVE, NULL) != 0) {
        klog(3, "mount(%s, /, MS_MOVE) failed: %s", new_root, strerror(errno));
        return;
    }
    if (chroot(".") != 0) {
        klog(3, "chroot(.) failed: %s", strerror(errno));
    }
}

static bool do_first_stage_mount(void) {
    struct fstab_entry entries[MAX_FSTAB_ENTRIES];
    size_t count = parse_dt_fstab("/proc/device-tree/firmware/android/fstab",
                                  entries, MAX_FSTAB_ENTRIES);
    if (count == 0) {
        klog(4, "DT fstab empty/missing, falling back to /fstab.amlogic");
        count = parse_text_fstab("/fstab.amlogic", entries, MAX_FSTAB_ENTRIES);
    }
    if (count == 0) {
        klog(4, "No fstab entries found; trying direct /dev/block/{system,vendor}");
        memset(entries, 0, sizeof(entries));
        safe_copy(entries[0].name, sizeof(entries[0].name), "system");
        safe_copy(entries[0].mount_point, sizeof(entries[0].mount_point), "/system");
        safe_copy(entries[0].blk_device, sizeof(entries[0].blk_device), "/dev/block/system");
        safe_copy(entries[0].fs_type, sizeof(entries[0].fs_type), "ext4");
        entries[0].mount_flags = MS_RDONLY;
        safe_copy(entries[1].name, sizeof(entries[1].name), "vendor");
        safe_copy(entries[1].mount_point, sizeof(entries[1].mount_point), "/vendor");
        safe_copy(entries[1].blk_device, sizeof(entries[1].blk_device), "/dev/block/vendor");
        safe_copy(entries[1].fs_type, sizeof(entries[1].fs_type), "ext4");
        entries[1].mount_flags = MS_RDONLY;
        count = 2;
    }

    if (!wait_for_fstab_devices(entries, count)) {
        klog(4, "Timed out waiting for some block devices; attempting mounts anyway");
    }

    for (size_t i = 0; i < count; i++) {
        struct fstab_entry *e = &entries[i];
        mkdir_p(e->mount_point, 0755);
        const char *data_opt = e->fs_options[0] ? e->fs_options : NULL;
        if (mount(e->blk_device, e->mount_point, e->fs_type, e->mount_flags, data_opt) != 0) {
            int saved = errno;
            /* Retry without extra fs_options in case kernel rejects an option */
            if (data_opt == NULL ||
                mount(e->blk_device, e->mount_point, e->fs_type, e->mount_flags, NULL) != 0) {
                klog(3, "mount(%s -> %s, type=%s) failed: %s",
                     e->blk_device, e->mount_point, e->fs_type, strerror(saved));
                if (!e->nofail &&
                    (strcmp(e->mount_point, "/system") == 0 ||
                     strcmp(e->mount_point, "/vendor") == 0)) {
                    return false;
                }
                continue;
            }
        }
        klog(6, "mounted %s on %s (%s)", e->blk_device, e->mount_point, e->fs_type);
    }

    /* Check SAR (/system/system/bin/init) vs Non-SAR (/system/bin/init) */
    if (access("/system/system/bin/init", X_OK) == 0 && access("/system/bin/init", X_OK) != 0) {
        switch_root_to("/system");
    } else {
        klog(6, "Non-SAR A-only layout ready (/system/bin/init present)");
    }
    return true;
}

static int run_watchdogd(int argc, char **argv) {
    int interval = 10;
    int margin = 10;
    if (argc >= 2) interval = atoi(argv[1]);
    if (argc >= 3) margin = atoi(argv[2]);
    if (interval < 1) interval = 10;
    if (margin < 1) margin = 10;

    int timeout = interval + margin;
    int fd = open("/dev/watchdog", O_RDWR | O_CLOEXEC);
    if (fd < 0) return 1;
    ioctl(fd, WDIOC_SETTIMEOUT, &timeout);
    for (;;) {
        ioctl(fd, WDIOC_KEEPALIVE, 0);
        sleep((unsigned int)interval);
    }
    return 0;
}

#ifndef FIRST_STAGE_HOST_TEST
static void mount_or_log(const char *src, const char *dst, const char *fstype,
                         unsigned long flags, const char *data, bool ensure_dir) {
    if (ensure_dir && mkdir_p(dst, 0755) != 0) {
        klog(3, "mkdir_p(%s) failed: %s", dst, strerror(errno));
    }
    if (mount(src, dst, fstype, flags, data) != 0) {
        klog(3, "mount(%s -> %s, type=%s) failed: %s",
             src, dst, fstype, strerror(errno));
    }
}

static void mknod_or_log(const char *path, mode_t mode, dev_t dev) {
    if (mknod(path, mode, dev) != 0 && errno != EEXIST) {
        klog(3, "mknod(%s) failed: %s", path, strerror(errno));
    }
}
#endif /* !FIRST_STAGE_HOST_TEST */

int main(int argc, char **argv) {
    if (argc > 0 && argv[0]) {
        const char *prog = strrchr(argv[0], '/');
        prog = prog ? prog + 1 : argv[0];
        if (strcmp(prog, "watchdogd") == 0) {
            return run_watchdogd(argc, argv);
        }
    }

    umask(0);
    clearenv();
    setenv("PATH", "/sbin:/system/sbin:/system/bin:/system/xbin:/vendor/bin:/vendor/xbin:/odm/bin:/product/bin", 1);

    mkdir_p("/dev", 0755);
    int dev_mount_rc = mount("tmpfs", "/dev", "tmpfs", MS_NOSUID, "mode=0755");
    int dev_mount_err = (dev_mount_rc != 0) ? errno : 0;
    mkdir_p("/dev/pts", 0755);
    mkdir_p("/dev/socket", 0755);

    (void)mknod("/dev/kmsg", S_IFCHR | 0600, makedev(1, 11));
    (void)mknod("/dev/kmsg_debug", S_IFCHR | 0622, makedev(1, 11));
    (void)mknod("/dev/null", S_IFCHR | 0666, makedev(1, 3));

    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
        if (dup2(devnull, STDIN_FILENO) < 0) {}
        if (dup2(devnull, STDOUT_FILENO) < 0) {}
        if (dup2(devnull, STDERR_FILENO) < 0) {}
        if (devnull > STDERR_FILENO) close(devnull);
    }

    klog_open();
    klog(6, "ARM64 Android 10 first stage init started (PID %d)", (int)getpid());
    if (dev_mount_rc != 0) {
        klog(3, "mount(tmpfs -> /dev) failed: %s", strerror(dev_mount_err));
    }

    mknod_or_log("/dev/random", S_IFCHR | 0666, makedev(1, 8));
    mknod_or_log("/dev/urandom", S_IFCHR | 0666, makedev(1, 9));
    mknod_or_log("/dev/ptmx", S_IFCHR | 0666, makedev(5, 2));
    mknod_or_log("/dev/tty", S_IFCHR | 0666, makedev(5, 0));
    mknod_or_log("/dev/ttyS0", S_IFCHR | 0660, makedev(4, 64));

    mount_or_log("devpts", "/dev/pts", "devpts", 0, NULL, true);

    mount_or_log("proc", "/proc", "proc", 0, "hidepid=2,gid=3009", true);
    if (chmod("/proc/cmdline", 0440) != 0) {
        klog(4, "chmod(/proc/cmdline) failed: %s", strerror(errno));
    }
    gid_t groups[] = {AID_READPROC};
    if (setgroups(1, groups) != 0) {
        klog(4, "setgroups(AID_READPROC) failed: %s", strerror(errno));
    }

    mount_or_log("sysfs", "/sys", "sysfs", 0, NULL, true);
    mount_or_log("selinuxfs", "/sys/fs/selinux", "selinuxfs", 0, NULL,
                 access("/sys/fs/selinux", F_OK) != 0);

    mount_or_log("tmpfs", "/mnt", "tmpfs", MS_NOEXEC | MS_NOSUID | MS_NODEV,
                 "mode=0755,uid=0,gid=1000", true);
    mkdir_p("/mnt/vendor", 0755);
    mkdir_p("/mnt/product", 0755);
    mkdir_p("/mnt/runtime/default/self", 0755);
    mkdir_p("/mnt/runtime/read/self", 0755);
    mkdir_p("/mnt/runtime/write/self", 0755);
    mkdir_p("/mnt/runtime/full/self", 0755);

    mount_or_log("tmpfs", "/apex", "tmpfs", MS_NOEXEC | MS_NOSUID | MS_NODEV,
                 "mode=0755,uid=0,gid=0", true);
    mount_or_log("tmpfs", "/debug_ramdisk", "tmpfs", MS_NOEXEC | MS_NOSUID | MS_NODEV,
                 "mode=0755,uid=0,gid=0", true);
    if (mkdir_p("/config", 0755) != 0) {
        klog(4, "mkdir_p(/config) failed: %s", strerror(errno));
    }

    if (!do_first_stage_mount()) {
        klog(3, "Fatal: early partition mount failed; sleeping 10s before exit");
        sleep(10);
        return 1;
    }

    char started_ms[32];
    snprintf(started_ms, sizeof(started_ms), "%llu", (unsigned long long)boot_clock_ms());
    setenv("INIT_STARTED_AT", started_ms, 1);

    const char *second_stage = "/system/bin/init";
    const char *args[] = {second_stage, "selinux_setup", NULL};
    klog(6, "Handing off to %s selinux_setup", second_stage);
    execv(second_stage, (char *const *)args);

    klog(3, "Fatal: execv(%s) failed: %s", second_stage, strerror(errno));
    sleep(10);
    return 1;
}

#endif /* !FIRST_STAGE_HOST_TEST */
