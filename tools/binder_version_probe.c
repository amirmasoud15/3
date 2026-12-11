/* Read-only Binder protocol query. Run against the STOCK Android kernel,
 * not Armbian: Armbian's Binder ABI does not establish the Android kernel ABI.
 * No Binder transactions, writes, privilege changes or partition access.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

struct binder_version_query { int32_t protocol_version; };
#define QUERY_BINDER_VERSION _IOWR('b', 9, struct binder_version_query)

int main(int argc, char **argv) {
    const char *path = argc == 2 ? argv[1] : "/dev/binder";
    if (argc > 2 || (strcmp(path, "/dev/binder") &&
                    strcmp(path, "/dev/hwbinder") && strcmp(path, "/dev/vndbinder"))) {
        fprintf(stderr, "Only /dev/binder, /dev/hwbinder or /dev/vndbinder is accepted.\n");
        return 2;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { perror("open Binder device"); return 1; }
    struct binder_version_query version = {0};
    if (ioctl(fd, QUERY_BINDER_VERSION, &version) < 0) {
        perror("BINDER_VERSION"); close(fd); return 1;
    }
    close(fd);
    printf("binder_protocol=%d\n", version.protocol_version);
    if (version.protocol_version == 7)
        puts("binder_struct_bits=32");
    else if (version.protocol_version == 8)
        puts("binder_struct_bits=64");
    else {
        puts("binder_struct_bits=unknown; do not select a GSI ABI yet");
        return 1;
    }
    return 0;
}
