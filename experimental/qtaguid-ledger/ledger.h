/* SPDX-License-Identifier: GPL-2.0-only */
/* HOST-ONLY design prototype. Not QTAGUID/kernel code and not installable.
 * All calls require external serialization. No kernel object/reference, UID
 * permission policy, proc ABI, driver sampling or real netns is implemented.
 */
#ifndef ARENA_QTAGUID_LEDGER_H
#define ARENA_QTAGUID_LEDGER_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#define QL_BINDINGS 8
#define QL_HISTORY 32
#define QL_TICKETS 16
#define QL_NAME 16

enum ql_status { QL_EMPTY, QL_OPEN, QL_DRAINING, QL_CLOSED };
enum ql_error { QL_OK, QL_INVALID, QL_STALE, QL_BUSY, QL_FULL, QL_OVERFLOW, QL_RESET_REQUIRED };
/* Order: RX bytes, RX packets, TX bytes, TX packets. */
struct ql_counts { uint64_t v[4]; };
struct ql_token { uint64_t epoch, generation; unsigned int binding; };
struct ql_ticket { uint64_t epoch, generation; unsigned int slot; };
struct ql_row {
    char name[QL_NAME];
    struct ql_counts device, packets;
};
struct ql_binding {
    uint64_t device_cookie, generation;
    bool live;
    unsigned int row;
    struct ql_counts last_raw;
};
struct ql_pending {
    uint64_t generation;
    bool used;
    unsigned int row;
};
struct ql_manager { uint64_t last_epoch; };
struct ql_namespace {
    uint64_t epoch;
    enum ql_status status;
    unsigned int rows;
    struct ql_row history[QL_HISTORY];
    struct ql_binding bindings[QL_BINDINGS];
    struct ql_pending pending[QL_TICKETS];
};

/* Zero-initialize manager and namespace before first use. Manager survives all
 * contexts; it allocates non-reused epochs, NOT real kernel namespace cookies.
 * Device cookies are opaque caller identity, NOT a name/ifindex/raw pointer.
 * open/bind/acquire allocate identifiers; exhaustion is an error, never wrap.
 */
int ql_open(struct ql_manager *, struct ql_namespace *);
int ql_bind(struct ql_namespace *, uint64_t device_cookie, const char *name,
            struct ql_counts initial_raw, struct ql_token *);
int ql_observe(struct ql_namespace *, struct ql_token, struct ql_counts raw);
/* Rename checkpoints old raw stats before starting an empty new history row.
 * A packet ticket acquired before rename completes into the old history row.
 */
int ql_rename(struct ql_namespace *, struct ql_token, const char *name, struct ql_counts raw);
/* Explicit counter reset requires a final pre-reset sample and a new sample.
 * No reset is guessed from a decrease; lost pre-reset data cannot be invented.
 */
int ql_reset(struct ql_namespace *, struct ql_token,
             struct ql_counts final_before_reset, struct ql_counts after_reset);
int ql_detach(struct ql_namespace *, struct ql_token, struct ql_counts final_raw);
/* Acquire while live; completion after detach is allowed without a device
 * pointer. Completion/cancel consumes the ticket; duplicate/stale use fails.
 */
int ql_acquire(struct ql_namespace *, struct ql_token, struct ql_ticket *);
int ql_complete(struct ql_namespace *, struct ql_ticket, struct ql_counts packet_delta);
int ql_cancel(struct ql_namespace *, struct ql_ticket);
/* Drain refuses new binds/acquisitions; final detach and old tickets may finish.
 * close refuses to erase live bindings or pending tickets. No net ref is held.
 */
int ql_drain(struct ql_namespace *);
int ql_close(struct ql_namespace *);
#endif
