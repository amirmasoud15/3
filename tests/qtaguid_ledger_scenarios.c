/* SPDX-License-Identifier: GPL-2.0-only */
/* Host design-invariant tests. No Linux services or QTAGUID driver execution. */
#include "ledger.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static struct ql_counts C(uint64_t n)
{
    return (struct ql_counts){{n, 2*n, 3*n, 4*n}};
}
static void counts_equal(struct ql_counts a, struct ql_counts b)
{
    unsigned int i;
    for (i = 0; i < 4; ++i) assert(a.v[i] == b.v[i]);
}
static struct ql_counts total(struct ql_namespace *ns, bool packets)
{
    struct ql_counts result = {{0}};
    unsigned int r, i;
    for (r = 0; r < ns->rows; ++r)
        for (i = 0; i < 4; ++i)
            result.v[i] += packets ? ns->history[r].packets.v[i] : ns->history[r].device.v[i];
    return result;
}
#define UNCHANGED_ERROR(ns, expression, error) do { \
    struct ql_namespace saved = *(ns); \
    assert((expression) == (error)); \
    assert(memcmp(&saved, (ns), sizeof(saved)) == 0); \
} while (0)

static void identity(void)
{
    struct ql_manager manager = {0};
    struct ql_namespace host = {0}, child = {0};
    struct ql_token a, b, c, reused;
    struct ql_ticket old, fresh;
    assert(ql_open(&manager, &host) == QL_OK);
    assert(ql_open(&manager, &child) == QL_OK);
    assert(host.epoch != child.epoch);
    assert(ql_bind(&host, 1, "eth0", C(10), &a) == QL_OK);
    assert(ql_bind(&host, 2, "eth0", C(20), &b) == QL_OK);
    assert(ql_bind(&child, 1, "eth0", C(30), &c) == QL_OK);
    assert(a.binding != b.binding && host.rows == 2 && child.rows == 1);
    UNCHANGED_ERROR(&host, ql_observe(&host, c, C(99)), QL_STALE);
    UNCHANGED_ERROR(&child, ql_observe(&child, a, C(99)), QL_STALE);
    assert(ql_acquire(&host, a, &old) == QL_OK);
    assert(ql_detach(&host, a, C(15)) == QL_OK);
    UNCHANGED_ERROR(&host, ql_detach(&host, a, C(100)), QL_STALE);
    assert(host.bindings[b.binding].live);
    assert(ql_bind(&host, 1, "eth0", C(4), &reused) == QL_OK);
    assert(reused.binding == a.binding && reused.generation != a.generation);
    UNCHANGED_ERROR(&host, ql_observe(&host, a, C(200)), QL_STALE);
    assert(ql_complete(&host, old, C(7)) == QL_OK);
    counts_equal(host.history[0].packets, C(7));
    counts_equal(host.history[2].packets, C(0));
    assert(ql_acquire(&host, reused, &fresh) == QL_OK);
    assert(fresh.slot == old.slot && fresh.generation != old.generation);
    UNCHANGED_ERROR(&host, ql_complete(&host, old, C(7)), QL_STALE);
    UNCHANGED_ERROR(&child, ql_complete(&child, fresh, C(7)), QL_STALE);
    assert(ql_complete(&host, fresh, C(3)) == QL_OK);
    counts_equal(host.history[2].packets, C(3));
    counts_equal(host.history[1].packets, C(0));
    counts_equal(child.history[0].packets, C(0));
}

static void history(void)
{
    struct ql_manager manager = {0};
    struct ql_namespace ns = {0};
    struct ql_token token, duplicate;
    struct ql_ticket before, after;
    assert(ql_open(&manager, &ns) == QL_OK);
    assert(ql_bind(&ns, 1, "before0", C(10), &token) == QL_OK);
    assert(ql_bind(&ns, 1, "before0", C(10), &duplicate) == QL_OK);
    assert(ns.rows == 1 && token.generation == duplicate.generation);
    assert(ql_acquire(&ns, token, &before) == QL_OK);
    assert(ql_rename(&ns, token, "middle0", C(30)) == QL_OK);
    assert(ql_complete(&ns, before, C(4)) == QL_OK);
    assert(ql_acquire(&ns, token, &after) == QL_OK);
    assert(ql_complete(&ns, after, C(6)) == QL_OK);
    assert(ql_observe(&ns, token, C(45)) == QL_OK);
    assert(ql_rename(&ns, token, "after0", C(60)) == QL_OK);
    assert(ql_observe(&ns, token, C(80)) == QL_OK);
    assert(ns.rows == 3);
    counts_equal(ns.history[0].device, C(30));
    counts_equal(ns.history[1].device, C(30));
    counts_equal(ns.history[2].device, C(20));
    counts_equal(ns.history[0].packets, C(4));
    counts_equal(ns.history[1].packets, C(6));
    counts_equal(total(&ns, false), C(80));
    UNCHANGED_ERROR(&ns, ql_observe(&ns, token, C(2)), QL_RESET_REQUIRED);
    assert(ql_reset(&ns, token, C(90), C(10)) == QL_OK);
    assert(ql_observe(&ns, token, C(20)) == QL_OK);
    counts_equal(total(&ns, false), C(110));
    assert(ql_detach(&ns, token, C(20)) == QL_OK);
    counts_equal(total(&ns, false), C(110));
    counts_equal(total(&ns, true), C(10));
}

static void teardown(void)
{
    struct ql_manager manager = {0};
    struct ql_namespace ns = {0};
    struct ql_token token, other;
    struct ql_ticket ticket, refused;
    assert(ql_open(&manager, &ns) == QL_OK);
    assert(ql_bind(&ns, 1, "eth0", C(1), &token) == QL_OK);
    assert(ql_acquire(&ns, token, &ticket) == QL_OK);
    UNCHANGED_ERROR(&ns, ql_close(&ns), QL_INVALID);
    assert(ql_drain(&ns) == QL_OK);
    UNCHANGED_ERROR(&ns, ql_bind(&ns, 2, "eth0", C(3), &other), QL_BUSY);
    UNCHANGED_ERROR(&ns, ql_acquire(&ns, token, &refused), QL_BUSY);
    UNCHANGED_ERROR(&ns, ql_rename(&ns, token, "other0", C(4)), QL_BUSY);
    UNCHANGED_ERROR(&ns, ql_close(&ns), QL_BUSY);
    assert(ql_observe(&ns, token, C(5)) == QL_OK);
    assert(ql_detach(&ns, token, C(6)) == QL_OK);
    UNCHANGED_ERROR(&ns, ql_close(&ns), QL_BUSY);
    assert(ql_complete(&ns, ticket, C(9)) == QL_OK);
    counts_equal(total(&ns, false), C(6));
    counts_equal(total(&ns, true), C(9));
    assert(ql_close(&ns) == QL_OK);
    assert(ns.rows == 0 && ns.status == QL_CLOSED);
    UNCHANGED_ERROR(&ns, ql_complete(&ns, ticket, C(9)), QL_STALE);
    assert(ql_open(&manager, &ns) == QL_OK);
    assert(ns.epoch != token.epoch);
    assert(ql_bind(&ns, 1, "eth0", C(1), &other) == QL_OK);
    UNCHANGED_ERROR(&ns, ql_observe(&ns, token, C(99)), QL_STALE);
    UNCHANGED_ERROR(&ns, ql_complete(&ns, ticket, C(99)), QL_STALE);
}

static void cross_namespace(void)
{
    /* Concrete raw readings chosen so each delta is explicit; sum tracks the
     * running total of device counters across all history rows. */
    struct ql_manager manager = {0};
    struct ql_namespace host = {0}, child = {0};
    struct ql_token host_eth, child_eth, reused;
    struct ql_ticket host_ticket, child_ticket;
    uint64_t sum[2] = {10, 20}, packets = 0;
    assert(ql_open(&manager, &host) == QL_OK);
    assert(ql_open(&manager, &child) == QL_OK);
    assert(host.epoch != child.epoch);
    assert(ql_bind(&host, 1, "eth0", C(10), &host_eth) == QL_OK);
    assert(ql_bind(&child, 2, "eth0", C(20), &child_eth) == QL_OK);
    /* Same name in two namespaces keeps two distinct rows and epochs. */
    assert(host.rows == 1 && child.rows == 1);
    counts_equal(host.history[0].device, C(sum[0]));
    counts_equal(child.history[0].device, C(sum[1]));
    UNCHANGED_ERROR(&child, ql_observe(&child, host_eth, C(99)), QL_STALE);
    UNCHANGED_ERROR(&host, ql_observe(&host, child_eth, C(99)), QL_STALE);
    /* Each namespace independently renames, resets and conserves four counters. */
    assert(ql_acquire(&host, host_eth, &host_ticket) == QL_OK);
    assert(ql_acquire(&child, child_eth, &child_ticket) == QL_OK);
    assert(ql_rename(&host, host_eth, "host0", C(15)) == QL_OK); /* +5 */
    sum[0] += 5;
    assert(ql_complete(&host, host_ticket, C(3)) == QL_OK);
    packets += 3;
    assert(ql_reset(&child, child_eth, C(24), C(1)) == QL_OK); /* (24-20)+1 */
    sum[1] += 5;
    assert(ql_complete(&child, child_ticket, C(4)) == QL_OK);
    packets += 4;
    assert(ql_observe(&host, host_eth, C(17)) == QL_OK); /* +2 */
    sum[0] += 2;
    assert(ql_observe(&child, child_eth, C(8)) == QL_OK); /* (8-1) */
    sum[1] += 7;
    counts_equal(total(&host, false), C(sum[0]));
    counts_equal(total(&child, false), C(sum[1]));
    counts_equal(total(&host, true), C(3));
    counts_equal(total(&child, true), C(4));
    /* Releasing a device cookie in one namespace must not disturb the other. */
    assert(ql_detach(&host, host_eth, C(17)) == QL_OK);
    counts_equal(total(&host, false), C(sum[0]));
    counts_equal(total(&child, false), C(sum[1]));
    /* Reused cookie in the same namespace gets a fresh generation, not the old row. */
    assert(ql_bind(&host, 1, "eth0", C(4), &reused) == QL_OK);
    assert(reused.binding == host_eth.binding && reused.generation != host_eth.generation);
    UNCHANGED_ERROR(&host, ql_observe(&host, host_eth, C(99)), QL_STALE);
    sum[0] += 4;
    assert(ql_drain(&host) == QL_OK);
    assert(ql_detach(&host, reused, C(4)) == QL_OK);
    counts_equal(total(&host, false), C(sum[0]));
    assert(ql_close(&host) == QL_OK);
    assert(ql_drain(&child) == QL_OK);
    assert(ql_detach(&child, child_eth, C(8)) == QL_OK);
    assert(ql_close(&child) == QL_OK);
}

static void limits(void)
{
    struct ql_manager manager = {0};
    struct ql_namespace ns = {0};
    struct ql_token token[QL_BINDINGS], failed = {123,456,7};
    struct ql_ticket tickets[QL_TICKETS], retry;
    unsigned int i;
    char name[QL_NAME];
    assert(ql_open(&manager, &ns) == QL_OK);
    for (i = 0; i < QL_BINDINGS; ++i)
        assert(ql_bind(&ns, i+1, "eth0", C(0), &token[i]) == QL_OK);
    UNCHANGED_ERROR(&ns, ql_bind(&ns, 99, "eth0", C(1), &failed), QL_FULL);
    assert(failed.epoch == 123 && failed.generation == 456 && failed.binding == 7);
    for (i = 0; i < QL_TICKETS; ++i)
        assert(ql_acquire(&ns, token[0], &tickets[i]) == QL_OK);
    UNCHANGED_ERROR(&ns, ql_acquire(&ns, token[0], &retry), QL_FULL);
    for (i = 0; i < QL_TICKETS; ++i) assert(ql_cancel(&ns, tickets[i]) == QL_OK);
    UNCHANGED_ERROR(&ns, ql_cancel(&ns, tickets[0]), QL_STALE);
    while (ns.rows < QL_HISTORY) {
        snprintf(name, sizeof(name), "rename%u", ns.rows);
        assert(ql_rename(&ns, token[0], name, C(ns.rows)) == QL_OK);
    }
    UNCHANGED_ERROR(&ns, ql_rename(&ns, token[0], "full0", C(99)), QL_FULL);
    assert(ql_observe(&ns, token[0], C(99)) == QL_OK);
    UNCHANGED_ERROR(&ns, ql_rename(&ns, token[0], "sixteencharname00", C(100)), QL_INVALID);
    UNCHANGED_ERROR(&ns, ql_bind(&ns, 0, "eth0", C(0), &failed), QL_INVALID);
    UNCHANGED_ERROR(&ns, ql_rename(&ns, token[0], NULL, C(100)), QL_INVALID);
    UNCHANGED_ERROR(&ns, ql_observe(&ns, (struct ql_token){ns.epoch,1,QL_BINDINGS}, C(100)), QL_STALE);

    struct ql_namespace over = {0};
    struct ql_token t;
    struct ql_ticket h, h2;
    struct ql_counts huge = {{UINT64_MAX,UINT64_MAX,UINT64_MAX,UINT64_MAX}};
    assert(ql_open(&manager, &over) == QL_OK);
    assert(ql_bind(&over, 1, "eth0", huge, &t) == QL_OK);
    UNCHANGED_ERROR(&over, ql_reset(&over, t, huge, C(1)), QL_OVERFLOW);
    assert(ql_acquire(&over, t, &h) == QL_OK);
    assert(ql_complete(&over, h, huge) == QL_OK);
    assert(ql_acquire(&over, t, &h2) == QL_OK);
    UNCHANGED_ERROR(&over, ql_complete(&over, h2, C(1)), QL_OVERFLOW);
    assert(ql_cancel(&over, h2) == QL_OK); /* failed completion did not consume it */
    /* Late-field failures must not partially modify earlier counters. */
    struct ql_counts late = {{0,0,0,1}};
    UNCHANGED_ERROR(&over, ql_reset(&over, t, huge, late), QL_OVERFLOW);
    struct ql_counts decreased = huge; --decreased.v[3];
    UNCHANGED_ERROR(&over, ql_observe(&over, t, decreased), QL_RESET_REQUIRED);
    struct ql_namespace saturated = {0};
    manager.last_epoch = UINT64_MAX;
    UNCHANGED_ERROR(&saturated, ql_open(&manager, &saturated), QL_OVERFLOW);
    assert(manager.last_epoch == UINT64_MAX);
}

static void generations(void)
{
    struct ql_manager manager = {0};
    struct ql_namespace ns = {0};
    struct ql_token token, refused;
    struct ql_ticket ticket;
    unsigned int i;
    assert(ql_open(&manager, &ns) == QL_OK);
    ns.bindings[0].generation = UINT64_MAX;
    assert(ql_bind(&ns, 1, "eth0", C(0), &token) == QL_OK);
    assert(token.binding == 1); /* exhausted generations are never wrapped */
    ns.pending[0].generation = UINT64_MAX;
    assert(ql_acquire(&ns, token, &ticket) == QL_OK);
    assert(ticket.slot == 1);
    assert(ql_cancel(&ns, ticket) == QL_OK);
    for (i = 0; i < QL_TICKETS; ++i) ns.pending[i].generation = UINT64_MAX;
    UNCHANGED_ERROR(&ns, ql_acquire(&ns, token, &ticket), QL_FULL);
    assert(ql_detach(&ns, token, C(0)) == QL_OK);
    for (i = 0; i < QL_BINDINGS; ++i) ns.bindings[i].generation = UINT64_MAX;
    UNCHANGED_ERROR(&ns, ql_bind(&ns, 2, "eth0", C(0), &refused), QL_FULL);
    UNCHANGED_ERROR(&ns, ql_observe(&ns, (struct ql_token){0,0,0}, C(0)), QL_STALE);
}

static uint32_t random_state = 0x51a7c0de;
static uint32_t rng(void)
{
    random_state ^= random_state << 13;
    random_state ^= random_state >> 17;
    random_state ^= random_state << 5;
    return random_state;
}
static void conservation(void)
{
    struct ql_manager manager = {0};
    struct ql_namespace ns = {0};
    unsigned int trial, step, i;
    for (trial = 0; trial < 128; ++trial) {
        struct ql_token tokens[3];
        struct ql_ticket delayed[3];
        uint64_t raw[3] = {1,2,3}, expected = 6, packets = 0;
        assert(ql_open(&manager, &ns) == QL_OK);
        for (i = 0; i < 3; ++i) {
            assert(ql_bind(&ns, i+1, "same0", C(raw[i]), &tokens[i]) == QL_OK);
            assert(ql_acquire(&ns, tokens[i], &delayed[i]) == QL_OK);
        }
        for (step = 0; step < 1024; ++step) {
            i = rng() % 3;
            uint64_t delta = rng() % 20;
            raw[i] += delta; expected += delta;
            if ((rng() % 7) == 0 && ns.rows < QL_HISTORY) {
                char name[QL_NAME];
                snprintf(name, sizeof(name), "segment%u", ns.rows);
                assert(ql_rename(&ns, tokens[i], name, C(raw[i])) == QL_OK);
            } else if ((rng() % 11) == 0) {
                uint64_t after = rng() % 10;
                assert(ql_reset(&ns, tokens[i], C(raw[i]), C(after)) == QL_OK);
                raw[i] = after; expected += after;
            } else {
                assert(ql_observe(&ns, tokens[i], C(raw[i])) == QL_OK);
            }
            struct ql_ticket ticket;
            assert(ql_acquire(&ns, tokens[i], &ticket) == QL_OK);
            assert(ql_complete(&ns, ticket, C(delta)) == QL_OK);
            packets += delta;
            counts_equal(total(&ns, false), C(expected));
            counts_equal(total(&ns, true), C(packets));
        }
        assert(ql_drain(&ns) == QL_OK);
        for (i = 0; i < 3; ++i) {
            assert(ql_detach(&ns, tokens[i], C(raw[i])) == QL_OK);
            assert(ql_complete(&ns, delayed[i], C(5)) == QL_OK);
            packets += 5;
        }
        counts_equal(total(&ns, false), C(expected));
        counts_equal(total(&ns, true), C(packets));
        assert(ql_close(&ns) == QL_OK);
    }
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    if (!strcmp(argv[1], "identity")) identity();
    else if (!strcmp(argv[1], "history")) history();
    else if (!strcmp(argv[1], "teardown")) teardown();
    else if (!strcmp(argv[1], "limits")) limits();
    else if (!strcmp(argv[1], "cross_namespace")) cross_namespace();
    else if (!strcmp(argv[1], "conservation")) conservation();
    else if (!strcmp(argv[1], "generations")) generations();
    else return 2;
    printf("{\"case\":\"%s\",\"passed\":true}\n", argv[1]);
    return 0;
}
