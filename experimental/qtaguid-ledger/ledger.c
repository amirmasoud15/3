/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only binding/history accounting prototype; see ledger.h and README.md. */
#include "ledger.h"
#include <string.h>

static bool working(const struct ql_namespace *ns)
{
    return ns && (ns->status == QL_OPEN || ns->status == QL_DRAINING);
}

static bool valid_name(const char *name)
{
    size_t i;
    if (!name || !name[0]) return false;
    for (i = 0; i < QL_NAME; ++i)
        if (!name[i]) return true;
    return false;
}

static struct ql_binding *binding(struct ql_namespace *ns, struct ql_token token)
{
    struct ql_binding *item;
    if (!working(ns) || token.epoch != ns->epoch || token.binding >= QL_BINDINGS)
        return NULL;
    item = &ns->bindings[token.binding];
    return item->live && item->generation == token.generation ? item : NULL;
}

static struct ql_pending *pending(struct ql_namespace *ns, struct ql_ticket ticket)
{
    struct ql_pending *item;
    if (!working(ns) || ticket.epoch != ns->epoch || ticket.slot >= QL_TICKETS)
        return NULL;
    item = &ns->pending[ticket.slot];
    return item->used && item->generation == ticket.generation ? item : NULL;
}

static int sum(struct ql_counts left, struct ql_counts right, struct ql_counts *out)
{
    struct ql_counts result;
    unsigned int i;
    for (i = 0; i < 4; ++i) {
        if (UINT64_MAX - left.v[i] < right.v[i]) return QL_OVERFLOW;
        result.v[i] = left.v[i] + right.v[i];
    }
    *out = result;
    return QL_OK;
}

static int checkpoint(const struct ql_namespace *ns, const struct ql_binding *item,
                       struct ql_counts raw, struct ql_counts *total)
{
    struct ql_counts delta;
    unsigned int i;
    for (i = 0; i < 4; ++i) {
        if (raw.v[i] < item->last_raw.v[i]) return QL_RESET_REQUIRED;
        delta.v[i] = raw.v[i] - item->last_raw.v[i];
    }
    return sum(ns->history[item->row].device, delta, total);
}

int ql_open(struct ql_manager *manager, struct ql_namespace *ns)
{
    uint64_t epoch;
    if (!manager || !ns) return QL_INVALID;
    if (ns->status != QL_EMPTY && ns->status != QL_CLOSED) return QL_BUSY;
    if (manager->last_epoch == UINT64_MAX) return QL_OVERFLOW;
    epoch = manager->last_epoch + 1;
    memset(ns, 0, sizeof(*ns));
    ns->epoch = epoch;
    ns->status = QL_OPEN;
    manager->last_epoch = epoch;
    return QL_OK;
}

int ql_bind(struct ql_namespace *ns, uint64_t device_cookie, const char *name,
            struct ql_counts initial_raw, struct ql_token *out)
{
    unsigned int i, slot = QL_BINDINGS;
    struct ql_binding *item;
    if (!ns || !out || !device_cookie || !valid_name(name)) return QL_INVALID;
    if (ns->status != QL_OPEN) return QL_BUSY;
    /* Duplicate address events are idempotent; label changes require rename. */
    for (i = 0; i < QL_BINDINGS; ++i) {
        item = &ns->bindings[i];
        if (item->live && item->device_cookie == device_cookie) {
            struct ql_token token = { ns->epoch, item->generation, i };
            int error;
            if (strcmp(ns->history[item->row].name, name)) return QL_INVALID;
            error = ql_observe(ns, token, initial_raw);
            if (!error) *out = token;
            return error;
        }
        if (!item->live && item->generation != UINT64_MAX && slot == QL_BINDINGS)
            slot = i;
    }
    if (ns->rows == QL_HISTORY || slot == QL_BINDINGS) return QL_FULL;
    item = &ns->bindings[slot];
    ++item->generation;
    item->device_cookie = device_cookie;
    item->row = ns->rows++;
    item->last_raw = initial_raw;
    item->live = true;
    strcpy(ns->history[item->row].name, name);
    ns->history[item->row].device = initial_raw;
    *out = (struct ql_token){ ns->epoch, item->generation, slot };
    return QL_OK;
}

int ql_observe(struct ql_namespace *ns, struct ql_token token, struct ql_counts raw)
{
    struct ql_binding *item = binding(ns, token);
    struct ql_counts total;
    int error;
    if (!item) return QL_STALE;
    error = checkpoint(ns, item, raw, &total);
    if (error) return error;
    ns->history[item->row].device = total;
    item->last_raw = raw;
    return QL_OK;
}

int ql_rename(struct ql_namespace *ns, struct ql_token token, const char *name,
              struct ql_counts raw)
{
    struct ql_binding *item = binding(ns, token);
    struct ql_counts total;
    int error;
    if (!item) return QL_STALE;
    if (!valid_name(name)) return QL_INVALID;
    if (ns->status != QL_OPEN) return QL_BUSY;
    if (!strcmp(ns->history[item->row].name, name)) return ql_observe(ns, token, raw);
    if (ns->rows == QL_HISTORY) return QL_FULL;
    error = checkpoint(ns, item, raw, &total);
    if (error) return error;
    ns->history[item->row].device = total;
    item->row = ns->rows++;
    strcpy(ns->history[item->row].name, name);
    item->last_raw = raw;
    return QL_OK;
}

int ql_reset(struct ql_namespace *ns, struct ql_token token,
             struct ql_counts final_before_reset, struct ql_counts after_reset)
{
    struct ql_binding *item = binding(ns, token);
    struct ql_counts before, total;
    int error;
    if (!item) return QL_STALE;
    error = checkpoint(ns, item, final_before_reset, &before);
    if (error) return error;
    error = sum(before, after_reset, &total);
    if (error) return error;
    ns->history[item->row].device = total;
    item->last_raw = after_reset;
    return QL_OK;
}

int ql_detach(struct ql_namespace *ns, struct ql_token token, struct ql_counts final_raw)
{
    struct ql_binding *item = binding(ns, token);
    int error;
    if (!item) return QL_STALE;
    error = ql_observe(ns, token, final_raw);
    if (error) return error;
    item->live = false;
    return QL_OK;
}

int ql_acquire(struct ql_namespace *ns, struct ql_token token, struct ql_ticket *out)
{
    struct ql_binding *item = binding(ns, token);
    unsigned int i;
    if (!out) return QL_INVALID;
    if (!item) return QL_STALE;
    if (ns->status != QL_OPEN) return QL_BUSY;
    for (i = 0; i < QL_TICKETS; ++i) {
        struct ql_pending *ticket = &ns->pending[i];
        if (ticket->used || ticket->generation == UINT64_MAX) continue;
        ++ticket->generation;
        ticket->used = true;
        ticket->row = item->row;
        *out = (struct ql_ticket){ ns->epoch, ticket->generation, i };
        return QL_OK;
    }
    return QL_FULL;
}

int ql_complete(struct ql_namespace *ns, struct ql_ticket ticket, struct ql_counts delta)
{
    struct ql_pending *item = pending(ns, ticket);
    struct ql_counts total;
    int error;
    if (!item) return QL_STALE;
    error = sum(ns->history[item->row].packets, delta, &total);
    if (error) return error;
    ns->history[item->row].packets = total;
    item->used = false;
    return QL_OK;
}

int ql_cancel(struct ql_namespace *ns, struct ql_ticket ticket)
{
    struct ql_pending *item = pending(ns, ticket);
    if (!item) return QL_STALE;
    item->used = false;
    return QL_OK;
}

int ql_drain(struct ql_namespace *ns)
{
    if (!working(ns)) return QL_INVALID;
    ns->status = QL_DRAINING;
    return QL_OK;
}

int ql_close(struct ql_namespace *ns)
{
    unsigned int i;
    if (!ns || ns->status != QL_DRAINING) return QL_INVALID;
    for (i = 0; i < QL_BINDINGS; ++i)
        if (ns->bindings[i].live) return QL_BUSY;
    for (i = 0; i < QL_TICKETS; ++i)
        if (ns->pending[i].used) return QL_BUSY;
    memset(ns->history, 0, sizeof(ns->history));
    memset(ns->bindings, 0, sizeof(ns->bindings));
    memset(ns->pending, 0, sizeof(ns->pending));
    ns->rows = 0;
    ns->status = QL_CLOSED;
    return QL_OK;
}
