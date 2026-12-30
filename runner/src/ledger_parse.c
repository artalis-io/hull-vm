/*
 * ledger_parse.c - ledger JSON into fields, in the parse worker only (an
 * unprivileged, sealed uid; docs/proposals/2026-12-30-slot-ledger.md §3.3).
 * Strict: one object; duplicate keys refused explicitly (a member scan, not
 * the parser's lookup); unknown keys refused; every value's type checked;
 * numbers integral and within 0..2^53-1. Whatever this returns, root accepts
 * it only if its own canonical encoding of the fields is the file's bytes
 * (hv_ledger_accept), so this is a filter, not the authority.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "ledger_parse.h"

#include <stdio.h>
#include <string.h>

static int fail(char *why, size_t n, const char *msg)
{
    if (why && n) snprintf(why, n, "%s", msg);
    return -1;
}

/* Every key once, and only keys from `allowed` (NULL-terminated). */
static int keys_ok(const ShJsonValue *o, const char *const *allowed, char *why, size_t n)
{
    if (!o || sh_json_type(o) != SH_JSON_OBJECT) return fail(why, n, "not an object");
    size_t c = o->u.object_val.count;
    if (c > 16) return fail(why, n, "too many members");
    for (size_t i = 0; i < c; i++) {
        const ShJsonMember *m = &o->u.object_val.members[i];
        if (!m->key || strlen(m->key) != m->key_len) return fail(why, n, "a key with NUL");
        int known = 0;
        for (size_t k = 0; allowed[k]; k++) known |= !strcmp(m->key, allowed[k]);
        if (!known) return fail(why, n, "an unknown key");
        for (size_t j = 0; j < i; j++)
            if (!strcmp(m->key, o->u.object_val.members[j].key)) return fail(why, n, "a duplicate key");
    }
    return 0;
}

static const ShJsonValue *member(const ShJsonValue *o, const char *k)
{
    for (size_t i = 0; i < o->u.object_val.count; i++)
        if (!strcmp(o->u.object_val.members[i].key, k)) return o->u.object_val.members[i].value;
    return NULL;
}

static int str(const ShJsonValue *o, const char *k, char *out, size_t cap)
{
    const ShJsonValue *v = member(o, k);
    if (!v || sh_json_type(v) != SH_JSON_STRING) return -1;
    if (v->u.string_val.len >= cap || strlen(v->u.string_val.str) != v->u.string_val.len) return -1;
    memcpy(out, v->u.string_val.str, v->u.string_val.len + 1);
    return 0;
}

static int u64(const ShJsonValue *o, const char *k, uint64_t *out)
{
    const ShJsonValue *v = member(o, k);
    if (!v || sh_json_type(v) != SH_JSON_NUMBER) return -1;
    double d = v->u.num_val;
    if (!(d >= 0.0) || d > 9007199254740991.0 || d != (double)(uint64_t)d) return -1;
    *out = (uint64_t)d;
    return 0;
}

static int lookup(const char *const *names, int count, const char *s)
{
    for (int i = 1; i < count; i++)
        if (!strcmp(names[i], s)) return i;
    return 0;
}

static const char *const STATE[] = {"", "reserved", "launched", "fenced", "releasing", "released"};
static const char *const OWNER[] = {"", "run", "build", "job"};
static const char *const EVIDENCE[] = {"", "cgroup", "pool", "pid"};
static const char *const FENCE[] = {"", "recovery", "teardown", "migration", "write_failure"};
static const char *const MSTATE[] = {"", "migrating", "initialized", "rolled_back"};
static const char *const MORIGIN[] = {"", "fresh", "pre-ledger", "after-rollback"};

int hv_ledger_parse_rec(const ShJsonValue *doc, HvSlotRec *r, char *why, size_t n)
{
    static const char *const TOP[] = {"schema", "slot", "generation", "state", "seq", "boot_id", "owner",
                                      "evidence", "process", "fence", "created_at", "updated_at", NULL};
    static const char *const OWN[] = {"kind", "id", NULL};
    static const char *const EVK[] = {"kind", "path", "uid", NULL};
    static const char *const PRC[] = {"pid", "starttime", NULL};
    static const char *const FNC[] = {"reason", "since_seq", NULL};
    memset(r, 0, sizeof *r);
    if (keys_ok(doc, TOP, why, n) != 0) return -1;
    char schema[32], s[32];
    if (str(doc, "schema", schema, sizeof schema) != 0 || strcmp(schema, HV_LEDGER_SCHEMA))
        return fail(why, n, "not schema " HV_LEDGER_SCHEMA);
    uint64_t v;
    if (u64(doc, "slot", &v) != 0 || v >= HV_LEDGER_SLOTS_MAX) return fail(why, n, "slot");
    r->slot = (int)v;
    if (str(doc, "generation", r->generation, sizeof r->generation) != 0) return fail(why, n, "generation");
    if (str(doc, "state", s, sizeof s) != 0 || !(r->state = (HvLedgerState)lookup(STATE, 6, s)))
        return fail(why, n, "state");
    if (u64(doc, "seq", &r->seq) != 0) return fail(why, n, "seq");
    if (str(doc, "boot_id", r->boot_id, sizeof r->boot_id) != 0) return fail(why, n, "boot_id");
    const ShJsonValue *o = member(doc, "owner");
    if (o && (keys_ok(o, OWN, why, n) != 0 || str(o, "kind", s, sizeof s) != 0 ||
              !(r->owner = (HvLedgerOwner)lookup(OWNER, 4, s)) || str(o, "id", r->owner_id, sizeof r->owner_id) != 0))
        return fail(why, n, "owner");
    o = member(doc, "evidence");
    if (keys_ok(o, EVK, why, n) != 0 || str(o, "kind", s, sizeof s) != 0 ||
        !(r->evidence = (HvLedgerEvidence)lookup(EVIDENCE, 4, s)))
        return fail(why, n, "evidence");
    if (r->evidence == HV_LE_CGROUP) {
        if (str(o, "path", r->cgroup, sizeof r->cgroup) != 0 || member(o, "uid")) return fail(why, n, "evidence");
    } else if (r->evidence == HV_LE_POOL) {
        if (u64(o, "uid", &v) != 0 || v > 0xFFFFFFFFu || member(o, "path")) return fail(why, n, "evidence");
        r->uid = (uint32_t)v;
    } else if (member(o, "path") || member(o, "uid")) {
        return fail(why, n, "evidence");
    }
    o = member(doc, "process");
    if (o) {
        if (keys_ok(o, PRC, why, n) != 0 || u64(o, "pid", &v) != 0 || v > HV_LEDGER_PID_MAX ||
            u64(o, "starttime", &r->starttime) != 0)
            return fail(why, n, "process");
        r->has_process = 1;
        r->pid = (int64_t)v;
    }
    o = member(doc, "fence");
    if (o) {
        if (keys_ok(o, FNC, why, n) != 0 || str(o, "reason", s, sizeof s) != 0 ||
            !(r->fence = (HvLedgerFence)lookup(FENCE, 5, s)) || u64(o, "since_seq", &r->fence_since) != 0)
            return fail(why, n, "fence");
    }
    if (u64(doc, "created_at", &r->created_at) != 0 || u64(doc, "updated_at", &r->updated_at) != 0)
        return fail(why, n, "timestamps");
    /* Required keys are all read above; presence by state is the validator's. */
    return hv_ledger_rec_valid(r, why, n);
}

int hv_ledger_parse_marker(const ShJsonValue *doc, HvMarker *m, char *why, size_t n)
{
    static const char *const TOP[] = {"schema", "state", "origin", "slot_count", "seq", "boot_id",
                                      "created_at", "updated_at", NULL};
    memset(m, 0, sizeof *m);
    if (keys_ok(doc, TOP, why, n) != 0) return -1;
    char schema[32], s[32];
    if (str(doc, "schema", schema, sizeof schema) != 0 || strcmp(schema, HV_LEDGER_MARKER_SCHEMA))
        return fail(why, n, "not schema " HV_LEDGER_MARKER_SCHEMA);
    if (str(doc, "state", s, sizeof s) != 0 || !(m->state = (HvMarkerState)lookup(MSTATE, 4, s)))
        return fail(why, n, "state");
    if (str(doc, "origin", s, sizeof s) != 0 || !(m->origin = (HvMarkerOrigin)lookup(MORIGIN, 4, s)))
        return fail(why, n, "origin");
    uint64_t v;
    if (u64(doc, "slot_count", &v) != 0 || v > HV_LEDGER_SLOTS_MAX) return fail(why, n, "slot_count");
    m->slot_count = (int)v;
    if (u64(doc, "seq", &m->seq) != 0) return fail(why, n, "seq");
    if (str(doc, "boot_id", m->boot_id, sizeof m->boot_id) != 0) return fail(why, n, "boot_id");
    if (u64(doc, "created_at", &m->created_at) != 0 || u64(doc, "updated_at", &m->updated_at) != 0)
        return fail(why, n, "timestamps");
    return hv_ledger_marker_valid(m, why, n);
}
