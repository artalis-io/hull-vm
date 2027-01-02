/*
 * ledger.c - the slot ledger's pure core (ledger.h; docs/proposals/
 * 2026-12-30-slot-ledger.md §3, §4). Root never parses a ledger file: the
 * parse worker returns fields, and root accepts them only if its own
 * canonical encoding of them is byte for byte the file it read.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "ledger.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static const char *const STATE[] = {"", "reserved", "launched", "fenced", "releasing", "released"};
static const char *const OWNER[] = {"", "run", "build", "job"};
static const char *const EVIDENCE[] = {"", "cgroup", "pool", "pid"};
static const char *const FENCE[] = {"", "recovery", "teardown", "migration", "write_failure"};
static const char *const MSTATE[] = {"", "migrating", "initialized", "rolled_back"};
static const char *const MORIGIN[] = {"", "fresh", "pre-ledger", "after-rollback"};

const char *hv_ledger_state_name(HvLedgerState s)
{
    return s >= HV_LS_RESERVED && s <= HV_LS_RELEASED ? STATE[s] : "none";
}

static int fail(char *why, size_t n, const char *msg)
{
    if (why && n) snprintf(why, n, "%s", msg);
    return -1;
}

static int is_hex_lower(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }

static int generation_ok(const char *g)
{
    int nonzero = 0;
    for (int i = 0; i < HV_LEDGER_GEN_LEN; i++) {
        if (!is_hex_lower(g[i])) return 0;
        nonzero |= g[i] != '0';
    }
    return g[HV_LEDGER_GEN_LEN] == 0 && nonzero;
}

static int boot_ok(const char *b)
{
    for (int i = 0; i < HV_LEDGER_BOOT_LEN; i++) {
        int dash = i == 8 || i == 13 || i == 18 || i == 23;
        if (dash ? b[i] != '-' : !is_hex_lower(b[i])) return 0;
    }
    return b[HV_LEDGER_BOOT_LEN] == 0;
}

static int owner_id_ok(const char *s)
{
    size_t i = 0;
    for (; s[i]; i++) {
        char c = s[i];
        if (i >= HV_LEDGER_OWNER_MAX ||
            !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'))
            return 0;
    }
    return i > 0;
}

/* An absolute path of plain components: [A-Za-z0-9._@:+-], no empty, "." or
 * ".." component, no trailing slash. Nothing in it needs JSON escaping. */
static int path_ok(const char *p)
{
    size_t n = 0;
    while (n <= HV_LEDGER_PATH_MAX && p[n]) n++;
    if (n == 0 || n > HV_LEDGER_PATH_MAX || p[0] != '/' || p[n - 1] == '/') return 0;
    size_t comp = 0, dots = 0;                 /* the current component's length and its dots */
    for (size_t i = 1; i <= n; i++) {
        char c = i < n ? p[i] : '/';
        if (c == '/') {
            if (comp == 0 || (comp == dots && comp <= 2)) return 0;   /* empty, "." or ".." */
            comp = dots = 0;
            continue;
        }
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||
              c == '_' || c == '@' || c == ':' || c == '+' || c == '-'))
            return 0;
        comp++;
        dots += c == '.';
    }
    return 1;
}

int hv_ledger_rec_valid(const HvSlotRec *r, char *why, size_t n)
{
    if (r->slot < 0 || r->slot >= HV_LEDGER_SLOTS_MAX) return fail(why, n, "slot out of range");
    if (!generation_ok(r->generation)) return fail(why, n, "generation is not 32 lowercase hex, nonzero");
    if (r->state < HV_LS_RESERVED || r->state > HV_LS_RELEASED) return fail(why, n, "unknown state");
    if (r->seq < 1 || r->seq > HV_LEDGER_INT_MAX) return fail(why, n, "seq out of range");
    if (!boot_ok(r->boot_id)) return fail(why, n, "boot_id is not a lowercase canonical UUID");
    /* No owner: a generation that T1 did not create (migration, REFENCE).
     * Those begin fenced (migration or recovery) and never reserve or launch. */
    if (r->owner == HV_LO_NONE) {
        if (r->owner_id[0]) return fail(why, n, "an owner id without an owner");
        if (r->state == HV_LS_RESERVED || r->state == HV_LS_LAUNCHED) return fail(why, n, "an owned state without an owner");
        if (r->has_process) return fail(why, n, "a process without an owner");
        if (r->state == HV_LS_FENCED && r->fence != HV_LF_RECOVERY && r->fence != HV_LF_MIGRATION)
            return fail(why, n, "a teardown or write-failure fence without an owner");
    } else {
        if (r->owner < HV_LO_RUN || r->owner > HV_LO_JOB) return fail(why, n, "unknown owner kind");
        if (!owner_id_ok(r->owner_id)) return fail(why, n, "owner id is not 1..64 [A-Za-z0-9_-]");
        if (r->state == HV_LS_FENCED && r->fence == HV_LF_MIGRATION) return fail(why, n, "a migration fence with an owner");
    }
    switch (r->evidence) {
    case HV_LE_CGROUP:
        if (!path_ok(r->cgroup) || r->uid != 0) return fail(why, n, "cgroup evidence needs a plain absolute path only");
        break;
    case HV_LE_POOL:
        if (r->cgroup[0] || r->uid == 0) return fail(why, n, "pool evidence needs a nonzero uid only");
        break;
    case HV_LE_PID:
        if (r->cgroup[0] || r->uid != 0) return fail(why, n, "pid evidence has no path or uid");
        break;
    default:
        return fail(why, n, "unknown evidence kind");
    }
    if (r->state == HV_LS_LAUNCHED && !r->has_process) return fail(why, n, "launched needs its process");
    if (r->state == HV_LS_RESERVED && r->has_process) return fail(why, n, "reserved has no process");
    if (r->has_process != 0 && r->has_process != 1) return fail(why, n, "has_process is not 0 or 1");
    if (r->has_process) {
        if (r->pid < 2 || r->pid > HV_LEDGER_PID_MAX || r->starttime > HV_LEDGER_INT_MAX)
            return fail(why, n, "process out of range");
    } else if (r->pid != 0 || r->starttime != 0) {
        return fail(why, n, "process fields without a process");
    }
    if (r->state == HV_LS_FENCED) {
        if (r->fence < HV_LF_RECOVERY || r->fence > HV_LF_WRITE_FAILURE) return fail(why, n, "unknown fence reason");
        if (r->fence_since < 1 || r->fence_since > r->seq) return fail(why, n, "fence since_seq out of range");
    } else if (r->fence != 0 || r->fence_since != 0) {
        return fail(why, n, "a fence on a state that is not fenced");
    }
    if (r->created_at > HV_LEDGER_INT_MAX || r->updated_at > HV_LEDGER_INT_MAX)
        return fail(why, n, "timestamp out of range");
    return 0;
}

int hv_ledger_marker_valid(const HvMarker *m, char *why, size_t n)
{
    if (m->state < HV_LM_MIGRATING || m->state > HV_LM_ROLLED_BACK) return fail(why, n, "unknown marker state");
    if (m->origin < HV_LMO_FRESH || m->origin > HV_LMO_AFTER_ROLLBACK) return fail(why, n, "unknown marker origin");
    if (m->slot_count < 1 || m->slot_count > HV_LEDGER_SLOTS_MAX) return fail(why, n, "slot_count out of range");
    if (m->seq < 1 || m->seq > HV_LEDGER_INT_MAX) return fail(why, n, "seq out of range");
    if (!boot_ok(m->boot_id)) return fail(why, n, "boot_id is not a lowercase canonical UUID");
    if (m->created_at > HV_LEDGER_INT_MAX || m->updated_at > HV_LEDGER_INT_MAX)
        return fail(why, n, "timestamp out of range");
    return 0;
}

typedef struct {
    char *p;
    size_t left;
    int len, bad;
} Out;

static void put(Out *o, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void put(Out *o, const char *fmt, ...)
{
    if (o->bad) return;
    va_list ap;
    va_start(ap, fmt);
    int k = vsnprintf(o->p, o->left, fmt, ap);
    va_end(ap);
    if (k < 0 || (size_t)k >= o->left) {
        o->bad = 1;
        return;
    }
    o->p += k;
    o->left -= (size_t)k;
    o->len += k;
}

static int finish(Out *o, char *out, size_t n)
{
    if (o->bad || o->len > HV_LEDGER_BYTES_MAX) {
        if (n) out[0] = 0;
        return -1;
    }
    return o->len;
}

int hv_ledger_rec_encode(const HvSlotRec *r, char *out, size_t n)
{
    if (!out || n == 0 || hv_ledger_rec_valid(r, NULL, 0) != 0) {
        if (out && n) out[0] = 0;
        return -1;
    }
    Out o = {out, n, 0, 0};
    put(&o, "{\"schema\":\"" HV_LEDGER_SCHEMA "\",\"slot\":%d,\"generation\":\"%s\",\"state\":\"%s\",\"seq\":%llu,"
            "\"boot_id\":\"%s\",",
        r->slot, r->generation, STATE[r->state], (unsigned long long)r->seq, r->boot_id);
    if (r->owner != HV_LO_NONE) put(&o, "\"owner\":{\"kind\":\"%s\",\"id\":\"%s\"},", OWNER[r->owner], r->owner_id);
    if (r->evidence == HV_LE_CGROUP) put(&o, "\"evidence\":{\"kind\":\"cgroup\",\"path\":\"%s\"},", r->cgroup);
    else if (r->evidence == HV_LE_POOL) put(&o, "\"evidence\":{\"kind\":\"pool\",\"uid\":%u},", (unsigned)r->uid);
    else put(&o, "\"evidence\":{\"kind\":\"%s\"},", EVIDENCE[r->evidence]);
    if (r->has_process)
        put(&o, "\"process\":{\"pid\":%lld,\"starttime\":%llu},", (long long)r->pid, (unsigned long long)r->starttime);
    if (r->state == HV_LS_FENCED)
        put(&o, "\"fence\":{\"reason\":\"%s\",\"since_seq\":%llu},", FENCE[r->fence],
            (unsigned long long)r->fence_since);
    put(&o, "\"created_at\":%llu,\"updated_at\":%llu}\n", (unsigned long long)r->created_at,
        (unsigned long long)r->updated_at);
    return finish(&o, out, n);
}

int hv_ledger_marker_encode(const HvMarker *m, char *out, size_t n)
{
    if (!out || n == 0 || hv_ledger_marker_valid(m, NULL, 0) != 0) {
        if (out && n) out[0] = 0;
        return -1;
    }
    Out o = {out, n, 0, 0};
    put(&o, "{\"schema\":\"" HV_LEDGER_MARKER_SCHEMA "\",\"state\":\"%s\",\"origin\":\"%s\",\"slot_count\":%d,"
            "\"seq\":%llu,\"boot_id\":\"%s\",\"created_at\":%llu,\"updated_at\":%llu}\n",
        MSTATE[m->state], MORIGIN[m->origin], m->slot_count, (unsigned long long)m->seq, m->boot_id,
        (unsigned long long)m->created_at, (unsigned long long)m->updated_at);
    return finish(&o, out, n);
}

int hv_ledger_accept(const char *bytes, size_t len, const char digest[65], uint64_t request,
                     int slot, const HvLedgerAnswer *a, const HvLedgerExpect *x, char *why, size_t n)
{
    if (len > HV_LEDGER_BYTES_MAX) return fail(why, n, "record over 4096 bytes");
    if (a->request != request || a->slot != slot || memcmp(a->digest, digest, 65) != 0)
        return fail(why, n, "the worker's answer is for another request, slot or content");
    if (hv_ledger_rec_valid(&a->rec, why, n) != 0) return -1;
    if (a->rec.slot != slot) return fail(why, n, "the record names another slot than its file");
    if (slot >= x->slot_count) return fail(why, n, "a record beyond the marker's slot_count");
    char canon[HV_LEDGER_BYTES_MAX + 1];
    int k = hv_ledger_rec_encode(&a->rec, canon, sizeof canon);
    if (k < 0 || (size_t)k != len || memcmp(canon, bytes, len) != 0)
        return fail(why, n, "not the canonical encoding of the worker's answer");
    if (a->rec.evidence != x->evidence) return fail(why, n, "evidence kind is not the configured backend's");
    if (x->evidence == HV_LE_CGROUP) {
        char want[HV_LEDGER_PATH_MAX + 2];
        int w = snprintf(want, sizeof want, "%s/%s", x->cgroup_vms ? x->cgroup_vms : "", a->rec.generation);
        if (!x->cgroup_vms || w < 0 || (size_t)w >= sizeof want || strcmp(want, a->rec.cgroup) != 0)
            return fail(why, n, "cgroup path is not <vm.cgroup_vms>/<generation>");
    } else if (x->evidence == HV_LE_POOL) {
        if ((uint64_t)x->uid_base + (uint64_t)slot != (uint64_t)a->rec.uid)
            return fail(why, n, "pool uid is not uid_base + slot");
    }
    return 0;
}

int hv_ledger_marker_accept(const char *bytes, size_t len, const char digest[65], uint64_t request,
                            const HvLedgerMarkerAnswer *a, char *why, size_t n)
{
    if (len > HV_LEDGER_BYTES_MAX) return fail(why, n, "marker over 4096 bytes");
    if (a->request != request || memcmp(a->digest, digest, 65) != 0)
        return fail(why, n, "the worker's answer is for another request or content");
    if (hv_ledger_marker_valid(&a->m, why, n) != 0) return -1;
    char canon[HV_LEDGER_BYTES_MAX + 1];
    int k = hv_ledger_marker_encode(&a->m, canon, sizeof canon);
    if (k < 0 || (size_t)k != len || memcmp(canon, bytes, len) != 0)
        return fail(why, n, "not the canonical encoding of the worker's answer");
    return 0;
}

int hv_ledger_step(HvLedgerState from, HvLedgerTrans t, HvLedgerState *to)
{
    HvLedgerState next;
    switch (t) {
    case HV_LT_RESERVE:       if (from != HV_LS_RELEASED) return -1; next = HV_LS_RESERVED; break;
    case HV_LT_LAUNCH:        if (from != HV_LS_RESERVED) return -1; next = HV_LS_LAUNCHED; break;
    case HV_LT_ABANDON:       if (from != HV_LS_RESERVED) return -1; next = HV_LS_RELEASING; break;
    case HV_LT_EXITED_GONE:   if (from != HV_LS_LAUNCHED) return -1; next = HV_LS_RELEASING; break;
    case HV_LT_FENCE:
        if (from != HV_LS_LAUNCHED && from != HV_LS_RESERVED) return -1;
        next = HV_LS_FENCED;
        break;
    case HV_LT_EVIDENCE_GONE: if (from != HV_LS_FENCED) return -1; next = HV_LS_RELEASING; break;
    case HV_LT_RELEASED:      if (from != HV_LS_RELEASING) return -1; next = HV_LS_RELEASED; break;
    case HV_LT_REFENCE:
        if (from != HV_LS_RELEASED && from != HV_LS_NONE) return -1;
        next = HV_LS_FENCED;
        break;
    default:
        return -1;
    }
    *to = next;
    return 0;
}

int hv_ledger_allocatable(HvLedgerState s) { return s == HV_LS_RELEASED; }

int hv_ledger_bootout_classify(int ran, int timed_out, int status, const char *out, size_t out_len)
{
    if (!ran || timed_out) return HV_BOOTOUT_FAILED;
    /* The wait status as POSIX encodes it on Linux and macOS: exited iff the
     * low 7 bits are 0, with the code in bits 8..15. */
    if ((status & 0x7f) != 0) return HV_BOOTOUT_FAILED;
    int code = (status >> 8) & 0xff;
    if (code == 0) return HV_BOOTOUT_TORN_DOWN;
    static const char td[] = HV_BOOTOUT_TEARING_DOWN_OUT;
    if (code == 124 && out && out_len == sizeof td - 1 && memcmp(out, td, sizeof td - 1) == 0)
        return HV_BOOTOUT_TEARING_DOWN;
    return HV_BOOTOUT_FAILED;
}
