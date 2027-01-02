/*
 * formal/ledger-core - CBMC harness for the slot ledger's pure core
 * (runner/src/ledger.c, included unchanged): implementation-level proofs
 * (docs/proposals/2026-12-30-slot-ledger.md §11). The protocol itself is
 * formal/ledger's.
 *
 * Checks:
 *   check_step           for any origin state and any transition value:
 *                        hv_ledger_step allows exactly the ten moves of §4
 *                        (the table below is written here, independently),
 *                        sets *to only then, and nothing but releasing
 *                        reaches released; hv_ledger_allocatable is true
 *                        for released only.
 *   check_valid_sound    for any record (strings of up to LEN bytes, every
 *                        other field any value): if hv_ledger_rec_valid
 *                        accepts it, it meets the §3.2 specification below
 *                        (written independently).
 *   check_valid_complete for any record that meets the specification,
 *                        hv_ledger_rec_valid accepts it.
 *   check_path_bound     paths of exactly 512 and 513 bytes: accepted and
 *                        refused.
 *   check_bootout_classify
 *                        hv_ledger_bootout_classify (§12.2) for any `ran` and
 *                        wait status, any output: torn_down iff it ran, was
 *                        not ended by the wrapper's bound and exited 0;
 *                        tearing_down iff it exited 124 with exactly the
 *                        pinned message; failed otherwise (the spec uses the
 *                        system's WIFEXITED/WEXITSTATUS).
 * Memory safety throughout.
 *
 * Not here: the encoder and hv_ledger_accept call snprintf, which CBMC
 * 6.11.0 leaves unconstrained; their proofs wait for the differentially
 * validated snprintf model (the libc-model remediation PR). Unit tests
 * (runner/tests/test_ledger.c) cover them meanwhile.
 *
 * Bounds: strings of LEN (checks.json "length") bytes before their NUL;
 * the path bound check uses fixed 512- and 513-byte paths.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include <assert.h>
#include <string.h>
#include <sys/wait.h>

#include "ledger.c"

#ifndef HV_CBMC_LEN
#define HV_CBMC_LEN 4
#endif

int nondet_int(void);
unsigned char nondet_uchar(void);
uint64_t nondet_u64(void);
int64_t nondet_i64(void);
uint32_t nondet_u32(void);

/* ── step ───────────────────────────────────────────────────────────────── */

static int spec_step(int from, int t, int *to)
{
    static const int T[][3] = {
        {HV_LS_RELEASED, HV_LT_RESERVE, HV_LS_RESERVED},      {HV_LS_RESERVED, HV_LT_LAUNCH, HV_LS_LAUNCHED},
        {HV_LS_RESERVED, HV_LT_ABANDON, HV_LS_RELEASING},     {HV_LS_LAUNCHED, HV_LT_EXITED_GONE, HV_LS_RELEASING},
        {HV_LS_LAUNCHED, HV_LT_FENCE, HV_LS_FENCED},          {HV_LS_RESERVED, HV_LT_FENCE, HV_LS_FENCED},
        {HV_LS_FENCED, HV_LT_EVIDENCE_GONE, HV_LS_RELEASING}, {HV_LS_RELEASING, HV_LT_RELEASED, HV_LS_RELEASED},
        {HV_LS_RELEASED, HV_LT_REFENCE, HV_LS_FENCED},        {HV_LS_NONE, HV_LT_REFENCE, HV_LS_FENCED},
    };
    for (int i = 0; i < 10; i++)
        if (T[i][0] == from && T[i][1] == t) {
            *to = T[i][2];
            return 1;
        }
    return 0;
}

void check_step(void)
{
    int from = nondet_int(), t = nondet_int();
    HvLedgerState to = (HvLedgerState)nondet_int(), before = to;
    int rc = hv_ledger_step((HvLedgerState)from, (HvLedgerTrans)t, &to);
    int want;
    int allowed = spec_step(from, t, &want);
    assert(rc == (allowed ? 0 : -1));
    if (allowed) assert((int)to == want);
    else assert(to == before);
    if (rc == 0 && to == HV_LS_RELEASED) assert(from == HV_LS_RELEASING);
    int s = nondet_int();
    assert(hv_ledger_allocatable((HvLedgerState)s) == (s == HV_LS_RELEASED));
}

/* ── the record specification (§3.2), independently ─────────────────────── */

static int hexl(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }
static int alnum(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }

static int spec_gen(const char *g)
{
    int any = 0;
    for (int i = 0; i < 32; i++) {
        if (!hexl(g[i])) return 0;
        if (g[i] != '0') any = 1;
    }
    return g[32] == 0 && any;
}

static int spec_boot(const char *b)
{
    for (int i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (b[i] != '-') return 0;
        } else if (!hexl(b[i])) {
            return 0;
        }
    }
    return b[36] == 0;
}

static int spec_owner_id(const char *s)
{
    int n = 0;
    while (n < 65 && s[n]) {
        if (!(alnum(s[n]) || s[n] == '_' || s[n] == '-')) return 0;
        n++;
    }
    return n >= 1 && n <= 64;
}

/* A path: "/" then components separated by single "/", each non-empty, not
 * "." or "..", of [A-Za-z0-9._@:+-]; at most 512 bytes; no trailing "/". */
static int spec_path(const char *p)
{
    int n = 0;
    while (n < 513 && p[n]) n++;
    if (n < 2 || n > 512 || p[0] != '/') return 0;
    int start = 1;
    for (int i = 1; i <= n; i++) {
        if (i == n || p[i] == '/') {
            int len = i - start;
            if (len == 0) return 0;
            if (len == 1 && p[start] == '.') return 0;
            if (len == 2 && p[start] == '.' && p[start + 1] == '.') return 0;
            start = i + 1;
            continue;
        }
        char c = p[i];
        if (!(alnum(c) || c == '.' || c == '_' || c == '@' || c == ':' || c == '+' || c == '-')) return 0;
    }
    return 1;
}

static int spec_valid(const HvSlotRec *r)
{
    const uint64_t MAX = 9007199254740991ULL;
    if (r->slot < 0 || r->slot > 4095) return 0;
    if (!spec_gen(r->generation)) return 0;
    if ((int)r->state < 1 || (int)r->state > 5) return 0;
    if (r->seq < 1 || r->seq > MAX) return 0;
    if (!spec_boot(r->boot_id)) return 0;
    /* Owner: none (0) only for an unowned generation (migration, REFENCE),
     * which is never reserved or launched, has no process, and is fenced only
     * for recovery or migration; a migration fence is never owned. */
    if ((int)r->owner == 0) {
        if (r->owner_id[0] != 0) return 0;
        if (r->state == HV_LS_RESERVED || r->state == HV_LS_LAUNCHED || r->has_process != 0) return 0;
        if (r->state == HV_LS_FENCED && r->fence != HV_LF_RECOVERY && r->fence != HV_LF_MIGRATION) return 0;
    } else {
        if ((int)r->owner < 1 || (int)r->owner > 3) return 0;
        if (!spec_owner_id(r->owner_id)) return 0;
        if (r->state == HV_LS_FENCED && r->fence == HV_LF_MIGRATION) return 0;
    }
    if (r->evidence == HV_LE_CGROUP) {
        if (!spec_path(r->cgroup) || r->uid != 0) return 0;
    } else if (r->evidence == HV_LE_POOL) {
        if (r->cgroup[0] != 0 || r->uid == 0) return 0;
    } else if (r->evidence == HV_LE_PID) {
        if (r->cgroup[0] != 0 || r->uid != 0) return 0;
    } else {
        return 0;
    }
    if (r->has_process != 0 && r->has_process != 1) return 0;
    if (r->state == HV_LS_LAUNCHED && r->has_process != 1) return 0;
    if (r->state == HV_LS_RESERVED && r->has_process != 0) return 0;
    if (r->has_process) {
        if (r->pid < 2 || r->pid > 2147483647LL || r->starttime > MAX) return 0;
    } else if (r->pid != 0 || r->starttime != 0) {
        return 0;
    }
    if (r->state == HV_LS_FENCED) {
        if ((int)r->fence < 1 || (int)r->fence > 4 || r->fence_since < 1 || r->fence_since > r->seq) return 0;
    } else if ((int)r->fence != 0 || r->fence_since != 0) {
        return 0;
    }
    return r->created_at <= MAX && r->updated_at <= MAX;
}

/* Strings: any bytes in the first LEN positions, then NUL, except the
 * fixed-length ones (generation, boot_id), which get any 32 or 36 bytes. */
static void any_str(char *s, size_t cap, int len)
{
    for (int i = 0; i < len && (size_t)i < cap - 1; i++) s[i] = (char)nondet_uchar();
    s[len < (int)cap - 1 ? len : (int)cap - 1] = 0;
}

static void any_rec(HvSlotRec *r)
{
    memset(r, 0, sizeof *r);
    r->slot = nondet_int();
    any_str(r->generation, sizeof r->generation, 32);
    r->state = (HvLedgerState)nondet_int();
    r->seq = nondet_u64();
    any_str(r->boot_id, sizeof r->boot_id, 36);
    r->owner = (HvLedgerOwner)nondet_int();
    any_str(r->owner_id, sizeof r->owner_id, HV_CBMC_LEN);
    r->evidence = (HvLedgerEvidence)nondet_int();
    any_str(r->cgroup, sizeof r->cgroup, HV_CBMC_LEN);
    r->uid = nondet_u32();
    r->has_process = nondet_int();
    r->pid = nondet_i64();
    r->starttime = nondet_u64();
    r->fence = (HvLedgerFence)nondet_int();
    r->fence_since = nondet_u64();
    r->created_at = nondet_u64();
    r->updated_at = nondet_u64();
}

void check_valid_sound(void)
{
    HvSlotRec r;
    any_rec(&r);
    if (hv_ledger_rec_valid(&r, NULL, 0) == 0) assert(spec_valid(&r));
}

void check_valid_complete(void)
{
    HvSlotRec r;
    any_rec(&r);
    __CPROVER_assume(spec_valid(&r));
    assert(hv_ledger_rec_valid(&r, NULL, 0) == 0);
}

void check_path_bound(void)
{
    HvSlotRec r;
    memset(&r, 0, sizeof r);
    r.slot = 1;
    memset(r.generation, 'a', 32);
    r.state = HV_LS_RELEASED;
    r.seq = 1;
    memcpy(r.boot_id, "00000000-0000-0000-0000-000000000001", 37);
    r.owner = HV_LO_RUN;
    r.owner_id[0] = 'r';
    r.evidence = HV_LE_CGROUP;
    r.cgroup[0] = '/';
    memset(r.cgroup + 1, 'a', 511);           /* 512 bytes */
    assert(hv_ledger_rec_valid(&r, NULL, 0) == 0);
    char big[514];
    big[0] = '/';
    memset(big + 1, 'a', 512);                /* 513 bytes: does not fit the field, so the check is on path_ok */
    big[513] = 0;
    assert(!path_ok(big));
    big[512] = 0;
    assert(path_ok(big));
}

/* check_bootout_classify: hv_ledger_bootout_classify (§12.2, the pins of
 * the §12.4 window 1) for any `ran`, any `timed_out`, any wait status and
 * any output up to 48 bytes (or none), against the specification written
 * with the system's own wait macros and the harness's own copy of the one
 * transient message: failed unless the command ran and was not ended by the
 * wrapper's bound and exited; then torn_down iff it exited with 0 (the
 * domain absent included); tearing_down iff it exited with 124 and the
 * output is exactly the message; failed otherwise. */
void check_bootout_classify(void)
{
    static const char spec_td[] = "Boot-out failed: 124: Domain is tearing down\n";
    int ran = nondet_int(), timed_out = nondet_int(), status = nondet_int();
    char buf[48];
    for (int i = 0; i < 48; i++) buf[i] = (char)nondet_uchar();
    size_t n = (size_t)nondet_u32();
    __CPROVER_assume(n <= sizeof buf);
    const char *out = nondet_int() ? buf : NULL;
    int got = hv_ledger_bootout_classify(ran, timed_out, status, out, n);
    int match = out != NULL && n == sizeof spec_td - 1;
    for (size_t i = 0; match && i < n; i++)
        if (out[i] != spec_td[i]) match = 0;
    int want;
    if (!ran || timed_out || !WIFEXITED(status)) want = HV_BOOTOUT_FAILED;
    else if (WEXITSTATUS(status) == 0) want = HV_BOOTOUT_TORN_DOWN;
    else if (WEXITSTATUS(status) == 124 && match) want = HV_BOOTOUT_TEARING_DOWN;
    else want = HV_BOOTOUT_FAILED;
    assert(got == want);
}
