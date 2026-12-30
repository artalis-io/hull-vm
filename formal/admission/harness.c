/*
 * formal/admission - CBMC harness for the runner's admission accounting
 * (runner/src/admission.c, CBMC target 5): the per-owner counters of work in
 * flight (builds, stage jobs) and the run-admission decision. The production
 * file is included unchanged.
 *
 * Checks (one harness entry each; memory safety from the flags in checks.json):
 *   check_admit_run      hv_admit_run(mine, all, max_per_user, max_total), for
 *                        any ints: USER_LIMIT exactly when mine >= max_per_user
 *                        (checked first, whatever the host's count); else
 *                        HOST_LIMIT exactly when all >= max_total; else OK.
 *   check_admit_build    hv_admit_build(all, mine_builds, max_total,
 *                        max_builds_per_user), for any ints: HOST_LIMIT exactly
 *                        when all >= max_total (checked first, whatever the
 *                        owner's count); else USER_LIMIT exactly when
 *                        mine_builds >= max_builds_per_user; else OK. Builds
 *                        check the host first; runs (check_admit_run) check the
 *                        owner first. Both orders are kept as they were.
 *   check_inflight_add   hv_inflight_add(a, uid, d), d = +1 or -1, on any table
 *                        that satisfies the invariant (below):
 *                          - owner present: only its entry changes, by d;
 *                          - owner absent, d = -1: nothing changes;
 *                          - owner absent, d = +1: the first free entry
 *                            becomes (uid, 1), nothing else changes; with no
 *                            free entry the add is refused (-1) and nothing
 *                            changes (a rejected request leaves accounting
 *                            unchanged);
 *                          - the invariant still holds afterwards.
 *   check_inflight_count_total
 *                        hv_inflight_count is the owner's live count (0 if
 *                        none); hv_inflight_total is the sum of all counts.
 *   check_lifecycle      from an empty table, any sequence of LIFE_OPS
 *                        operations over LIFE_USERS owners, each an
 *                        acquisition (+1, counted only when it succeeds) or a
 *                        release (-1) of one outstanding acquisition: after
 *                        every step each owner's count equals its outstanding
 *                        acquisitions and the total their sum; once every
 *                        acquisition is released once, every entry is free.
 *
 *   check_limit_enforcement
 *                        hv_limit_enforcement(f, lim) for any host facts and
 *                        any lim: exactly the table in admission.c (wall
 *                        time, output and export caps: host; guest memory,
 *                        vCPUs and disk: host only with a guest VM; the VMM
 *                        process's memory, CPU and pids: host only with VMM
 *                        caps; guest pids: guest with a VM; anything else,
 *                        out-of-range lims included: unsupported).
 *   check_admit_limits   hv_admit_limits(f, t, req, req_set, mandatory, eff, e)
 *                        (the hull-vm-jobs/1 pre-staging steps 6 and 7, A1)
 *                        for any host facts, any table of defaults and
 *                        ceilings, any requested values (any int64) and any
 *                        req_set and mandatory flags:
 *                          - refusal precedence: if any mandatory limit is not
 *                            host-enforced, the refusal is
 *                            limit_not_enforceable for the lowest such limit,
 *                            whatever the requested values, and eff is not
 *                            written; else, if any requested value is outside
 *                            1..max, the refusal is limit_over_ceiling for the
 *                            lowest such limit; both are HV_REFUSED, -1, and
 *                            set the error exactly once;
 *                          - boundaries: 1 and max are accepted, 0 and max+1
 *                            refused (exactly 1 <= req <= max, for any int64);
 *                          - default substitution: on success (0, no error
 *                            set) every valued limit is the requested value
 *                            if set, else the table's default, unchecked
 *                            (the defaults are the runner's, not the
 *                            caller's: jobs.c's hv_jobs_init; see below);
 *                          - the host's and the profile's ceilings are the
 *                            table's max: any table, so any facts-derived
 *                            ceiling (guest memory and vCPUs from the build
 *                            guest's size) is covered.
 *                        Not claimed: which values eff holds after a
 *                        limit_over_ceiling refusal (callers discard eff on
 *                        -1: jobs.c h_inputs and h_jobs); that the table's
 *                        defaults are within 1..max (they are set in
 *                        hv_jobs_init, outside this harness).
 *
 * Invariant (assumed on entry, checked on exit): every count is >= 0, and at
 * most one entry with a non-zero count per owner. The single-step checks build
 * the table unique by construction (nondet_table: without loss of
 * generality, since the functions only compare an entry's uid with the one
 * asked for); the lifecycle checks it per owner after every step.
 *
 * Lifecycle assumption (outside this harness): every table's owner releases
 * each successful acquisition exactly once and releases nothing it did not
 * acquire. manager.c's staging: suspend failure, submit failure or
 * stage_done; its building: submit failure (suspend or build_prep_work),
 * build_fail or the success path in build_extract_done. jobs.c's input
 * staging (J.staging, its own table): suspend failure, submit failure or
 * input_done. check_lifecycle proves the counters are exact under that
 * discipline; that the code follows it was established by review (#1 for
 * manager.c; re-checked, with jobs.c, at 34c097b), not by this proof.
 * A refused acquisition (hv_inflight_add returns -1) is released by nobody:
 * manager.c's h_stage and h_build and jobs.c's h_inputs refuse the request
 * without a release.
 *
 * Event-loop ownership: the counters are not synchronized. Every caller runs on
 * the manager's event loop thread (the stage and build handlers and their
 * completion callbacks), so the harness's sequential model is the only
 * interleaving.
 *
 * Bounds: the whole 64-entry table (HV_INFLIGHT_SLOTS) for the single-step
 * checks; LIFE_USERS = 3 owners and LIFE_OPS = 6 operations for the lifecycle.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "admission.c"

#include <assert.h>
#include <limits.h>
#include <stdarg.h>

/* Stub (util.c is not included): records what the production call set. Both
 * of hv_admit_limits' formats name the limit first ("%s ..."). */
static int err_calls;
static HvCode err_code;
static const char *err_reason, *err_name;
void hv_err_set(HvErr *e, HvCode code, const char *reason, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    err_name = va_arg(ap, const char *);
    va_end(ap);
    err_calls++;
    err_code = code;
    err_reason = reason;
    e->code = code;
}

int nondet_int(void);
unsigned nondet_unsigned(void);

#define N HV_INFLIGHT_SLOTS

/* An arbitrary table that satisfies the invariant, seen from the owner
 * `uid` the check asks about. The functions only compare an entry's uid with
 * the requested one, so without loss of generality: `uid` holds at most one
 * live entry (at any position, or none); every other live entry has a uid
 * distinct from `uid` and from each other; a free entry (n = 0) has `uid` or
 * another uid (a freed entry keeps its old uid). Unique by construction: no
 * pairwise constraints. */
static void nondet_table(HvInFlight *a, uid_t uid)
{
    int p = nondet_int();
    __CPROVER_assume(p >= -1 && p < N);
    for (int i = 0; i < N; i++) {
        a[i].n = nondet_int();
        __CPROVER_assume(a[i].n >= 0 && a[i].n < INT_MAX);
        if (i == p) {
            __CPROVER_assume(a[i].n > 0);
            a[i].uid = uid;
        } else if (a[i].n > 0) {
            a[i].uid = uid + 1 + (uid_t)i;        /* distinct, and never uid */
        } else {
            a[i].uid = nondet_int() ? uid : uid + 1 + (uid_t)i;
        }
    }
}

/* The invariant for the owners a check uses: no negative count, and at most
 * one live entry per owner. */
static int invariant_for(const HvInFlight *a, const uid_t *owners, int k)
{
    for (int i = 0; i < N; i++)
        if (a[i].n < 0) return 0;
    for (int v = 0; v < k; v++) {
        int live = 0;
        for (int i = 0; i < N; i++) live += a[i].n && a[i].uid == owners[v];
        if (live > 1) return 0;
    }
    return 1;
}

void check_admit_run(void)
{
    int mine = nondet_int(), all = nondet_int(), mpu = nondet_int(), mt = nondet_int();
    HvAdmit r = hv_admit_run(mine, all, mpu, mt);
    if (mine >= mpu) assert(r == HV_ADMIT_USER_LIMIT);
    else if (all >= mt) assert(r == HV_ADMIT_HOST_LIMIT);
    else assert(r == HV_ADMIT_OK);
}

void check_admit_build(void)
{
    int all = nondet_int(), mine = nondet_int(), mt = nondet_int(), mpu = nondet_int();
    HvAdmit r = hv_admit_build(all, mine, mt, mpu);
    if (all >= mt) assert(r == HV_ADMIT_HOST_LIMIT);
    else if (mine >= mpu) assert(r == HV_ADMIT_USER_LIMIT);
    else assert(r == HV_ADMIT_OK);
}

void check_inflight_add(void)
{
    static HvInFlight a[N], before[N];
    uid_t uid = (uid_t)nondet_unsigned();
    __CPROVER_assume(uid < 0x7fffffffu);             /* room for the other uids */
    nondet_table(a, uid);
    for (int i = 0; i < N; i++) before[i] = a[i];
    int d = nondet_int() ? 1 : -1;

    int present = -1, first_free = -1;
    for (int i = 0; i < N; i++) {
        if (a[i].n && a[i].uid == uid) present = i;
        if (!a[i].n && first_free < 0) first_free = i;
    }

    int r = hv_inflight_add(a, uid, d);

    int changed = -1;       /* the one entry allowed to change, or -1 */
    if (present >= 0) {
        assert(r == 0);
        assert(a[present].uid == uid && a[present].n == before[present].n + d);
        changed = present;
    } else if (d < 0) {
        assert(r == 0);
    } else if (first_free >= 0) {
        assert(r == 0);
        assert(a[first_free].uid == uid && a[first_free].n == 1);
        changed = first_free;
    } else {
        assert(r == -1);    /* refused: the table is full */
    }
    for (int i = 0; i < N; i++)
        if (i != changed) assert(a[i].uid == before[i].uid && a[i].n == before[i].n);
    /* With only the one entry changed as above, the invariant holds again:
     * an existing entry stays its owner's only one, and a new entry is taken
     * only for an absent owner. */
    assert(invariant_for(a, &uid, 1));
}

void check_inflight_count_total(void)
{
    static HvInFlight a[N];
    uid_t uid = (uid_t)nondet_unsigned();
    __CPROVER_assume(uid < 0x7fffffffu);
    nondet_table(a, uid);
    int want = 0;
    long sum = 0;
    for (int i = 0; i < N; i++) {
        if (a[i].n && a[i].uid == uid) want = a[i].n;
        sum += a[i].n;
    }
    assert(hv_inflight_count(a, uid) == want);
    __CPROVER_assume(sum <= INT_MAX);      /* the production sum is an int */
    assert(hv_inflight_total(a) == sum);
}

#define LIFE_USERS 3
#define LIFE_OPS 6

void check_lifecycle(void)
{
    static HvInFlight a[N];
    for (int i = 0; i < N; i++) a[i].n = 0, a[i].uid = 0;
    static const uid_t owner[LIFE_USERS] = {1000, 1001, 0};
    int outstanding[LIFE_USERS] = {0};

    for (int k = 0; k < LIFE_OPS; k++) {
        int u = nondet_int();
        __CPROVER_assume(u >= 0 && u < LIFE_USERS);
        if (nondet_int() || outstanding[u] == 0) {
            if (hv_inflight_add(a, owner[u], 1) == 0) outstanding[u]++;
        } else {
            assert(hv_inflight_add(a, owner[u], -1) == 0);
            outstanding[u]--;
        }
        int sum = 0;
        for (int v = 0; v < LIFE_USERS; v++) {
            assert(hv_inflight_count(a, owner[v]) == outstanding[v]);
            sum += outstanding[v];
        }
        assert(hv_inflight_total(a) == sum);
        assert(invariant_for(a, owner, LIFE_USERS));
    }
    /* Release every outstanding acquisition once: everything is free again. */
    for (int v = 0; v < LIFE_USERS; v++)
        while (outstanding[v] > 0) {
            assert(hv_inflight_add(a, owner[v], -1) == 0);
            outstanding[v]--;
        }
    for (int i = 0; i < N; i++) assert(a[i].n == 0);
    assert(hv_inflight_total(a) == 0);
}

/* ── hull-vm-jobs/1 limits (A1) ─────────────────────────────────────────── */

static HvEnforce expected_enforcement(const HvHostFacts *f, int lim)
{
    if (lim == HV_LIM_WALL_MS || lim == HV_LIM_STDOUT_BYTES || lim == HV_LIM_STDERR_BYTES ||
        lim == HV_LIM_EXPORT_BYTES)
        return HV_ENF_HOST;
    if (lim == HV_LIM_MEM_MIB || lim == HV_LIM_VCPUS || lim == HV_LIM_DISK_MIB)
        return f->guest_vm ? HV_ENF_HOST : HV_ENF_UNSUPPORTED;
    if (lim == HV_LIM_VMM_MEMORY || lim == HV_LIM_VMM_CPU || lim == HV_LIM_VMM_PIDS)
        return f->vmm_caps ? HV_ENF_HOST : HV_ENF_UNSUPPORTED;
    if (lim == HV_LIM_GUEST_PIDS) return f->guest_vm ? HV_ENF_GUEST : HV_ENF_UNSUPPORTED;
    return HV_ENF_UNSUPPORTED;
}

static void nondet_facts(HvHostFacts *f)
{
    f->guest_vm = nondet_int();
    f->vmm_caps = nondet_int();
    f->jobs = nondet_int();
    f->guest_mem_mib = nondet_int();
    f->guest_vcpus = nondet_int();
}

void check_limit_enforcement(void)
{
    HvHostFacts f;
    nondet_facts(&f);
    int lim = nondet_int();
    assert(hv_limit_enforcement(&f, lim) == expected_enforcement(&f, lim));
}

int64_t nondet_int64(void);

void check_admit_limits(void)
{
    HvHostFacts f;
    nondet_facts(&f);
    HvLimitTable t;
    int64_t req[HV_LIM_VALUED], eff[HV_LIM_VALUED], before[HV_LIM_VALUED];
    int req_set[HV_LIM_VALUED], mandatory[HV_LIM_COUNT];
    for (int i = 0; i < HV_LIM_VALUED; i++) {
        t.def[i] = nondet_int64();
        t.max[i] = nondet_int64();
        req[i] = nondet_int64();
        req_set[i] = nondet_int();
        eff[i] = before[i] = nondet_int64();
    }
    for (int i = 0; i < HV_LIM_COUNT; i++) mandatory[i] = nondet_int();
    HvErr e;
    e.code = HV_OK;
    err_calls = 0;

    int ne = -1, oc = -1;
    for (int i = HV_LIM_COUNT - 1; i >= 0; i--)
        if (mandatory[i] && expected_enforcement(&f, i) != HV_ENF_HOST) ne = i;
    for (int i = HV_LIM_VALUED - 1; i >= 0; i--)
        if (req_set[i] && (req[i] < 1 || req[i] > t.max[i])) oc = i;

    int r = hv_admit_limits(&f, &t, req, req_set, mandatory, eff, &e);

    if (ne >= 0) {
        assert(r == -1 && err_calls == 1 && e.code == HV_REFUSED && err_code == HV_REFUSED);
        assert(!strcmp(err_reason, "limit_not_enforceable"));
        assert(err_name == hv_limit_name(ne));
        for (int i = 0; i < HV_LIM_VALUED; i++) assert(eff[i] == before[i]);
    } else if (oc >= 0) {
        assert(r == -1 && err_calls == 1 && e.code == HV_REFUSED && err_code == HV_REFUSED);
        assert(!strcmp(err_reason, "limit_over_ceiling"));
        assert(err_name == hv_limit_name(oc));
    } else {
        assert(r == 0 && err_calls == 0 && e.code == HV_OK);
        for (int i = 0; i < HV_LIM_VALUED; i++) assert(eff[i] == (req_set[i] ? req[i] : t.def[i]));
    }
}
