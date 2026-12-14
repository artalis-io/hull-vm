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
 * Invariant (assumed on entry, checked on exit): every count is >= 0, and at
 * most one entry with a non-zero count per owner. The single-step checks build
 * the table unique by construction (nondet_table: without loss of
 * generality, since the functions only compare an entry's uid with the one
 * asked for); the lifecycle checks it per owner after every step.
 *
 * Lifecycle assumption (outside this harness): the manager releases each
 * successful acquisition exactly once (staging: suspend failure, submit
 * failure or stage_done; building: submit failure, build_fail or the success
 * path) and releases nothing it did not acquire. check_lifecycle proves the
 * counters are exact under that discipline; that manager.c follows it was
 * established by review (#1), not by this proof.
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
