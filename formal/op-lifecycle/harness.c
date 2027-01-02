/*
 * formal/op-lifecycle - CBMC harness for hull-vm-jobs/1 operation lifecycle,
 * obligation-aware quota accounting, conservative historical reconciliation,
 * and GC expiration (runner/src/op_lifecycle.c, issue #76).
 * The production file is included unchanged.
 *
 * Checks (one harness entry each; memory safety from checks.json):
 *   check_quota_bounds
 *       hv_op_job_obligation and hv_op_quota_decide over ops_limit in
 *       [0..1024], ops_count in [-1..1025], obligations in [-1..1025], any
 *       kind and target_retirable:
 *         - hv_op_job_obligation returns 0 for cleaned or delete-in-flight
 *           jobs, 2 for active uncancelled jobs, 1 for terminal or cancelling
 *           uncleaned jobs;
 *         - ops_count >= ops_limit (or invalid inputs) always returns
 *           HV_OP_QUOTA_DENY_HARD (hard ceiling never exceeded);
 *         - POST /v1/jobs requires headroom >= 3 (1 op + 2 obligations);
 *         - POST /v1/inputs requires headroom >= 1 (1 op + 0 obligations);
 *         - at saturation (headroom <= 0), CANCEL/DELETE succeed iff
 *           target_retirable != 0 (and ops_count < ops_limit).
 *   check_done_cleaned
 *       hv_op_done_cleaned_at_ms for any kind, finished_ms and job_is_cleaned:
 *         - never returns non-zero when job_is_cleaned == 0 (no premature
 *           cleanup while associated resources remain active);
 *         - INPUT, JOB and UNKNOWN always return 0 at completion;
 *         - DELETE and CANCEL return finished_ms iff job_is_cleaned &&
 *           finished_ms > 0.
 *   check_reconcile_safety_and_idempotence
 *       hv_op_reconcile over all kinds, states, receipts, timestamps and job
 *       states:
 *         - PENDING is untouched (NONE);
 *         - never sets cleaned_ms while job_present && !job_is_cleaned;
 *         - conservative timestamp policy: missing/non-200 DELETE receipt,
 *           missing finished_ms, or absent job for CANCEL/JOB always yields
 *           now_ms (never fabricates an older historical timestamp);
 *         - every non-pending record whose resource is cleaned or absent ends
 *           with a positive eligibility timestamp (zero permanent leak);
 *         - applying the returned action once makes a second reconciliation at
 *           any now2_ms >= now_ms a strict no-op (idempotent).
 *   check_gc_expired
 *       hv_op_gc_expired for any state and int64_t timestamps:
 *         - PENDING never expires;
 *         - invalid keep_ms, non-positive timestamps and backwards wall-clock
 *           jumps never expire and never overflow;
 *         - exact boundary: expires iff now_ms - since > keep_ms.
 *   check_lifecycle_bounded_and_no_leak
 *       nondeterministic multi-job lifecycle over OP_SLOTS = 5 records and
 *       JOBS = 2 jobs (including simultaneous uncleaned terminal + active
 *       jobs) across LIFE_EVENTS = 6 events:
 *         - conservation invariant: ops_count + obligations <= OP_SLOTS at
 *           every step (when started without pre-existing overflow);
 *         - hard bound: ops_count <= OP_SLOTS at every step;
 *         - guaranteed retirement: whenever any admitted job is uncleaned and
 *           has no in-flight delete, authorized cancel/DELETE is guaranteed
 *           to be admitted (never deadlocked by ordinary admission);
 *         - no op for an uncleaned job has cleaned_ms > 0;
 *         - at quiescence (all jobs cleaned, inputs expired, clock past
 *           keep_ms, GC run), ops_count == 0 (zero leaked records).
 *   witness_multi_job_obligation_saturation,
 *   witness_historical_leak_reconciled_and_reaped
 *       reachability witnesses (expect: "reachable"): confirm that 2
 *       uncleaned jobs (1 terminal + 1 active) can saturate ops + obligations
 *       == OP_SLOTS, refuse ordinary admission, and then retire both jobs
 *       with distinct receipts; and that a historical leaked DELETE is
 *       reconciled on restart and reaped by GC.
 *
 * Lifecycle assumption (outside this harness): jobs.c enforces peer
 * authentication, replay/conflict lookup before quota, shape/ownership checks
 * before setting target_retirable at saturation, atomic rollback on failed
 * op_write(), and event-loop serialization. Not claimed: filesystem fsync
 * durability or wall-clock monotonicity.
 *
 * Bounds: ops_limit in 0..1024 for single-step quota checks; full int64_t
 * domain for timestamp checks; OP_SLOTS = 5, JOBS = 2, LIFE_EVENTS = 6 for
 * lifecycle.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "op_lifecycle.c"

#include <assert.h>
#include <limits.h>

int nondet_int(void);
int64_t nondet_i64(void);

static int choose_range(int lo, int hi)
{
    int v = nondet_int();
    __CPROVER_assume(v >= lo && v <= hi);
    return v;
}

void check_quota_bounds(void)
{
    int term = choose_range(0, 1);
    int canc = choose_range(0, 1);
    int cln = choose_range(0, 1);
    int del = choose_range(0, 1);
    int ob = hv_op_job_obligation(term, canc, cln, del);
    if (cln || del) assert(ob == 0);
    else if (!term && !canc) assert(ob == 2);
    else assert(ob == 1);

    int limit = choose_range(0, HV_OPS_PER_USER_DEFAULT);
    int count = choose_range(-1, HV_OPS_PER_USER_DEFAULT + 1);
    int obligations = choose_range(-1, HV_OPS_PER_USER_DEFAULT + 1);
    int kind_i = choose_range(0, 4);
    int retirable = choose_range(0, 1);
    HvOpKind kind = (HvOpKind)kind_i;

    HvOpQuotaDecision d = hv_op_quota_decide(kind, count, obligations, limit, retirable);
    if (limit <= 0 || count < 0 || obligations < 0 || count >= limit) {
        assert(d == HV_OP_QUOTA_DENY_HARD);
    } else {
        int64_t headroom = (int64_t)limit - (int64_t)count - (int64_t)obligations;
        if (kind == HV_OP_JOB) {
            assert(d == (headroom >= 3 ? HV_OP_QUOTA_ALLOW : HV_OP_QUOTA_DENY_ADMIT));
        } else if (kind == HV_OP_CANCEL || kind == HV_OP_DELETE) {
            if (headroom >= 1) assert(d == HV_OP_QUOTA_ALLOW);
            else if (retirable) assert(d == HV_OP_QUOTA_ALLOW_RESERVE);
            else assert(d == HV_OP_QUOTA_DENY_RESERVE);
        } else {
            assert(d == (headroom >= 1 ? HV_OP_QUOTA_ALLOW : HV_OP_QUOTA_DENY_ADMIT));
        }
    }
}

void check_done_cleaned(void)
{
    HvOpKind kind = (HvOpKind)choose_range(0, 4);
    int64_t fin = nondet_i64();
    int cleaned = choose_range(0, 1);

    int64_t got = hv_op_done_cleaned_at_ms(kind, fin, cleaned);
    if (!cleaned || fin <= 0) assert(got == 0);
    else if (kind == HV_OP_DELETE || kind == HV_OP_CANCEL) assert(got == fin);
    else assert(got == 0);
}

void check_reconcile_safety_and_idempotence(void)
{
    HvOpKind kind = (HvOpKind)choose_range(0, 4);
    HvOpState state = (HvOpState)choose_range(0, 2);
    int has_note = choose_range(0, 1);
    int has_del_rcpt = choose_range(0, 1);
    int job_present = choose_range(0, 1);
    int job_cleaned = job_present ? choose_range(0, 1) : 0;

    int64_t fin = nondet_i64();
    int64_t cln = nondet_i64();
    int64_t jcln = job_cleaned ? nondet_i64() : 0;
    int64_t now = nondet_i64();
    __CPROVER_assume(now > 0 && now < INT64_MAX - 1000000LL);
    __CPROVER_assume(fin >= 0 && fin <= now);
    __CPROVER_assume(cln >= 0 && cln <= now);
    __CPROVER_assume(jcln >= 0 && jcln <= now);

    int64_t out = -1;
    HvOpReconcileAction act = hv_op_reconcile(
        kind, state, has_note, has_del_rcpt, fin, cln, job_present, job_cleaned, jcln, now, &out);

    if (state == HV_OP_ST_PENDING) {
        assert(act == HV_OP_RECONCILE_NONE);
        return;
    }

    /* Safety: never mark cleaned prematurely while the job is uncleaned. */
    if (state == HV_OP_ST_DONE && cln == 0 && job_present && !job_cleaned &&
        (kind == HV_OP_JOB || kind == HV_OP_DELETE || kind == HV_OP_CANCEL)) {
        assert(act == HV_OP_RECONCILE_NONE);
        return;
    }

    /* Conservative timestamp policy: never fabricate an older timestamp when
     * durable authoritative evidence is absent. */
    if (state == HV_OP_ST_DONE && cln == 0) {
        if (kind == HV_OP_CANCEL && !job_present) {
            assert(act == HV_OP_RECONCILE_SET_CLEANED && out == now);
        }
        if (kind == HV_OP_JOB && !job_present) {
            assert(act == HV_OP_RECONCILE_ORPHAN_JOB && out == now);
        }
        if (kind == HV_OP_DELETE && (fin == 0 || !has_del_rcpt)) {
            assert(act == HV_OP_RECONCILE_SET_CLEANED && out == now);
        }
    }

    int post_note = has_note;
    int64_t post_fin = fin;
    int64_t post_cln = cln;
    switch (act) {
    case HV_OP_RECONCILE_NONE:
        break;
    case HV_OP_RECONCILE_SET_FINISHED:
        assert(out > 0);
        post_fin = out;
        break;
    case HV_OP_RECONCILE_SET_CLEANED:
        assert(out > 0);
        post_cln = out;
        break;
    case HV_OP_RECONCILE_RESTART_INPUT:
    case HV_OP_RECONCILE_COPY_JOB_CLEANUP:
    case HV_OP_RECONCILE_ORPHAN_JOB:
        assert(out > 0);
        post_note = 1;
        post_cln = out;
        break;
    }

    if (state == HV_OP_ST_FAILED) {
        assert(post_fin > 0);
    } else if (kind == HV_OP_INPUT || kind == HV_OP_UNKNOWN || !job_present || job_cleaned) {
        assert(post_cln > 0);
    }

    int64_t out2 = -1;
    HvOpReconcileAction act2 = hv_op_reconcile(
        kind, state, post_note, has_del_rcpt, post_fin, post_cln,
        job_present, job_cleaned, jcln, now + 1000LL, &out2);
    assert(act2 == HV_OP_RECONCILE_NONE);
}

void check_gc_expired(void)
{
    HvOpState state = (HvOpState)choose_range(0, 2);
    int64_t fin = nondet_i64();
    int64_t cln = nondet_i64();
    int64_t now = nondet_i64();
    int64_t keep = nondet_i64();

    int exp = hv_op_gc_expired(state, fin, cln, now, keep);
    if (state == HV_OP_ST_PENDING || keep < 0 || now <= 0) {
        assert(exp == 0);
        return;
    }
    int64_t since = (state == HV_OP_ST_FAILED) ? fin : cln;
    if (since <= 0 || now <= since) {
        assert(exp == 0);
    } else {
        assert(exp == (now - since > keep ? 1 : 0));
    }
}

/* ── multi-job lifecycle model ──────────────────────────────────────────── */

#define OP_SLOTS 5
#define JOBS 2
#define LIFE_EVENTS 6
#define KEEP_MS 2LL

typedef struct {
    int used;
    HvOpKind kind;
    HvOpState state;
    int job_idx;    /* 0..JOBS-1 or -1 */
    int has_note;
    int has_del_rcpt;
    int64_t fin, cln;
} MOp;

typedef struct {
    int present;
    int terminal;
    int cancel_req;
    int cleaned;
    int64_t cln_at;
} MJob;

typedef struct {
    MOp ops[OP_SLOTS];
    MJob jobs[JOBS];
    int count;
    int64_t clk;
    int saw_two_uncleaned_sat;
    int saw_retired_both;
    int saw_hist_reaped;
} Model;

static int total_obligations(const Model *m)
{
    int ob = 0;
    for (int j = 0; j < JOBS; j++) {
        if (!m->jobs[j].present) continue;
        ob += hv_op_job_obligation(m->jobs[j].terminal, m->jobs[j].cancel_req, m->jobs[j].cleaned, 0);
    }
    return ob;
}

static int active_jobs(const Model *m)
{
    int n = 0;
    for (int j = 0; j < JOBS; j++)
        if (m->jobs[j].present && !m->jobs[j].terminal) n++;
    return n;
}

static void model_gc(Model *m)
{
    for (int i = 0; i < OP_SLOTS; i++) {
        if (!m->ops[i].used) continue;
        if (hv_op_gc_expired(m->ops[i].state, m->ops[i].fin, m->ops[i].cln, m->clk, KEEP_MS)) {
            m->ops[i].used = 0;
            m->count--;
        }
    }
}

static void model_clean_job(Model *m, int j)
{
    if (!m->jobs[j].present || m->jobs[j].cleaned) return;
    m->jobs[j].terminal = 1;
    m->jobs[j].cleaned = 1;
    m->jobs[j].cln_at = m->clk;
    for (int i = 0; i < OP_SLOTS; i++) {
        MOp *o = &m->ops[i];
        if (!o->used || o->state != HV_OP_ST_DONE || o->job_idx != j) continue;
        if (o->kind == HV_OP_JOB) {
            o->has_note = 1;
            if (o->cln <= 0) o->cln = m->jobs[j].cln_at;
        } else if ((o->kind == HV_OP_CANCEL || o->kind == HV_OP_DELETE) && o->cln <= 0) {
            o->cln = o->fin > m->jobs[j].cln_at ? o->fin : m->jobs[j].cln_at;
        }
    }
}

static void model_recover(Model *m)
{
    for (int j = 0; j < JOBS; j++) {
        if (m->jobs[j].present && !m->jobs[j].terminal) m->jobs[j].terminal = 1;
    }
    for (int i = 0; i < OP_SLOTS; i++) {
        MOp *o = &m->ops[i];
        if (!o->used) continue;
        int jp = (o->job_idx >= 0 && m->jobs[o->job_idx].present);
        int jc = jp ? m->jobs[o->job_idx].cleaned : 0;
        int64_t jca = jc ? m->jobs[o->job_idx].cln_at : 0;
        int64_t out = 0;
        HvOpReconcileAction act = hv_op_reconcile(
            o->kind, o->state, o->has_note, o->has_del_rcpt, o->fin, o->cln,
            jp, jc, jca, m->clk, &out);
        if (act == HV_OP_RECONCILE_SET_FINISHED) o->fin = out;
        else if (act == HV_OP_RECONCILE_SET_CLEANED) o->cln = out;
        else if (act == HV_OP_RECONCILE_RESTART_INPUT ||
                 act == HV_OP_RECONCILE_COPY_JOB_CLEANUP ||
                 act == HV_OP_RECONCILE_ORPHAN_JOB) {
            o->has_note = 1;
            o->cln = out;
        }
    }
    int before = m->count;
    model_gc(m);
    if (m->count < before) m->saw_hist_reaped = 1;
}

static int model_alloc(Model *m)
{
    for (int i = 0; i < OP_SLOTS; i++)
        if (!m->ops[i].used) return i;
    return -1;
}

static void run_lifecycle(Model *m, int seed_historical_leak)
{
    for (int i = 0; i < OP_SLOTS; i++) m->ops[i].used = 0;
    for (int j = 0; j < JOBS; j++) m->jobs[j] = (MJob){0, 0, 0, 0, 0};
    m->count = 0;
    m->clk = 10LL;
    m->saw_two_uncleaned_sat = 0;
    m->saw_retired_both = 0;
    m->saw_hist_reaped = 0;

    if (seed_historical_leak) {
        m->ops[0] = (MOp){1, HV_OP_DELETE, HV_OP_ST_DONE, -1, 0, 1, 1LL, 0};
        m->count = 1;
    }

    for (int step = 0; step < LIFE_EVENTS; step++) {
        m->clk += 1LL;
        int obl = total_obligations(m);
        int ev = choose_range(0, 7);
        if (ev == 0) {
            /* POST /v1/inputs */
            HvOpQuotaDecision d = hv_op_quota_decide(HV_OP_INPUT, m->count, obl, OP_SLOTS, 0);
            if (d == HV_OP_QUOTA_ALLOW) {
                int s = model_alloc(m);
                assert(s >= 0);
                m->ops[s] = (MOp){1, HV_OP_INPUT, HV_OP_ST_DONE, -1, 0, 0, m->clk, 0};
                m->count++;
            } else if (d == HV_OP_QUOTA_DENY_ADMIT &&
                       m->jobs[0].present && !m->jobs[0].cleaned &&
                       m->jobs[1].present && !m->jobs[1].cleaned) {
                m->saw_two_uncleaned_sat = 1;
            }
        } else if (ev == 1) {
            /* POST /v1/jobs (respects JOBS_ACTIVE_PER_USER = 1) */
            int j = choose_range(0, JOBS - 1);
            if (!m->jobs[j].present && active_jobs(m) == 0) {
                HvOpQuotaDecision d = hv_op_quota_decide(HV_OP_JOB, m->count, obl, OP_SLOTS, 0);
                if (d == HV_OP_QUOTA_ALLOW) {
                    int s = model_alloc(m);
                    assert(s >= 0);
                    m->ops[s] = (MOp){1, HV_OP_JOB, HV_OP_ST_DONE, j, 0, 0, m->clk, 0};
                    m->count++;
                    m->jobs[j] = (MJob){1, 0, 0, 0, 0};
                }
            }
        } else if (ev == 2) {
            /* Job naturally reaches terminal state. */
            int j = choose_range(0, JOBS - 1);
            if (m->jobs[j].present && !m->jobs[j].terminal) m->jobs[j].terminal = 1;
        } else if (ev == 3) {
            /* POST /v1/jobs/{j}/cancel */
            int j = choose_range(0, JOBS - 1);
            int retirable = m->jobs[j].present && !m->jobs[j].terminal && !m->jobs[j].cancel_req;
            HvOpQuotaDecision d = hv_op_quota_decide(HV_OP_CANCEL, m->count, obl, OP_SLOTS, retirable);
            if (retirable) assert(d == HV_OP_QUOTA_ALLOW || d == HV_OP_QUOTA_ALLOW_RESERVE);
            if (d == HV_OP_QUOTA_ALLOW || d == HV_OP_QUOTA_ALLOW_RESERVE) {
                int s = model_alloc(m);
                assert(s >= 0);
                HvOpState st = m->jobs[j].present ? HV_OP_ST_DONE : HV_OP_ST_FAILED;
                if (m->jobs[j].present && !m->jobs[j].terminal) m->jobs[j].cancel_req = 1;
                int64_t cln = st == HV_OP_ST_DONE
                    ? hv_op_done_cleaned_at_ms(HV_OP_CANCEL, m->clk, m->jobs[j].cleaned) : 0;
                m->ops[s] = (MOp){1, HV_OP_CANCEL, st, m->jobs[j].present ? j : -1, 0, 0, m->clk, cln};
                m->count++;
            }
        } else if (ev == 4) {
            /* DELETE /v1/jobs/{j} */
            int j = choose_range(0, JOBS - 1);
            int retirable = m->jobs[j].present && !m->jobs[j].cleaned;
            HvOpQuotaDecision d = hv_op_quota_decide(HV_OP_DELETE, m->count, obl, OP_SLOTS, retirable);
            if (retirable) assert(d == HV_OP_QUOTA_ALLOW || d == HV_OP_QUOTA_ALLOW_RESERVE);
            if (d == HV_OP_QUOTA_ALLOW || d == HV_OP_QUOTA_ALLOW_RESERVE) {
                int s = model_alloc(m);
                assert(s >= 0);
                if (m->jobs[j].present) model_clean_job(m, j);
                HvOpState st = m->jobs[j].present ? HV_OP_ST_DONE : HV_OP_ST_FAILED;
                int64_t cln = st == HV_OP_ST_DONE
                    ? hv_op_done_cleaned_at_ms(HV_OP_DELETE, m->clk, m->jobs[j].cleaned) : 0;
                m->ops[s] = (MOp){1, HV_OP_DELETE, st, m->jobs[j].present ? j : -1, 0,
                                  st == HV_OP_ST_DONE ? 1 : 0, m->clk, cln};
                m->count++;
                if (m->saw_two_uncleaned_sat && m->jobs[0].cleaned && m->jobs[1].cleaned)
                    m->saw_retired_both = 1;
            }
        } else if (ev == 5) {
            /* Unauthorized/unknown DELETE at saturation: target_retirable = 0. */
            if (m->count + obl >= OP_SLOTS) {
                HvOpQuotaDecision d = hv_op_quota_decide(HV_OP_DELETE, m->count, obl, OP_SLOTS, 0);
                assert(d == HV_OP_QUOTA_DENY_RESERVE || d == HV_OP_QUOTA_DENY_HARD);
            }
        } else if (ev == 6) {
            model_gc(m);
        } else {
            model_recover(m);
        }

        /* Conservation and hard-bound invariants at every step. */
        int post_obl = total_obligations(m);
        assert(m->count >= 0 && m->count <= OP_SLOTS);
        assert(m->count + post_obl <= OP_SLOTS);
        for (int j = 0; j < JOBS; j++) {
            if (m->jobs[j].present && !m->jobs[j].cleaned) {
                for (int i = 0; i < OP_SLOTS; i++) {
                    if (m->ops[i].used && m->ops[i].state == HV_OP_ST_DONE &&
                        m->ops[i].job_idx == j &&
                        (m->ops[i].kind == HV_OP_JOB || m->ops[i].kind == HV_OP_CANCEL))
                        assert(m->ops[i].cln == 0);
                }
            }
        }
    }

    /* Quiescence check: clean remaining resources, run recovery, advance past KEEP_MS, GC -> 0 leaks. */
    for (int j = 0; j < JOBS; j++) model_clean_job(m, j);
    for (int i = 0; i < OP_SLOTS; i++) {
        if (m->ops[i].used && m->ops[i].kind == HV_OP_INPUT && m->ops[i].cln <= 0) {
            m->ops[i].has_note = 1;
            m->ops[i].cln = m->clk;
        }
    }
    model_recover(m);
    m->clk += KEEP_MS + 1LL;
    model_gc(m);
    assert(m->count == 0);
}

void check_lifecycle_bounded_and_no_leak(void)
{
    Model m;
    run_lifecycle(&m, choose_range(0, 1));
}

void witness_multi_job_obligation_saturation(void)
{
    Model m;
    run_lifecycle(&m, 0);
    assert(!(m.saw_two_uncleaned_sat && m.saw_retired_both));
}

void witness_historical_leak_reconciled_and_reaped(void)
{
    Model m;
    run_lifecycle(&m, 1);
    assert(!m.saw_hist_reaped);
}
