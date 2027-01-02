/*
 * formal/op-lifecycle - CBMC harness for hull-vm-jobs/1 operation lifecycle,
 * bounded quota with reserved cleanup headroom, conservative historical
 * reconciliation, and GC expiration (runner/src/op_lifecycle.c, issue #76).
 * The production file is included unchanged.
 *
 * Checks (one harness entry each; memory safety from checks.json):
 *   check_quota_bounds
 *       hv_op_cleanup_reserve, hv_op_admit_limit and hv_op_quota_decide over
 *       ops_limit in [0..1024], ops_count in [-1..1025], any kind and
 *       target_retirable:
 *         - reserve is bounded (0 < reserve <= 16 for ops_limit >= 2) and
 *           admit + reserve == ops_limit;
 *         - ops_count >= ops_limit (or invalid counts/limits) always returns
 *           HV_OP_QUOTA_DENY_HARD (no unlimited exemption);
 *         - ordinary admission (INPUT/JOB/UNKNOWN) never enters the cleanup
 *           reserve band (ops_count >= admit is denied);
 *         - in the reserve band (admit <= ops_count < ops_limit), cleanup
 *           verbs (CANCEL/DELETE) succeed iff target_retirable != 0;
 *         - below admit, all verbs are allowed normally.
 *   check_done_cleaned
 *       hv_op_done_cleaned_at_ms for any kind, finished_ms and job_is_cleaned:
 *         - never returns non-zero when job_is_cleaned == 0 (no premature
 *           cleanup while associated resources remain active);
 *         - INPUT, JOB and UNKNOWN always return 0 at completion;
 *         - DELETE and CANCEL return finished_ms iff job_is_cleaned &&
 *           finished_ms > 0.
 *   check_reconcile_safety_and_idempotence
 *       hv_op_reconcile over all kinds, states, timestamps and job states:
 *         - PENDING is untouched (NONE);
 *         - never sets cleaned_ms while job_present && !job_is_cleaned;
 *         - never fabricates an older historical timestamp when no durable
 *           authoritative timestamp exists (uses now_ms conservatively);
 *         - every non-pending record whose resource is cleaned or absent ends
 *           with a positive eligibility timestamp (so it expires after
 *           keep_ms: zero permanent leak);
 *         - applying the returned action once makes a second reconciliation at
 *           any now2_ms >= now_ms a strict no-op (idempotent).
 *   check_gc_expired
 *       hv_op_gc_expired for any state and int64_t timestamps:
 *         - PENDING never expires;
 *         - invalid keep_ms, non-positive timestamps and backwards wall-clock
 *           jumps never expire and never overflow;
 *         - exact boundary: expires iff now_ms - since > keep_ms.
 *   check_lifecycle_bounded_and_no_leak
 *       nondeterministic multi-step lifecycle over OP_SLOTS = 4 records
 *       (ops_limit = 4, admit_limit = 3, reserve = 1) and 1 job across
 *       LIFE_EVENTS = 6 events (input/job/cancel/delete admission, unverified
 *       cleanup attempt, job cleanup, input expiry, GC tick, restart recovery
 *       including historical leaked DELETE/CANCEL records):
 *         - ops_count <= ops_limit after every step;
 *         - no op for an uncleaned job has cleaned_ms > 0;
 *         - at quiescence (job cleaned, input expired, clock past keep_ms,
 *           GC run), ops_count == 0 (zero leaked records).
 *   witness_cleanup_at_admit_full, witness_historical_leak_reconciled_and_reaped
 *       reachability witnesses (expect: "reachable"): confirm ordinary
 *       admission exhaustion followed by reserved-band DELETE, and historical
 *       leaked DELETE reconciliation followed by GC reaping, are reachable
 *       within the bound.
 *
 * Lifecycle assumption (outside this harness): jobs.c enforces peer
 * authentication, replay/conflict lookup before quota, shape/ownership checks
 * before setting target_retirable in the reserve band, atomic op_write on
 * reconciliation, and event-loop serialization. Not claimed: filesystem
 * fsync durability or wall-clock monotonicity.
 *
 * Bounds: ops_limit in 0..1024 for single-step quota checks; full int64_t
 * domain for timestamp checks; OP_SLOTS = 4, LIFE_EVENTS = 6 for lifecycle.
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
    int limit = choose_range(0, HV_OPS_PER_USER_DEFAULT);
    int count = choose_range(-1, HV_OPS_PER_USER_DEFAULT + 1);
    int kind_i = choose_range(0, 4);
    int retirable = choose_range(0, 1);
    HvOpKind kind = (HvOpKind)kind_i;

    int res = hv_op_cleanup_reserve(limit);
    int adm = hv_op_admit_limit(limit);
    if (limit <= 0) {
        assert(res == 0);
        assert(adm == 0);
    } else if (limit == 1) {
        assert(res == 0);
        assert(adm == 1);
    } else {
        assert(res > 0 && res <= HV_OPS_CLEANUP_RESERVE_MAX);
        assert(adm > 0 && adm < limit);
        assert(adm + res == limit);
    }

    HvOpQuotaDecision d = hv_op_quota_decide(kind, count, limit, retirable);
    if (limit <= 0 || count < 0 || count >= limit) {
        assert(d == HV_OP_QUOTA_DENY_HARD);
    } else if (count < adm) {
        assert(d == HV_OP_QUOTA_ALLOW);
    } else if (kind == HV_OP_CANCEL || kind == HV_OP_DELETE) {
        if (retirable) assert(d == HV_OP_QUOTA_ALLOW_RESERVE);
        else assert(d == HV_OP_QUOTA_DENY_RESERVE);
    } else {
        assert(d == HV_OP_QUOTA_DENY_ADMIT);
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
        kind, state, has_note, fin, cln, job_present, job_cleaned, jcln, now, &out);

    /* Pending records are handled by op_recover_job/op_fail, never here. */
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
     * no authoritative durable timestamp exists. */
    if (state == HV_OP_ST_DONE && cln == 0) {
        if (kind == HV_OP_CANCEL && !job_present) {
            assert(act == HV_OP_RECONCILE_SET_CLEANED && out == now);
        }
        if (kind == HV_OP_JOB && !job_present) {
            assert(act == HV_OP_RECONCILE_ORPHAN_JOB && out == now);
        }
        if (kind == HV_OP_DELETE && fin == 0) {
            assert(act == HV_OP_RECONCILE_SET_CLEANED && out == now);
        }
    }

    /* Apply the action to a local state mirror. */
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

    /* Zero-leak invariant: every non-pending record whose resource is gone or
     * cleaned now has a positive expiration anchor. */
    if (state == HV_OP_ST_FAILED) {
        assert(post_fin > 0);
    } else if (kind == HV_OP_INPUT || kind == HV_OP_UNKNOWN || !job_present || job_cleaned) {
        assert(post_cln > 0);
    }

    /* Strict idempotence across restart. */
    int64_t out2 = -1;
    HvOpReconcileAction act2 = hv_op_reconcile(
        kind, state, post_note, post_fin, post_cln, job_present, job_cleaned, jcln, now + 1000LL, &out2);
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

/* ── multi-step lifecycle model ─────────────────────────────────────────── */

#define OP_SLOTS 4
#define LIFE_EVENTS 6
#define KEEP_MS 1000LL

typedef struct {
    int used;
    HvOpKind kind;
    HvOpState state;
    int has_note;
    int64_t fin, cln;
} MOp;

typedef struct {
    MOp ops[OP_SLOTS];
    int count;
    int job_present;
    int job_cleaned;
    int64_t job_cln;
    int64_t clk;
    int saw_admit_full;
    int saw_reserve_delete;
    int saw_hist_reaped;
} Model;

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

static void model_clean_job(Model *m)
{
    if (!m->job_present || m->job_cleaned) return;
    m->job_cleaned = 1;
    m->job_cln = m->clk;
    for (int i = 0; i < OP_SLOTS; i++) {
        MOp *o = &m->ops[i];
        if (!o->used || o->state != HV_OP_ST_DONE) continue;
        if (o->kind == HV_OP_JOB) {
            o->has_note = 1;
            if (o->cln <= 0) o->cln = m->job_cln;
        } else if ((o->kind == HV_OP_CANCEL || o->kind == HV_OP_DELETE) && o->cln <= 0) {
            o->cln = o->fin > m->job_cln ? o->fin : m->job_cln;
        }
    }
}

static void model_recover(Model *m)
{
    for (int i = 0; i < OP_SLOTS; i++) {
        MOp *o = &m->ops[i];
        if (!o->used) continue;
        int64_t out = 0;
        HvOpReconcileAction act = hv_op_reconcile(
            o->kind, o->state, o->has_note, o->fin, o->cln,
            m->job_present, m->job_cleaned, m->job_cln, m->clk, &out);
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
    m->count = 0;
    m->job_present = 0;
    m->job_cleaned = 0;
    m->job_cln = 0;
    m->clk = 5000LL;
    m->saw_admit_full = 0;
    m->saw_reserve_delete = 0;
    m->saw_hist_reaped = 0;

    if (seed_historical_leak) {
        /* Historical 0002a4c leaked DELETE op (cleaned == 0, finished past KEEP_MS). */
        m->ops[0].used = 1;
        m->ops[0].kind = HV_OP_DELETE;
        m->ops[0].state = HV_OP_ST_DONE;
        m->ops[0].has_note = 0;
        m->ops[0].fin = 1000LL;
        m->ops[0].cln = 0;
        m->count = 1;
    }

    for (int step = 0; step < LIFE_EVENTS; step++) {
        m->clk += 500LL;
        int ev = choose_range(0, 7);
        if (ev == 0) {
            /* Admit POST /v1/inputs (immediately marked cleaned on expiry or restart later). */
            HvOpQuotaDecision d = hv_op_quota_decide(HV_OP_INPUT, m->count, OP_SLOTS, 0);
            if (d == HV_OP_QUOTA_ALLOW) {
                int s = model_alloc(m);
                assert(s >= 0);
                m->ops[s] = (MOp){1, HV_OP_INPUT, HV_OP_ST_DONE, 0, m->clk, 0};
                m->count++;
            } else if (d == HV_OP_QUOTA_DENY_ADMIT) {
                m->saw_admit_full = 1;
            }
        } else if (ev == 1) {
            /* Admit POST /v1/jobs (if no job yet). */
            if (!m->job_present) {
                HvOpQuotaDecision d = hv_op_quota_decide(HV_OP_JOB, m->count, OP_SLOTS, 0);
                if (d == HV_OP_QUOTA_ALLOW) {
                    int s = model_alloc(m);
                    assert(s >= 0);
                    m->ops[s] = (MOp){1, HV_OP_JOB, HV_OP_ST_DONE, 0, m->clk, 0};
                    m->count++;
                    m->job_present = 1;
                    m->job_cleaned = 0;
                    m->job_cln = 0;
                } else if (d == HV_OP_QUOTA_DENY_ADMIT) {
                    m->saw_admit_full = 1;
                }
            }
        } else if (ev == 2) {
            /* POST /v1/jobs/{j}/cancel (owned active/uncleaned or missing job). */
            int retirable = m->job_present && !m->job_cleaned;
            HvOpQuotaDecision d = hv_op_quota_decide(HV_OP_CANCEL, m->count, OP_SLOTS, retirable);
            if (d == HV_OP_QUOTA_ALLOW || d == HV_OP_QUOTA_ALLOW_RESERVE) {
                int s = model_alloc(m);
                assert(s >= 0);
                HvOpState st = m->job_present ? HV_OP_ST_DONE : HV_OP_ST_FAILED;
                int64_t cln = st == HV_OP_ST_DONE
                    ? hv_op_done_cleaned_at_ms(HV_OP_CANCEL, m->clk, m->job_cleaned) : 0;
                m->ops[s] = (MOp){1, HV_OP_CANCEL, st, 0, m->clk, cln};
                m->count++;
            }
        } else if (ev == 3) {
            /* DELETE /v1/jobs/{j} (owned uncleaned job). */
            int retirable = m->job_present && !m->job_cleaned;
            HvOpQuotaDecision d = hv_op_quota_decide(HV_OP_DELETE, m->count, OP_SLOTS, retirable);
            if (d == HV_OP_QUOTA_ALLOW || d == HV_OP_QUOTA_ALLOW_RESERVE) {
                if (d == HV_OP_QUOTA_ALLOW_RESERVE) m->saw_reserve_delete = 1;
                int s = model_alloc(m);
                assert(s >= 0);
                if (m->job_present) model_clean_job(m);
                int64_t cln = hv_op_done_cleaned_at_ms(HV_OP_DELETE, m->clk, m->job_present && m->job_cleaned);
                HvOpState st = m->job_present ? HV_OP_ST_DONE : HV_OP_ST_FAILED;
                m->ops[s] = (MOp){1, HV_OP_DELETE, st, 0, m->clk, st == HV_OP_ST_DONE ? cln : 0};
                m->count++;
            }
        } else if (ev == 4) {
            /* Unauthorized/unknown DELETE attempt in reserve band: target_retirable = 0. */
            if (m->count >= hv_op_admit_limit(OP_SLOTS)) {
                HvOpQuotaDecision d = hv_op_quota_decide(HV_OP_DELETE, m->count, OP_SLOTS, 0);
                assert(d == HV_OP_QUOTA_DENY_RESERVE || d == HV_OP_QUOTA_DENY_HARD);
            }
        } else if (ev == 5) {
            /* Clean active job + expire any open inputs. */
            model_clean_job(m);
            for (int i = 0; i < OP_SLOTS; i++) {
                if (m->ops[i].used && m->ops[i].kind == HV_OP_INPUT && m->ops[i].cln <= 0) {
                    m->ops[i].has_note = 1;
                    m->ops[i].cln = m->clk;
                }
            }
        } else if (ev == 6) {
            model_gc(m);
        } else {
            model_recover(m);
        }

        /* Safety invariants at every step. */
        assert(m->count >= 0 && m->count <= OP_SLOTS);
        if (m->job_present && !m->job_cleaned) {
            for (int i = 0; i < OP_SLOTS; i++) {
                if (m->ops[i].used && m->ops[i].state == HV_OP_ST_DONE &&
                    (m->ops[i].kind == HV_OP_JOB || m->ops[i].kind == HV_OP_CANCEL))
                    assert(m->ops[i].cln == 0);
            }
        }
    }

    /* Quiescence check: clean remaining resources, run recovery, advance past KEEP_MS, GC -> 0 leaks. */
    model_clean_job(m);
    for (int i = 0; i < OP_SLOTS; i++) {
        if (m->ops[i].used && m->ops[i].kind == HV_OP_INPUT && m->ops[i].cln <= 0) {
            m->ops[i].has_note = 1;
            m->ops[i].cln = m->clk;
        }
    }
    model_recover(m);
    m->clk += KEEP_MS + 100LL;
    model_gc(m);
    assert(m->count == 0);
}

void check_lifecycle_bounded_and_no_leak(void)
{
    Model m;
    run_lifecycle(&m, choose_range(0, 1));
}

void witness_cleanup_at_admit_full(void)
{
    Model m;
    run_lifecycle(&m, 0);
    assert(!(m.saw_admit_full && m.saw_reserve_delete));
}

void witness_historical_leak_reconciled_and_reaped(void)
{
    Model m;
    run_lifecycle(&m, 1);
    assert(!m.saw_hist_reaped);
}
