/*
 * formal/ledger - CBMC harness for the abstract slot-ledger protocol
 * (docs/proposals/2026-12-30-slot-ledger.md §11). model.c is included
 * unchanged. It is a model of the protocol, not the production code: these
 * are protocol proofs. The implementation-level proofs of ledger.c come
 * with the runtime PR.
 *
 * Environment: every event below may happen in any order, any number of
 * times within the bound. Every provider (durable write, fork, kill, the
 * parse worker, each evidence step, the quiet check, the admin quiescence
 * check) may fail at any call. The parse worker and the evidence completions
 * may return a forged, stale or malformed answer. Only a successful, bound
 * evidence answer is tied to the host truth: the trusted OS semantics of
 * waitpid or process identity, cgroup populated or proc_listpids, and the
 * kill. The model holds no assumption about Apple's services beyond step 2
 * (a complete snapshot) reporting truthfully.
 *
 * Events: start (migration and reconstruction), crash, admit (T1), clone,
 * T2, authorize, process exit (VMM, EOF or kill), stop, reclamation issue
 * and completion, drain, operator release, rollback, pre-ledger runner
 * (after the procedure, or installed by hand), its VMMs, reboot, and record
 * deletion or corruption while the runner is down.
 *
 * Checks:
 *   check_safety    after every event, for LM_EVENTS events from an empty
 *                   host or one with pre-ledger VMMs:
 *     P1  authorization only for a generation whose launched record is
 *         durable, and never during reclamation; a running ledger process
 *         always has its generation's durable record (launched, fenced or
 *         releasing) unless the record was tampered with while the runner
 *         was down;
 *     P2  at most one live process per slot (exclusive ownership);
 *     P3  while serving, a slot with a live process (any generation,
 *         foreign included) is inside slot_count and not allocatable, so
 *         it counts in `used` (conservative accounting);
 *     P4  while serving, an allocatable slot has a durable `released`
 *         record of the same generation (release only after evidence,
 *         fail-closed writes; a missing or unreadable record is never
 *         allocatable: P9/P10);
 *     P7  an admission happens only while used < max_runs, not draining,
 *         with the marker initialized;
 *     P8  a reclamation release happens only after steps 0, 1 and 2 all
 *         succeeded, in order, for the same attempt;
 *     P9  serving implies the marker is initialized, and initialized
 *         implies a durable record for every slot < slot_count (or one
 *         tampered with);
 *     P11 rollback is recorded only with the runner stopped and every
 *         record released and quiet.
 *     "Never during reclamation" (P1) has two independent guards: a
 *     reclamation starts only on a fenced slot, and a fenced slot never
 *     becomes authorizable; ev_authorize also refuses while one is in
 *     flight. Removing either one alone leaves the property holding, so no
 *     single-line mutant breaks it (both were tried). The assertion stays.
 *     P5 (stale evidence) and P10 (parse-worker boundary) are not separate
 *     assertions: a stale completion or a forged worker answer accepted
 *     would break P3 or P4. Their mutants show it.
 *   check_safety_steady  the same invariants, for LM_EVENTS events from a
 *                   serving runner with an initialized ledger, all slots
 *                   released, no process: deeper steady-state paths in the
 *                   same bound.
 *   check_recovery_idempotent  after any LM_PREFIX events and a crash, two
 *     recoveries with every provider succeeding and the same configuration
 *     give the same durable records, marker and cache states as one (P6).
 *     (A restart with a changed vm.slots or max_runs is a different start,
 *     covered by the safety checks.)
 *   witness_reclaim_reuse      reachable: a VMM ran, the runner crashed,
 *     recovery fenced the slot, reclamation released it, and a new
 *     admission took it. CBMC must refute the witness assertion.
 *   witness_migration_release  reachable: a pre-ledger VMM, migration, and
 *     the slot released by evidence and admitted.
 *
 * Conditional liveness (witnesses only): if evidence eventually succeeds and
 * writes eventually succeed, a fenced slot can be released. Not claimed
 * unconditionally: the environment may withhold evidence forever.
 *
 * Bounds: LM_SLOTS slots, LM_PROCS process entries per slot, generations and
 * ids from counters; LM_EVENTS events per run (checks.json).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include <assert.h>
#include <string.h>

int nondet_int(void);

int lm_choose(int n)
{
    int v = nondet_int();
    __CPROVER_assume(v >= 0 && v < n);
    return v;
}

#include "model.c"

/* The event bound is the check's "length" in checks.json (HV_CBMC_LEN). */
#ifndef LM_EVENTS
#define LM_EVENTS HV_CBMC_LEN
#endif
#ifndef LM_PREFIX
#define LM_PREFIX HV_CBMC_LEN
#endif

static void init(L *l)
{
    memset(l, 0, sizeof *l);
    l->next_gen = 1;
    l->next_id = 1;
    for (int s = 0; s < LM_SLOTS; s++)        /* pre-ledger VMMs may be running */
        if (lm_choose(2)) {
            l->proc[s][0].alive = 1;
            l->proc[s][0].gen = G_FOREIGN;
            l->proc[s][0].exec = 1;
        }
}

static int all_released_quiet(const L *l)
{
    for (int s = 0; s < l->slot_count; s++)
        if (l->rec[s].st != R_RELEASED || l->corrupted[s] || alive_on(l, s)) return 0;
    return 1;
}

/* The specification's count (§2): every slot inside slot_count that is not
 * released, fenced and unknown included. Independent of model.c's used(). */
static int spec_used(const L *l)
{
    int n = 0;
    for (int s = 0; s < l->slot_count; s++)
        if (l->c[s].st != C_RELEASED) n++;
    return n;
}

static void invariants(const L *l)
{
    for (int s = 0; s < LM_SLOTS; s++) {
        assert(alive_on(l, s) <= 1);                                          /* P2 */
        for (int p = 0; p < LM_PROCS; p++) {
            const Proc *q = &l->proc[s][p];
            if (q->alive && q->exec && q->gen != G_FOREIGN && !l->tampered[s])  /* P1 */
                assert(l->rec[s].gen == q->gen &&
                       (l->rec[s].st == R_LAUNCHED || l->rec[s].st == R_FENCED ||
                        l->rec[s].st == R_RELEASING));
        }
        if (l->serving && alive_on(l, s))                                     /* P3 */
            assert(s < l->slot_count && l->c[s].st != C_RELEASED);
        if (l->serving && s < l->slot_count && l->c[s].st == C_RELEASED)      /* P4 */
            assert(l->rec[s].st == R_RELEASED && l->rec[s].gen == l->c[s].gen && !l->corrupted[s]);
        if (l->marker == M_INIT && s < l->slot_count && !l->tampered[s])    /* P9 */
            assert(l->rec[s].st != R_NONE);
    }
    if (l->serving) assert(l->marker == M_INIT);                              /* P9 */
}

/* One event. Returns its kind, with *slot and *hit set: hit is 1 when an
 * admission, an authorization or a reclamation release happened. */
static int step(L *l, int *slot, int *hit)
{
    int e = lm_choose(18), s = lm_choose(LM_SLOTS), p = lm_choose(LM_PROCS);
    *slot = s;
    *hit = 0;
    int used0 = spec_used(l), max0 = l->max_runs, drain0 = l->draining, marker0 = l->marker;
    int cfg0 = l->cfg_slots, rc0 = l->rc[s].active, id0 = l->rc[s].id;
    int rollback_ok = !l->up && l->marker == M_INIT && all_released_quiet(l);
    switch (e) {
    case 0: ev_start(l); break;
    case 1: if (l->up) ev_crash(l); break;
    case 2:
        *hit = ev_admit(l, s);
        if (*hit) assert(used0 < max0 && !drain0 && marker0 == M_INIT && s < cfg0);   /* P7 */
        break;
    case 3: ev_clone(l, s); break;
    case 4: ev_t2(l, s); break;
    case 5:
        *hit = ev_authorize(l, s);
        if (*hit) assert(l->rec[s].st == R_LAUNCHED && l->rec[s].gen == l->c[s].gen &&
                         !l->rc[s].active);                                    /* P1 */
        break;
    case 6: ev_exit(l, s, p); break;
    case 7: ev_stop(l, s); break;
    case 8:
        ev_reclaim_issue(l, s);
        if (rc0) assert(l->rc[s].active && l->rc[s].id == id0);              /* one attempt per (s, g) */
        break;
    case 9:
        *hit = ev_reclaim_done(l, s);
        if (*hit) assert(l->ghost_ok[s] == 7);                                /* P8 */
        break;
    case 10: ev_drain(l); break;
    case 11:
        if (ev_admin_release(l, s)) assert(l->ghost_quiescent_torn);      /* P12: every domain torn down, this op */
        break;
    case 12:
        ev_rollback(l);
        if (l->marker == M_ROLLED && marker0 != M_ROLLED) assert(rollback_ok); /* P11 */
        break;
    case 13: ev_bypass(l); break;
    case 14: ev_foreign(l, s); break;
    case 15: ev_reboot(l); break;
    case 16:
        if (ev_admin_evidence(l, s)) assert(l->ghost_admin == 7);          /* P8 for the operator */
        break;
    default: ev_corrupt(l, s); break;
    }
    return e;
}

void check_safety(void)
{
    L l;
    init(&l);
    for (int i = 0; i < LM_EVENTS; i++) {
        int s, hit;
        step(&l, &s, &hit);
        invariants(&l);
    }
}

/* From a serving runner with an initialized ledger, every slot released and
 * no process (a state the witnesses show reachable), so that the bound
 * reaches deeper into steady-state operation. */
static void init_steady(L *l)
{
    memset(l, 0, sizeof *l);
    l->marker = M_INIT;
    l->slot_count = 1 + lm_choose(LM_SLOTS);
    l->mseq = 2;
    for (int s = 0; s < l->slot_count; s++) {
        l->rec[s].st = R_RELEASED;
        l->rec[s].gen = s + 1;
        l->rec[s].seq = 3;
        l->rec[s].mig = 1;
        cache_set(l, s, C_RELEASED, s + 1);
    }
    l->next_gen = l->slot_count + 1;
    l->next_id = 1;
    l->up = 1;
    l->serving = 1;
    l->max_runs = lm_choose(LM_SLOTS + 1);
    l->cfg_slots = 1 + lm_choose(l->slot_count);
}

void check_safety_steady(void)
{
    L l;
    init_steady(&l);
    invariants(&l);
    for (int i = 0; i < LM_EVENTS; i++) {
        int s, hit;
        step(&l, &s, &hit);
        invariants(&l);
    }
}

void check_recovery_idempotent(void)
{
    L l;
    init(&l);
    for (int i = 0; i < LM_PREFIX; i++) {
        int s, hit;
        step(&l, &s, &hit);
    }
    ev_crash(&l);
    l.det = 1;
    l.cfg_fixed = 1;                           /* the same configuration for both recoveries */
    l.max_runs = lm_choose(LM_SLOTS + 1);
    l.cfg_slots = 1 + lm_choose(LM_SLOTS);
    ev_start(&l);
    __CPROVER_assume(l.serving);
    L once = l;
    ev_crash(&l);
    ev_start(&l);
    assert(l.serving && l.marker == once.marker && l.slot_count == once.slot_count);
    for (int s = 0; s < LM_SLOTS; s++) {
        assert(l.rec[s].st == once.rec[s].st && l.rec[s].gen == once.rec[s].gen);
        assert(l.c[s].st == once.c[s].st && l.c[s].gen == once.c[s].gen);
    }
}

/* Witnesses: the event order is scripted (a reachability proof needs one
 * path); every provider outcome stays nondeterministic, and the scenario is
 * reached only if the protocol allows it. */

/* A VMM ran on slot 0; the runner crashed with it live; recovery fenced the
 * slot; the VMM ended; reclamation released the slot; it was admitted again. */
void witness_reclaim_reuse(void)
{
    L l;
    init(&l);
    __CPROVER_assume(!l.proc[0][0].alive && !l.proc[1][0].alive);
    ev_start(&l);
    ev_reclaim_issue(&l, 0);                   /* migration fenced it: reclaimed first */
    ev_reclaim_done(&l, 0);
    ev_reclaim_done(&l, 0);
    ev_reclaim_done(&l, 0);
    int ran = ev_admit(&l, 0);
    ev_clone(&l, 0);
    ev_t2(&l, 0);
    ran = ran && ev_authorize(&l, 0);
    int live = ran && alive_on(&l, 0);
    ev_crash(&l);
    ev_start(&l);
    int fenced = l.serving && l.c[0].st == C_FENCED;
    ev_exit(&l, 0, 0);
    ev_reclaim_issue(&l, 0);
    ev_reclaim_done(&l, 0);
    ev_reclaim_done(&l, 0);
    int released = ev_reclaim_done(&l, 0);
    int reused = ev_admit(&l, 0);
    assert(!(live && fenced && released && reused));
}

/* A pre-ledger VMM on slot 0 at the upgrade; migration fenced the slot;
 * reclamation killed the VMM (step 2) and, on a second attempt, released the
 * slot; it was admitted. */
void witness_migration_release(void)
{
    L l;
    init(&l);
    __CPROVER_assume(l.proc[0][0].alive);
    ev_start(&l);
    int migrated = l.serving && l.c[0].st == C_FENCED;
    ev_reclaim_issue(&l, 0);
    ev_reclaim_done(&l, 0);
    ev_reclaim_done(&l, 0);
    ev_reclaim_done(&l, 0);                    /* the snapshot sees it: killed, retried */
    ev_reclaim_issue(&l, 0);
    ev_reclaim_done(&l, 0);
    ev_reclaim_done(&l, 0);
    int released = ev_reclaim_done(&l, 0);
    int admitted = ev_admit(&l, 0);
    assert(!(migrated && released && admitted));
}

/* Reclamation whose teardown first met launchd still tearing the domain down
 * and then succeeded, within the bound, releases the slot. */
void witness_transient_teardown(void)
{
    L l;
    init(&l);
    __CPROVER_assume(!l.proc[0][0].alive && !l.proc[0][1].alive);
    ev_start(&l);
    ev_reclaim_issue(&l, 0);
    ev_reclaim_done(&l, 0);
    ev_reclaim_done(&l, 0);
    int released = ev_reclaim_done(&l, 0);
    assert(!(released && l.ghost_transient));
}

/* An operator releases a fenced slot on evidence with the runner stopped. */
void witness_operator_evidence_release(void)
{
    L l;
    init(&l);
    __CPROVER_assume(!l.proc[0][0].alive && !l.proc[0][1].alive);
    ev_start(&l);
    int fenced = l.serving && l.c[0].st == C_FENCED;
    ev_crash(&l);
    int released = ev_admin_evidence(&l, 0);
    assert(!(fenced && released));
}
