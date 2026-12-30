/*
 * formal/slots - CBMC harness for the VM slot table (runner/src/slots.c, CBMC
 * target 5). A slot selects a live VM's confinement identity (its jailer uid
 * and gid), so two live VMs must never hold the same slot. The production
 * file is included unchanged.
 *
 * Checks (one harness entry each; memory safety from the flags in checks.json):
 *   check_alloc          hv_slot_alloc(t, n) on any table of n <= SLOTS
 *                        entries: returns the lowest free index and marks
 *                        only it in use; with none free returns -1 and
 *                        changes nothing.
 *   check_free           hv_slot_free(t, n, s) for any s: an in-range s
 *                        becomes free and nothing else changes; an
 *                        out-of-range s changes nothing.
 *   check_no_shared_slot from an empty table, any sequence of OPS operations
 *                        over HOLDERS holders (runs or builds), each an
 *                        allocation by a holder without a slot or a release
 *                        by a holder of its own slot: no two holders ever hold
 *                        the same slot, every held slot is marked in use, and
 *                        every slot marked in use has a holder.
 *
 * Lifecycle assumption (outside this harness): a holder frees only its own
 * slot, exactly once, and then forgets it (the manager sets slot = -1 at every
 * free). check_no_shared_slot proves exclusivity under that discipline.
 *
 *   check_release_lifecycle
 *                        the production release decisions over any sequence
 *                        of LIFE_EVENTS events on LIFE_RUNS runs sharing a
 *                        table of 1 or 2 slots (so a released slot is reused).
 *                        Events, each applied as the manager applies it:
 *                          launch      alloc; no slot: the launch fails,
 *                                      finalize (VMM never started);
 *                          start       the VMM process starts (alive);
 *                          start fails no process: vm_started = vm_gone = 1,
 *                                      finalize;
 *                          finalize    teardown's finalize, also while the
 *                                      VMM is alive (the kill-timeout path):
 *                                      hv_slot_release_at_finalize;
 *                          exit        the VMM exits (not alive): on_vm_exit
 *                                      sets vm_gone, calls
 *                                      hv_slot_release_at_exit, then finalize
 *                                      if not yet finalized.
 *                        After every event:
 *                          - SAFETY: a run whose VMM is alive holds a slot,
 *                            marked in use, and no other run holds it (so it
 *                            cannot be reused while that VMM lives);
 *                          - no two runs hold the same slot, and every slot
 *                            in use has exactly one holder;
 *                          - NO LEAK at every quiescent state (every launched
 *                            run finalized and no VMM alive): every slot is
 *                            free and no run holds one.
 *   witness_finalize_then_exit_reuse, witness_exit_then_finalize_reuse
 *                        reachability: the same engine, with an assertion
 *                        that CBMC must REFUTE (checks.json "expect":
 *                        "reachable"): a run finalized while its VMM was
 *                        alive, the VMM then exited, and a later run was given
 *                        that run's released slot; and a VMM exited before
 *                        finalize, and a later run was given the released
 *                        slot. Both orders are reached within the bound.
 *
 * The VMM's liveness is a ghost variable (alive), apart from the manager's
 * vm_gone flag. ASSUMPTION about manager.c (not checked here): vm_gone is set
 * only when the VMM is not alive. Audited at every production site (861e7d1;
 * re-checked at 3791207, where manager.c changed only in h_build):
 *   on_vm_exit                    the exit was seen (SIGCHLD, reaped);
 *   launch_done: prepare failed, stop requested, broker listener failed
 *                                 before be->start: no process exists;
 *   launch_done: be->start failed every backend's start fails only before or
 *                                 at fork (fc, vz, proc): no process exists;
 *   hv_manager_shutdown           after a bounded wait, reaped or not:
 *                                 OUTSIDE THE CLAIM. The runner is exiting and
 *                                 its slot table goes with it; a restarted
 *                                 runner starts with an empty table and its
 *                                 recovery kills stale VMMs (pid and start
 *                                 time) before serving.
 * Re-checked at 34c097b (2026-12-29): the sites above are unchanged in kind
 * (on_vm_exit; launch_prepare_done's prepare/stop, broker and be->start
 * failures; hv_manager_shutdown); fc_start, vz_start and p_start still fail
 * only before or at fork, and hv_priv_start returns be->start's result.
 *
 * Jobs (runner/src/jobs.c, since #37) hold slots through hv_manager_slot_alloc,
 * hv_manager_slot_free and hv_manager_slot_take, outside slots.c's release
 * functions. Audited at 34c097b against both disciplines above:
 *   - own slot, once, then forgotten: h_jobs allocates; a failed journal
 *     write frees that local slot and the job is never created; job_finish
 *     (returns at once for a terminal job, so it runs once) frees the slot
 *     unless fenced and sets slot = -1; recovery takes a journalled slot
 *     (hv_manager_slot_take: only if in range and free) and either frees it
 *     after extraction (job_recover_live, VMM confirmed gone) or keeps it
 *     fenced; hv_jobs_shutdown forgets without freeing (the table goes with
 *     the runner, as for runs).
 *   - never freed while the job's VMM is alive: job_finish is reached only
 *     before hv_priv_start (no process), after it fails (no process, as
 *     above), or after job_vm_exit (reaped); a stop (job_stop: cancel,
 *     deadline, output cap) only kills, and the slot goes when the exit is
 *     seen. A VMM not confirmed gone at recovery keeps its slot fenced.
 *   Not modelled here: the jobs' sequence is checked by this review, not by
 *   check_release_lifecycle (whose events are a run's). A fenced slot is
 *   never released by any code path (no site clears fenced), across
 *   restarts too; see docs/audits/2026-12-29-formal-reconciliation.md.
 * source-map.json pins manager.c, jobs.c and the backends' start, so any
 * change there needs this audit again. Not claimed: that a VMM eventually exits, or that
 * the exit event is delivered (liveness); the no-leak property holds once
 * those events have occurred.
 *
 * Event-loop ownership: the table is not synchronized. Every caller runs on
 * the manager's event loop thread (launch_done, build_prep_done, finalize,
 * on_vm_exit, build_cleanup_vm; jobs.c's h_jobs, job_finish and its
 * recovery, before the API serves), so the harness's sequential model is the
 * only interleaving.
 *
 * Bounds: SLOTS = 4 table entries (the production table has
 * vm.jailer.uid_count, default 1000); HOLDERS = 3, OPS = 8.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "slots.c"

#include <assert.h>

int nondet_int(void);
unsigned char nondet_uchar(void);

#define SLOTS 4

static int nondet_n(void)
{
    int n = nondet_int();
    __CPROVER_assume(n >= 0 && n <= SLOTS);
    return n;
}

void check_alloc(void)
{
    unsigned char t[SLOTS], before[SLOTS];
    int n = nondet_n();
    for (int i = 0; i < SLOTS; i++) {
        t[i] = nondet_uchar() ? 1 : 0;
        before[i] = t[i];
    }
    int lowest = -1;
    for (int i = 0; i < n; i++)
        if (!t[i]) {
            lowest = i;
            break;
        }

    int r = hv_slot_alloc(t, n);

    assert(r == lowest);
    for (int i = 0; i < SLOTS; i++)
        assert(t[i] == (i == r ? 1 : before[i]));
}

void check_free(void)
{
    unsigned char t[SLOTS], before[SLOTS];
    int n = nondet_n();
    for (int i = 0; i < SLOTS; i++) {
        t[i] = nondet_uchar() ? 1 : 0;
        before[i] = t[i];
    }
    int s = nondet_int();

    hv_slot_free(t, n, s);

    int in_range = s >= 0 && s < n;
    for (int i = 0; i < SLOTS; i++)
        assert(t[i] == (in_range && i == s ? 0 : before[i]));
}

#define HOLDERS 3
#define OPS 8

void check_no_shared_slot(void)
{
    unsigned char t[SLOTS] = {0};
    int n = nondet_n();
    int held[HOLDERS] = {-1, -1, -1};

    for (int k = 0; k < OPS; k++) {
        int h = nondet_int();
        __CPROVER_assume(h >= 0 && h < HOLDERS);
        if (held[h] < 0) {
            held[h] = hv_slot_alloc(t, n);          /* -1: refused ("no_slots") */
        } else {
            hv_slot_free(t, n, held[h]);
            held[h] = -1;                            /* the manager forgets it */
        }
        for (int a = 0; a < HOLDERS; a++) {
            if (held[a] < 0) continue;
            assert(held[a] < n && t[held[a]] == 1);
            for (int b = a + 1; b < HOLDERS; b++) assert(held[a] != held[b]);
        }
        for (int i = 0; i < n; i++)
            if (t[i]) {
                int owners = 0;
                for (int a = 0; a < HOLDERS; a++) owners += held[a] == i;
                assert(owners == 1);
            }
    }
}

/* ── the production release decisions over the run lifecycle ── */

#define LIFE_RUNS 3
#define LIFE_EVENTS 8
#define LIFE_SLOTS 2

typedef struct {
    int launched, slot, vm_started, vm_gone, finalized;
    int alive;                          /* ghost: the VMM process is running */
    int fin_while_alive;                /* ghost: finalized while alive */
    int exited_before_fin;              /* ghost: exit seen before finalize */
    int released_slot;                  /* ghost: the slot it held, after release */
} LRun;

static void lfinalize(unsigned char *t, int n, LRun *r)
{
    if (r->alive) r->fin_while_alive = 1;
    int was = r->slot;
    r->finalized = 1;
    if (hv_slot_release_at_finalize(t, n, &r->slot, r->vm_started, r->vm_gone) && was >= 0)
        r->released_slot = was;
}

/* Runs the engine; returns 1 if the witness `which` was observed: 1 =
 * finalize-then-exit then reuse, 2 = exit-then-finalize then reuse. */
static int lifecycle(int which)
{
    unsigned char t[LIFE_SLOTS] = {0};
    int n = nondet_int();
    __CPROVER_assume(n >= 1 && n <= LIFE_SLOTS);
    LRun r[LIFE_RUNS];
    for (int i = 0; i < LIFE_RUNS; i++) {
        r[i].launched = r[i].vm_started = r[i].vm_gone = r[i].finalized = 0;
        r[i].alive = r[i].fin_while_alive = r[i].exited_before_fin = 0;
        r[i].slot = -1;
        r[i].released_slot = -1;
    }
    int seen = 0;
    for (int k = 0; k < LIFE_EVENTS; k++) {
        int i = nondet_int(), ev = nondet_int();
        __CPROVER_assume(i >= 0 && i < LIFE_RUNS && ev >= 0 && ev <= 4);
        LRun *x = &r[i];
        if (ev == 0) {                                  /* launch */
            __CPROVER_assume(!x->launched);
            x->launched = 1;
            x->slot = hv_slot_alloc(t, n);
            if (x->slot >= 0) {
                for (int j = 0; j < LIFE_RUNS; j++) {   /* a released slot, reused */
                    if (j == i || r[j].released_slot != x->slot) continue;
                    if (r[j].fin_while_alive && !r[j].exited_before_fin && which == 1) seen = 1;
                    if (r[j].exited_before_fin && which == 2) seen = 1;
                }
            } else {
                lfinalize(t, n, x);                     /* no_slots: never started */
            }
        } else if (ev == 1 || ev == 2) {                /* start, or start fails */
            __CPROVER_assume(x->launched && x->slot >= 0 && !x->vm_started && !x->finalized);
            x->vm_started = 1;
            if (ev == 1) {
                x->alive = 1;
            } else {
                x->vm_gone = 1;                         /* no process was started */
                lfinalize(t, n, x);
            }
        } else if (ev == 3) {                           /* finalize */
            __CPROVER_assume(x->launched && !x->finalized);
            lfinalize(t, n, x);
        } else {                                        /* the VMM exits */
            __CPROVER_assume(x->alive);
            x->alive = 0;
            if (!x->finalized) x->exited_before_fin = 1;
            x->vm_gone = 1;                             /* on_vm_exit, first */
            int was = x->slot;
            hv_slot_release_at_exit(t, n, &x->slot, x->finalized);
            if (was >= 0 && x->slot < 0) x->released_slot = was;
            if (!x->finalized) lfinalize(t, n, x);
        }

        /* SAFETY: a live VMM's slot is in use and held by no other run. */
        for (int a = 0; a < LIFE_RUNS; a++) {
            if (!r[a].alive) continue;
            assert(r[a].slot >= 0 && r[a].slot < n && t[r[a].slot] == 1);
        }
        for (int a = 0; a < LIFE_RUNS; a++)
            for (int b = a + 1; b < LIFE_RUNS; b++)
                assert(!(r[a].slot >= 0 && r[a].slot == r[b].slot));
        for (int s2 = 0; s2 < n; s2++)
            if (t[s2]) {
                int holders = 0;
                for (int a = 0; a < LIFE_RUNS; a++) holders += r[a].slot == s2;
                assert(holders == 1);
            }
        /* NO LEAK at a quiescent state. */
        int quiescent = 1;
        for (int a = 0; a < LIFE_RUNS; a++)
            if (r[a].launched && (!r[a].finalized || r[a].alive)) quiescent = 0;
        if (quiescent) {
            for (int s2 = 0; s2 < n; s2++) assert(t[s2] == 0);
            for (int a = 0; a < LIFE_RUNS; a++) assert(r[a].slot == -1);
        }
    }
    return seen;
}

void check_release_lifecycle(void) { (void)lifecycle(0); }

void witness_finalize_then_exit_reuse(void)
{
    assert(!lifecycle(1));      /* refuted: the sequence is reachable */
}

void witness_exit_then_finalize_reuse(void)
{
    assert(!lifecycle(2));      /* refuted: the sequence is reachable */
}

