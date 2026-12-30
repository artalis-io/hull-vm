/*
 * formal/slots - CBMC harness for when a run's slot hold ends
 * (runner/src/slots.c). The slot ledger (runner/src/priv_ledger.c, proved as
 * a protocol in formal/ledger and in its core in formal/ledger-core) owns and
 * allocates slots, and releases one only on termination evidence. slots.c
 * decides when the core asks it to: never while the run's VMM may still run
 * unreaped. The production file is included unchanged.
 *
 * Check (memory safety from the flags in checks.json):
 *   check_release_lifecycle
 *                        the production decisions over any sequence of
 *                        LIFE_EVENTS events on LIFE_RUNS runs sharing 1 or 2
 *                        slots, with the ledger as a ghost: a reservation
 *                        takes the lowest slot neither owned nor fenced; an
 *                        ended hold frees its slot if the VMM is not alive
 *                        (the evidence is gone) and fences it for good
 *                        otherwise (the evidence is alive).
 *                        Events, each applied as the manager applies it:
 *                          launch      reserve; none: the launch fails,
 *                                      finalize (VMM never started);
 *                          start       the VMM process starts (alive);
 *                          start fails no process: vm_started = vm_gone = 1,
 *                                      finalize;
 *                          finalize    teardown's finalize, also while the
 *                                      VMM is alive (the kill-timeout path):
 *                                      hv_slot_release_at_finalize, and the
 *                                      hold ends if it says so;
 *                          exit        the VMM exits (not alive): on_vm_exit
 *                                      sets vm_gone, hv_slot_release_at_exit
 *                                      (the hold ends if it says so), then
 *                                      finalize if not yet finalized.
 *                        After every event:
 *                          - SAFETY: no hold ever ended while its VMM was
 *                            alive (so the ledger is never asked to release
 *                            on the owner's word while the VMM runs; it would
 *                            fence), and a run whose VMM is alive still holds
 *                            its slot;
 *                          - every hold ends at most once;
 *                          - no two runs hold the same slot;
 *                          - NO LEAK at every quiescent state (every launched
 *                            run finalized and no VMM alive): every run's
 *                            hold has ended and no slot is fenced.
 *   witness_finalize_then_exit_reuse, witness_exit_then_finalize_reuse
 *                        reachability (checks.json "expect": "reachable"):
 *                        a run finalized while its VMM was alive, the VMM
 *                        then exited, and a later run was given that slot;
 *                        and a VMM exited before finalize, then reuse.
 *
 * The VMM's liveness is a ghost variable (alive), apart from the manager's
 * vm_gone flag. ASSUMPTION about manager.c (not checked here): vm_gone is set
 * only when the VMM is not alive. Audited at every production site (861e7d1;
 * re-checked at 3791207 and 34c097b):
 *   on_vm_exit                    the exit was seen (SIGCHLD, reaped);
 *   launch_done: prepare failed, stop requested, broker listener failed
 *                                 before be->start: no process exists;
 *   launch_done: be->start failed every backend's start fails only before or
 *                                 at fork (fc, vz, proc): no process exists;
 *   hv_manager_shutdown           after a bounded wait, reaped or not:
 *                                 OUTSIDE THE CLAIM; the ledger then fences
 *                                 any slot whose evidence is not gone.
 * Re-checked for the slot ledger (slot-ledger branch, steps 3.2 and 3.3):
 * the sites are unchanged in kind. With the launch gate (3.3) the child
 * waits on the gate after fork (hv_gate_child), so each backend's start
 * still fails only before or at fork. T2 is recorded inside hv_priv_start
 * before the authorization byte; if it cannot be, hv_priv_start still
 * returns 0 with the child's pid (the refused child exits 120), so the
 * caller watches and reaps it, and vm_gone is set by on_vm_exit as for any
 * VMM: the invariant holds.
 *
 * Builds and jobs (runner/src/manager.c build_*, runner/src/jobs.c) end
 * their holds directly (hv_priv_slot_end with exit_seen = the VMM was
 * reaped), not through slots.c; audited on the slot-ledger branch:
 *   - builds: reserved in the prep step; build_cleanup_vm ends the hold once
 *     (slot = -1 after), after the VMM's exit or a failed start (no process);
 *   - jobs: reserved at admission (h_jobs); a failed journal write ends that
 *     local hold before the job exists; job_finish (once per job) ends it,
 *     reached before hv_priv_start, after it fails, or after job_vm_exit;
 *     hv_jobs_shutdown ends it after the kill and wait; recovery restores the
 *     hold from the journal (slot and slot_generation), extracts only if the
 *     ledger still names that generation, and leaves the slot to the
 *     ledger's reconciliation.
 *   For builds and jobs, an end while the VMM is alive cannot free the slot:
 *   the ledger fences it (evidence alive or unknown). Exclusivity is the
 *   ledger's (formal/ledger P1); it is a ghost here.
 * source-map.json pins manager.c, jobs.c and the backends' start, so any
 * change there needs this audit again. Not claimed: that a VMM eventually
 * exits, or that the exit event is delivered (liveness).
 *
 * Not a mutant: ending the hold at exit before finalize (dropping
 * hv_slot_release_at_exit's `finalized` test). on_vm_exit ends the hold and
 * then finalizes in the same synchronous step, so nothing can be reserved in
 * between, in production or in this model (the exit event does both): the
 * mutated code behaves the same. The `finalized` test is kept so the exit
 * path never ends a hold that finalize will still end.
 *
 * Event-loop ownership: every caller of slots.c runs on the manager's event
 * loop thread (launch_done, finalize, on_vm_exit), so the harness's
 * sequential model is the only interleaving. The ledger serializes its own
 * calls (priv_ledger.c's lock).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "slots.c"

#include <assert.h>

int nondet_int(void);

#define LIFE_RUNS 3
#define LIFE_EVENTS 8
#define LIFE_SLOTS 2

typedef struct {
    int launched, slot, vm_started, vm_gone, finalized;
    int held;                           /* ghost: the hold's slot, -1 once ended */
    int ends;                           /* ghost: times the hold was ended */
    int alive;                          /* ghost: the VMM process is running */
    int fin_while_alive;                /* ghost: finalized while alive */
    int exited_before_fin;              /* ghost: exit seen before finalize */
    int released_slot;                  /* ghost: the slot it held, after its end */
} LRun;

/* The ledger, as a ghost: owner run per slot (-1 none), and fenced slots. */
static int owner[LIFE_SLOTS], fenced[LIFE_SLOTS], ended_alive;

static int reserve(int n, int who)
{
    for (int s = 0; s < n; s++)
        if (owner[s] < 0 && !fenced[s]) {
            owner[s] = who;
            return s;
        }
    return -1;
}

static void end_hold(LRun *x)
{
    int s = x->held;
    x->ends++;
    if (s < 0) return;
    x->held = -1;
    x->released_slot = s;
    if (x->alive) {
        ended_alive = 1;                /* the ledger fences: evidence alive */
        fenced[s] = 1;
    }
    owner[s] = -1;
}

static void lfinalize(LRun *r)
{
    if (r->alive) r->fin_while_alive = 1;
    r->finalized = 1;
    if (hv_slot_release_at_finalize(&r->slot, r->vm_started, r->vm_gone)) end_hold(r);
}

static int lifecycle(int which)
{
    int n = nondet_int();
    __CPROVER_assume(n >= 1 && n <= LIFE_SLOTS);
    for (int s = 0; s < LIFE_SLOTS; s++) owner[s] = -1, fenced[s] = 0;
    ended_alive = 0;
    LRun r[LIFE_RUNS];
    for (int i = 0; i < LIFE_RUNS; i++) {
        r[i].launched = r[i].vm_started = r[i].vm_gone = r[i].finalized = 0;
        r[i].alive = r[i].fin_while_alive = r[i].exited_before_fin = r[i].ends = 0;
        r[i].slot = r[i].held = r[i].released_slot = -1;
    }
    int seen = 0;
    for (int k = 0; k < LIFE_EVENTS; k++) {
        int i = nondet_int(), ev = nondet_int();
        __CPROVER_assume(i >= 0 && i < LIFE_RUNS && ev >= 0 && ev <= 4);
        LRun *x = &r[i];
        if (ev == 0) {                                  /* launch */
            __CPROVER_assume(!x->launched);
            x->launched = 1;
            x->slot = x->held = reserve(n, i);
            if (x->slot >= 0) {
                for (int j = 0; j < LIFE_RUNS; j++) {   /* a released slot, reused */
                    if (j == i || r[j].released_slot != x->slot) continue;
                    if (r[j].fin_while_alive && !r[j].exited_before_fin && which == 1) seen = 1;
                    if (r[j].exited_before_fin && which == 2) seen = 1;
                }
            } else {
                lfinalize(x);                           /* no_slots: never started */
            }
        } else if (ev == 1 || ev == 2) {                /* start, or start fails */
            __CPROVER_assume(x->launched && x->slot >= 0 && !x->vm_started && !x->finalized);
            x->vm_started = 1;
            if (ev == 1) {
                x->alive = 1;
            } else {
                x->vm_gone = 1;                         /* no process was started */
                lfinalize(x);
            }
        } else if (ev == 3) {                           /* finalize */
            __CPROVER_assume(x->launched && !x->finalized);
            lfinalize(x);
        } else {                                        /* the VMM exits */
            __CPROVER_assume(x->alive);
            x->alive = 0;
            if (!x->finalized) x->exited_before_fin = 1;
            x->vm_gone = 1;                             /* on_vm_exit, first */
            if (hv_slot_release_at_exit(&x->slot, x->finalized)) end_hold(x);
            if (!x->finalized) lfinalize(x);
        }

        /* SAFETY */
        assert(!ended_alive);
        for (int a = 0; a < LIFE_RUNS; a++) {
            assert(r[a].ends <= 1);
            if (r[a].alive) assert(r[a].held >= 0 && r[a].held < n && owner[r[a].held] == a);
            assert(r[a].slot == r[a].held);            /* the core's slot is the hold's */
        }
        for (int a = 0; a < LIFE_RUNS; a++)
            for (int b = a + 1; b < LIFE_RUNS; b++)
                assert(!(r[a].held >= 0 && r[a].held == r[b].held));
        /* NO LEAK at a quiescent state. */
        int quiescent = 1;
        for (int a = 0; a < LIFE_RUNS; a++)
            if (r[a].launched && (!r[a].finalized || r[a].alive)) quiescent = 0;
        if (quiescent) {
            for (int s2 = 0; s2 < n; s2++) assert(owner[s2] < 0 && !fenced[s2]);
            for (int a = 0; a < LIFE_RUNS; a++) assert(r[a].held == -1);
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
