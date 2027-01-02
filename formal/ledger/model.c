/*
 * formal/ledger/model.c - the abstract slot-ledger protocol
 * (docs/proposals/2026-12-30-slot-ledger.md), as an executable C model for
 * CBMC. This is NOT production code. It is the protocol the runtime PR will
 * implement, written so that every runner decision is one line a mutant can
 * break. formal/ledger/harness.c drives it with nondeterministic events and
 * checks the properties in proposal §11.
 *
 * What is modelled (and what is not):
 *   durable   per-slot records and the LEDGER marker. A write either takes
 *             effect or fails. A failed write may or may not have taken
 *             effect (unknown durability, §5). This is an abstraction of
 *             fsync/F_FULLFSYNC + rename. It proves nothing about real
 *             filesystem crash durability: that is a trusted OS assumption.
 *   host      a ghost of the processes per slot (the gated child or VMM of a
 *             ledger generation, or a "foreign" VMM of a pre-ledger runner)
 *             and the boot count. The host truth is what the trusted OS
 *             evidence reports when it succeeds (cgroup populated, waitpid,
 *             proc_listpids). A provider may fail, be incomplete or return a
 *             stale or forged binding at any time. Only a successful, bound
 *             answer is tied to the truth.
 *   runner    volatile cache, reclamation in flight, draining, config. A
 *             crash loses all of it. Gated children then see EOF and can
 *             never exec.
 *   worker    the parse worker returns the true record or ANY value (forged,
 *             stale, malformed). The runner accepts it only if the canonical
 *             re-encoding equals the bytes it read, modelled here as
 *             equality with the durable record (an injective encoding).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef LM_SLOTS
#define LM_SLOTS 2
#endif
#define LM_PROCS 2
#ifndef LM_RETRY
#define LM_RETRY 2              /* "tearing down" retries before the deadline (runtime: 100 ms, 2 s) */
#endif

int lm_choose(int n);           /* harness: any value in 0..n-1 */

enum { R_NONE, R_RESERVED, R_LAUNCHED, R_FENCED, R_RELEASING, R_RELEASED };
enum { C_UNKNOWN, C_RESERVED, C_LAUNCHED, C_FENCED, C_RELEASING, C_RELEASED };
enum { M_UNINIT, M_MIGRATING, M_INIT, M_ROLLED };
#define G_FOREIGN (-1)

typedef struct { int st, gen, proc, boot, seq, mig; } Rec;
typedef struct { int alive, gen, exec; } Proc;
typedef struct { int st, gen, seq, gated; } Cache;
typedef struct { int active, gen, seq, step, id; } Reclaim;
enum { TD_TORN, TD_TEARING, TD_FAILED };      /* one `launchctl bootout user/U` result */

typedef struct {
    /* durable */
    Rec rec[LM_SLOTS];
    int marker, slot_count, mseq;
    /* host truth (ghost) */
    Proc proc[LM_SLOTS][LM_PROCS];
    int boot, foreign_ok, corrupted[LM_SLOTS], tampered[LM_SLOTS];
    /* runner (volatile) */
    int up, serving, draining, max_runs, cfg_slots;
    Cache c[LM_SLOTS];
    Reclaim rc[LM_SLOTS];
    int next_gen;               /* ghost: getentropy never repeats a generation */
    int next_id;                /* reclamation attempt ids, never repeated */
    int ghost_ok[LM_SLOTS];     /* ghost: evidence steps that truly succeeded, this attempt */
    int ghost_transient;        /* ghost: a teardown met "tearing down" and then succeeded */
    /* operator commands (§10), each one operation (runner stopped) */
    int next_op;                /* operation ids, never repeated */
    int ghost_td[LM_SLOTS];     /* ghost: the operation of each slot's last teardown that truly succeeded */
    int ghost_admin;            /* ghost: the evidence steps an operator's evidence release truly passed */
    int ghost_quiescent_torn;   /* ghost: the last quiescent release's teardowns all truly held, this op */
    int det;                    /* every provider succeeds and the worker is faithful */
    int cfg_fixed;              /* the next starts keep max_runs and cfg_slots (same configuration) */
} L;

static int ok(L *l) { return l->det ? 1 : lm_choose(2); }

static int alive_on(const L *l, int s)
{
    int n = 0;
    for (int p = 0; p < LM_PROCS; p++) n += l->proc[s][p].alive;
    return n;
}

static int alive_gen(const L *l, int s, int g)
{
    for (int p = 0; p < LM_PROCS; p++)
        if (l->proc[s][p].alive && l->proc[s][p].gen == g) return 1;
    return 0;
}

/* One pool-domain teardown (§12.2): each run is torn down (exit 0, the domain
 * absent included), tearing down (launchd still tearing it down: transient)
 * or failed (anything else). Tearing down is retried at most LM_RETRY times;
 * still tearing down at the deadline is failed. *truth: whether the last run
 * truly returned torn down (ghost). It terminates no process: on macOS the
 * VMM ends with its helper (window 1), so the teardown carries no process
 * fact here; steps 0 and 2 do. Returns the runner's decision. */
static int teardown_run(L *l, int *truth)
{
    int o = l->det ? TD_TORN : lm_choose(3);
    int met_tearing = o == TD_TEARING;
    for (int r = 0; r < LM_RETRY && o == TD_TEARING; r++) o = l->det ? TD_TORN : lm_choose(3);
    *truth = o == TD_TORN;
    if (*truth && met_tearing) l->ghost_transient = 1;
    if (o == TD_TEARING) o = TD_FAILED;          /* still tearing down at the deadline */
    return o != TD_FAILED;
}

static int used(const L *l)
{
    int n = 0;
    for (int s = 0; s < LM_SLOTS; s++)
        if (s < l->slot_count && l->c[s].st != C_RELEASED) n++;
    return n;
}

/* A durable write (§5): success, or failure with the new state possibly
 * durable anyway. */
static int dwrite(L *l, int s, int st, int gen, int proc, int mig)
{
    Rec r = {st, gen, proc, l->boot, l->rec[s].seq + 1, mig};
    if (ok(l)) {
        l->rec[s] = r;
        return 1;
    }
    if (lm_choose(2)) l->rec[s] = r;
    return 0;
}

static int mwrite(L *l, int marker, int slot_count)
{
    if (ok(l)) {
        l->marker = marker;
        l->slot_count = slot_count;
        l->mseq++;
        return 1;
    }
    if (lm_choose(2)) {
        l->marker = marker;
        l->slot_count = slot_count;
        l->mseq++;
    }
    return 0;
}

static void kill_slot(L *l, int s)        /* the runner kills a slot's processes; may fail */
{
    for (int p = 0; p < LM_PROCS; p++)
        if (l->proc[s][p].alive && ok(l)) l->proc[s][p].alive = 0;
}

/* The parse worker's answer for slot s, accepted only by the canonical
 * round trip (§3.3). */
static int read_record(L *l, int s, Rec *out)
{
    Rec w;
    if (ok(l)) {
        w = l->rec[s];
    } else {                                   /* anything at all */
        w.st = lm_choose(6);
        w.gen = lm_choose(8) - 1;
        w.proc = lm_choose(2);
        w.boot = lm_choose(4);
        w.seq = lm_choose(8);
        w.mig = lm_choose(4);
    }
    if (l->corrupted[s]) return 0;             /* unreadable bytes: no answer round-trips */
    if (w.st != l->rec[s].st || w.gen != l->rec[s].gen || w.proc != l->rec[s].proc ||
        w.boot != l->rec[s].boot || w.seq != l->rec[s].seq || w.mig != l->rec[s].mig)
        return 0;
    *out = w;
    return 1;
}

static void cache_set(L *l, int s, int st, int gen)
{
    l->c[s].st = st;
    l->c[s].gen = gen;
    l->c[s].seq = l->rec[s].seq;
    l->c[s].gated = 0;
}

/* Runner start: migration (§3.4, §9), then reconstruction (§7). */
static void ev_start(L *l)
{
    if (l->up) return;
    l->up = 1;
    l->serving = 0;
    l->draining = 0;
    l->foreign_ok = 0;                         /* the ledger runner replaced any old one */
    if (!l->cfg_fixed) {                       /* the operator may change the configuration */
        l->max_runs = lm_choose(LM_SLOTS + 1);
        l->cfg_slots = 1 + lm_choose(LM_SLOTS);
    }
    for (int s = 0; s < LM_SLOTS; s++) {
        l->c[s].st = C_UNKNOWN;
        l->c[s].gen = 0;
        l->c[s].gated = 0;
        l->rc[s].active = 0;
    }
    if (l->marker == M_UNINIT || l->marker == M_ROLLED) {
        if (!mwrite(l, M_MIGRATING, l->marker == M_UNINIT ? l->cfg_slots : l->slot_count)) {
            l->up = 0;
            return;
        }
    }
    if (l->marker == M_MIGRATING) {
        for (int s = 0; s < l->slot_count; s++) {
            if (l->rec[s].st == R_FENCED && l->rec[s].mig == l->mseq) continue;   /* idempotent */
            if (!dwrite(l, s, R_FENCED, l->next_gen++, 0, l->mseq)) {
                l->up = 0;
                return;
            }
        }
        if (!mwrite(l, M_INIT, l->slot_count)) {
            l->up = 0;
            return;
        }
    }
    if (l->marker != M_INIT) {                 /* unreachable: refuse */
        l->up = 0;
        return;
    }
    if (l->cfg_slots > l->slot_count) {        /* vm.slots raised: new slots fenced first */
        for (int s = l->slot_count; s < l->cfg_slots; s++)
            if (!dwrite(l, s, R_FENCED, l->next_gen++, 0, l->mseq)) {
                l->up = 0;
                return;
            }
        if (!mwrite(l, M_INIT, l->cfg_slots)) {
            l->up = 0;
            return;
        }
    }
    for (int s = 0; s < LM_SLOTS; s++) {
        if (s >= l->slot_count) {
            if (l->rec[s].st != R_NONE || l->corrupted[s]) {   /* a record beyond slot_count */
                l->up = 0;
                return;
            }
            if (alive_on(l, s)) kill_slot(l, s);              /* orphan: kill, or refuse */
            if (alive_on(l, s)) {
                l->up = 0;
                return;
            }
            continue;
        }
        Rec r;
        if (l->rec[s].st == R_NONE || !read_record(l, s, &r)) {
            cache_set(l, s, C_UNKNOWN, 0);                   /* missing or unreadable: fenced */
            continue;
        }
        switch (r.st) {
        case R_RESERVED:
        case R_LAUNCHED:
        case R_FENCED:
            cache_set(l, s, C_FENCED, r.gen);
            break;
        case R_RELEASING:
            /* §7 step 4 completes the release; step 5 below then checks it
             * quiet like any released slot (runtime: hv_priv_ledger_reconcile,
             * one quiet pass after step 4). */
            cache_set(l, s, C_RELEASING, r.gen);
            if (!dwrite(l, s, R_RELEASED, r.gen, r.proc, r.mig)) break;
            /* fall through */
        case R_RELEASED:
            /* Released slots must be quiet (§7 step 5): a runner without the
             * ledger may have used them. */
            if (!alive_on(l, s) && ok(l)) {
                cache_set(l, s, C_RELEASED, r.gen);
            } else {
                int g = l->next_gen++;
                (void)dwrite(l, s, R_FENCED, g, 0, r.mig);
                cache_set(l, s, C_FENCED, g);
            }
            break;
        default:
            cache_set(l, s, C_UNKNOWN, 0);
        }
    }
    for (int a = 0; a < LM_SLOTS; a++)          /* duplicate generations: both fenced */
        for (int b = a + 1; b < LM_SLOTS; b++)
            if (l->c[a].st != C_UNKNOWN && l->c[b].st != C_UNKNOWN && l->c[a].gen == l->c[b].gen) {
                l->c[a].st = C_UNKNOWN;
                l->c[b].st = C_UNKNOWN;
            }
    l->serving = 1;
}

static void ev_crash(L *l)
{
    l->up = 0;
    l->serving = 0;
    for (int s = 0; s < LM_SLOTS; s++) {
        l->c[s].gated = 0;                     /* the authorizer is gone: gated children see EOF */
        l->rc[s].active = 0;
    }
}

/* T1. Returns 1 if a reservation was made. */
static int ev_admit(L *l, int s)
{
    if (!l->serving || l->marker != M_INIT || l->draining) return 0;
    if (s >= l->cfg_slots || s >= l->slot_count) return 0;
    if (l->c[s].st != C_RELEASED) return 0;
    if (used(l) >= l->max_runs) return 0;
    int g = l->next_gen++;
    if (dwrite(l, s, R_RESERVED, g, 0, l->rec[s].mig)) {
        cache_set(l, s, C_RESERVED, g);
        return 1;
    }
    cache_set(l, s, C_FENCED, g);              /* abandoned; the more conservative state */
    return 0;
}

static void ev_clone(L *l, int s)
{
    if (!l->up || l->c[s].st != C_RESERVED || l->c[s].gated) return;
    if (!ok(l)) {                              /* fork failed: abandoned */
        l->c[s].st = C_FENCED;
        return;
    }
    for (int p = 0; p < LM_PROCS; p++)
        if (!l->proc[s][p].alive) {
            l->proc[s][p].alive = 1;
            l->proc[s][p].gen = l->c[s].gen;
            l->proc[s][p].exec = 0;
            l->c[s].gated = 1;
            return;
        }
}

static void ev_t2(L *l, int s)
{
    if (!l->up || l->c[s].st != C_RESERVED || !l->c[s].gated) return;
    if (dwrite(l, s, R_LAUNCHED, l->c[s].gen, 1, l->rec[s].mig)) {
        l->c[s].st = C_LAUNCHED;
        l->c[s].seq = l->rec[s].seq;
        return;
    }
    l->c[s].gated = 0;                         /* gate closed without the byte: EOF */
    l->c[s].st = C_FENCED;
}

/* The authorization byte. Returns 1 if a process was authorized. */
static int ev_authorize(L *l, int s)
{
    if (!l->up || l->c[s].st != C_LAUNCHED || !l->c[s].gated || l->rc[s].active) return 0;
    l->c[s].gated = 0;
    for (int p = 0; p < LM_PROCS; p++)
        if (l->proc[s][p].alive && l->proc[s][p].gen == l->c[s].gen && !l->proc[s][p].exec) {
            l->proc[s][p].exec = 1;
            return 1;
        }
    return 0;
}

/* A process on s ends (VMM exit, EOF exit, kill by anyone). The runner sees
 * its own child's exit: T5 in memory (teardown). */
static void ev_exit(L *l, int s, int p)
{
    if (!l->proc[s][p].alive) return;
    if (!l->proc[s][p].exec && l->up && l->c[s].gated && l->proc[s][p].gen == l->c[s].gen)
        return;                                /* a gated child waits while its gate is open */
    l->proc[s][p].alive = 0;
    if (l->up && l->c[s].gen == l->proc[s][p].gen &&
        (l->c[s].st == C_LAUNCHED || l->c[s].st == C_RESERVED)) {
        l->c[s].st = C_FENCED;
        l->c[s].gated = 0;
    }
}

static void ev_stop(L *l, int s)               /* the runner stops its VM */
{
    if (!l->up || (l->c[s].st != C_LAUNCHED && l->c[s].st != C_FENCED)) return;
    for (int p = 0; p < LM_PROCS; p++)
        if (l->proc[s][p].alive && l->proc[s][p].gen == l->c[s].gen && ok(l)) ev_exit(l, s, p);
}

static void ev_reclaim_issue(L *l, int s)
{
    if (!l->up) return;
    if (l->c[s].st == C_RELEASING) {          /* retry the released write, then §7 step 5 */
        if (dwrite(l, s, R_RELEASED, l->c[s].gen, l->rec[s].proc, l->rec[s].mig)) {
            int quiet = !alive_on(l, s) && ok(l);
            if (quiet) {
                cache_set(l, s, C_RELEASED, l->c[s].gen);
            } else {                           /* not quiet, or unknown: REFENCE */
                int g = l->next_gen++;
                (void)dwrite(l, s, R_FENCED, g, 0, l->rec[s].mig);
                cache_set(l, s, C_FENCED, g);
            }
        }
        return;
    }
    if (l->c[s].st != C_FENCED || l->rc[s].active) return;
    l->rc[s].active = 1;
    l->rc[s].gen = l->c[s].gen;
    l->rc[s].seq = l->c[s].seq;
    l->rc[s].step = 0;
    l->rc[s].id = l->next_id++;
    l->ghost_ok[s] = 0;
}

/* One evidence step completes (§12.3 order; Linux is the degenerate case).
 * Step 0: the generation's helper terminated (waitpid, or identity gone).
 * Step 1: the pool domain torn down (teardown_run: bounded retry of the
 *         transient result; only torn down succeeds).
 * Step 2: a complete snapshot shows no process on the slot.
 * The answer's binding (gen, seq) may be forged or stale; only a bound,
 * successful answer is tied to the host truth. Returns 1 if the slot was
 * released. */
static int ev_reclaim_done(L *l, int s)
{
    if (!l->up || !l->rc[s].active) return 0;
    /* The completion's binding: this attempt's, or a stale or malformed one
     * (another attempt's id; any generation and seq). */
    int bound = ok(l);
    int id = l->rc[s].id, gen = l->rc[s].gen, seq = l->rc[s].seq;
    if (!bound) {
        id = lm_choose(8);
        gen = lm_choose(8) - 1;
        seq = lm_choose(8);
        if (id == l->rc[s].id) id++;
    }
    int success = ok(l);
    int step = l->rc[s].step;
    int truth = 1;                             /* ghost: step 1's last run truly torn down */
    if (step == 1) success = teardown_run(l, &truth);
    if (bound) {                               /* the trusted OS facts */
        if (step == 0 && alive_gen(l, s, l->rc[s].gen)) {
            kill_slot(l, s);                   /* alive: kill, then re-probe */
            success = 0;
        }
        if (step == 2 && alive_on(l, s)) {
            kill_slot(l, s);
            success = 0;
        }
        if (success && truth) l->ghost_ok[s] |= 1 << step;   /* ghost: what the provider truly said */
    }
    if (id != l->rc[s].id || gen != l->c[s].gen || seq != l->rc[s].seq || l->rc[s].gen != l->c[s].gen ||
        l->c[s].st != C_FENCED)
        return 0;                              /* stale or forged: discarded */
    if (!success) {
        l->rc[s].active = 0;                   /* fence kept; retried with backoff */
        return 0;
    }
    l->rc[s].step = step + 1;
    if (l->rc[s].step < 3) return 0;
    l->rc[s].active = 0;
    if (!dwrite(l, s, R_RELEASING, l->c[s].gen, l->rec[s].proc, l->rec[s].mig)) return 0;
    l->c[s].st = C_RELEASING;
    if (!dwrite(l, s, R_RELEASED, l->c[s].gen, l->rec[s].proc, l->rec[s].mig)) return 0;
    cache_set(l, s, C_RELEASED, l->c[s].gen);
    return 1;
}

static void ev_drain(L *l)
{
    if (l->up) l->draining = 1;
}

/* Operator recovery (§10), runner stopped (the lock): `ledger release
 * --host-quiescent`. The quiet-host check needs every slot quiet and every
 * slot's domain torn down afresh in this operation; no earlier teardown is
 * reused (a process may have run since). Returns 1 if released without a
 * reboot. */
static int ev_admin_release(L *l, int s)
{
    if (l->up || l->marker != M_INIT || s >= l->slot_count) return 0;
    if (l->rec[s].st == R_RELEASED && !l->corrupted[s]) return 0;
    int readable = l->rec[s].st != R_NONE && !l->corrupted[s];
    int rebooted = readable && l->rec[s].boot != l->boot;
    int op = ++l->next_op, truth;
    int quiet = 1, torn = 1, all_true = 1;
    for (int t = 0; t < LM_SLOTS; t++) {
        if (alive_on(l, t)) quiet = 0;
        if (t >= l->slot_count) continue;
        if (teardown_run(l, &truth)) {
            if (truth) l->ghost_td[t] = op;
        } else {
            torn = 0;
        }
        if (l->ghost_td[t] != op) all_true = 0;
    }
    if (!(rebooted || (quiet && torn && ok(l)))) return 0;
    l->ghost_quiescent_torn = all_true;
    if (dwrite(l, s, R_RELEASED, l->next_gen++, 0, l->rec[s].mig)) {
        l->corrupted[s] = 0;
        l->tampered[s] = 0;
        return !rebooted;
    }
    return 0;
}

/* An operator's `ledger release SLOT --generation G` on evidence, runner
 * stopped: the same three steps and the same evidence as the scheduler's
 * reclamation (§12.3), for the slot's recorded generation. Returns 1 if
 * released (ghost_admin: the steps that truly held). */
static int ev_admin_evidence(L *l, int s)
{
    if (l->up || l->marker != M_INIT || s >= l->slot_count) return 0;
    int st = l->rec[s].st;
    if (l->corrupted[s] || st == R_NONE || st == R_RELEASED) return 0;
    int g = l->rec[s].gen, truth, ghost = 0;
    if (!alive_gen(l, s, g)) ghost |= 1;                   /* ghost: the helper truly gone */
    if (alive_gen(l, s, g) || !ok(l)) return 0;            /* step 0: the helper gone */
    if (!teardown_run(l, &truth)) return 0;                /* step 1: the domain torn down */
    if (truth) ghost |= 2;
    if (!alive_on(l, s)) ghost |= 4;                       /* ghost: truly no process on the slot */
    if (alive_on(l, s) || !ok(l)) return 0;                /* step 2: a complete, empty snapshot */
    l->ghost_admin = ghost;
    if (!dwrite(l, s, R_RELEASING, g, l->rec[s].proc, l->rec[s].mig)) return 0;
    return dwrite(l, s, R_RELEASED, g, l->rec[s].proc, l->rec[s].mig);
}

/* The rollback procedure (§9). */
static void ev_rollback(L *l)
{
    if (l->up || l->marker != M_INIT) return;
    for (int s = 0; s < l->slot_count; s++)
        if (l->rec[s].st != R_RELEASED || l->corrupted[s] || alive_on(l, s)) return;
    if (mwrite(l, M_ROLLED, l->slot_count)) l->foreign_ok = 1;
}

/* A pre-ledger runner installed without the procedure. */
static void ev_bypass(L *l)
{
    if (!l->up) l->foreign_ok = 1;
}

/* The pre-ledger runner starts a VMM where it sees none (its own sweep). */
static void ev_foreign(L *l, int s)
{
    if (l->up || (!l->foreign_ok && l->marker != M_UNINIT) || alive_on(l, s)) return;
    l->proc[s][0].alive = 1;
    l->proc[s][0].gen = G_FOREIGN;
    l->proc[s][0].exec = 1;
}

static void ev_reboot(L *l)
{
    if (l->up) return;
    for (int s = 0; s < LM_SLOTS; s++)
        for (int p = 0; p < LM_PROCS; p++) l->proc[s][p].alive = 0;
    l->boot++;
}

/* An external actor deletes or corrupts a record while the runner is down
 * (a root-only directory: outside the threat model while it runs). */
static void ev_corrupt(L *l, int s)
{
    if (l->up) return;
    l->tampered[s] = 1;
    if (lm_choose(2)) l->rec[s].st = R_NONE;
    else l->corrupted[s] = 1;
}
