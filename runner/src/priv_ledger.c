/*
 * priv_ledger.c - the slot ledger on the privileged side (docs/proposals/
 * 2026-12-30-slot-ledger.md). The core never sees the ledger: it asks for a
 * slot (T1), reports the VMM's identity (T2) and says when it no longer needs
 * the slot; whether the slot is then released is decided here, from the
 * backend's termination evidence, never from the owner's word.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include "ledger_io.h"
#include "ledger_store.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/random.h>
#include <sys/sysctl.h>
#endif

static struct {
    const HvConfig *c;
    const HvBackend *be;
    HvLedger L;
    int open;
    char cgroup_vms[HV_LEDGER_PATH_MAX + 1];
} G;
/* The ledger is used from the loop and from launch workers. */
static pthread_mutex_t LL = PTHREAD_MUTEX_INITIALIZER;

/* ── the environment the store needs ────────────────────────────────────── */

static int parse(void *ctx, int marker, const char *bytes, size_t len, uint64_t request, int slot, void *answer,
                 size_t size)
{
    (void)ctx;
    HvErr e = {0};
    int rc = hv_ledger_worker(G.c, marker, bytes, len, request, slot, answer, size, &e);
    hv_err_clear(&e);
    return rc;
}

static int parse_many(void *ctx, int n, const int *slots, const char *const *bytes, const size_t *lens,
                      uint64_t base, HvLedgerAnswer *answers)
{
    (void)ctx;
    HvErr e = {0};
    int rc = hv_ledger_worker_batch(G.c, n, slots, bytes, lens, base, answers, &e);
    if (rc != 0) hv_log("slot ledger: the parse worker's batch failed", "\"reason\":\"%s\"", e.reason);
    hv_err_clear(&e);
    return rc;
}

static int digest(const void *b, size_t n, char out[65]) { return hv_sha256_buf(b, n, out); }
static int entropy(void *b, size_t n) { return getentropy(b, n) == 0 ? 0 : -1; }
static uint64_t now(void *ctx)
{
    (void)ctx;
    double w = hv_wall();
    return w > 0 ? (uint64_t)w : 0;
}

/* This boot's identity, lowercase (§10): Linux's boot_id; macOS's
 * kern.bootsessionuuid (that it changes on every boot is not yet
 * established: §12.4). 0, or -1 if unavailable. */
static int boot_id(char out[HV_LEDGER_BOOT_LEN + 1])
{
    char b[64] = "";
#ifdef __APPLE__
    size_t n = sizeof b;
    if (sysctlbyname("kern.bootsessionuuid", b, &n, NULL, 0) != 0) return -1;
#else
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, b, sizeof b - 1);
    close(fd);
    if (n <= 0) return -1;
    b[n] = 0;
#endif
    size_t k = strcspn(b, "\n");
    if (k != HV_LEDGER_BOOT_LEN) return -1;
    for (size_t i = 0; i < k; i++) out[i] = (b[i] >= 'A' && b[i] <= 'F') ? (char)(b[i] - 'A' + 'a') : b[i];
    out[k] = 0;
    return 0;
}

/* ── what state/ says about earlier use (§3.4) ──────────────────────────── */

static int dir_has_entries(const char *p)
{
    DIR *d = opendir(p);
    if (!d) return errno != ENOENT;   /* unreadable counts as "has" */
    struct dirent *de;
    int any = 0;
    while (!any && (de = readdir(d))) any = de->d_name[0] != '.';
    closedir(d);
    return any;
}

/* A file under state/<sub>/<id>/<name> that names a ledger generation: a
 * record the ledger runtime wrote. A byte search on the runner's own files. */
static int names_generation(const char *sub, const char *name)
{
    char dir[700];
    hv_state(G.c, dir, sizeof dir, sub, NULL);
    DIR *d = opendir(dir);
    if (!d) return 0;
    struct dirent *de;
    int found = 0;
    while (!found && (de = readdir(d))) {
        if (de->d_name[0] == '.') continue;
        char p[1000];
        snprintf(p, sizeof p, "%s/%s/%s", dir, de->d_name, name);
        char *t = NULL;
        size_t n = 0;
        if (hv_read_file(p, 1u << 20, &t, &n) == 0) {
            found = n > 0 && strstr(t, "\"slot_generation\"") != NULL;
            free(t);
        }
    }
    closedir(d);
    return found;
}

static int ledger_open_mode(int mode, HvErr *e)
{
    G.c = hv_priv_config();
    G.be = hv_priv_backend();
    /* §3.1, §7 step 1: the ledger is opened under the trusted-path walk. In
     * system mode every directory to state_dir is root's and not writable by
     * group or others (state/slots/ itself is checked on its descriptor):
     * otherwise whoever can write there could swap in an older ledger. */
    if (G.c->system && hv_check_trusted_dir(G.c->state_dir, 0, e) != 0) return -1;
    char dir[700];
    hv_state(G.c, dir, sizeof dir, "slots", NULL);
    HvLedgerEnv env = {.parse = parse, .parse_many = parse_many, .digest = digest, .entropy = entropy, .now = now};
    if (boot_id(env.boot_id) != 0) {
        hv_err_set(e, HV_DEPENDENCY, "ledger", "cannot read this boot's identity");
        return -1;
    }
    HvLedgerOpen o = {.dir = dir, .owner = geteuid(), .cfg_slots = G.c->vm.slots, .mode = mode};
    o.expect.evidence = G.be->evidence_kind ? G.be->evidence_kind(G.c) : HV_LE_PID;
    if (G.c->cgroup_vms[0]) {
        snprintf(G.cgroup_vms, sizeof G.cgroup_vms, "/sys/fs/cgroup/%s", G.c->cgroup_vms);
        o.expect.cgroup_vms = G.cgroup_vms;
    }
    o.expect.uid_base = (uint32_t)G.c->vm.sandbox_uid_base;
    const char *subs[] = {"runs", "builds", "jobs", "vms", NULL};
    for (int i = 0; subs[i]; i++) {
        char p[700];
        o.pre_ledger_state |= dir_has_entries(hv_state(G.c, p, sizeof p, subs[i], NULL));
    }
    if (G.cgroup_vms[0]) o.pre_ledger_state |= dir_has_entries(G.cgroup_vms);
    o.prior_ledger_use = names_generation("runs", "state.json") || names_generation("jobs", "job.json");
    char why[300] = "";
    pthread_mutex_lock(&LL);
    int rc = hv_ledger_open(&G.L, &o, &env, why, sizeof why);
    G.open = rc == 0;
    pthread_mutex_unlock(&LL);
    if (rc != 0) {
        hv_err_set(e, HV_FAILED, "ledger", mode ? "cannot open the slot ledger: %s" : "the slot ledger refuses to serve: %s",
                   why);
        return -1;
    }
    if (mode) return 0;
    /* For the ledger admin commands, which run outside the runner's unit
     * and cannot learn its cgroup from their own (§10). */
    char cg[700];
    hv_state(G.c, cg, sizeof cg, "runner.cgroup", NULL);
    if (G.c->cgroup_vms[0]) {
        if (hv_write_file(cg, G.c->cgroup_vms, strlen(G.c->cgroup_vms), 0600) != 0) {
            hv_err_set(e, HV_FAILED, "ledger", "cannot record the per-VM cgroup subtree for the admin commands (%s)", cg);
            return -1;
        }
    } else if (unlink(cg) != 0 && errno != ENOENT) {
        hv_err_set(e, HV_FAILED, "ledger", "cannot remove a stale %s", cg);
        return -1;
    }
    hv_log("slot ledger", "\"slot_count\":%d,\"used\":%d,\"ambiguous\":%d,\"migrated\":%d,\"stale_tmp\":%d",
           G.L.m.slot_count, hv_ledger_used(&G.L), hv_ledger_ambiguous(&G.L), G.L.migrated, G.L.stale_tmp);
    return 0;
}

int hv_priv_ledger_open(HvErr *e) { return ledger_open_mode(0, e); }

/* ── termination evidence (§8) ──────────────────────────────────────────── */

/* The pid evidence (development, documented as weaker, §8): gone iff the
 * recorded process no longer exists as that process. Absence is positive
 * (ESRCH), or the pid now belongs to another process (start time differs).
 * Without a process (reserved), there is nothing to find. */
int hv_ledger_pid_evidence(const HvSlotRec *r)
{
    if (!r->has_process) return HV_EV_GONE;
    if (r->starttime == 0) return HV_EV_UNKNOWN;   /* no identity recorded: never "another process" */
    pid_t pid = (pid_t)r->pid;
    if (kill(pid, 0) != 0) return errno == ESRCH ? HV_EV_GONE : HV_EV_UNKNOWN;
    uint64_t st = hv_proc_starttime(pid);
    if (st == 0) return HV_EV_UNKNOWN;
    return st == r->starttime ? HV_EV_ALIVE : HV_EV_GONE;
}

static int may_block;   /* the current caller may block (startup, workers) */
static int operator_call;   /* an operator's `ledger release` (the runner stopped) */
static uint64_t write_failures, stale_results;

/* The evidence for a record copy: reads only the immutable configuration,
 * the backend and this boot's id, so a worker may call it with block set. */
static int evidence_for(const HvSlotRec *r, int block)
{
#ifdef __linux__
    /* No process survives a reboot, and the kernel regenerates boot_id on
     * every boot (§8, §10: trusted OS semantics). macOS's boot identity is
     * not yet established (§12.4), so there only the backend decides. */
    if (strcmp(r->boot_id, G.L.env.boot_id) != 0) return HV_EV_GONE;
#endif
    if (block && G.be->reclaim)
        return G.be->reclaim(G.c, r, operator_call ? HV_RECLAIM_OPERATOR : may_block ? "reconcile" : "probe");
    if (!G.be->evidence) return HV_EV_UNKNOWN;
    return G.be->evidence(G.c, r);
}

static int evidence(const HvSlotRec *r) { return evidence_for(r, may_block); }

/* releasing -> released, retried once if durability was unknown. Under LL. */
static void release(int s)
{
    HvSlotRec n = G.L.slot[s].rec;
    n.state = HV_LS_RELEASED;
    char why[200];
    int rc = hv_ledger_commit(&G.L, s, HV_LT_RELEASED, &n, why, sizeof why);
    if (rc == -2) rc = hv_ledger_rewrite(&G.L, s, why, sizeof why);
    if (rc == 0) G.L.slot[s].quiet_owed = 0;   /* released on this generation's evidence */
    if (rc != 0) {
        write_failures++;
        hv_log("slot ledger: release not durable; the slot stays unavailable", "\"slot\":%d", s);
    }
}

/* Fence s (T5 from launched, T8 from reserved) for `reason`. Under LL. */
static int fence(int s, HvLedgerFence reason)
{
    HvSlotRec n = G.L.slot[s].rec;
    n.state = HV_LS_FENCED;
    n.fence = reason;
    char why[200];
    if (hv_ledger_commit(&G.L, s, HV_LT_FENCE, &n, why, sizeof why) == -1) {
        write_failures++;
        hv_log("slot ledger: cannot record the fence", "\"slot\":%d", s);
        return -1;
    }
    return 0;
}

/* Move slot s toward released on evidence (§4), never otherwise. exit_seen:
 * the owner reaped the VMM (T4's precondition). Under LL.
 *   reserved: evidence gone -> T3; else T8 fenced.
 *   launched, exit seen: evidence gone -> T4; else T5 fenced.
 *   launched, exit not seen: T5 fenced first, then as fenced.
 *   fenced: evidence gone -> T6.
 *   releasing: T7. */
static void settle_ev(int s, int exit_seen, HvLedgerFence reason, int have_ev, int given);
static void settle(int s, int exit_seen, HvLedgerFence reason) { settle_ev(s, exit_seen, reason, 0, 0); }

/* settle with the evidence already in hand (have_ev: a probe's result for
 * this very record, applied on the loop), or computed here. */
static void settle_ev(int s, int exit_seen, HvLedgerFence reason, int have_ev, int given)
{
    HvLedgerState st = G.L.slot[s].rec.state;
    if (st == HV_LS_LAUNCHED && !exit_seen) {
        if (fence(s, reason) != 0) return;
        st = HV_LS_FENCED;
    }
    if (st == HV_LS_RELEASING) {
        release(s);
        return;
    }
    if (st != HV_LS_RESERVED && st != HV_LS_LAUNCHED && st != HV_LS_FENCED) return;
    int ev = have_ev ? given : evidence(&G.L.slot[s].rec);
    if (ev != HV_EV_GONE) {
        if (st != HV_LS_FENCED) (void)fence(s, reason);
        hv_log("slot ledger: slot fenced until its VMM is proved gone", "\"slot\":%d,\"evidence\":\"%s\"", s,
               ev == HV_EV_ALIVE ? "alive" : "unknown");
        return;
    }
    HvSlotRec n = G.L.slot[s].rec;
    n.state = HV_LS_RELEASING;
    HvLedgerTrans t = st == HV_LS_RESERVED ? HV_LT_ABANDON : st == HV_LS_LAUNCHED ? HV_LT_EXITED_GONE
                                                                                 : HV_LT_EVIDENCE_GONE;
    char why[200];
    if (hv_ledger_commit(&G.L, s, t, &n, why, sizeof why) == -1) {
        write_failures++;
        hv_log("slot ledger: cannot record releasing; the slot stays unavailable", "\"slot\":%d", s);
        return;
    }
    release(s);
}

/* A slot left reserved or launched with no holder to settle it again: its
 * fence (T8, T5) or its releasing write could not be recorded. The fence
 * is owed (L1, 2027-01-02): bound to this generation, the slot stays
 * unavailable and counted as used, health shows it, and the schedule
 * retries the fence with the probes' backoff. A write failure never frees
 * the slot; a restart settles the durable record afresh (§7 step 4).
 * Under LL. */
static void owe_fence(int s, HvLedgerFence reason)
{
    HvLedgerSlot *x = &G.L.slot[s];
    if (!x->known || (x->rec.state != HV_LS_RESERVED && x->rec.state != HV_LS_LAUNCHED)) return;
    x->fence_owed = 1 + (int)reason;
    memcpy(x->owed_gen, x->rec.generation, sizeof x->owed_gen);
    hv_log("slot ledger: the slot's fence cannot be recorded; it is owed and the slot stays unavailable",
           "\"slot\":%d,\"generation\":\"%s\",\"state\":\"%s\"", s, x->rec.generation,
           hv_ledger_state_name(x->rec.state));
}

/* The schedule's retry of an owed fence. Under LL. 1 while still owed. */
static int retry_owed_fence(int s)
{
    HvLedgerSlot *x = &G.L.slot[s];
    if (!x->fence_owed) return 0;
    if (!x->known || strcmp(x->owed_gen, x->rec.generation) ||
        (x->rec.state != HV_LS_RESERVED && x->rec.state != HV_LS_LAUNCHED)) {
        /* Another generation, or the record moved on: this obligation's
         * retry result would be stale. Discarded; whatever the slot now is
         * decides (it is never allocatable on this path). */
        stale_results++;
        hv_log("slot ledger: an owed fence for another generation is discarded",
               "\"slot\":%d,\"owed\":\"%s\"", s, x->owed_gen);
        x->fence_owed = 0;
        return 0;
    }
    if (fence(s, (HvLedgerFence)(x->fence_owed - 1)) != 0) return 1;
    x->fence_owed = 0;
    hv_log("slot ledger: the owed fence is recorded", "\"slot\":%d,\"generation\":\"%s\"", s,
           x->rec.generation);
    return 0;
}

/* ── the core's calls ───────────────────────────────────────────────────── */

static int hold_ok(const HvSlotHold *h)
{
    return G.open && h->slot >= 0 && h->slot < G.L.m.slot_count && G.L.slot[h->slot].known &&
           !strcmp(G.L.slot[h->slot].rec.generation, h->gen);
}

static int draining;   /* §9 rollback step 1: no T1 once set (checked under LL) */

void hv_priv_ledger_drain(void)
{
    pthread_mutex_lock(&LL);
    draining = 1;
    pthread_mutex_unlock(&LL);
    hv_log("slot ledger: draining (no new reservation)", "\"used\":%d", hv_priv_slots_used());
}

int hv_priv_slot_reserve(int kind, const char *id, HvSlotHold *h, HvErr *e)
{
    h->slot = -1;
    h->gen[0] = 0;
    pthread_mutex_lock(&LL);
    if (draining) {
        pthread_mutex_unlock(&LL);
        hv_err_set(e, HV_BUSY, "draining", "the runner is draining for maintenance");
        return -1;
    }
    /* The host limit, atomically with the reservation (§2: used < max_runs). */
    int s = G.open && hv_ledger_used(&G.L) < G.c->limits.max_runs ? hv_ledger_pick(&G.L) : -1;
    if (s < 0) {
        pthread_mutex_unlock(&LL);
        hv_err_set(e, HV_BUSY, "no_slots", "no free VM slots");
        return -1;
    }
    HvSlotRec n;
    memset(&n, 0, sizeof n);
    n.state = HV_LS_RESERVED;
    n.owner = (HvLedgerOwner)kind;
    snprintf(n.owner_id, sizeof n.owner_id, "%s", id);
    char why[200];
    int rc = hv_ledger_commit(&G.L, s, HV_LT_RESERVE, &n, why, sizeof why);
    if (rc == 0) {
        h->slot = s;
        memcpy(h->gen, G.L.slot[s].rec.generation, sizeof h->gen);
    } else if (rc == -2) {
        /* Not durable for certain: abandoned (T3) before anything is made. */
        HvSlotRec a = G.L.slot[s].rec;
        a.state = HV_LS_RELEASING;
        if (hv_ledger_commit(&G.L, s, HV_LT_ABANDON, &a, why, sizeof why) != -1) release(s);
        else owe_fence(s, HV_LF_TEARDOWN);       /* reserved with no holder: fenced by the schedule */
    }
    pthread_mutex_unlock(&LL);
    if (rc != 0) {
        hv_err_set(e, HV_FAILED, "ledger_write", "cannot reserve a slot durably: %s", why);
        return -1;
    }
    return 0;
}

int hv_priv_slot_launched(const HvSlotHold *h, pid_t pid, HvErr *e)
{
    pthread_mutex_lock(&LL);
    int rc = -1;
    char why[200] = "no such reservation";
    if (hold_ok(h) && G.L.slot[h->slot].rec.state == HV_LS_RESERVED) {
        HvSlotRec n = G.L.slot[h->slot].rec;
        n.state = HV_LS_LAUNCHED;
        n.pid = pid;
        n.starttime = hv_proc_starttime(pid);
        if (n.starttime == 0) {
            /* No identity to record: a later live VMM would read as another
             * process (pid alone). Refused; the slot stays reserved. */
            snprintf(why, sizeof why, "cannot read the VMM's start time");
        } else {
            rc = hv_ledger_commit(&G.L, h->slot, HV_LT_LAUNCH, &n, why, sizeof why);
            /* Durability unknown: in memory launched (the conservative of the
             * two), retried once; the exec is authorized only once T2 is
             * durable (§4, §5 step 5), else the gate closes without the byte. */
            if (rc == -2) rc = hv_ledger_rewrite(&G.L, h->slot, why, sizeof why) == 0 ? 0 : -1;
        }
    }
    pthread_mutex_unlock(&LL);
    if (rc != 0) hv_err_set(e, HV_FAILED, "ledger_write", "cannot record the VMM durably: %s", why);
    return rc;
}

void hv_priv_slot_end(HvSlotHold *h, int exit_seen)
{
    pthread_mutex_lock(&LL);
    if (hold_ok(h)) {
        settle(h->slot, exit_seen, HV_LF_TEARDOWN);
        owe_fence(h->slot, HV_LF_TEARDOWN);      /* only if a write failed: still reserved or launched */
    }
    h->slot = -1;
    h->gen[0] = 0;
    pthread_mutex_unlock(&LL);
}

int hv_priv_slots_used(void)
{
    pthread_mutex_lock(&LL);
    int u = G.open ? hv_ledger_used(&G.L) : G.c ? G.c->vm.slots : 0;
    pthread_mutex_unlock(&LL);
    return u;
}

int hv_priv_slot_held(const HvSlotHold *h)
{
    pthread_mutex_lock(&LL);
    int ok = hold_ok(h);
    pthread_mutex_unlock(&LL);
    return ok;
}

/* A per-VM resource name an outstanding generation owns. Under LL. */
static int named(void *ctx, const char *name)
{
    (void)ctx;
    for (int s = 0; s < G.L.m.slot_count; s++) {
        const HvLedgerSlot *x = &G.L.slot[s];
        if (x->known && x->rec.state != HV_LS_RELEASED && !strcmp(x->rec.generation, name)) return 1;
    }
    return 0;
}

static int orphans_left;

/* §7 step 5 for one released slot: q is its quiet check (1 quiet, 0 a
 * process has its identity, -1 unknown). One that is not quiet is fenced
 * with a fresh generation (REFENCE) and settled on evidence. If that fence
 * cannot be recorded, the slot is kept out of allocation in memory
 * (quiet_owed) and the schedule checks it again: after an unknown check (1)
 * a later quiet one clears it, but once a process was seen (2) only the
 * recorded fence does, so the slot is released again only through the full
 * reclamation, never on one quiet reading (the #74 review, 2027-01-02).
 * Under LL. */
static void refence_unless_quiet(int s, int q)
{
    HvLedgerSlot *x = &G.L.slot[s];
    if (!x->known || x->rec.state != HV_LS_RELEASED) return;
    if (q == 1 && x->quiet_owed != 2) {
        x->quiet_owed = 0;
        return;
    }
    if (x->quiet_owed == 2) q = 0;   /* a process was seen: the fence is still owed */
    HvSlotRec n = x->rec;
    n.state = HV_LS_FENCED;
    char why[200];
    if (hv_ledger_commit(&G.L, s, HV_LT_REFENCE, &n, why, sizeof why) != -1) {
        x->quiet_owed = 0;
        hv_log("slot ledger: a released slot is not quiet; fenced", "\"slot\":%d,\"check\":\"%s\"", s,
               q == 0 ? "process" : "unknown");
        settle(s, 0, HV_LF_RECOVERY);
    } else {
        x->quiet_owed = q == 0 ? 2 : 1;
        write_failures++;
        hv_log("slot ledger: a released slot is not quiet and its fence cannot be recorded; it stays unavailable",
               "\"slot\":%d,\"check\":\"%s\"", s, q == 0 ? "process" : "unknown");
    }
}

/* The backend's quiet check for slot s alone (as in reconcile's step 5):
 * 1, 0 or -1. A slot beyond vm.slots, or a backend without the check, is not
 * checked (1), as in reconcile. */
static int slot_quiet(int s)
{
    if (!G.be->quiet || s >= G.c->vm.slots) return 1;
    signed char *q = malloc((size_t)s + 1);
    if (!q) return -1;
    G.be->quiet(G.c, s + 1, q);
    int r = q[s];
    free(q);
    return r;
}

/* After recovery, before serving (§7 steps 4-6):
 *   6. every per-VM resource no outstanding generation names is ended
 *      (never mapped to a slot); one that cannot be ended refuses service;
 *   4. every outstanding generation is settled on evidence: gone ->
 *      released, otherwise fenced (recovery); the re-probe schedule is the
 *      scheduler's (§8);
 *   5. every released slot is confirmed quiet (no process with its
 *      identity, whatever ran during any interval without the ledger): one
 *      that is not, or cannot be checked, is fenced with a fresh generation
 *      (REFENCE) and probed.
 * Returns the slots left fenced. */
int hv_priv_ledger_reconcile(void)
{
    pthread_mutex_lock(&LL);
    may_block = 1;   /* startup, before serving: nothing else is waiting */
    orphans_left = G.open && G.be->orphans ? G.be->orphans(G.c, named, NULL) : 0;
    int fenced = 0;
    for (int s = 0; G.open && s < G.L.m.slot_count; s++)
        if (G.L.slot[s].known && G.L.slot[s].rec.state != HV_LS_RELEASED) {
            settle(s, 0, HV_LF_RECOVERY);
            owe_fence(s, HV_LF_RECOVERY);        /* only if a write failed */
        }
    /* Step 5 from one process-table snapshot, taken after step 4: a scan per
     * slot made the start O(slots x processes) (seconds before serving on a
     * busy host). Nothing runs as a slot identity in between that a later
     * scan would see and this one not: no VM starts before serving. */
    int nq = G.open && G.be->quiet ? (G.L.m.slot_count < G.c->vm.slots ? G.L.m.slot_count : G.c->vm.slots) : 0;
    signed char *qs = nq > 0 ? malloc((size_t)nq) : NULL;
    if (qs) G.be->quiet(G.c, nq, qs);
    for (int s = 0; G.open && s < G.L.m.slot_count; s++) {
        HvLedgerSlot *x = &G.L.slot[s];
        if (x->known && x->rec.state == HV_LS_RELEASED && s < nq)
            refence_unless_quiet(s, qs ? qs[s] : -1);   /* no memory for the snapshot: unknown, fenced */
        if (x->known && x->uncertain) (void)hv_ledger_rewrite(&G.L, s, NULL, 0);
        fenced += !x->known || !hv_ledger_allocatable(x->rec.state) || x->uncertain || x->fence_owed;
    }
    free(qs);
    may_block = 0;
    pthread_mutex_unlock(&LL);
    return fenced;
}

int hv_priv_ledger_ok(HvErr *e)
{
    if (orphans_left) {
        hv_err_set(e, HV_FAILED, "ledger_ambiguous",
                   "%d per-VM resource(s) outside the ledger could not be ended; resolve them (docs/runbook.md)",
                   orphans_left);
        return -1;
    }
    return 0;
}

/* ── the re-probe schedule (§8) ─────────────────────────────────────────── */

typedef struct {
    int inflight;
    uint64_t attempt;          /* the id of the attempt in flight, or of the last one */
    uint64_t next_ms, backoff_ms, since_ms;
    uint32_t attempts;
    int last;                  /* HV_EV_*, or 2: none yet */
} Sched;
static Sched *SCH;
static int NSCH;
static uint64_t attempt_seq;   /* attempt ids: never reused (the formal/ledger model's binding) */

static Sched *sched(int s)
{
    if (s >= NSCH) {
        Sched *p = realloc(SCH, (size_t)G.L.cap * sizeof *p);
        if (!p) return NULL;
        memset(p + NSCH, 0, (size_t)(G.L.cap - NSCH) * sizeof *p);
        for (int i = NSCH; i < G.L.cap; i++) p[i].last = 2;
        SCH = p;
        NSCH = G.L.cap;
    }
    return &SCH[s];
}

/* A slot the schedule works on: fenced with a known generation, releasing,
 * or uncertain. An unknown generation is the operator's (§7, §10). */
static int wants_probe(int s)
{
    const HvLedgerSlot *x = &G.L.slot[s];
    return x->known && (x->uncertain || x->quiet_owed || x->fence_owed || x->rec.state == HV_LS_FENCED ||
                        x->rec.state == HV_LS_RELEASING);
}

int hv_priv_ledger_due(uint64_t now_ms, HvProbe *out, int max)
{
    pthread_mutex_lock(&LL);
    int n = 0;
    for (int s = 0; G.open && s < G.L.m.slot_count && n < max; s++) {
        Sched *k = sched(s);
        if (!k || !wants_probe(s)) {
            if (k) k->since_ms = 0, k->backoff_ms = 0, k->attempts = 0;
            continue;
        }
        if (!k->since_ms) k->since_ms = now_ms;
        if (k->inflight || now_ms < k->next_ms) continue;
        HvLedgerSlot *x = &G.L.slot[s];
        /* Writes only: no evidence needed, done here on the loop. */
        if (x->uncertain) {
            (void)hv_ledger_rewrite(&G.L, s, NULL, 0);
            continue;
        }
        if (x->fence_owed) {
            /* The owed fence first (no probe until it is durable); the
             * probes' backoff while it keeps failing. */
            if (retry_owed_fence(s)) {
                k->backoff_ms = k->backoff_ms ? k->backoff_ms * 2 : 1000;
                if (k->backoff_ms > 30000) k->backoff_ms = 30000;
                k->next_ms = now_ms + k->backoff_ms;
            } else {
                k->backoff_ms = 0;
                k->next_ms = now_ms;             /* fenced now: probed from the next round */
            }
            continue;
        }
        if (x->rec.state == HV_LS_RELEASING || x->quiet_owed) {
            /* The release completes (T7), then §7 step 5 as at startup: a
             * runner without the ledger may have used the slot since its
             * evidence held (a restart in between, the released write
             * failing then). Both under LL: no admission between them. The
             * quiet check runs only once the slot is released; a slot still
             * failing is retried with the probes' backoff. */
            if (x->rec.state == HV_LS_RELEASING) release(s);
            if (x->rec.state == HV_LS_RELEASED) refence_unless_quiet(s, slot_quiet(s));
            if (x->rec.state == HV_LS_RELEASING || x->quiet_owed) {
                k->backoff_ms = k->backoff_ms ? k->backoff_ms * 2 : 1000;
                if (k->backoff_ms > 30000) k->backoff_ms = 30000;
                k->next_ms = now_ms + k->backoff_ms;
            }
            continue;
        }
        /* At most one probe per (s, g) in flight; the result is applied only
         * to the same generation and seq. */
        k->inflight = 1;
        k->attempts++;
        k->attempt = ++attempt_seq;
        out[n].attempt = k->attempt;
        out[n].slot = s;
        out[n].rec = x->rec;
        out[n].ev = HV_EV_UNKNOWN;
        n++;
    }
    pthread_mutex_unlock(&LL);
    return n;
}

void hv_priv_ledger_probe_run(HvProbe *p) { p->ev = evidence_for(&p->rec, 1); }

void hv_priv_ledger_probe_done(HvProbe *p, uint64_t now_ms)
{
    pthread_mutex_lock(&LL);
    int s = p->slot;
    Sched *k = s >= 0 && s < G.L.m.slot_count ? sched(s) : NULL;
    /* Bound to its attempt, and to the generation and seq it probed: a
     * result for any other is stale and discarded. */
    int current = k && k->inflight && k->attempt == p->attempt;
    if (current) k->inflight = 0;
    HvLedgerSlot *x = k ? &G.L.slot[s] : NULL;
    if (!current || !x || !x->known || strcmp(x->rec.generation, p->rec.generation) || x->rec.seq != p->rec.seq) {
        stale_results++;           /* another generation or write since: discarded */
    } else {
        k->last = p->ev;
        settle_ev(s, 0, HV_LF_RECOVERY, 1, p->ev);
        if (p->ev == HV_EV_GONE) {
            k->backoff_ms = 0;
        } else {
            /* 1 s, doubling, capped at 30 s; never stops (§8). */
            k->backoff_ms = k->backoff_ms ? k->backoff_ms * 2 : 1000;
            if (k->backoff_ms > 30000) k->backoff_ms = 30000;
        }
        k->next_ms = now_ms + k->backoff_ms;
    }
    pthread_mutex_unlock(&LL);
}

int hv_priv_ledger_probe_now(int slot)
{
    pthread_mutex_lock(&LL);
    int rc = -1;
    if (G.open && slot >= 0 && slot < G.L.m.slot_count && wants_probe(slot)) {
        Sched *k = sched(slot);
        if (k) {
            k->next_ms = 0;
            k->backoff_ms = 0;
            rc = 0;
        }
    }
    pthread_mutex_unlock(&LL);
    return rc;
}

static const char *ev_name(int ev)
{
    return ev == HV_EV_GONE ? "gone" : ev == HV_EV_ALIVE ? "alive" : ev == HV_EV_UNKNOWN ? "unknown" : "none";
}

void hv_priv_ledger_health(ShJsonWriter *w, uint64_t now_ms)
{
    pthread_mutex_lock(&LL);
    sh_json_write_object_start(w);
    sh_json_write_kv_int(w, "slot_count", G.open ? G.L.m.slot_count : 0);
    sh_json_write_kv_int(w, "used", G.open ? hv_ledger_used(&G.L) : 0);
    sh_json_write_kv_int(w, "ambiguous", G.open ? hv_ledger_ambiguous(&G.L) : 0);
    int inflight = 0;
    sh_json_write_key(w, "fenced");
    sh_json_write_array_start(w);
    for (int s = 0; G.open && s < G.L.m.slot_count; s++) {
        const HvLedgerSlot *x = &G.L.slot[s];
        int unknown = !x->known;
        if (!unknown && !wants_probe(s)) continue;
        Sched *k = sched(s);
        if (k && k->inflight) inflight++;
        sh_json_write_object_start(w);
        sh_json_write_kv_int(w, "slot", s);
        sh_json_write_kv_string(w, "state", unknown ? "fenced" : hv_ledger_state_name(x->rec.state));
        if (unknown) {
            sh_json_write_kv_null(w, "generation");
            sh_json_write_kv_string(w, "why", x->why);
            sh_json_write_kv_bool(w, "operator_recovery", 1);
        } else {
            sh_json_write_kv_string(w, "generation", x->rec.generation);
            sh_json_write_kv_bool(w, "uncertain", x->uncertain);
            sh_json_write_kv_bool(w, "fence_owed", x->fence_owed != 0);
        }
        if (k) {
            sh_json_write_kv_int(w, "age_s", k->since_ms ? (int64_t)((now_ms - k->since_ms) / 1000) : 0);
            sh_json_write_kv_int(w, "attempts", k->attempts);
            sh_json_write_kv_int(w, "next_in_s", k->next_ms > now_ms ? (int64_t)((k->next_ms - now_ms) / 1000) : 0);
            sh_json_write_kv_string(w, "last", ev_name(k->last));
            sh_json_write_kv_bool(w, "in_flight", k->inflight);
        }
        sh_json_write_object_end(w);
    }
    sh_json_write_array_end(w);
    sh_json_write_kv_int(w, "in_flight", inflight);
    sh_json_write_kv_int(w, "stale_results", (int64_t)stale_results);
    sh_json_write_kv_int(w, "write_failures", (int64_t)write_failures);
    sh_json_write_kv_bool(w, "orphans_unresolved", orphans_left != 0);
    sh_json_write_kv_bool(w, "draining", draining);
    sh_json_write_kv_bool(w, "pool_reclaim_auto", hv_pool_reclaim_auto());
    sh_json_write_object_end(w);
    pthread_mutex_unlock(&LL);
}

/* ── the ledger admin commands (§9, §10), with the runner stopped ──────── */

#ifdef __APPLE__
#include <libproc.h>
#endif

/* ADMIN.log: every use, appended and flushed (§10). */
static void admin_log(const char *cmd, const char *detail, const char *result)
{
    if (G.L.dfd < 0) return;
    int fd = openat(G.L.dfd, "ADMIN.log", O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return;
    char line[2048];
    int k = snprintf(line, sizeof line, "{\"at\":%.3f,\"uid\":%d,\"command\":\"%s\",\"detail\":\"%s\",\"result\":\"%s\"}\n",
                     hv_wall(), (int)getuid(), cmd, detail, result);
    if (k > 0 && (size_t)k < sizeof line) (void)!write(fd, line, (size_t)k);
    (void)hv_ledger_flush(fd);
    close(fd);
}

/* Another process running the runner's executable (a runner, or a gated
 * child that may still be root), apart from this one and its own children. */
static int other_runner_process(void)
{
    char self[4096];
    if (!realpath(G.c->exe, self)) return 1;
#ifdef __APPLE__
    int n = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (n <= 0) return 1;
    pid_t *p = calloc((size_t)n / sizeof(pid_t) + 64, sizeof *p);
    if (!p) return 1;
    n = proc_listpids(PROC_ALL_PIDS, 0, p, n + 64 * (int)sizeof(pid_t));
    int found = 0;
    for (int i = 0; i < n / (int)sizeof(pid_t) && !found; i++) {
        if (p[i] <= 0 || p[i] == getpid()) continue;
        char path[PROC_PIDPATHINFO_MAXSIZE];
        struct proc_bsdinfo bi;
        if (proc_pidpath(p[i], path, sizeof path) <= 0) continue;
        if (proc_pidinfo(p[i], PROC_PIDTBSDINFO, 0, &bi, sizeof bi) == (int)sizeof bi && (pid_t)bi.pbi_ppid == getpid())
            continue;
        found = !strcmp(path, self);
    }
    free(p);
    return found;
#else
    DIR *d = opendir("/proc");
    if (!d) return 1;
    int found = 0;
    struct dirent *de;
    while (!found && (de = readdir(d))) {
        if (de->d_name[0] < '1' || de->d_name[0] > '9') continue;
        pid_t pid = (pid_t)atoi(de->d_name);
        if (pid == getpid()) continue;
        char lp[64], path[4096], st[512];
        snprintf(lp, sizeof lp, "/proc/%d/exe", (int)pid);
        ssize_t k = readlink(lp, path, sizeof path - 1);
        if (k <= 0) continue;
        path[k] = 0;
        if (strcmp(path, self)) continue;
        snprintf(lp, sizeof lp, "/proc/%d/stat", (int)pid);
        int fd = open(lp, O_RDONLY | O_CLOEXEC);
        ssize_t r = fd >= 0 ? read(fd, st, sizeof st - 1) : -1;
        if (fd >= 0) close(fd);
        int ppid = -1;
        if (r > 0) {
            st[r] = 0;
            char *rp = strrchr(st, ')');
            if (rp) sscanf(rp + 2, "%*c %d", &ppid);
        }
        if (ppid == (int)getpid()) continue;
        found = 1;
    }
    closedir(d);
    return found;
#endif
}

/* §10's quiet host, checked by the tool itself; why names the first failure. */
static int host_quiescent(char *why, size_t n)
{
    if (other_runner_process()) return snprintf(why, n, "another process runs the runner's executable"), 0;
    for (int s = 0; s < G.L.m.slot_count; s++) {
        const HvLedgerSlot *x = &G.L.slot[s];
        if (x->known && x->rec.has_process && hv_ledger_pid_evidence(&x->rec) != HV_EV_GONE)
            return snprintf(why, n, "slot %d's recorded process may still exist", s), 0;
    }
#ifdef __linux__
    if (G.c->system && !G.c->cgroup_vms[0])
        return snprintf(why, n, "the per-VM cgroup subtree is unknown: cannot check it is empty"), 0;
    if (G.c->cgroup_vms[0]) {
        char vms[700];
        snprintf(vms, sizeof vms, "/sys/fs/cgroup/%s", G.c->cgroup_vms);
        DIR *d = opendir(vms);
        if (!d && errno != ENOENT) return snprintf(why, n, "cannot list %s", vms), 0;
        struct dirent *de;
        while (d && (de = readdir(d))) {
            if (de->d_name[0] == '.' || de->d_type != DT_DIR) continue;
            char p[1000], buf[256];
            snprintf(p, sizeof p, "%s/%s/cgroup.events", vms, de->d_name);
            int fd = open(p, O_RDONLY | O_CLOEXEC);
            ssize_t r = fd >= 0 ? read(fd, buf, sizeof buf - 1) : -1;
            if (fd >= 0) close(fd);
            if (r > 0) buf[r] = 0;
            if (r <= 0 || !strstr(buf, "populated 0")) {
                closedir(d);
                return snprintf(why, n, "per-VM cgroup %s is populated or unreadable", de->d_name), 0;
            }
        }
        if (d) closedir(d);
    }
    if (!strcmp(G.c->vm.isolation, "jailer") && G.c->vm.jail_uid_count > 0) {
        int nu = G.c->vm.jail_uid_count;
        signed char *q = malloc((size_t)nu);
        if (!q) return snprintf(why, n, "out of memory checking the slot uids"), 0;
        hv_uids_quiet((uid_t)G.c->vm.jail_uid_base, nu, q);
        for (int i = 0; i < nu; i++)
            if (q[i] != 1) {
                snprintf(why, n, "%s slot uid %d", q[i] == 0 ? "a process runs as" : "cannot check", G.c->vm.jail_uid_base + i);
                free(q);
                return 0;
            }
        free(q);
    }
#endif
#ifdef __APPLE__
    /* Only for the sandbox's pool: a dev runner (isolation none) never
     * touches the pool accounts. */
    for (int i = 0; !strcmp(G.c->vm.isolation, "sandbox") && i < G.c->vm.sandbox_uid_count; i++) {
        uid_t u = (uid_t)(G.c->vm.sandbox_uid_base + i);
        int k = 0;
        if (hv_pool_snapshot(u, NULL, 0, &k) != 0 || k != 0)
            return snprintf(why, n, "pool uid %u has a process (or cannot be enumerated)", (unsigned)u), 0;
        /* The pool domain torn down now, always afresh (no earlier
         * teardown is reused: a process may have run since), then a
         * complete enumeration with no process of the pool uid. */
        const char *g = i < G.L.m.slot_count && G.L.slot[i].known ? G.L.slot[i].rec.generation : "-";
        if (hv_pool_bootout(G.c, i, g, (uint32_t)u, "admin") != HV_BOOTOUT_TORN_DOWN)
            return snprintf(why, n, "pool uid %u's domain is not torn down", (unsigned)u), 0;
        k = 0;
        if (hv_pool_snapshot(u, NULL, 0, &k) != 0 || k != 0)
            return snprintf(why, n, "pool uid %u has a process after its teardown (or cannot be enumerated)",
                            (unsigned)u), 0;
    }
    /* As the sequencer: 0.5 s for launchd to drop the domains, then the final
     * observation, a second complete, empty enumeration of every pool uid. */
    if (!strcmp(G.c->vm.isolation, "sandbox") && G.c->vm.sandbox_uid_count > 0) {
        hv_pool_settle();
        for (int i = 0; i < G.c->vm.sandbox_uid_count; i++) {
            uid_t u = (uid_t)(G.c->vm.sandbox_uid_base + i);
            int k = 0;
            if (hv_pool_snapshot(u, NULL, 0, &k) != 0 || k != 0)
                return snprintf(why, n, "pool uid %u has a process after the settle (or cannot be enumerated)",
                                (unsigned)u), 0;
        }
    }
#endif
    return 1;
}

static void print_rec(FILE *out, int s)
{
    static const char *const FR[] = {"", "recovery", "teardown", "migration", "write_failure"};
    const HvLedgerSlot *x = &G.L.slot[s];
    if (!x->known) {
        fprintf(out, "{\"slot\":%d,\"state\":\"fenced\",\"generation\":null,\"why\":\"%s\"}\n", s, x->why);
        return;
    }
    const HvSlotRec *r = &x->rec;
    fprintf(out, "{\"slot\":%d,\"state\":\"%s\",\"generation\":\"%s\",\"seq\":%llu,\"owner\":\"%s\",\"fence\":%s%s%s%s}\n",
            s, hv_ledger_state_name(r->state), r->generation, (unsigned long long)r->seq, r->owner_id,
            r->state == HV_LS_FENCED ? "\"" : "null", r->state == HV_LS_FENCED ? FR[r->fence] : "",
            r->state == HV_LS_FENCED ? "\"" : "", x->uncertain ? ",\"uncertain\":true" : "");
}

/* A --generation argument: "unknown", or a generation's characters only
 * (it is written into ADMIN.log's JSON and compared, never parsed). */
static int gen_arg_ok(const char *g)
{
    size_t n = strlen(g);
    return n > 0 && n <= 64 && strspn(g, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_") == n;
}

int hv_priv_ledger_admin(int argc, char **argv, FILE *out, HvErr *e)
{
    const char *cmd = argc > 0 ? argv[0] : "";
    int require_empty = 0, confirmed = 0, quiescent = 0, slot = -1;
    const char *gen = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--require-empty")) require_empty = 1;
        else if (!strcmp(argv[i], "--operator-confirmed")) confirmed = 1;
        else if (!strcmp(argv[i], "--host-quiescent")) quiescent = 1;
        else if (!strcmp(argv[i], "--generation") && i + 1 < argc && gen_arg_ok(argv[i + 1])) gen = argv[++i];
        else if (slot < 0 && argv[i][0] >= '0' && argv[i][0] <= '9' && strlen(argv[i]) <= 6 &&
                 strspn(argv[i], "0123456789") == strlen(argv[i]))
            slot = (int)strtol(argv[i], NULL, 10);
        else {
            hv_err_set(e, HV_USAGE, "usage", "unknown argument %s", argv[i]);
            return -1;
        }
    }
    if (!strcmp(cmd, "status") && !require_empty) {
        if (ledger_open_mode(HV_LEDGER_INSPECT, e) != 0) return -1;
        static const char *const MS[] = {"", "migrating", "initialized", "rolled_back"};
        fprintf(out, "{\"marker\":\"%s\",\"slot_count\":%d,\"used\":%d,\"ambiguous\":%d,\"stale_tmp\":%d}\n",
                MS[G.L.m.state], G.L.m.slot_count, hv_ledger_used(&G.L), hv_ledger_ambiguous(&G.L), G.L.stale_tmp);
        for (int s = 0; s < G.L.m.slot_count; s++)
            if (!G.L.slot[s].known || G.L.slot[s].rec.state != HV_LS_RELEASED || G.L.slot[s].uncertain) print_rec(out, s);
        hv_ledger_close(&G.L);
        return 0;
    }
    if (geteuid() != 0 && G.c && G.c->system) {
        hv_err_set(e, HV_PRIV, "not_root", "ledger %s needs root", cmd);
        return -1;
    }
    if (!strcmp(cmd, "status")) {         /* --require-empty: §9 step 3 */
        if (!confirmed) {
            hv_err_set(e, HV_USAGE, "usage", "--require-empty needs --operator-confirmed");
            return -1;
        }
        if (ledger_open_mode(HV_LEDGER_ADMIN, e) != 0) return -1;   /* the lock: no runner can run */
        char why[300] = "";
        int ok = hv_ledger_ambiguous(&G.L) == 0;
        if (!ok) snprintf(why, sizeof why, "a slot's generation is unknown");
        for (int s = 0; ok && s < G.L.m.slot_count; s++)
            if (G.L.slot[s].uncertain || G.L.slot[s].rec.state != HV_LS_RELEASED)
                ok = 0, snprintf(why, sizeof why, "slot %d is not released", s);
        if (ok) ok = host_quiescent(why, sizeof why);
        int rc = -1;
        if (ok && hv_ledger_mark_rolled_back(&G.L, why, sizeof why) == 0) rc = 0;
        admin_log("status --require-empty --operator-confirmed", why, rc == 0 ? "rolled_back" : "refused");
        hv_ledger_close(&G.L);
        if (rc != 0) hv_err_set(e, HV_REFUSED, "not_empty", "rollback refused: %s", why);
        else fprintf(out, "{\"ok\":true,\"marker\":\"rolled_back\"}\n");
        return rc;
    }
    if (!strcmp(cmd, "release")) {        /* §10 */
        if (slot < 0 || !gen) {
            hv_err_set(e, HV_USAGE, "usage", "ledger release SLOT --generation G [--host-quiescent]");
            return -1;
        }
        if (ledger_open_mode(HV_LEDGER_ADMIN, e) != 0) return -1;
        char why[300] = "", detail[400];
        int rc = -1;
        if (slot >= G.L.m.slot_count) {
            snprintf(why, sizeof why, "no slot %d", slot);
        } else if (!G.L.slot[slot].known) {
            /* Generation unknown: only on a quiet host, and only through quarantine. */
            if (strcmp(gen, "unknown")) snprintf(why, sizeof why, "slot %d's generation is unknown: use --generation unknown", slot);
            else if (!quiescent) snprintf(why, sizeof why, "an unknown generation needs --host-quiescent");
            else if (host_quiescent(why, sizeof why) && hv_ledger_quarantine_reset(&G.L, slot, why, sizeof why) == 0)
                rc = 0, snprintf(why, sizeof why, "host quiescent; the record quarantined");
        } else if (strcmp(G.L.slot[slot].rec.generation, gen)) {
            snprintf(why, sizeof why, "slot %d has generation %s", slot, G.L.slot[slot].rec.generation);
        } else if (G.L.slot[slot].rec.state == HV_LS_RELEASED && !G.L.slot[slot].uncertain) {
            rc = 0, snprintf(why, sizeof why, "already released");
        } else {
            operator_call = 1;
            int ev = evidence_for(&G.L.slot[slot].rec, 1);
            operator_call = 0;
            if (ev != HV_EV_GONE && quiescent && host_quiescent(why, sizeof why)) ev = HV_EV_GONE;
            else if (ev != HV_EV_GONE && !why[0])
                snprintf(why, sizeof why, "the evidence is %s", ev == HV_EV_ALIVE ? "alive" : "unknown");
            if (ev == HV_EV_GONE) {
                settle_ev(slot, 0, HV_LF_RECOVERY, 1, HV_EV_GONE);
                if (G.L.slot[slot].rec.state == HV_LS_RELEASED && !G.L.slot[slot].uncertain)
                    rc = 0, snprintf(why, sizeof why, quiescent ? "released (host quiescent)" : "released on evidence");
                else snprintf(why, sizeof why, "the release was not durable");
            }
        }
        snprintf(detail, sizeof detail, "slot %d generation %s%s: %s", slot, gen, quiescent ? " --host-quiescent" : "", why);
        admin_log("release", detail, rc == 0 ? "released" : "refused");
        hv_ledger_close(&G.L);
        if (rc != 0) hv_err_set(e, HV_REFUSED, "not_released", "%s", why);
        else fprintf(out, "{\"ok\":true,\"slot\":%d,\"detail\":\"%s\"}\n", slot, why);
        return rc;
    }
    hv_err_set(e, HV_USAGE, "usage", "ledger status [--require-empty --operator-confirmed] | release SLOT --generation G [--host-quiescent] | probe SLOT | drain");
    return -1;
}
