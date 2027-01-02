/*
 * pool_reclaim.c - the macOS termination protocol for a slot's pool uid
 * (docs/proposals/2026-12-30-slot-ledger.md §12.2, §12.3), on the privileged
 * side. macOS evidence is protocol-backed: an ordered set of runner-checked
 * steps resting on trusted launchd behaviour (§12.1), not kernel-backed.
 *
 * AUTOMATIC RELEASE (Mark, 2027-01-02, accepting the §12.4 window-1
 * evidence, for candidate qualification; production keeps its qualified
 * release until this is qualified and approved). Every caller acts: the
 * scheduler's probes, the startup pass and an operator's `ledger release`
 * run the same steps and need the same evidence before a slot is released:
 *   1. the helper of this generation terminated (its recorded identity gone);
 *   2. `launchctl bootout user/U` torn down (exit 0, the domain absent
 *      included), retried only for launchd's transient "tearing down" result,
 *      every 100 ms, within a hard 2 s monotonic budget for the whole
 *      teardown (each run bounded by what is left of it; Mark's L6
 *      decision, 2027-01-02);
 *   3. a complete process enumeration with no process of U;
 *   4. 0.5 s for launchd to drop the domain, then a second complete, empty
 *      enumeration (the final observation).
 * Anything else (a live or ambiguous helper, a failed, timed-out or
 * unrecognized teardown, the deadline, an incomplete enumeration, a
 * remaining process) keeps the fence. Bootout is not what ends a VM: the
 * Virtualization service runs in the helper's process-scoped launchd domain
 * and ends with the helper (window 1); bootout removes the per-user agents
 * the helper's lookups started, and the empty enumerations (3, 4) are the
 * final observation. This evidence is protocol-backed, resting on launchd's and
 * the kernel's process accounting (§12.1), not kernel-enforced containment.
 * The switch is a build setting, never a configuration key: off (0) by
 * default, on main and in every ordinary release; on (1) only in a
 * qualification candidate built with POOL_RECLAIM_AUTO=1 (runner/Makefile;
 * the release workflow's candidate input, Mark's M3 decision of
 * 2027-01-02). At 0 the scheduler and startup observe only. The runner
 * reports it (`hull-vm-runner build-config`, the startup log), and the
 * release records it in BUILD-CONFIG, under the artifacts' attestation.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <errno.h>
#include <time.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __APPLE__
#include <libproc.h>
#endif

#ifndef HV_POOL_RECLAIM_AUTO
#define HV_POOL_RECLAIM_AUTO 0     /* off unless the build says otherwise (runner/Makefile) */
#endif
#if HV_POOL_RECLAIM_AUTO != 0 && HV_POOL_RECLAIM_AUTO != 1
#error "HV_POOL_RECLAIM_AUTO is 0 or 1"
#endif
#define BOOTOUT_RETRY_MS 100       /* the interval between "tearing down" retries */
#define BOOTOUT_BUDGET_MS 2000     /* the whole teardown, from its first attempt (monotonic) */
/* After a teardown, launchd drops the domain asynchronously, and a helper
 * started meanwhile fails in Virtualization.framework ("Domain is tearing
 * down"). Production 0002a4c waits this long after a bootout before the uid
 * is used again (confine.c SB_DOMAIN_SETTLE_US). It is a bound observed on
 * macOS 26, not a signal from launchd: a VM that still meets a tearing-down
 * domain fails to start and its slot is fenced and reclaimed again. */
#define DOMAIN_SETTLE_MS 500

#ifdef HV_FAULT_HOOKS
/* Test builds only (tests/check_fault_hooks.sh checks the runner has none):
 * §12.4's teardown and enumeration cases.
 *   hv_pool_fault_launchctl replaces one `launchctl bootout` run: it returns
 *     1 with *status (a wait status), *timed_out and *out (its output) set,
 *     or 0 to run the real command. attempt counts from 1 within one
 *     teardown; budget_ms is the bound the run was given (what is left of
 *     the teardown's budget). The classification, the retry, the budget and
 *     the audit stay real.
 *   hv_pool_fault_account: 0 accepts a uid as a pool account without the
 *     account checks (unit tests have no pool accounts), -2 keeps them.
 *   hv_pool_fault_snapshot returns the snapshot's count (>= 0), -1 for an
 *     incomplete enumeration, or -2 for the real call. */
int (*hv_pool_fault_launchctl)(uint32_t uid, int attempt, int budget_ms, int *status, int *timed_out,
                               const char **out);
int (*hv_pool_fault_account)(uid_t u);
int (*hv_pool_fault_snapshot)(uid_t u);
#endif
#define POOL_PREFIX "_hullvm"

/* ── U: only from configuration and the record (§12.2) ──────────────────── */

static int pool_account_checks(uid_t u, const struct passwd *pw, char *why, size_t n);

/* §12.2's account checks, whatever the range: uid u is a dedicated pool
 * account (nonzero, _hullvm*, shell /usr/bin/false, primary gid = uid), not
 * an interactive user (no staff or admin membership, not the console). */
static int pool_account_ok(uid_t u, char *why, size_t n)
{
#ifdef HV_FAULT_HOOKS
    if (hv_pool_fault_account && u != 0 && hv_pool_fault_account(u) == 0) return 0;
#endif
    if (u == 0) return snprintf(why, n, "uid 0 is not a pool account"), -1;
    /* On any thread (the scheduler's probes run on workers, beside launches
     * that look the same accounts up): the reentrant lookups, into storage
     * this call owns and frees on every path. */
    HvPw a = {0};
    int lr = hv_getpwuid(u, &a);
    if (lr != 0)
        return snprintf(why, n, lr > 0 ? "uid %u has no account" : "uid %u: the account lookup failed",
                        (unsigned)u), -1;
    int rc = pool_account_checks(u, &a.pw, why, n);
    hv_pw_free(&a);
    return rc;
}

static int pool_account_checks(uid_t u, const struct passwd *pw, char *why, size_t n)
{
    if (!pw->pw_name || !pw->pw_shell || strncmp(pw->pw_name, POOL_PREFIX, strlen(POOL_PREFIX)) ||
        strcmp(pw->pw_shell, "/usr/bin/false") || pw->pw_gid != (gid_t)u)
        return snprintf(why, n, "uid %u is not a " POOL_PREFIX "* pool account", (unsigned)u), -1;
    /* Not an interactive user: no staff or admin membership, not the console.
     * getgrouplist fills the caller's array (bounded: more than 64 groups
     * fails, and fails closed). A group that does not exist cannot be a
     * membership; a group lookup that fails refuses. */
#ifdef __APPLE__
    int groups[64], ng = 64;                 /* macOS declares int */
    if (getgrouplist(pw->pw_name, (int)pw->pw_gid, groups, &ng) < 0 || ng < 0 || ng > 64)
#else
    gid_t groups[64];
    int ng = 64;
    if (getgrouplist(pw->pw_name, pw->pw_gid, groups, &ng) < 0 || ng < 0 || ng > 64)
#endif
        return snprintf(why, n, "uid %u: cannot list its groups", (unsigned)u), -1;
    static const char *const interactive[] = {"staff", "admin"};
    for (int k = 0; k < 2; k++) {
        HvGr g = {0};
        int gr = hv_getgrnam(interactive[k], &g);
        if (gr < 0) return snprintf(why, n, "uid %u: the %s group lookup failed", (unsigned)u, interactive[k]), -1;
        if (gr > 0) continue;
        gid_t gid = g.gr.gr_gid;
        hv_gr_free(&g);
        for (int i = 0; i < ng; i++)
            if ((gid_t)groups[i] == gid)
                return snprintf(why, n, "uid %u is a member of %s", (unsigned)u, interactive[k]), -1;
    }
    struct stat st;
    if (stat("/dev/console", &st) == 0 && st.st_uid == u)
        return snprintf(why, n, "uid %u is the console user", (unsigned)u), -1;
    return 0;
}

int hv_pool_uid_ok(const HvConfig *c, int slot, uint32_t rec_uid, char *why, size_t n)
{
    uint64_t u64 = (uint64_t)c->vm.sandbox_uid_base + (uint64_t)slot;
    if (slot < 0 || slot >= c->vm.sandbox_uid_count || u64 == 0 || u64 > 0x7fffffffu)
        return snprintf(why, n, "slot %d is outside the pool", slot), -1;
    uid_t u = (uid_t)u64;
    if (rec_uid != (uint32_t)u) return snprintf(why, n, "the record's uid %u is not uid_base + slot", rec_uid), -1;
    return pool_account_ok(u, why, n);
}

/* ── the teardown and its classification ────────────────────────────────── */

static const char *const BOOTOUT_NAME[] = {"torn_down", "tearing_down", "failed"};

static void sleep_ms(unsigned ms)
{
    struct timespec t = {(time_t)(ms / 1000), (long)(ms % 1000) * 1000000L};
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {}
}

void hv_pool_settle(void) { sleep_ms(DOMAIN_SETTLE_MS); }

/* One `launchctl bootout user/U` bounded by deadline (hv_now_ms), classified
 * and audited (§12.2). Past it the run is killed (its process group,
 * SIGKILL) and reaped by hv_run: the wrapper's timeout (status -1,
 * timed_out), never launchctl's exit status. */
static int bootout_once(int slot, const char *gen, uint32_t uid, const char *caller, int attempt,
                        uint64_t deadline)
{
    uint64_t now0 = hv_now_ms();
    int budget_ms = deadline > now0 ? (int)(deadline - now0) : 0;
    char dom[32];
    snprintf(dom, sizeof dom, "user/%u", (unsigned)uid);
    int st = 0, timed_out = 0, ran = 0;
    char *out = NULL;
    size_t on = 0;
    double t0 = hv_wall();
    int hooked = 0;
#ifdef HV_FAULT_HOOKS
    const char *fo = NULL;
    if (hv_pool_fault_launchctl && hv_pool_fault_launchctl(uid, attempt, budget_ms, &st, &timed_out, &fo) == 1) {
        hooked = ran = 1;
        out = hv_strdup(fo ? fo : "");
        on = out ? strlen(out) : 0;
    }
#endif
    if (!hooked) {
        const char *argv[] = {"/bin/launchctl", "bootout", dom, NULL};
        const char *envp[] = {"PATH=/usr/bin:/bin", NULL};
        HvSpawn sp = {.argv = argv, .envp = envp, .cwd = "/", .deadline_ms = deadline, .out_max = 4096,
                      .stdout_fd = -1};
        ran = hv_run(&sp, &st, &out, &on) == 0;
        /* hv_run reports its own bound as status -1, never a wait status. */
        if (ran && st == -1) timed_out = 1;
    }
    int cls = hv_ledger_bootout_classify(ran, timed_out, st, out, out ? on : 0);
    char esc[600];
    size_t k = 0;
    for (size_t i = 0; out && i < on && k + 2 < sizeof esc; i++) {
        unsigned char ch = (unsigned char)out[i];
        esc[k++] = (ch >= 0x20 && ch < 0x7f && ch != '"' && ch != '\\') ? (char)ch : '.';
    }
    esc[k] = 0;
    /* The audit (§12.2): every invocation, its argv, result and caller. */
#ifdef HV_FAULT_HOOKS
    /* The marker only in hooked builds: check_fault_hooks.sh refuses any
     * runner that carries it, at every optimization level. */
    hv_log(hooked ? "pool teardown (fault hook)" : "pool teardown",
#else
    hv_log("pool teardown",
#endif
           "\"slot\":%d,\"generation\":\"%s\",\"uid\":%u,\"argv\":[\"/bin/launchctl\",\"bootout\",\"%s\"],"
           "\"caller\":\"%s\",\"attempt\":%d,\"budget_ms\":%d,\"start\":%.3f,\"duration_s\":%.3f,\"ran\":%d,"
           "\"timed_out\":%s,"
           "\"status\":%d,\"exit\":%d,\"output\":\"%s\",\"result\":\"%s\"",
           slot, gen, (unsigned)uid, dom, caller, attempt, budget_ms, t0, hv_wall() - t0, ran,
           timed_out ? "true" : "false",
           st, ran && !timed_out && (st & 0x7f) == 0 ? (st >> 8) & 0xff : -1, esc, BOOTOUT_NAME[cls]);
    free(out);
    return cls;
}

int hv_pool_bootout(const HvConfig *c, int slot, const char *gen, uint32_t rec_uid, const char *caller)
{
    char why[200] = "";
    if (hv_pool_uid_ok(c, slot, rec_uid, why, sizeof why) != 0) {
        hv_log("pool teardown refused", "\"slot\":%d,\"generation\":\"%s\",\"caller\":\"%s\",\"why\":\"%s\"", slot,
               gen, caller, why);
        return HV_BOOTOUT_FAILED;
    }
    /* A hard budget for the whole teardown (monotonic, from the first
     * attempt): each run gets only what is left of it, each retry interval
     * is clamped to it, and no run starts once it is spent. Only launchd's
     * "tearing down" is retried. What the budget cannot bound is a run's
     * kill and reap past it (hv_run: SIGKILL, then waitpid) and the
     * scheduler's latency; the audit records each run's duration. */
    uint64_t t0 = hv_now_ms(), deadline = t0 + BOOTOUT_BUDGET_MS;
    int cls = HV_BOOTOUT_FAILED, attempt = 0;
    for (;;) {
        uint64_t now = hv_now_ms();
        if (now >= deadline) break;
        attempt++;
        cls = bootout_once(slot, gen, rec_uid, caller, attempt, deadline);
        if (cls != HV_BOOTOUT_TEARING_DOWN) return cls;
        now = hv_now_ms();
        if (now >= deadline) break;
        uint64_t left = deadline - now;
        sleep_ms(left < BOOTOUT_RETRY_MS ? (unsigned)left : BOOTOUT_RETRY_MS);
    }
    hv_log("pool teardown: the budget is spent",
           "\"slot\":%d,\"generation\":\"%s\",\"uid\":%u,\"caller\":\"%s\",\"attempts\":%d,\"last\":\"%s\","
           "\"budget_ms\":%d,\"elapsed_ms\":%llu",
           slot, gen, (unsigned)rec_uid, caller, attempt, attempt ? BOOTOUT_NAME[cls] : "none", BOOTOUT_BUDGET_MS,
           (unsigned long long)(hv_now_ms() - t0));
    return HV_BOOTOUT_FAILED;
}

/* ── a complete snapshot of uid U's processes (§12.3 step 3) ────────────── */

int hv_pool_snapshot(uid_t u, pid_t *pids, int cap, int *count)
{
#ifdef HV_FAULT_HOOKS
    if (hv_pool_fault_snapshot) {
        int f = hv_pool_fault_snapshot(u);
        if (f == -1) return -1;
        if (f >= 0) {
            *count = f;
            return 0;
        }
    }
#endif
#ifdef __APPLE__
    /* Every process whose effective or real uid is U: two enumerations
     * (PROC_UID_ONLY, PROC_RUID_ONLY), each complete only if a call returned
     * fewer pids than the buffer holds. A pid in both is listed once; *count
     * may count it twice when no pids are collected (it is read as zero or
     * not). */
    int n = 0;
    for (int kind = 0; kind < 2; kind++) {
        int flavor = kind == 0 ? PROC_UID_ONLY : PROC_RUID_ONLY, size = 64, done = 0;
        for (int attempt = 0; attempt < 6 && !done; attempt++, size *= 4) {
            pid_t *buf = calloc((size_t)size, sizeof *buf);
            if (!buf) return -1;
            int bytes = proc_listpids((uint32_t)flavor, u, buf, size * (int)sizeof *buf);
            if (bytes < 0) {
                free(buf);
                return -1;
            }
            int got = bytes / (int)sizeof *buf;
            if (got < size) {
                for (int i = 0; i < got; i++) {
                    if (buf[i] <= 0) continue;
                    int dup = 0;
                    for (int k = 0; kind == 1 && k < n && k < cap && pids; k++)
                        if (pids[k] == buf[i]) dup = 1;
                    if (dup) continue;
                    if (pids && n < cap) pids[n] = buf[i];
                    n++;
                }
                done = 1;
            }
            free(buf);
        }
        if (!done) return -1;
    }
    *count = n;
    return 0;
#else
    (void)u;
    (void)pids;
    (void)cap;
    (void)count;
    return -1;
#endif
}

/* Kill only processes whose uid is U, each checked as it is killed. */
static void kill_uid(uid_t u)
{
#ifdef __APPLE__
    pid_t pids[512];
    memset(pids, 0, sizeof pids);         /* only pids the snapshot filled are ever signalled */
    int n = 0;
    if (hv_pool_snapshot(u, pids, 512, &n) != 0) return;
    for (int i = 0; i < n && i < 512; i++) {
        if (pids[i] <= 0) continue;
        struct proc_bsdinfo bi;
        if (proc_pidinfo(pids[i], PROC_PIDTBSDINFO, 0, &bi, sizeof bi) != (int)sizeof bi) continue;
        if (bi.pbi_uid == u || bi.pbi_ruid == u) (void)kill(pids[i], SIGKILL);
    }
#else
    (void)u;
#endif
}

/* ── the sequencer (§12.3) ──────────────────────────────────────────────── */

int hv_pool_reclaim_decide(const HvConfig *c, const HvSlotRec *r, const char *caller, int act,
                           const char **step_out)
{
    const char *step = "helper", *detail = "", *would = NULL;
    int decision = HV_EV_UNKNOWN;
    pid_t seen[8] = {0};
    int nseen = 0;
    /* 1. The helper of g terminated: its T2 identity observed gone; reserved
     *    without T2 has none (the gate allows no exec without T2). */
    int h = hv_ledger_pid_evidence(r);
    if (h != HV_EV_GONE) {
        detail = h == HV_EV_ALIVE ? "the helper is alive" : "the helper's identity is ambiguous";
        decision = h;
        goto report;
    }
    if (!act) {
        /* Observe only: no teardown, no kill. The domain is not torn down, so
         * "gone" is never reached here. The record's uid is checked first, as
         * the acting path's teardown does. */
        char why[200] = "";
        if (hv_pool_uid_ok(c, r->slot, r->uid, why, sizeof why) != 0) {
            step = "domain";
            detail = "the record's uid is not a pool account of this slot";
            decision = HV_EV_UNKNOWN;
            goto report;
        }
        step = "snapshot";
        if (hv_pool_snapshot((uid_t)r->uid, seen, (int)(sizeof seen / sizeof seen[0]), &nseen) != 0) {
            detail = "the process enumeration was incomplete";
            decision = HV_EV_UNKNOWN;
        } else if (nseen == 0) {
            detail = "no process of the pool uid; the domain is not torn down (observe only)";
            would = "tear down the pool domain";
            decision = HV_EV_UNKNOWN;
        } else {
            detail = "a process of the pool uid remains; nothing is killed (observe only)";
            would = "tear down the pool domain and kill the pool uid's processes";
            decision = HV_EV_ALIVE;
        }
        goto report;
    }
    for (int round = 0; round < 3; round++) {
        /* 2. The pool domain torn down (exit 0, an absent domain included). */
        step = "domain";
        int b = hv_pool_bootout(c, r->slot, r->generation, r->uid, caller);
        if (b == HV_BOOTOUT_FAILED) {
            detail = "the pool teardown failed";
            decision = HV_EV_UNKNOWN;
            goto report;
        }
        /* 3. A complete snapshot with no process of U. */
        step = "snapshot";
        nseen = 0;
        if (hv_pool_snapshot((uid_t)r->uid, seen, (int)(sizeof seen / sizeof seen[0]), &nseen) != 0) {
            detail = "the process enumeration was incomplete";
            decision = HV_EV_UNKNOWN;
            goto report;
        }
        if (nseen == 0) {
            /* Let launchd drop the domain before the slot can be reused,
             * then the final observation: a complete, empty enumeration. */
            hv_pool_settle();
            step = "settled";
            if (hv_pool_snapshot((uid_t)r->uid, seen, (int)(sizeof seen / sizeof seen[0]), &nseen) != 0) {
                detail = "the process enumeration after the settle was incomplete";
                decision = HV_EV_UNKNOWN;
                goto report;
            }
            if (nseen == 0) {
                step = "complete";
                detail = "every step held";
                decision = HV_EV_GONE;
                goto report;
            }
        }
        /* Any process: alive. Kill only uid-U processes, then step 2 again. */
        detail = "a process of the pool uid remained";
        decision = HV_EV_ALIVE;
        kill_uid((uid_t)r->uid);
    }
report:;
    char pids[8 * 12 + 1] = "";
    for (int i = 0, k = 0; i < nseen && i < (int)(sizeof seen / sizeof seen[0]); i++)
        k += snprintf(pids + k, sizeof pids - (size_t)k, "%s%d", i ? "," : "", (int)seen[i]);
    hv_log(HV_POOL_RECLAIM_AUTO ? "pool reclamation" : "pool reclamation (report-only: nothing is released)",
           "\"slot\":%d,\"generation\":\"%s\",\"uid\":%u,\"caller\":\"%s\",\"acts\":%s,\"step\":\"%s\","
           "\"would\":\"%s\",\"processes\":%d,\"pids\":[%s],\"detail\":\"%s\"",
           r->slot, r->generation, (unsigned)r->uid, caller, act ? "true" : "false", step,
           would ? would : decision == HV_EV_GONE ? "release" : "keep the fence", nseen, pids, detail);
    if (step_out) *step_out = step;
    return decision;
}

int hv_pool_reclaim_auto(void) { return HV_POOL_RECLAIM_AUTO; }

int hv_pool_reclaim(const HvConfig *c, const HvSlotRec *r, const char *caller)
{
#if HV_POOL_RECLAIM_AUTO
    /* Every caller acts, with the same steps and the same evidence. */
    return hv_pool_reclaim_decide(c, r, caller, 1, NULL);
#else
    /* Only an operator's command acts, and nothing is released. */
    (void)hv_pool_reclaim_decide(c, r, caller, !strcmp(caller, HV_RECLAIM_OPERATOR), NULL);
    return HV_EV_UNKNOWN;
#endif
}

/* §7 step 6 on macOS: every _hullvm* account outside the configured pool
 * range (a pre-ledger runner may have used a larger one). A process found
 * running as one is killed (its uid verified); the accounts that still have
 * one, or cannot be enumerated, are returned. Blocking: startup only. */
int hv_pool_orphans(const HvConfig *c)
{
#ifdef __APPLE__
    /* getpwent is not reentrant, and a lookup inside its iteration may
     * disturb it: the candidate accounts (name and uid, copied) are
     * collected first, the iteration closed, and only then checked.
     * Startup only, before serving. More candidates than the table holds
     * count as unresolved (fail closed). */
    enum { MAXC = 256 };
    struct { char name[64]; uid_t uid; } cand[MAXC];
    int nc = 0, left = 0;
    setpwent();
    struct passwd *e;
    while ((e = getpwent())) {
        if (!e->pw_name || strncmp(e->pw_name, POOL_PREFIX, strlen(POOL_PREFIX))) continue;
        long u = (long)e->pw_uid;
        if (u >= c->vm.sandbox_uid_base && u < (long)c->vm.sandbox_uid_base + c->vm.sandbox_uid_count) continue;
        if (nc == MAXC || strlen(e->pw_name) >= sizeof cand[0].name) {
            left++;
            continue;
        }
        /* The name is only logged: escaped here (the log's JSON). */
        size_t k = 0;
        for (const char *q = e->pw_name; *q && k + 1 < sizeof cand[nc].name; q++, k++) {
            char ch = *q;
            cand[nc].name[k] = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
                                       ch == '_' || ch == '-' || ch == '.'
                                   ? ch
                                   : '?';
        }
        cand[nc].name[k] = 0;
        cand[nc++].uid = e->pw_uid;
    }
    endpwent();
    for (int ci = 0; ci < nc; ci++) {
        const char *pname = cand[ci].name;
        uid_t puid = cand[ci].uid;
        long u = (long)puid;
        /* Only a dedicated pool account's processes are ever killed: an
         * account named like one that fails §12.2's checks is left alone and
         * refuses service instead. */
        char why[160];
        if (pool_account_ok(puid, why, sizeof why) != 0) {
            hv_log("slot ledger: an account outside the range is named like a pool account but is not one",
                   "\"account\":\"%s\",\"uid\":%ld,\"why\":\"%s\"", pname, u, why);
            left++;
            continue;
        }
        int n = 0;
        if (hv_pool_snapshot(puid, NULL, 0, &n) != 0) {
            left++;
            continue;
        }
        if (n == 0) continue;
        kill_uid(puid);
        usleep(200000);
        if (hv_pool_snapshot(puid, NULL, 0, &n) != 0 || n != 0) left++;
        hv_log(n ? "slot ledger: a process on a pool account outside the range cannot be ended"
                 : "slot ledger: a process on a pool account outside the range was ended",
               "\"account\":\"%s\",\"uid\":%ld", pname, u);
    }
    if (left) hv_log("slot ledger: pool accounts outside the range unresolved", "\"count\":%d", left);
    return left;
#else
    (void)c;
    return 0;
#endif
}
