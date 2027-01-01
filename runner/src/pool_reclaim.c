/*
 * pool_reclaim.c - the macOS termination protocol for a slot's pool uid
 * (docs/proposals/2026-12-30-slot-ledger.md §12.2, §12.3), on the privileged
 * side. macOS evidence is protocol-backed: an ordered set of runner-checked
 * steps resting on trusted launchd behaviour (§12.1), not kernel-backed.
 *
 * REPORT-ONLY. Until the macOS system-mode qualification (§12.4) has passed
 * and its evidence has been reviewed and accepted, hv_pool_reclaim never
 * returns "gone": no VZ slot is released automatically. It also acts only for
 * an operator (`ledger release`, with the runner stopped): for the scheduler
 * and the startup pass it observes only, running the read-only steps (the
 * helper's identity, a snapshot of the pool uid) and logging what it would
 * tear down or kill, and never boots out or kills anything itself (Mark,
 * 2027-01-01, the c-audit's M5). Enabling it is a reviewed code change
 * (HV_POOL_RECLAIM_AUTO below), not a configuration setting.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <errno.h>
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

#define HV_POOL_RECLAIM_AUTO 0   /* §12.3: report-only until §12.4 is accepted */

#ifdef HV_FAULT_HOOKS
/* Test builds only (tests/check_fault_hooks.sh checks the runner has none):
 * §12.4's "failed bootout" and "incomplete enumeration" cases. A hook that
 * returns >= 0 replaces the teardown's classification, or the snapshot's
 * count; -1 from the snapshot hook makes the enumeration incomplete; -2
 * from either leaves the real call in place. */
int (*hv_pool_fault_bootout)(int slot);
int (*hv_pool_fault_snapshot)(uid_t u);
#endif
#define POOL_PREFIX "_hullvm"

/* ── U: only from configuration and the record (§12.2) ──────────────────── */

/* §12.2's account checks, whatever the range: uid u is a dedicated pool
 * account (nonzero, _hullvm*, shell /usr/bin/false, primary gid = uid), not
 * an interactive user (no staff or admin membership, not the console). */
static int pool_account_ok(uid_t u, char *why, size_t n)
{
    if (u == 0) return snprintf(why, n, "uid 0 is not a pool account"), -1;
    struct passwd *pw = getpwuid(u);
    if (!pw) return snprintf(why, n, "uid %u has no account", (unsigned)u), -1;
    if (strncmp(pw->pw_name, POOL_PREFIX, strlen(POOL_PREFIX)) || strcmp(pw->pw_shell, "/usr/bin/false") ||
        pw->pw_gid != (gid_t)u)
        return snprintf(why, n, "uid %u is not a " POOL_PREFIX "* pool account", (unsigned)u), -1;
    /* Not an interactive user: no staff or admin membership, not the console. */
#ifdef __APPLE__
    int groups[64], ng = 64;                 /* macOS declares int */
    if (getgrouplist(pw->pw_name, (int)pw->pw_gid, groups, &ng) < 0)
#else
    gid_t groups[64];
    int ng = 64;
    if (getgrouplist(pw->pw_name, pw->pw_gid, groups, &ng) < 0)
#endif
        return snprintf(why, n, "uid %u: cannot list its groups", (unsigned)u), -1;
    struct group *staff = getgrnam("staff"), *admin = getgrnam("admin");
    for (int i = 0; i < ng; i++)
        if ((staff && (gid_t)groups[i] == staff->gr_gid) || (admin && (gid_t)groups[i] == admin->gr_gid))
            return snprintf(why, n, "uid %u is a member of staff or admin", (unsigned)u), -1;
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

static const char *const BOOTOUT_NAME[] = {"torn_down", "absent", "failed"};

int hv_pool_bootout(const HvConfig *c, int slot, const char *gen, uint32_t rec_uid, const char *caller)
{
#ifdef HV_FAULT_HOOKS
    if (hv_pool_fault_bootout) {
        int f = hv_pool_fault_bootout(slot);
        if (f >= 0) {
            hv_log("pool teardown (fault hook)", "\"slot\":%d,\"result\":%d", slot, f);
            return f;
        }
    }
#endif
    char why[200] = "";
    if (hv_pool_uid_ok(c, slot, rec_uid, why, sizeof why) != 0) {
        hv_log("pool teardown refused", "\"slot\":%d,\"generation\":\"%s\",\"caller\":\"%s\",\"why\":\"%s\"", slot,
               gen, caller, why);
        return HV_BOOTOUT_FAILED;
    }
    char dom[32];
    snprintf(dom, sizeof dom, "user/%u", (unsigned)rec_uid);
    const char *argv[] = {"/bin/launchctl", "bootout", dom, NULL};
    const char *envp[] = {"PATH=/usr/bin:/bin", NULL};
    HvSpawn sp = {.argv = argv, .envp = envp, .cwd = "/", .timeout_s = 10, .out_max = 4096, .stdout_fd = -1};
    int st = 0;
    char *out = NULL;
    size_t on = 0;
    double t0 = hv_wall();
    int ran = hv_run(&sp, &st, &out, &on) == 0;
    int cls = hv_ledger_bootout_classify(ran, st, out ? out : "");
    char esc[600];
    size_t k = 0;
    for (size_t i = 0; out && i < on && k + 2 < sizeof esc; i++) {
        unsigned char ch = (unsigned char)out[i];
        esc[k++] = (ch >= 0x20 && ch < 0x7f && ch != '"' && ch != '\\') ? (char)ch : '.';
    }
    esc[k] = 0;
    /* The audit (§12.2): every invocation, its argv, result and caller. */
    hv_log("pool teardown",
           "\"slot\":%d,\"generation\":\"%s\",\"uid\":%u,\"argv\":[\"/bin/launchctl\",\"bootout\",\"%s\"],"
           "\"caller\":\"%s\",\"start\":%.3f,\"duration_s\":%.3f,\"ran\":%d,\"status\":%d,\"output\":\"%s\","
           "\"result\":\"%s\"",
           slot, gen, (unsigned)rec_uid, dom, caller, t0, hv_wall() - t0, ran, st, esc, BOOTOUT_NAME[cls]);
    free(out);
    return cls;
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
    /* Complete only if a call returned fewer pids than the buffer holds. */
    int size = 64;
    for (int attempt = 0; attempt < 6; attempt++, size *= 4) {
        pid_t *buf = calloc((size_t)size, sizeof *buf);
        if (!buf) return -1;
        int bytes = proc_listpids(PROC_UID_ONLY, u, buf, size * (int)sizeof *buf);
        if (bytes < 0) {
            free(buf);
            return -1;
        }
        int got = bytes / (int)sizeof *buf;
        if (got < size) {
            int n = 0;
            for (int i = 0; i < got; i++)
                if (buf[i] > 0) {
                    if (pids && n < cap) pids[n] = buf[i];
                    n++;
                }
            free(buf);
            *count = n;
            return 0;
        }
        free(buf);
    }
    return -1;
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
         * "gone" is never reached here. */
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
        /* 2. The pool domain torn down or proven absent. */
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
            step = "complete";
            detail = "every step held";
            decision = HV_EV_GONE;
            goto report;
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

int hv_pool_reclaim(const HvConfig *c, const HvSlotRec *r, const char *caller)
{
    /* Only an operator's command acts until reclamation is enabled. */
    int act = HV_POOL_RECLAIM_AUTO || !strcmp(caller, HV_RECLAIM_OPERATOR);
    int decision = hv_pool_reclaim_decide(c, r, caller, act, NULL);
    if (!HV_POOL_RECLAIM_AUTO) return HV_EV_UNKNOWN;   /* report-only (§12.3) */
    return decision;
}

/* §7 step 6 on macOS: every _hullvm* account outside the configured pool
 * range (a pre-ledger runner may have used a larger one). A process found
 * running as one is killed (its uid verified); the accounts that still have
 * one, or cannot be enumerated, are returned. Blocking: startup only. */
int hv_pool_orphans(const HvConfig *c)
{
#ifdef __APPLE__
    int left = 0;
    setpwent();
    struct passwd *pw;
    while ((pw = getpwent())) {
        if (strncmp(pw->pw_name, POOL_PREFIX, strlen(POOL_PREFIX))) continue;
        long u = (long)pw->pw_uid;
        if (u >= c->vm.sandbox_uid_base && u < (long)c->vm.sandbox_uid_base + c->vm.sandbox_uid_count) continue;
        /* Only a dedicated pool account's processes are ever killed: an
         * account named like one that fails §12.2's checks is left alone and
         * refuses service instead. */
        char why[160];
        if (pool_account_ok(pw->pw_uid, why, sizeof why) != 0) {
            hv_log("slot ledger: an account outside the range is named like a pool account but is not one",
                   "\"account\":\"%s\",\"uid\":%ld,\"why\":\"%s\"", pw->pw_name, u, why);
            left++;
            continue;
        }
        int n = 0;
        if (hv_pool_snapshot(pw->pw_uid, NULL, 0, &n) != 0) {
            left++;
            continue;
        }
        if (n == 0) continue;
        kill_uid(pw->pw_uid);
        usleep(200000);
        if (hv_pool_snapshot(pw->pw_uid, NULL, 0, &n) != 0 || n != 0) left++;
        hv_log(n ? "slot ledger: a process on a pool account outside the range cannot be ended"
                 : "slot ledger: a process on a pool account outside the range was ended",
               "\"account\":\"%s\",\"uid\":%ld", pw->pw_name, u);
    }
    endpwent();
    return left;
#else
    (void)c;
    return 0;
#endif
}
