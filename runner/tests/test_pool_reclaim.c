/*
 * test_pool_reclaim.c - the macOS termination protocol (pool_reclaim.c,
 * proposal §12.2, §12.3), built with HV_FAULT_HOOKS (its own Makefile
 * rule): each `launchctl bootout` run and the process enumeration are
 * substituted, so no launchctl runs and no pool account is touched; the
 * classification, the bounded retry, the reuse of a teardown and the
 * sequencer are the real code. The hooks are absent from the runner
 * (tests/check_fault_hooks.sh). Built twice (runner/Makefile): with
 * automatic release off (HV_POOL_RECLAIM_AUTO=0, main and every ordinary
 * release) and on (=1, a qualification candidate only); AUTO(on, off) is
 * the expectation for each.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "utest.h"

extern int (*hv_pool_fault_launchctl)(uint32_t uid, int attempt, int budget_ms, int *status, int *timed_out,
                                      const char **out);
extern int (*hv_pool_fault_account)(uid_t u);
extern int (*hv_pool_fault_snapshot)(uid_t u);

#ifndef HV_POOL_RECLAIM_AUTO
#error "built with -DHV_POOL_RECLAIM_AUTO=0 or 1 (runner/Makefile)"
#endif
#define AUTO(on, off) (HV_POOL_RECLAIM_AUTO ? (on) : (off))

#define W(code) ((code) << 8)   /* a wait status: exited with code */
#define TEARING HV_BOOTOUT_TEARING_DOWN_OUT

/* The launchctl stand-in. Either a script (one result per call, the last
 * repeated), or `model`: launchd as window 1 observed it, where a bootout
 * that follows a completed one of the same uid at once meets the domain
 * still tearing down (124), and the next one after that succeeds. */
typedef struct {
    int status, timed_out;
    const char *out;
    int run_ms;          /* how long the run takes: > 0 ms, or -N: all but N ms of its budget */
} Res;
static Res script[8];
static int nscript, calls, snap_result, snap_calls, model, model_tearing;
static int snap_seq[8], nsnap;   /* > 0: one snapshot result per call, the last repeated */
static int budgets[64];          /* each run's budget, as the teardown gave it */

static void nap(int ms)
{
    if (ms > 0) usleep((useconds_t)ms * 1000u);
}

static int f_launchctl(uint32_t uid, int attempt, int budget_ms, int *status, int *timed_out, const char **out)
{
    (void)uid;
    (void)attempt;
    int i = calls < nscript ? calls : nscript - 1;
    if (calls < 64) budgets[calls] = budget_ms;
    calls++;
    if (model) {
        if (model_tearing) {
            model_tearing = 0;
            *status = W(124), *timed_out = 0, *out = TEARING;
        } else {
            model_tearing = 1;   /* the teardown it just finished is still in progress */
            *status = 0, *timed_out = 0, *out = "";
        }
        return 1;
    }
    /* A run that outlasts its budget is what hv_run ends: the wrapper's
     * timeout, whatever the script says it would have returned. */
    int run = script[i].run_ms >= 0 ? script[i].run_ms : budget_ms + script[i].run_ms;
    if (run >= budget_ms && script[i].run_ms != 0) {
        nap(budget_ms);
        *status = -1, *timed_out = 1, *out = "";
        return 1;
    }
    nap(run);
    *status = script[i].status, *timed_out = script[i].timed_out, *out = script[i].out;
    return 1;
}
static int f_account(uid_t u) { (void)u; return 0; }
static int f_snap(uid_t u)
{
    (void)u;
    int i = snap_calls++;
    if (nsnap > 0) return snap_seq[i < nsnap ? i : nsnap - 1];
    return snap_result;
}

static HvConfig c;

static HvSlotRec rec(int with_live_helper)
{
    HvSlotRec r;
    memset(&r, 0, sizeof r);
    r.slot = 1;
    snprintf(r.generation, sizeof r.generation, "00112233445566778899aabbccddeeff");
    r.state = HV_LS_FENCED;
    r.evidence = HV_LE_POOL;
    r.uid = (uint32_t)(c.vm.sandbox_uid_base + 1);
    if (with_live_helper) {
        r.has_process = 1;
        r.pid = getpid();
        r.starttime = hv_proc_starttime(getpid());
    }
    return r;
}

static void setup(void)
{
    c.vm.sandbox_uid_base = 63950;     /* unused: nothing runs as these */
    c.vm.sandbox_uid_count = 4;
    hv_pool_fault_launchctl = f_launchctl;
    hv_pool_fault_account = f_account;
    hv_pool_fault_snapshot = f_snap;
    calls = snap_calls = model = model_tearing = 0;
    snap_result = 0;
    nsnap = 0;
    nscript = 1;
    script[0] = (Res){0, 0, "", 0};
}

/* ── the classifier (§12.2, window 1's pins) ────────────────────────────── */

UTEST(bootout_classify, exit_zero_is_torn_down_absent_included)
{
    EXPECT_EQ(HV_BOOTOUT_TORN_DOWN, hv_ledger_bootout_classify(1, 0, 0, "", 0));
}

UTEST(bootout_classify, only_the_exact_tearing_down_result_is_transient)
{
    const char *t = TEARING;
    EXPECT_EQ(HV_BOOTOUT_TEARING_DOWN, hv_ledger_bootout_classify(1, 0, W(124), t, strlen(t)));
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_ledger_bootout_classify(1, 0, W(124), "Boot-out failed: 124: other\n", 28));
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_ledger_bootout_classify(1, 0, W(124), t, strlen(t) - 1));   /* a prefix */
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_ledger_bootout_classify(1, 0, W(124), "", 0));
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_ledger_bootout_classify(1, 0, W(5), t, strlen(t)));         /* another exit */
}

UTEST(bootout_classify, wrapper_timeout_is_never_an_exit_status)
{
    /* hv_run's own bound: status -1; even a status that decodes as exit 0
     * is failed when the wrapper timed out. */
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_ledger_bootout_classify(1, 1, -1, "", 0));
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_ledger_bootout_classify(1, 1, 0, "", 0));
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_ledger_bootout_classify(1, 1, W(124), TEARING, strlen(TEARING)));
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_ledger_bootout_classify(0, 0, 0, "", 0));       /* not run */
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_ledger_bootout_classify(1, 0, SIGKILL, "", 0)); /* signalled */
}

/* ── the bounded retry ──────────────────────────────────────────────────── */

UTEST(pool_bootout, transient_teardown_then_success)
{
    setup();
    nscript = 3;
    script[0] = (Res){W(124), 0, TEARING, 0};
    script[1] = (Res){W(124), 0, TEARING, 0};
    script[2] = (Res){0, 0, "", 0};
    uint64_t t0 = hv_now_ms();
    EXPECT_EQ(HV_BOOTOUT_TORN_DOWN, hv_pool_bootout(&c, 1, "-", 63951, "test"));
    EXPECT_EQ(3, calls);
    EXPECT_GE(hv_now_ms() - t0, (uint64_t)200);     /* two 100 ms intervals */
}

UTEST(pool_bootout, persistent_teardown_fails_at_the_deadline)
{
    setup();
    script[0] = (Res){W(124), 0, TEARING, 0};
    uint64_t t0 = hv_now_ms();
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_pool_bootout(&c, 1, "-", 63951, "test"));
    uint64_t el = hv_now_ms() - t0;
    EXPECT_GE(el, (uint64_t)1990);                  /* it kept retrying for the whole budget */
    EXPECT_LT(el, (uint64_t)2100);                  /* the budget is hard: 2 s, and scheduling slack */
    EXPECT_GE(calls, 2);
    EXPECT_LE(calls, 21);                           /* at least 100 ms apart: 1 + 2000 / 100 at most */
    for (int k = 1; k < calls && k < 64; k++) EXPECT_LT(budgets[k], budgets[k - 1]);   /* what is left */
    EXPECT_LE(budgets[0], 2000);
}

/* L6 (2027-01-02): a retry that starts just before the budget is spent gets
 * only what is left of it. Here the first run uses all but 120 ms, the
 * retry interval leaves about 20 ms, and the retry outlasts them: it is
 * ended (the wrapper's timeout, not retried) at the budget. */
UTEST(pool_bootout, a_retry_started_just_before_the_budget_is_bounded_by_it)
{
    setup();
    nscript = 2;
    script[0] = (Res){W(124), 0, TEARING, -120};
    script[1] = (Res){0, 0, "", 5000};              /* would take 5 s */
    uint64_t t0 = hv_now_ms();
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_pool_bootout(&c, 1, "-", 63951, "test"));
    uint64_t el = hv_now_ms() - t0;
    EXPECT_EQ(2, calls);
    EXPECT_GT(budgets[1], 0);
    EXPECT_LE(budgets[1], 30);                      /* 120 ms left, less the 100 ms interval */
    EXPECT_GE(el, (uint64_t)1995);
    EXPECT_LT(el, (uint64_t)2100);
}

/* The same late retry, finishing within what is left: its exit 0 counts. */
UTEST(pool_bootout, a_late_retry_that_finishes_in_its_budget_is_torn_down)
{
    setup();
    nscript = 2;
    script[0] = (Res){W(124), 0, TEARING, -150};
    script[1] = (Res){0, 0, "", 1};
    EXPECT_EQ(HV_BOOTOUT_TORN_DOWN, hv_pool_bootout(&c, 1, "-", 63951, "test"));
    EXPECT_EQ(2, calls);
    EXPECT_LE(budgets[1], 60);
}

/* The retry interval is clamped to the budget: with 30 ms left after a
 * "tearing down", the teardown waits those 30 ms and starts no run. */
UTEST(pool_bootout, no_run_starts_once_the_budget_is_spent)
{
    setup();
    nscript = 2;
    script[0] = (Res){W(124), 0, TEARING, -30};
    script[1] = (Res){0, 0, "", 1};
    uint64_t t0 = hv_now_ms();
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_pool_bootout(&c, 1, "-", 63951, "test"));
    EXPECT_EQ(1, calls);
    EXPECT_LT(hv_now_ms() - t0, (uint64_t)2060);
}

/* A first run that outlasts the whole budget: killed at 2 s, not retried. */
UTEST(pool_bootout, a_first_run_past_the_budget_is_the_wrappers_timeout)
{
    setup();
    script[0] = (Res){0, 0, "", 5000};
    uint64_t t0 = hv_now_ms();
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_pool_bootout(&c, 1, "-", 63951, "test"));
    EXPECT_EQ(1, calls);
    EXPECT_LT(hv_now_ms() - t0, (uint64_t)2100);
}

/* hv_run's absolute deadline, with a real child: killed (its group) and
 * reaped at the deadline; the status is the wrapper's (-1), never an exit. */
UTEST(pool_bootout, hv_run_ends_a_run_at_its_deadline)
{
    const char *argv[] = {"/bin/sleep", "5", NULL};
    uint64_t t0 = hv_now_ms();
    HvSpawn sp = {.argv = argv, .cwd = "/", .deadline_ms = t0 + 150, .out_max = 64, .stdout_fd = -1};
    int st = 0;
    char *out = NULL;
    size_t on = 0;
    EXPECT_EQ(0, hv_run(&sp, &st, &out, &on));
    free(out);
    EXPECT_EQ(-1, st);
    uint64_t el = hv_now_ms() - t0;
    EXPECT_GE(el, (uint64_t)140);
    EXPECT_LT(el, (uint64_t)1000);
}

UTEST(pool_bootout, unexpected_result_is_not_retried)
{
    setup();
    script[0] = (Res){W(5), 0, "Boot-out failed: 5: Input/output error\n", 0};
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_pool_bootout(&c, 1, "-", 63951, "test"));
    EXPECT_EQ(1, calls);
    setup();
    script[0] = (Res){-1, 1, "", 0};                    /* the wrapper's timeout */
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_pool_bootout(&c, 1, "-", 63951, "test"));
    EXPECT_EQ(1, calls);
    setup();
    script[0] = (Res){W(124), 0, "Boot-out failed: 124: Something else\n", 0};
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_pool_bootout(&c, 1, "-", 63951, "test"));
    EXPECT_EQ(1, calls);
}

UTEST(pool_bootout, an_invalid_uid_is_refused_before_launchctl)
{
    setup();
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_pool_bootout(&c, 1, "-", 63952, "test"));   /* not base + slot */
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_pool_bootout(&c, 9, "-", 63959, "test"));   /* outside the pool */
    EXPECT_EQ(0, calls);
}

/* ── the duplicate bootout of window 1 (F2), deterministically ──────────── */

/* 3bf4335's `ledger release --host-quiescent`: the sequencer tore the slot's
 * domain down, and the quiet-host check at once booted it out again, met
 * launchd still tearing down (124) and refused. The second teardown now
 * retries the transient result and succeeds; nothing is reused. */
UTEST(pool_duplicate, the_sequencer_then_an_immediate_admin_teardown)
{
    setup();
    model = 1;
    HvSlotRec r = rec(0);
    EXPECT_EQ(AUTO(HV_EV_GONE, HV_EV_UNKNOWN), hv_pool_reclaim(&c, &r, HV_RECLAIM_OPERATOR));
    EXPECT_EQ(1, calls);                             /* the operator acts in both settings */
    model_tearing = 1;                               /* launchd still tearing down, as window 1 saw */
    EXPECT_EQ(HV_BOOTOUT_TORN_DOWN, hv_pool_bootout(&c, r.slot, r.generation, r.uid, "admin"));
    EXPECT_EQ(3, calls);                             /* 124, then success after 100 ms */
}

UTEST(pool_duplicate, an_immediate_second_bootout_is_retried_not_failed)
{
    setup();
    model = 1;
    EXPECT_EQ(HV_BOOTOUT_TORN_DOWN, hv_pool_bootout(&c, 1, "-", 63951, "test"));
    EXPECT_EQ(1, calls);
    EXPECT_EQ(HV_BOOTOUT_TORN_DOWN, hv_pool_bootout(&c, 1, "-", 63951, "admin"));
    EXPECT_EQ(3, calls);
}

/* ── the sequencer (§12.3), automatic release ───────────────────────────── */

UTEST(pool_reclaim, helper_alive_keeps_the_fence_first)
{
    setup();
    HvSlotRec r = rec(1);
    const char *step = NULL;
    EXPECT_EQ(HV_EV_ALIVE, hv_pool_reclaim_decide(&c, &r, "test", 1, &step));
    EXPECT_STREQ("helper", step);
    EXPECT_EQ(0, calls);                             /* no teardown before the helper is gone */
    EXPECT_EQ(HV_EV_ALIVE, hv_pool_reclaim_decide(&c, &r, "probe", 0, &step));
    EXPECT_EQ(AUTO(HV_EV_ALIVE, HV_EV_UNKNOWN), hv_pool_reclaim(&c, &r, "probe"));
}

UTEST(pool_reclaim, failed_teardown_keeps_the_fence)
{
    setup();
    script[0] = (Res){W(5), 0, "x\n", 0};
    HvSlotRec r = rec(0);
    const char *step = NULL;
    EXPECT_EQ(HV_EV_UNKNOWN, hv_pool_reclaim_decide(&c, &r, "test", 1, &step));
    EXPECT_STREQ("domain", step);
    EXPECT_EQ(0, snap_calls);
    EXPECT_EQ(HV_EV_UNKNOWN, hv_pool_reclaim(&c, &r, "probe"));
}

UTEST(pool_reclaim, persistent_tearing_down_keeps_the_fence)
{
    setup();
    script[0] = (Res){W(124), 0, TEARING, 0};
    HvSlotRec r = rec(0);
    EXPECT_EQ(HV_EV_UNKNOWN, hv_pool_reclaim(&c, &r, "probe"));
    EXPECT_EQ(AUTO(0, 1), snap_calls);               /* off: the probe observes only (one snapshot) */
    EXPECT_EQ(AUTO(1, 0), calls >= 2);               /* on: retried within the budget; off: never run */
}

UTEST(pool_reclaim, incomplete_enumeration_keeps_the_fence)
{
    setup();
    snap_result = -1;
    HvSlotRec r = rec(0);
    const char *step = NULL;
    EXPECT_EQ(HV_EV_UNKNOWN, hv_pool_reclaim_decide(&c, &r, "test", 1, &step));
    EXPECT_STREQ("snapshot", step);
    EXPECT_EQ(HV_EV_UNKNOWN, hv_pool_reclaim(&c, &r, "probe"));
}

UTEST(pool_reclaim, a_remaining_process_is_alive_after_bounded_rounds)
{
    setup();
    snap_result = 1;
    HvSlotRec r = rec(0);
    EXPECT_EQ(HV_EV_ALIVE, hv_pool_reclaim_decide(&c, &r, "test", 1, NULL));
    EXPECT_EQ(3, calls);                             /* step 2 again after each kill, bounded */
    EXPECT_EQ(AUTO(HV_EV_ALIVE, HV_EV_UNKNOWN), hv_pool_reclaim(&c, &r, "probe"));
}

UTEST(pool_reclaim, every_step_held_releases_for_every_caller)
{
    setup();
    HvSlotRec r = rec(0);
    const char *step = NULL;
    EXPECT_EQ(HV_EV_GONE, hv_pool_reclaim_decide(&c, &r, "test", 1, &step));
    EXPECT_STREQ("complete", step);
    EXPECT_EQ(AUTO(HV_EV_GONE, HV_EV_UNKNOWN), hv_pool_reclaim(&c, &r, "probe"));
    EXPECT_EQ(AUTO(HV_EV_GONE, HV_EV_UNKNOWN), hv_pool_reclaim(&c, &r, "reconcile"));
    EXPECT_EQ(AUTO(HV_EV_GONE, HV_EV_UNKNOWN), hv_pool_reclaim(&c, &r, HV_RECLAIM_OPERATOR));
    /* On: every caller acts (each: after the teardown, and after the settle).
     * Off: the probe and startup observe only (one snapshot, no teardown);
     * the operator acts and still releases nothing. */
    EXPECT_EQ(AUTO(4, 2), calls);
    EXPECT_EQ(AUTO(8, 6), snap_calls);
}

/* The settle (launchd drops the domain asynchronously): the final
 * enumeration comes after it, and decides. */
UTEST(pool_reclaim, a_process_after_the_settle_is_not_released)
{
    setup();
    nsnap = 2;
    snap_seq[0] = 0;                                 /* empty after the teardown */
    snap_seq[1] = 1;                                 /* a process after the settle, and from then on */
    HvSlotRec r = rec(0);
    uint64_t t0 = hv_now_ms();
    EXPECT_EQ(HV_EV_ALIVE, hv_pool_reclaim_decide(&c, &r, "probe", 1, NULL));
    EXPECT_GE(hv_now_ms() - t0, (uint64_t)500);
    EXPECT_EQ(3, calls);                             /* torn down again after each kill, bounded */
}

UTEST(pool_reclaim, an_incomplete_enumeration_after_the_settle_keeps_the_fence)
{
    setup();
    nsnap = 2;
    snap_seq[0] = 0;
    snap_seq[1] = -1;
    HvSlotRec r = rec(0);
    const char *step = NULL;
    EXPECT_EQ(HV_EV_UNKNOWN, hv_pool_reclaim_decide(&c, &r, "probe", 1, &step));
    EXPECT_STREQ("settled", step);
}

UTEST(pool_reclaim, a_record_outside_the_pool_keeps_the_fence)
{
    setup();
    HvSlotRec r = rec(0);
    r.uid += 1;                                      /* not uid_base + slot */
    EXPECT_EQ(HV_EV_UNKNOWN, hv_pool_reclaim(&c, &r, "probe"));
    EXPECT_EQ(0, calls);
    EXPECT_EQ(0, snap_calls);
}

/* Observe only (act 0), kept for the switch: the read-only steps, no
 * teardown and no kill, and never "gone". */
UTEST(pool_reclaim, observe_only_never_tears_down_or_kills)
{
    setup();
    HvSlotRec r = rec(0);
    const char *step = NULL;
    snap_result = 0;
    EXPECT_EQ(HV_EV_UNKNOWN, hv_pool_reclaim_decide(&c, &r, "probe", 0, &step));   /* not proved without teardown */
    EXPECT_STREQ("snapshot", step);
    snap_result = 2;
    EXPECT_EQ(HV_EV_ALIVE, hv_pool_reclaim_decide(&c, &r, "probe", 0, &step));
    snap_result = -1;
    EXPECT_EQ(HV_EV_UNKNOWN, hv_pool_reclaim_decide(&c, &r, "probe", 0, &step));
    EXPECT_EQ(0, calls);                             /* never a teardown (and so never a kill) */
    EXPECT_EQ(3, snap_calls);
    HvSlotRec live = rec(1);
    EXPECT_EQ(HV_EV_ALIVE, hv_pool_reclaim_decide(&c, &live, "probe", 0, &step));
    EXPECT_STREQ("helper", step);
}

/* The build switch (M3, 2027-01-02): reported as built; off, the probe and
 * startup never tear down or kill, and no caller releases a slot. */
UTEST(pool_switch, the_build_setting_is_reported_and_enforced)
{
    setup();
    EXPECT_EQ(HV_POOL_RECLAIM_AUTO, hv_pool_reclaim_auto());
    HvSlotRec r = rec(0);
    int probe = hv_pool_reclaim(&c, &r, "probe"), start = hv_pool_reclaim(&c, &r, "reconcile");
    EXPECT_EQ(AUTO(HV_EV_GONE, HV_EV_UNKNOWN), probe);
    EXPECT_EQ(AUTO(HV_EV_GONE, HV_EV_UNKNOWN), start);
    EXPECT_EQ(AUTO(2, 0), calls);                    /* off: no teardown by the probe or startup */
    EXPECT_EQ(AUTO(HV_EV_GONE, HV_EV_UNKNOWN), hv_pool_reclaim(&c, &r, HV_RECLAIM_OPERATOR));
    EXPECT_EQ(AUTO(3, 1), calls);
}

/* §12.2's account checks with the real lookups (no account hook), L7: a uid
 * with no account, and an account that is not a pool account, are refused
 * before any teardown, each saying which. */
UTEST(pool_account, real_lookups_refuse_a_missing_or_foreign_account)
{
    setup();
    hv_pool_fault_account = NULL;
    HvConfig k = c;
    char why[200] = "";
    k.vm.sandbox_uid_base = 2147480000;
    EXPECT_EQ(-1, hv_pool_uid_ok(&k, 1, 2147480001u, why, sizeof why));
    EXPECT_TRUE(strstr(why, "has no account") != NULL);
    if (getuid() != 0) {
        k.vm.sandbox_uid_base = (int)getuid();
        EXPECT_EQ(-1, hv_pool_uid_ok(&k, 0, (uint32_t)getuid(), why, sizeof why));
        EXPECT_TRUE(strstr(why, "not a _hullvm") != NULL);
        EXPECT_EQ(HV_BOOTOUT_FAILED, hv_pool_bootout(&k, 0, "-", (uint32_t)getuid(), "test"));
    }
    EXPECT_EQ(0, calls);
    hv_pool_fault_account = f_account;
}

UTEST_MAIN();
