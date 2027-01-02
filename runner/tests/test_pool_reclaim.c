/*
 * test_pool_reclaim.c - the macOS termination protocol (pool_reclaim.c,
 * proposal §12.2, §12.3), built with HV_FAULT_HOOKS (its own Makefile
 * rule): each `launchctl bootout` run and the process enumeration are
 * substituted, so no launchctl runs and no pool account is touched; the
 * classification, the bounded retry, the reuse of a teardown and the
 * sequencer are the real code. The hooks are absent from the runner
 * (tests/check_fault_hooks.sh).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <signal.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "utest.h"

extern int (*hv_pool_fault_launchctl)(uint32_t uid, int attempt, int *status, int *timed_out, const char **out);
extern int (*hv_pool_fault_account)(uid_t u);
extern int (*hv_pool_fault_snapshot)(uid_t u);

#define W(code) ((code) << 8)   /* a wait status: exited with code */
#define TEARING HV_BOOTOUT_TEARING_DOWN_OUT

/* The launchctl stand-in. Either a script (one result per call, the last
 * repeated), or `model`: launchd as window 1 observed it, where a bootout
 * that follows a completed one of the same uid at once meets the domain
 * still tearing down (124), and the next one after that succeeds. */
typedef struct {
    int status, timed_out;
    const char *out;
} Res;
static Res script[8];
static int nscript, calls, snap_result, snap_calls, model, model_tearing;
static int snap_seq[8], nsnap;   /* > 0: one snapshot result per call, the last repeated */

static int f_launchctl(uint32_t uid, int attempt, int *status, int *timed_out, const char **out)
{
    (void)uid;
    (void)attempt;
    int i = calls < nscript ? calls : nscript - 1;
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
    script[0] = (Res){0, 0, ""};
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
    script[0] = (Res){W(124), 0, TEARING};
    script[1] = (Res){W(124), 0, TEARING};
    script[2] = (Res){0, 0, ""};
    uint64_t t0 = hv_now_ms();
    EXPECT_EQ(HV_BOOTOUT_TORN_DOWN, hv_pool_bootout(&c, 1, "-", 63951, "test"));
    EXPECT_EQ(3, calls);
    EXPECT_GE(hv_now_ms() - t0, (uint64_t)200);     /* two 100 ms intervals */
}

UTEST(pool_bootout, persistent_teardown_fails_at_the_deadline)
{
    setup();
    script[0] = (Res){W(124), 0, TEARING};
    uint64_t t0 = hv_now_ms();
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_pool_bootout(&c, 1, "-", 63951, "test"));
    uint64_t el = hv_now_ms() - t0;
    EXPECT_GE(el, (uint64_t)1900);                  /* it kept retrying up to the deadline */
    EXPECT_LT(el, (uint64_t)2600);                  /* no retry starts past 2 s */
    EXPECT_GE(calls, 2);
    EXPECT_LE(calls, 21);                           /* at least 100 ms apart: 1 + 2000 / 100 at most */
}

UTEST(pool_bootout, unexpected_result_is_not_retried)
{
    setup();
    script[0] = (Res){W(5), 0, "Boot-out failed: 5: Input/output error\n"};
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_pool_bootout(&c, 1, "-", 63951, "test"));
    EXPECT_EQ(1, calls);
    setup();
    script[0] = (Res){-1, 1, ""};                    /* the wrapper's timeout */
    EXPECT_EQ(HV_BOOTOUT_FAILED, hv_pool_bootout(&c, 1, "-", 63951, "test"));
    EXPECT_EQ(1, calls);
    setup();
    script[0] = (Res){W(124), 0, "Boot-out failed: 124: Something else\n"};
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
    EXPECT_EQ(HV_EV_GONE, hv_pool_reclaim(&c, &r, HV_RECLAIM_OPERATOR));
    EXPECT_EQ(1, calls);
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
    EXPECT_EQ(HV_EV_ALIVE, hv_pool_reclaim(&c, &r, "probe"));
}

UTEST(pool_reclaim, failed_teardown_keeps_the_fence)
{
    setup();
    script[0] = (Res){W(5), 0, "x\n"};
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
    script[0] = (Res){W(124), 0, TEARING};
    HvSlotRec r = rec(0);
    EXPECT_EQ(HV_EV_UNKNOWN, hv_pool_reclaim(&c, &r, "probe"));
    EXPECT_EQ(0, snap_calls);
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
    EXPECT_EQ(HV_EV_ALIVE, hv_pool_reclaim(&c, &r, "probe"));
}

UTEST(pool_reclaim, every_step_held_releases_for_every_caller)
{
    setup();
    HvSlotRec r = rec(0);
    const char *step = NULL;
    EXPECT_EQ(HV_EV_GONE, hv_pool_reclaim_decide(&c, &r, "test", 1, &step));
    EXPECT_STREQ("complete", step);
    EXPECT_EQ(HV_EV_GONE, hv_pool_reclaim(&c, &r, "probe"));
    EXPECT_EQ(HV_EV_GONE, hv_pool_reclaim(&c, &r, "reconcile"));
    EXPECT_EQ(HV_EV_GONE, hv_pool_reclaim(&c, &r, HV_RECLAIM_OPERATOR));
    EXPECT_EQ(4, calls);
    EXPECT_EQ(8, snap_calls);                        /* each: after the teardown, and after the settle */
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
    EXPECT_EQ(HV_EV_ALIVE, hv_pool_reclaim(&c, &r, "probe"));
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

UTEST_MAIN();
