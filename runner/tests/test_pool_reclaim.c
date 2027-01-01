/*
 * test_pool_reclaim.c - the macOS termination protocol's sequence
 * (pool_reclaim.c, proposal §12.3), built with HV_FAULT_HOOKS (its own
 * Makefile rule): the teardown's result and the process enumeration are
 * substituted, so no launchctl runs and no pool account is touched. The
 * hooks are absent from the runner (tests/check_fault_hooks.sh).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <string.h>
#include <unistd.h>

#include "utest.h"

extern int (*hv_pool_fault_bootout)(int slot);
extern int (*hv_pool_fault_snapshot)(uid_t u);

static int boot_result, snap_result, boot_calls, snap_calls;
static int f_boot(int slot) { (void)slot; boot_calls++; return boot_result; }
static int f_snap(uid_t u) { (void)u; snap_calls++; return snap_result; }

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
    hv_pool_fault_bootout = f_boot;
    hv_pool_fault_snapshot = f_snap;
    boot_calls = snap_calls = 0;
}

UTEST(pool_reclaim, helper_alive_keeps_the_fence_first)
{
    setup();
    HvSlotRec r = rec(1);
    const char *step = NULL;
    EXPECT_EQ(HV_EV_ALIVE, hv_pool_reclaim_decide(&c, &r, "test", 1, &step));
    EXPECT_STREQ("helper", step);
    EXPECT_EQ(0, boot_calls);                     /* no teardown before the helper is gone */
}

UTEST(pool_reclaim, failed_teardown_keeps_the_fence)
{
    setup();
    boot_result = HV_BOOTOUT_FAILED;
    HvSlotRec r = rec(0);
    const char *step = NULL;
    EXPECT_EQ(HV_EV_UNKNOWN, hv_pool_reclaim_decide(&c, &r, "test", 1, &step));
    EXPECT_STREQ("domain", step);
    EXPECT_EQ(0, snap_calls);
}

UTEST(pool_reclaim, incomplete_enumeration_keeps_the_fence)
{
    setup();
    boot_result = HV_BOOTOUT_TORN_DOWN;
    snap_result = -1;
    HvSlotRec r = rec(0);
    const char *step = NULL;
    EXPECT_EQ(HV_EV_UNKNOWN, hv_pool_reclaim_decide(&c, &r, "test", 1, &step));
    EXPECT_STREQ("snapshot", step);
}

UTEST(pool_reclaim, a_remaining_process_is_alive_after_bounded_rounds)
{
    setup();
    boot_result = HV_BOOTOUT_TORN_DOWN;
    snap_result = 1;
    HvSlotRec r = rec(0);
    EXPECT_EQ(HV_EV_ALIVE, hv_pool_reclaim_decide(&c, &r, "test", 1, NULL));
    EXPECT_EQ(3, boot_calls);                     /* step 2 again after each kill, bounded */
}

UTEST(pool_reclaim, every_step_held_but_report_only_releases_nothing)
{
    setup();
    boot_result = HV_BOOTOUT_ABSENT;
    snap_result = 0;
    HvSlotRec r = rec(0);
    const char *step = NULL;
    EXPECT_EQ(HV_EV_GONE, hv_pool_reclaim_decide(&c, &r, "test", 1, &step));
    EXPECT_STREQ("complete", step);
    EXPECT_EQ(HV_EV_UNKNOWN, hv_pool_reclaim(&c, &r, "test"));   /* §12.3: report-only */
}

/* Observe only (the scheduler and startup while report-only, M5): the
 * read-only steps, no teardown and no kill, and never "gone". */
UTEST(pool_reclaim, observe_only_never_tears_down_or_kills)
{
    setup();
    boot_result = HV_BOOTOUT_ABSENT;
    HvSlotRec r = rec(0);
    const char *step = NULL;
    snap_result = 0;
    EXPECT_EQ(HV_EV_UNKNOWN, hv_pool_reclaim_decide(&c, &r, "probe", 0, &step));   /* not proved without teardown */
    EXPECT_STREQ("snapshot", step);
    snap_result = 2;
    EXPECT_EQ(HV_EV_ALIVE, hv_pool_reclaim_decide(&c, &r, "probe", 0, &step));
    snap_result = -1;
    EXPECT_EQ(HV_EV_UNKNOWN, hv_pool_reclaim_decide(&c, &r, "probe", 0, &step));
    EXPECT_EQ(0, boot_calls);                      /* never a teardown (and so never a kill) */
    EXPECT_EQ(3, snap_calls);
    HvSlotRec live = rec(1);
    EXPECT_EQ(HV_EV_ALIVE, hv_pool_reclaim_decide(&c, &live, "probe", 0, &step));
    EXPECT_STREQ("helper", step);
}

/* hv_pool_reclaim: the scheduler and startup observe; only the operator acts. */
UTEST(pool_reclaim, only_the_operator_acts_while_report_only)
{
    setup();
    boot_result = HV_BOOTOUT_ABSENT;
    snap_result = 0;
    HvSlotRec r = rec(0);
    EXPECT_EQ(HV_EV_UNKNOWN, hv_pool_reclaim(&c, &r, "probe"));
    EXPECT_EQ(HV_EV_UNKNOWN, hv_pool_reclaim(&c, &r, "reconcile"));
    EXPECT_EQ(0, boot_calls);
    EXPECT_EQ(HV_EV_UNKNOWN, hv_pool_reclaim(&c, &r, HV_RECLAIM_OPERATOR));   /* acts, still releases nothing */
    EXPECT_EQ(1, boot_calls);
}

UTEST_MAIN();
