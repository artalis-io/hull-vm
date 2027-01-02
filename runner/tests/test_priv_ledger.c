/*
 * test_priv_ledger.c - the ledger's privileged orchestration (priv_ledger.c)
 * with the store's write faults (HV_FAULT_HOOKS, its own Makefile rule: the
 * hooks exist only in this test). priv_ledger.c is included, so a test can
 * see the in-memory slot state it checks. A fake backend supplies the
 * evidence; the parse worker is the real one (the runner binary in dev mode).
 *
 * L1 (Mark, 2027-01-02): a fence that cannot be recorded leaves a
 * generation-bound obligation; the slot stays unavailable and counted, health
 * shows it, the schedule retries it with the probes' backoff, a stale
 * obligation is discarded, and a restart settles the durable record afresh.
 * A write failure never frees a slot.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "../src/priv_ledger.c"

#include <limits.h>
#include <stdlib.h>
#include <sys/wait.h>

#include "utest.h"

extern int (*hv_ledger_fault)(int step);

static int fail_writes;                 /* > 0: every record write fails before it is durable */
static int fault(int step)
{
    return fail_writes && step == 1;    /* create fails: the write takes no effect (-1) */
}

static int ev_answer = HV_EV_UNKNOWN;
static int fake_evidence(const HvConfig *c, const HvSlotRec *r)
{
    (void)c;
    (void)r;
    return ev_answer;
}

static HvBackend be;
static HvConfig cfg;
static char base[256];

static void start(int slots)
{
    snprintf(base, sizeof base, "%s/hv-priv-ledger-XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
    if (!mkdtemp(base)) abort();
    char cj[1024], path[400];
    snprintf(path, sizeof path, "%s/runner.json", base);
    snprintf(cj, sizeof cj,
             "{\"mode\":\"dev\",\"state_dir\":\"%s/state\",\"socket\":\"%s/r.sock\","
             "\"vm\":{\"backend\":\"process\",\"isolation\":\"none\"},\"limits\":{\"max_runs\":%d}}",
             base, base, slots);
    FILE *f = fopen(path, "w");
    if (!f || fputs(cj, f) < 0 || fclose(f) != 0) abort();
    memset(&cfg, 0, sizeof cfg);
    HvErr e = {0};
    if (hv_config_load(&cfg, path, &e) != 0) {
        fprintf(stderr, "config: %s\n", e.detail);
        abort();
    }
    cfg.vm.slots = slots;
    cfg.helper_uid = getuid();                 /* dev mode, as hv_config_preflight sets it */
    cfg.helper_gid = getgid();
    /* The parse worker is exec'd from "/": the runner's absolute path. */
    if (!realpath(HV_TEST_BUILD "/hull-vm-runner", cfg.exe)) abort();
    char sd[400];
    snprintf(sd, sizeof sd, "%s/state", base);
    if (mkdir(sd, 0700) != 0) abort();
    memset(&be, 0, sizeof be);
    be.name = "fake";
    be.evidence = fake_evidence;           /* pid evidence kind; no reclaim, no quiet check */
    hv_priv_init(&cfg, &be);
    hv_ledger_fault = fault;
    fail_writes = 0;
    ev_answer = HV_EV_UNKNOWN;
}

static int open_ledger(void)
{
    HvErr e = {0};
    int rc = hv_priv_ledger_open(&e);
    if (rc != 0) fprintf(stderr, "open: %s: %s\n", e.reason, e.detail);
    hv_err_clear(&e);
    return rc;
}

static void finish(void)
{
    if (G.open) hv_ledger_close(&G.L);
    G.open = 0;
    free(SCH);
    SCH = NULL;
    NSCH = 0;
    write_failures = stale_results = 0;
    char cmd[400];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", base);
    (void)!system(cmd);
    hv_ledger_fault = NULL;
}

static char *health(void)
{
    ShJsonBuf jb;
    sh_json_buf_init(&jb);
    ShJsonWriter w;
    sh_json_writer_init(&w, sh_json_buf_write, &jb);
    hv_priv_ledger_health(&w, 0);
    char *out = strdup(jb.buf ? jb.buf : "");
    sh_json_buf_free(&jb);
    return out;
}

/* A reservation whose end cannot record its fence (T8). */
static int reserve_then_end_failing(HvSlotHold *h)
{
    HvErr e = {0};
    if (hv_priv_slot_reserve(HV_LO_RUN, "run-1", h, &e) != 0) return -1;
    fail_writes = 1;
    hv_priv_slot_end(h, 0);
    return 0;
}

UTEST(owed_fence, a_failed_fence_is_owed_unavailable_counted_and_shown)
{
    start(2);
    ASSERT_EQ(0, open_ledger());
    HvSlotHold h;
    ASSERT_EQ(0, reserve_then_end_failing(&h));
    HvLedgerSlot *x = &G.L.slot[0];
    EXPECT_EQ((int)HV_LS_RESERVED, (int)x->rec.state);     /* the fence took no effect */
    EXPECT_EQ(1 + (int)HV_LF_TEARDOWN, x->fence_owed);
    EXPECT_STREQ(x->rec.generation, x->owed_gen);
    EXPECT_EQ(1, hv_priv_slots_used());                    /* counted */
    EXPECT_GE(write_failures, (uint64_t)1);
    char *j = health();
    EXPECT_TRUE(strstr(j, "\"fence_owed\":true") != NULL);
    EXPECT_TRUE(strstr(j, "\"state\":\"reserved\"") != NULL);
    free(j);
    /* The next reservation takes the other slot; then none is left. */
    fail_writes = 0;
    HvSlotHold h2, h3;
    HvErr e = {0};
    ASSERT_EQ(0, hv_priv_slot_reserve(HV_LO_RUN, "run-2", &h2, &e));
    EXPECT_EQ(1, h2.slot);
    EXPECT_EQ(-1, hv_priv_slot_reserve(HV_LO_RUN, "run-3", &h3, &e));
    EXPECT_STREQ("no_slots", e.reason);
    hv_err_clear(&e);
    finish();
}

UTEST(owed_fence, repeated_failure_backs_off_then_recovery_fences_and_probes)
{
    start(2);
    ASSERT_EQ(0, open_ledger());
    HvSlotHold h;
    ASSERT_EQ(0, reserve_then_end_failing(&h));
    HvProbe p[4];
    uint64_t now = 1000000, wf = write_failures;
    /* Still failing: retried, never probed, backing off 1 s, 2 s, 4 s. */
    uint64_t expect_backoff = 1000;
    for (int round = 0; round < 3; round++) {
        EXPECT_EQ(0, hv_priv_ledger_due(now, p, 4));
        EXPECT_NE(0, G.L.slot[0].fence_owed);
        EXPECT_EQ((int)HV_LS_RESERVED, (int)G.L.slot[0].rec.state);
        EXPECT_EQ(expect_backoff, SCH[0].backoff_ms);
        EXPECT_EQ(0, hv_priv_ledger_due(now + 1, p, 4));   /* not before its backoff */
        now = SCH[0].next_ms;
        expect_backoff *= 2;
    }
    EXPECT_GT(write_failures, wf);
    EXPECT_EQ(1, hv_ledger_pick(&G.L));                    /* never slot 0 */
    EXPECT_EQ(1, hv_priv_slots_used());
    /* Writes work again: the owed fence is recorded, then the slot is probed. */
    fail_writes = 0;
    EXPECT_EQ(0, hv_priv_ledger_due(now, p, 4));
    EXPECT_EQ(0, G.L.slot[0].fence_owed);
    EXPECT_EQ((int)HV_LS_FENCED, (int)G.L.slot[0].rec.state);
    EXPECT_EQ((int)HV_LF_TEARDOWN, (int)G.L.slot[0].rec.fence);
    EXPECT_EQ(1, hv_priv_ledger_due(now, p, 4));
    EXPECT_EQ(0, p[0].slot);
    /* Evidence decides from here, never the write's recovery: unknown keeps it. */
    p[0].ev = HV_EV_UNKNOWN;
    hv_priv_ledger_probe_done(&p[0], now);
    EXPECT_EQ((int)HV_LS_FENCED, (int)G.L.slot[0].rec.state);
    EXPECT_EQ(1, hv_priv_slots_used());
    /* Gone: released, and allocatable again. */
    now = SCH[0].next_ms;
    ASSERT_EQ(1, hv_priv_ledger_due(now, p, 4));
    p[0].ev = HV_EV_GONE;
    hv_priv_ledger_probe_done(&p[0], now);
    EXPECT_EQ((int)HV_LS_RELEASED, (int)G.L.slot[0].rec.state);
    EXPECT_EQ(0, hv_priv_slots_used());
    finish();
}

UTEST(owed_fence, a_launched_slot_whose_fence_fails_is_owed_too)
{
    start(1);
    ASSERT_EQ(0, open_ledger());
    HvSlotHold h;
    HvErr e = {0};
    ASSERT_EQ(0, hv_priv_slot_reserve(HV_LO_RUN, "run-1", &h, &e));
    ASSERT_EQ(0, hv_priv_slot_launched(&h, getpid(), &e));
    fail_writes = 1;
    hv_priv_slot_end(&h, 1);                               /* exit seen, evidence unknown: T5 fails */
    EXPECT_EQ((int)HV_LS_LAUNCHED, (int)G.L.slot[0].rec.state);
    EXPECT_NE(0, G.L.slot[0].fence_owed);
    EXPECT_EQ(1, hv_priv_slots_used());
    /* Even evidence "gone" cannot free it while the fence is owed: no probe
     * runs, and the releasing write fails too. */
    ev_answer = HV_EV_GONE;
    HvProbe p[2];
    EXPECT_EQ(0, hv_priv_ledger_due(5000000, p, 2));
    EXPECT_EQ(-1, hv_ledger_pick(&G.L));
    fail_writes = 0;
    EXPECT_EQ(0, hv_priv_ledger_due(SCH[0].next_ms, p, 2));
    EXPECT_EQ((int)HV_LS_FENCED, (int)G.L.slot[0].rec.state);
    hv_err_clear(&e);
    finish();
}

/* An obligation for a generation the slot no longer has is stale: its retry
 * is discarded (counted), and the slot stays unavailable. */
UTEST(owed_fence, a_stale_generation_obligation_is_discarded)
{
    start(1);
    ASSERT_EQ(0, open_ledger());
    HvSlotHold h;
    ASSERT_EQ(0, reserve_then_end_failing(&h));
    fail_writes = 0;
    G.L.slot[0].owed_gen[0] = G.L.slot[0].owed_gen[0] == 'a' ? 'b' : 'a';   /* another generation */
    HvProbe p[2];
    uint64_t st = stale_results;
    EXPECT_EQ(0, hv_priv_ledger_due(1000, p, 2));
    EXPECT_EQ(st + 1, stale_results);
    EXPECT_EQ(0, G.L.slot[0].fence_owed);
    EXPECT_EQ((int)HV_LS_RESERVED, (int)G.L.slot[0].rec.state);   /* not fenced on a stale binding */
    EXPECT_EQ(-1, hv_ledger_pick(&G.L));                           /* and never allocatable */
    EXPECT_EQ(1, hv_priv_slots_used());
    finish();
}

/* A restart (the obligation is memory only): recovery settles the durable
 * record, reserved, afresh: fenced (or owed again if writes still fail). */
UTEST(owed_fence, restart_recovery_fences_the_durable_record)
{
    start(1);
    pid_t pid = fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
        if (open_ledger() != 0) _exit(2);
        HvSlotHold h;
        if (reserve_then_end_failing(&h) != 0) _exit(3);
        _exit(G.L.slot[0].fence_owed ? 0 : 4);            /* a crash with the fence owed */
    }
    int st = 0;
    ASSERT_EQ(pid, waitpid(pid, &st, 0));
    ASSERT_TRUE(WIFEXITED(st));
    ASSERT_EQ(0, WEXITSTATUS(st));
    /* Writes still failing at the restart: owed again, unavailable. */
    ASSERT_EQ(0, open_ledger());
    fail_writes = 1;
    EXPECT_EQ((int)HV_LS_RESERVED, (int)G.L.slot[0].rec.state);
    EXPECT_EQ(1, hv_priv_ledger_reconcile());
    EXPECT_NE(0, G.L.slot[0].fence_owed);
    EXPECT_EQ(1, hv_priv_slots_used());
    hv_ledger_close(&G.L);
    G.open = 0;
    /* Writes work: recovery fences it (evidence unknown). */
    fail_writes = 0;
    ASSERT_EQ(0, open_ledger());
    EXPECT_EQ(1, hv_priv_ledger_reconcile());
    EXPECT_EQ(0, G.L.slot[0].fence_owed);
    EXPECT_EQ((int)HV_LS_FENCED, (int)G.L.slot[0].rec.state);
    EXPECT_EQ((int)HV_LF_RECOVERY, (int)G.L.slot[0].rec.fence);
    EXPECT_EQ(1, hv_priv_slots_used());
    finish();
}

UTEST_MAIN();
