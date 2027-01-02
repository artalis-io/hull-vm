/*
 * test_ledger_store.c - the ledger's reconstruction, marker state machine,
 * migration and durable transitions (ledger_store.c), built with
 * HV_FAULT_HOOKS (its own Makefile rule). The parse worker here is the real
 * parser (ledger_parse.c) in-process, wrapped so a test can make it lie.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "ledger_store.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "hv.h"
#include "ledger.h"
#include "ledger_io.h"
#include "ledger_parse.h"
#include "utest.h"

/* ── the environment ───────────────────────────────────────────────────── */

typedef enum { HONEST, WRONG_REQUEST, WRONG_SLOT, WRONG_DIGEST, OTHER_STATE, SILENT } Lie;
static Lie lie;
static int lie_slot = -1;        /* lie only for this slot (-1: every record) */
static int calls;

static int parse(void *ctx, int marker, const char *bytes, size_t len, uint64_t request, int slot, void *answer,
                 size_t size)
{
    (void)ctx;
    calls++;
    Lie l = (!marker && (lie_slot < 0 || lie_slot == slot)) ? lie : HONEST;
    if (l == SILENT) return -1;
    SHArena *a = NULL;
    ShJsonValue *v = hv_json_parse(bytes, len, &a);
    int rc = -1;
    char digest[65];
    if (v && hv_sha256_buf(bytes, len, digest) == 0) {
        if (marker && size == sizeof(HvLedgerMarkerAnswer)) {
            HvLedgerMarkerAnswer *m = answer;
            memset(m, 0, sizeof *m);
            m->request = request;
            memcpy(m->digest, digest, 65);
            rc = hv_ledger_parse_marker(v, &m->m, NULL, 0);
        } else if (!marker && size == sizeof(HvLedgerAnswer)) {
            HvLedgerAnswer *r = answer;
            memset(r, 0, sizeof *r);
            r->request = request;
            r->slot = slot;
            memcpy(r->digest, digest, 65);
            rc = hv_ledger_parse_rec(v, &r->rec, NULL, 0);
            if (l == WRONG_REQUEST) r->request++;
            if (l == WRONG_SLOT) r->slot = slot + 1;
            if (l == WRONG_DIGEST) r->digest[0] = r->digest[0] == 'a' ? 'b' : 'a';
            if (l == OTHER_STATE) r->rec.state = HV_LS_RELEASED;
        }
    }
    if (a) sh_arena_free(a);
    return rc;
}

/* The batch path: the same per-item parse, so the same lies apply; and the
 * batch can fail as a whole, or answer item i for item j. */
static int batch_fail, batch_swap;
static int parse_many(void *ctx, int n, const int *slots, const char *const *bytes, const size_t *lens,
                      uint64_t base, HvLedgerAnswer *answers)
{
    if (batch_fail) return -1;
    for (int i = 0; i < n; i++) {
        memset(&answers[i], 0, sizeof answers[i]);
        if (parse(ctx, 0, bytes[i], lens[i], base + (uint64_t)i, slots[i], &answers[i], sizeof answers[i]) != 0)
            memset(&answers[i], 0, sizeof answers[i]);
    }
    if (batch_swap && n >= 2) {
        HvLedgerAnswer t = answers[0];
        answers[0] = answers[1];
        answers[1] = t;
    }
    return 0;
}

static int digest(const void *b, size_t n, char out[65]) { return hv_sha256_buf(b, n, out); }

static unsigned counter;
static int entropy(void *buf, size_t n)
{
    unsigned char *p = buf;
    counter++;
    for (size_t i = 0; i < n; i++) p[i] = (unsigned char)((counter * 2654435761u) >> (i % 4 * 8)) ^ (unsigned char)i;
    return 0;
}

static uint64_t clock_now(void *ctx) { (void)ctx; return 1767052800; }

static HvLedgerEnv env(void)
{
    HvLedgerEnv e = {.parse = parse, .digest = digest, .entropy = entropy, .now = clock_now};
    snprintf(e.boot_id, sizeof e.boot_id, "0f0e0d0c-0b0a-4908-8706-050403020100");
    return e;
}

static int fault_at, fault_hits;
static int fault(int step)
{
    if (step != fault_at) return 0;
    fault_hits++;
    return 1;
}

static char base[256], dir[300];

static void mk(void)
{
    snprintf(base, sizeof base, "%s/hv-ledger-store-XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
    if (!mkdtemp(base)) abort();
    snprintf(dir, sizeof dir, "%s/slots", base);
    lie = HONEST;
    lie_slot = -1;
    fault_at = 0;
    hv_ledger_fault = fault;
}

static void rm(void)
{
    char cmd[400];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", base);
    (void)!system(cmd);
    hv_ledger_fault = NULL;
}

static HvLedgerOpen opts(int slots, int pre)
{
    HvLedgerOpen o = {.dir = dir, .owner = geteuid(), .cfg_slots = slots, .pre_ledger_state = pre};
    o.expect.evidence = HV_LE_POOL;
    o.expect.uid_base = 7100;
    return o;
}

static int open_l(HvLedger *L, HvLedgerOpen o)
{
    HvLedgerEnv e = env();
    char why[200] = "";
    int rc = hv_ledger_open(L, &o, &e, why, sizeof why);
    if (rc != 0) fprintf(stderr, "  (open: %s)\n", why);
    return rc;
}

static int file_text(const char *name, char *buf, size_t cap)
{
    char p[400];
    snprintf(p, sizeof p, "%s/%s", dir, name);
    FILE *f = fopen(p, "r");
    if (!f) return -1;
    size_t k = fread(buf, 1, cap - 1, f);
    fclose(f);
    buf[k] = 0;
    return 0;
}

static void put(const char *name, const char *text)
{
    char p[400];
    snprintf(p, sizeof p, "%s/%s", dir, name);
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
        (void)!write(fd, text, strlen(text));
        close(fd);
    }
}

static HvSlotRec owned(HvLedgerState st)
{
    HvSlotRec r;
    memset(&r, 0, sizeof r);
    r.state = st;
    r.owner = HV_LO_RUN;
    snprintf(r.owner_id, sizeof r.owner_id, "run_1");
    return r;
}

/* Reserve, launch and release slot s, every step durable. */
static int cycle(HvLedger *L, int s)
{
    HvSlotRec r = owned(HV_LS_RESERVED);
    if (hv_ledger_commit(L, s, HV_LT_RESERVE, &r, NULL, 0) != 0) return -1;
    r.state = HV_LS_LAUNCHED;
    r.pid = 4242;
    r.starttime = 99;
    if (hv_ledger_commit(L, s, HV_LT_LAUNCH, &r, NULL, 0) != 0) return -1;
    r.state = HV_LS_RELEASING;
    if (hv_ledger_commit(L, s, HV_LT_EXITED_GONE, &r, NULL, 0) != 0) return -1;
    r.state = HV_LS_RELEASED;
    return hv_ledger_commit(L, s, HV_LT_RELEASED, &r, NULL, 0);
}

/* ── the marker state machine and migration ────────────────────────────── */

/* A released slot whose §7 step 5 fence could not be recorded (quiet_owed)
 * is never picked, and counts as used, until it is checked quiet. */
UTEST(store, a_slot_owing_its_quiet_check_is_not_allocatable)
{
    mk();
    HvLedger L;
    ASSERT_EQ(0, open_l(&L, opts(2, 0)));
    EXPECT_EQ(0, hv_ledger_pick(&L));
    L.slot[0].quiet_owed = 1;
    EXPECT_EQ(1, hv_ledger_used(&L));
    EXPECT_EQ(1, hv_ledger_pick(&L));
    L.slot[1].quiet_owed = 1;
    EXPECT_EQ(2, hv_ledger_used(&L));
    EXPECT_EQ(-1, hv_ledger_pick(&L));
    L.slot[0].quiet_owed = 0;
    EXPECT_EQ(0, hv_ledger_pick(&L));
    hv_ledger_close(&L);
}

/* An owed fence (L1) keeps even a released-looking slot out of allocation
 * and in the count: the flag alone decides, whatever the record says. */
UTEST(store, a_slot_owing_its_fence_is_not_allocatable)
{
    mk();
    HvLedger L;
    ASSERT_EQ(0, open_l(&L, opts(2, 0)));
    L.slot[0].fence_owed = 1;
    EXPECT_EQ(1, hv_ledger_used(&L));
    EXPECT_EQ(1, hv_ledger_pick(&L));
    L.slot[1].fence_owed = 1;
    EXPECT_EQ(2, hv_ledger_used(&L));
    EXPECT_EQ(-1, hv_ledger_pick(&L));
    hv_ledger_close(&L);
    rm();
}

UTEST(store, fresh_host_initializes_released)
{
    mk();
    HvLedger L;
    ASSERT_EQ(0, open_l(&L, opts(3, 0)));
    EXPECT_EQ((int)HV_LM_INITIALIZED, (int)(L.m.state));
    EXPECT_EQ((int)HV_LMO_FRESH, (int)(L.m.origin));
    EXPECT_EQ(3, L.m.slot_count);
    EXPECT_EQ(0, hv_ledger_used(&L));
    EXPECT_EQ(0, hv_ledger_pick(&L));
    for (int s = 0; s < 3; s++) {
        EXPECT_EQ((int)HV_LS_RELEASED, (int)(L.slot[s].rec.state));
        EXPECT_EQ((int)HV_LO_NONE, (int)(L.slot[s].rec.owner));
        EXPECT_EQ(7100u + (unsigned)s, L.slot[s].rec.uid);
    }
    char t[4200];
    ASSERT_EQ(0, file_text("1.json", t, sizeof t));
    EXPECT_TRUE(strstr(t, "\"owner\"") == NULL);
    hv_ledger_close(&L);
    /* Reopened: the same records, read back through the worker. */
    ASSERT_EQ(0, open_l(&L, opts(3, 0)));
    EXPECT_EQ(0, hv_ledger_ambiguous(&L));
    EXPECT_EQ(0, L.migrated);
    hv_ledger_close(&L);
    rm();
}

UTEST(store, upgrade_fences_every_slot)
{
    mk();
    HvLedger L;
    ASSERT_EQ(0, open_l(&L, opts(4, 1)));
    EXPECT_EQ((int)HV_LMO_PRE_LEDGER, (int)(L.m.origin));
    EXPECT_EQ(4, hv_ledger_used(&L));
    EXPECT_EQ(-1, hv_ledger_pick(&L));
    for (int s = 0; s < 4; s++) {
        EXPECT_EQ((int)HV_LS_FENCED, (int)(L.slot[s].rec.state));
        EXPECT_EQ((int)HV_LF_MIGRATION, (int)(L.slot[s].rec.fence));
        EXPECT_EQ(0, L.slot[s].rec.has_process);
    }
    /* Released only through evidence (fenced -> releasing -> released). */
    HvSlotRec r = owned(HV_LS_RELEASED);
    EXPECT_EQ(-1, hv_ledger_commit(&L, 2, HV_LT_RELEASED, &r, NULL, 0));
    r.state = HV_LS_RELEASING;
    EXPECT_EQ(0, hv_ledger_commit(&L, 2, HV_LT_EVIDENCE_GONE, &r, NULL, 0));
    EXPECT_EQ(-1, hv_ledger_pick(&L));
    r.state = HV_LS_RELEASED;
    EXPECT_EQ(0, hv_ledger_commit(&L, 2, HV_LT_RELEASED, &r, NULL, 0));
    EXPECT_EQ(2, hv_ledger_pick(&L));
    EXPECT_EQ(3, hv_ledger_used(&L));
    hv_ledger_close(&L);
    rm();
}

static int nth, nth_at, nth_step;
static int fault_nth(int step)
{
    if (step != 1) {
        return nth == nth_at && step == nth_step;
    }
    nth++;
    return nth == nth_at && step == nth_step;
}

UTEST(store, migration_crash_points)
{
    /* Writes on a pre-ledger start of 3 slots: marker, 3 records, marker.
     * Fail write w at step st; then restart cleanly. */
    for (int w = 1; w <= 5; w++)
        for (int st = 1; st <= 6; st++) {
            mk();
            nth = 0;
            nth_at = w;
            nth_step = st;
            hv_ledger_fault = fault_nth;
            HvLedger L;
            HvLedgerEnv e = env();
            HvLedgerOpen o = opts(3, 1);
            char why[200];
            int rc = hv_ledger_open(&L, &o, &e, why, sizeof why);
            if (rc == 0) hv_ledger_close(&L);
            hv_ledger_fault = NULL;
            ASSERT_EQ(0, open_l(&L, opts(3, 1)));
            EXPECT_EQ((int)HV_LM_INITIALIZED, (int)(L.m.state));
            /* Pre-ledger origin survives the crash: never "fresh". */
            EXPECT_EQ((int)HV_LMO_PRE_LEDGER, (int)(L.m.origin));
            EXPECT_EQ(3, hv_ledger_used(&L));
            EXPECT_EQ(0, L.stale_tmp > 1);
            hv_ledger_close(&L);
            rm();
        }
}

UTEST(store, absent_ledger_with_prior_use_refused)
{
    mk();
    HvLedger L;
    HvLedgerOpen o = opts(2, 1);
    o.prior_ledger_use = 1;
    EXPECT_EQ(-1, open_l(&L, o));
    rm();
}

UTEST(store, records_without_marker_refused)
{
    mk();
    HvLedger L;
    ASSERT_EQ(0, open_l(&L, opts(2, 0)));
    hv_ledger_close(&L);
    char p[400];
    snprintf(p, sizeof p, "%s/LEDGER", dir);
    unlink(p);
    EXPECT_EQ(-1, open_l(&L, opts(2, 0)));
    rm();
}

UTEST(store, foreign_entry_refused_and_tmp_removed)
{
    mk();
    HvLedger L;
    ASSERT_EQ(0, open_l(&L, opts(2, 0)));
    hv_ledger_close(&L);
    put("0.json.tmp", "half a reco");
    ASSERT_EQ(0, open_l(&L, opts(2, 0)));
    EXPECT_EQ(1, L.stale_tmp);
    EXPECT_EQ((int)HV_LS_RELEASED, (int)(L.slot[0].rec.state));
    hv_ledger_close(&L);
    put("notes.txt", "x");
    EXPECT_EQ(-1, open_l(&L, opts(2, 0)));
    rm();
}

UTEST(store, second_runner_refused_by_the_lock)
{
    mk();
    HvLedger A, B;
    ASSERT_EQ(0, open_l(&A, opts(2, 0)));
    EXPECT_EQ(-1, open_l(&B, opts(2, 0)));
    hv_ledger_close(&A);
    ASSERT_EQ(0, open_l(&B, opts(2, 0)));
    hv_ledger_close(&B);
    rm();
}

/* ── reconstruction (§7 step 2) ────────────────────────────────────────── */

UTEST(store, missing_record_is_fenced_unknown)
{
    mk();
    HvLedger L;
    ASSERT_EQ(0, open_l(&L, opts(3, 0)));
    hv_ledger_close(&L);
    char p[400];
    snprintf(p, sizeof p, "%s/1.json", dir);
    unlink(p);
    ASSERT_EQ(0, open_l(&L, opts(3, 0)));
    EXPECT_EQ(1, hv_ledger_ambiguous(&L));
    EXPECT_EQ(1, hv_ledger_used(&L));
    EXPECT_EQ(0, hv_ledger_pick(&L));
    HvSlotRec r = owned(HV_LS_RESERVED);
    EXPECT_EQ(-1, hv_ledger_commit(&L, 1, HV_LT_RESERVE, &r, NULL, 0));
    hv_ledger_close(&L);
    /* Never recreated or removed automatically. */
    EXPECT_NE(0, access(p, F_OK));
    rm();
}

UTEST(store, non_canonical_record_is_fenced_unknown)
{
    mk();
    HvLedger L;
    ASSERT_EQ(0, open_l(&L, opts(2, 0)));
    hv_ledger_close(&L);
    char t[4200];
    ASSERT_EQ(0, file_text("0.json", t, sizeof t));
    /* The same fields with a space: parses, but is not the runner's bytes. */
    char *c = strchr(t, ',');
    memmove(c + 2, c + 1, strlen(c + 1) + 1);
    c[1] = ' ';
    put("0.json", t);
    ASSERT_EQ(0, open_l(&L, opts(2, 0)));
    EXPECT_EQ(0, L.slot[0].known);
    EXPECT_EQ(1, L.slot[1].known);
    hv_ledger_close(&L);
    ASSERT_EQ(0, file_text("0.json", t, sizeof t));
    EXPECT_TRUE(strstr(t, ", ") != NULL);
    rm();
}

UTEST(store, lying_worker_never_frees_a_slot)
{
    static const Lie lies[] = {WRONG_REQUEST, WRONG_SLOT, WRONG_DIGEST, OTHER_STATE, SILENT};
    for (size_t i = 0; i < sizeof lies / sizeof lies[0]; i++) {
        mk();
        HvLedger L;
        ASSERT_EQ(0, open_l(&L, opts(2, 1)));     /* both fenced (migration) */
        hv_ledger_close(&L);
        lie = lies[i];
        lie_slot = 1;
        ASSERT_EQ(0, open_l(&L, opts(2, 1)));
        EXPECT_EQ(1, L.slot[0].known);
        EXPECT_EQ(0, L.slot[1].known);
        EXPECT_EQ(2, hv_ledger_used(&L));
        EXPECT_EQ(-1, hv_ledger_pick(&L));
        EXPECT_EQ(1u, L.dropped);
        hv_ledger_close(&L);
        rm();
    }
}

UTEST(store, duplicate_generation_fences_both)
{
    mk();
    HvLedger L;
    ASSERT_EQ(0, open_l(&L, opts(3, 0)));
    hv_ledger_close(&L);
    char t[4200], g[40];
    ASSERT_EQ(0, file_text("0.json", t, sizeof t));
    memcpy(g, strstr(t, "\"generation\":\"") + 14, 32);
    g[32] = 0;
    ASSERT_EQ(0, file_text("2.json", t, sizeof t));
    memcpy(strstr(t, "\"generation\":\"") + 14, g, 32);
    put("2.json", t);
    ASSERT_EQ(0, open_l(&L, opts(3, 0)));
    EXPECT_EQ(0, L.slot[0].known);
    EXPECT_EQ(1, L.slot[1].known);
    EXPECT_EQ(0, L.slot[2].known);
    EXPECT_EQ(2, hv_ledger_used(&L));
    hv_ledger_close(&L);
    rm();
}

UTEST(store, record_beyond_slot_count_refused)
{
    mk();
    HvLedger L;
    ASSERT_EQ(0, open_l(&L, opts(2, 0)));
    hv_ledger_close(&L);
    char t[4200];
    ASSERT_EQ(0, file_text("1.json", t, sizeof t));
    put("7.json", t);
    EXPECT_EQ(-1, open_l(&L, opts(2, 0)));
    EXPECT_EQ(-1, open_l(&L, opts(8, 0)));    /* not a migration fence: still refused */
    rm();
}

/* ── capacity (§3.4, §7 step 3) ────────────────────────────────────────── */

UTEST(store, raise_fences_new_slots_and_reduction_keeps_them)
{
    mk();
    HvLedger L;
    ASSERT_EQ(0, open_l(&L, opts(2, 0)));
    ASSERT_EQ(0, cycle(&L, 0));
    hv_ledger_close(&L);
    ASSERT_EQ(0, open_l(&L, opts(4, 0)));
    EXPECT_EQ(4, L.m.slot_count);
    EXPECT_EQ((int)HV_LS_FENCED, (int)(L.slot[3].rec.state));
    EXPECT_EQ((int)HV_LF_MIGRATION, (int)(L.slot[3].rec.fence));
    EXPECT_EQ(2, hv_ledger_used(&L));
    hv_ledger_close(&L);
    /* Reduced: slot_count stays 4; slots 2 and 3 still counted, never picked. */
    ASSERT_EQ(0, open_l(&L, opts(1, 0)));
    EXPECT_EQ(4, L.m.slot_count);
    EXPECT_EQ(2, hv_ledger_used(&L));
    EXPECT_EQ(0, hv_ledger_pick(&L));
    HvSlotRec r = owned(HV_LS_RESERVED);
    EXPECT_EQ(-1, hv_ledger_commit(&L, 1, HV_LT_RESERVE, &r, NULL, 0));
    hv_ledger_close(&L);
    rm();
}

UTEST(store, interrupted_raise_resumes)
{
    mk();
    HvLedger L;
    ASSERT_EQ(0, open_l(&L, opts(2, 0)));
    hv_ledger_close(&L);
    /* Raise to 4: records 2 and 3, then the marker. Fail the marker's rename. */
    nth = 0;
    nth_at = 3;
    nth_step = 5;
    hv_ledger_fault = fault_nth;
    EXPECT_EQ(-1, open_l(&L, opts(4, 0)));
    hv_ledger_fault = NULL;
    ASSERT_EQ(0, open_l(&L, opts(4, 0)));
    EXPECT_EQ(4, L.m.slot_count);
    EXPECT_EQ(2, hv_ledger_used(&L));
    hv_ledger_close(&L);
    rm();
}

/* ── rollback (§9) ─────────────────────────────────────────────────────── */

UTEST(store, after_rollback_refences_every_slot)
{
    mk();
    HvLedger L;
    ASSERT_EQ(0, open_l(&L, opts(2, 0)));
    char g0[40];
    memcpy(g0, L.slot[0].rec.generation, 33);
    HvMarker m = L.m;
    m.state = HV_LM_ROLLED_BACK;
    m.seq++;
    char b[4200];
    int k = hv_ledger_marker_encode(&m, b, sizeof b);
    ASSERT_GT(k, 0);
    ASSERT_EQ(0, hv_ledger_write(L.dfd, "LEDGER", b, (size_t)k, geteuid(), NULL, 0));
    hv_ledger_close(&L);
    ASSERT_EQ(0, open_l(&L, opts(2, 0)));
    EXPECT_EQ((int)HV_LMO_AFTER_ROLLBACK, (int)(L.m.origin));
    EXPECT_EQ(2, hv_ledger_used(&L));
    EXPECT_EQ((int)HV_LS_FENCED, (int)(L.slot[0].rec.state));
    EXPECT_NE(0, strcmp(g0, L.slot[0].rec.generation));
    EXPECT_EQ(2u, L.slot[0].rec.seq);
    hv_ledger_close(&L);
    rm();
}

/* ── transitions and write failures (§5) ───────────────────────────────── */

UTEST(store, failed_writes_never_make_capacity_reusable)
{
    for (int st = 1; st <= 6; st++) {
        mk();
        HvLedger L;
        ASSERT_EQ(0, open_l(&L, opts(1, 0)));
        HvSlotRec r = owned(HV_LS_RESERVED);
        ASSERT_EQ(0, hv_ledger_commit(&L, 0, HV_LT_RESERVE, &r, NULL, 0));
        r.state = HV_LS_RELEASING;
        ASSERT_EQ(0, hv_ledger_commit(&L, 0, HV_LT_ABANDON, &r, NULL, 0));
        fault_at = st;
        r.state = HV_LS_RELEASED;
        int rc = hv_ledger_commit(&L, 0, HV_LT_RELEASED, &r, NULL, 0);
        fault_at = 0;
        EXPECT_EQ(st == 6 ? -2 : -1, rc);
        EXPECT_EQ(-1, hv_ledger_pick(&L));
        EXPECT_EQ(1, hv_ledger_used(&L));
        if (st == 6) {
            EXPECT_EQ(1, L.slot[0].uncertain);
            ASSERT_EQ(0, hv_ledger_rewrite(&L, 0, NULL, 0));
        } else {
            EXPECT_EQ((int)HV_LS_RELEASING, (int)(L.slot[0].rec.state));
            ASSERT_EQ(0, hv_ledger_commit(&L, 0, HV_LT_RELEASED, &r, NULL, 0));
        }
        EXPECT_EQ(0, hv_ledger_pick(&L));
        uint64_t seq = L.slot[0].rec.seq;
        hv_ledger_close(&L);
        ASSERT_EQ(0, open_l(&L, opts(1, 0)));
        EXPECT_EQ((int)HV_LS_RELEASED, (int)(L.slot[0].rec.state));
        EXPECT_EQ(seq, L.slot[0].rec.seq);
        hv_ledger_close(&L);
        rm();
    }
}

UTEST(store, uncertain_reservation_is_abandoned_not_reused)
{
    mk();
    HvLedger L;
    ASSERT_EQ(0, open_l(&L, opts(1, 0)));
    HvSlotRec r = owned(HV_LS_RESERVED);
    fault_at = 6;
    EXPECT_EQ(-2, hv_ledger_commit(&L, 0, HV_LT_RESERVE, &r, NULL, 0));
    fault_at = 0;
    EXPECT_EQ((int)HV_LS_RESERVED, (int)(L.slot[0].rec.state));
    EXPECT_EQ(-1, hv_ledger_pick(&L));
    r.state = HV_LS_RELEASING;
    EXPECT_EQ(0, hv_ledger_commit(&L, 0, HV_LT_ABANDON, &r, NULL, 0));
    EXPECT_EQ(0, L.slot[0].uncertain);
    hv_ledger_close(&L);
    rm();
}

UTEST(store, transitions_keep_identity_and_generations)
{
    mk();
    HvLedger L;
    ASSERT_EQ(0, open_l(&L, opts(2, 0)));
    char g0[40];
    memcpy(g0, L.slot[0].rec.generation, 33);
    HvSlotRec r = owned(HV_LS_RESERVED);
    ASSERT_EQ(0, hv_ledger_commit(&L, 0, HV_LT_RESERVE, &r, NULL, 0));
    char g1[40];
    memcpy(g1, L.slot[0].rec.generation, 33);
    EXPECT_NE(0, strcmp(g0, g1));
    EXPECT_EQ((int)HV_LO_RUN, (int)(L.slot[0].rec.owner));
    r.state = HV_LS_LAUNCHED;
    r.pid = 777;
    r.starttime = 5;
    ASSERT_EQ(0, hv_ledger_commit(&L, 0, HV_LT_LAUNCH, &r, NULL, 0));
    r.state = HV_LS_FENCED;
    r.fence = HV_LF_TEARDOWN;
    ASSERT_EQ(0, hv_ledger_commit(&L, 0, HV_LT_FENCE, &r, NULL, 0));
    EXPECT_EQ(L.slot[0].rec.seq, L.slot[0].rec.fence_since);
    EXPECT_EQ(777, L.slot[0].rec.pid);
    EXPECT_EQ(0, strcmp(g1, L.slot[0].rec.generation));
    /* Not allowed: fenced -> released, and a second reservation. */
    r.state = HV_LS_RELEASED;
    EXPECT_EQ(-1, hv_ledger_commit(&L, 0, HV_LT_RELEASED, &r, NULL, 0));
    r.state = HV_LS_RESERVED;
    EXPECT_EQ(-1, hv_ledger_commit(&L, 0, HV_LT_RESERVE, &r, NULL, 0));
    r.state = HV_LS_RELEASING;
    ASSERT_EQ(0, hv_ledger_commit(&L, 0, HV_LT_EVIDENCE_GONE, &r, NULL, 0));
    r.state = HV_LS_RELEASED;
    ASSERT_EQ(0, hv_ledger_commit(&L, 0, HV_LT_RELEASED, &r, NULL, 0));
    EXPECT_EQ(1, L.slot[0].rec.has_process);
    /* REFENCE: a released slot that is not quiet, with a fresh, unowned generation. */
    r.state = HV_LS_FENCED;
    ASSERT_EQ(0, hv_ledger_commit(&L, 0, HV_LT_REFENCE, &r, NULL, 0));
    EXPECT_EQ((int)HV_LO_NONE, (int)(L.slot[0].rec.owner));
    EXPECT_EQ((int)HV_LF_RECOVERY, (int)(L.slot[0].rec.fence));
    EXPECT_EQ(0, L.slot[0].rec.has_process);
    EXPECT_NE(0, strcmp(g1, L.slot[0].rec.generation));
    hv_ledger_close(&L);
    /* Every record written reads back exactly. */
    ASSERT_EQ(0, open_l(&L, opts(2, 0)));
    EXPECT_EQ(0, hv_ledger_ambiguous(&L));
    EXPECT_EQ((int)HV_LS_FENCED, (int)(L.slot[0].rec.state));
    hv_ledger_close(&L);
    rm();
}

static int open_batch(HvLedger *L, HvLedgerOpen o)
{
    HvLedgerEnv e = env();
    e.parse_many = parse_many;
    char why[200] = "";
    return hv_ledger_open(L, &o, &e, why, sizeof why);
}

UTEST(store, batch_reads_and_refuses_like_single)
{
    mk();
    HvLedger L;
    ASSERT_EQ(0, open_l(&L, opts(4, 1)));
    hv_ledger_close(&L);
    batch_fail = batch_swap = 0;
    calls = 0;
    ASSERT_EQ(0, open_batch(&L, opts(4, 1)));
    EXPECT_EQ(0, hv_ledger_ambiguous(&L));
    EXPECT_EQ(4, hv_ledger_used(&L));
    hv_ledger_close(&L);
    /* One lying item: only that slot is unreadable. */
    lie = OTHER_STATE;
    lie_slot = 2;
    ASSERT_EQ(0, open_batch(&L, opts(4, 1)));
    EXPECT_EQ(0, L.slot[2].known);
    EXPECT_EQ(1, hv_ledger_ambiguous(&L));
    hv_ledger_close(&L);
    lie = HONEST;
    lie_slot = -1;
    /* Answers swapped between items: bound to another request and slot. */
    batch_swap = 1;
    ASSERT_EQ(0, open_batch(&L, opts(4, 1)));
    EXPECT_EQ(0, L.slot[0].known);
    EXPECT_EQ(0, L.slot[1].known);
    EXPECT_EQ(1, L.slot[2].known);
    hv_ledger_close(&L);
    batch_swap = 0;
    /* The batch fails: every slot unreadable, all still counted. */
    batch_fail = 1;
    ASSERT_EQ(0, open_batch(&L, opts(4, 1)));
    EXPECT_EQ(4, hv_ledger_ambiguous(&L));
    EXPECT_EQ(4, hv_ledger_used(&L));
    EXPECT_EQ(-1, hv_ledger_pick(&L));
    hv_ledger_close(&L);
    batch_fail = 0;
    rm();
}

static HvLedgerOpen mode_opts(int slots, int mode)
{
    HvLedgerOpen o = opts(slots, 0);
    o.mode = mode;
    return o;
}

UTEST(store, inspect_is_read_only_and_lock_free)
{
    mk();
    HvLedger A, I;
    ASSERT_EQ(0, open_l(&A, opts(2, 0)));            /* a runner holds the lock */
    put("1.json.tmp", "half");
    ASSERT_EQ(0, open_l(&I, mode_opts(2, HV_LEDGER_INSPECT)));
    EXPECT_EQ(1, I.stale_tmp);                       /* counted, not removed */
    EXPECT_EQ(0, hv_ledger_ambiguous(&I));
    EXPECT_EQ(-1, I.lockfd);
    char t[64];
    EXPECT_EQ(0, file_text("1.json.tmp", t, sizeof t));
    hv_ledger_close(&I);
    hv_ledger_close(&A);
    rm();
}

UTEST(store, admin_open_never_creates_or_migrates)
{
    mk();
    HvLedger L;
    EXPECT_EQ(-1, open_l(&L, mode_opts(2, HV_LEDGER_ADMIN)));   /* no ledger: not created */
    EXPECT_NE(0, access(dir, F_OK));
    ASSERT_EQ(0, open_l(&L, opts(2, 0)));
    hv_ledger_close(&L);
    ASSERT_EQ(0, open_l(&L, mode_opts(4, HV_LEDGER_ADMIN)));     /* opened as it is: no raise */
    EXPECT_EQ(2, L.m.slot_count);
    hv_ledger_close(&L);
    rm();
}

UTEST(store, quarantine_reset_only_for_an_unknown_generation)
{
    mk();
    HvLedger L;
    ASSERT_EQ(0, open_l(&L, opts(2, 1)));            /* both fenced (migration) */
    hv_ledger_close(&L);
    put("1.json", "not a record");
    ASSERT_EQ(0, open_l(&L, mode_opts(2, HV_LEDGER_ADMIN)));
    EXPECT_EQ(0, L.slot[1].known);
    EXPECT_EQ(-1, hv_ledger_quarantine_reset(&L, 0, NULL, 0));   /* known: evidence only */
    ASSERT_EQ(0, hv_ledger_quarantine_reset(&L, 1, NULL, 0));
    EXPECT_EQ((int)HV_LS_RELEASED, (int)L.slot[1].rec.state);
    hv_ledger_close(&L);
    char q[400];
    snprintf(q, sizeof q, "%s/quarantine", dir);
    EXPECT_EQ(0, access(q, F_OK));                   /* the unreadable file is kept */
    ASSERT_EQ(0, open_l(&L, opts(2, 1)));
    EXPECT_EQ(1, L.slot[1].known);
    EXPECT_EQ(1, hv_ledger_used(&L));                /* slot 0 still fenced */
    hv_ledger_close(&L);
    rm();
}

UTEST(store, rolled_back_marker_then_refenced_on_next_start)
{
    mk();
    HvLedger L;
    ASSERT_EQ(0, open_l(&L, opts(2, 0)));
    hv_ledger_close(&L);
    ASSERT_EQ(0, open_l(&L, mode_opts(2, HV_LEDGER_ADMIN)));
    ASSERT_EQ(0, hv_ledger_mark_rolled_back(&L, NULL, 0));
    hv_ledger_close(&L);
    ASSERT_EQ(0, open_l(&L, opts(2, 0)));
    EXPECT_EQ((int)HV_LMO_AFTER_ROLLBACK, (int)L.m.origin);
    EXPECT_EQ(2, hv_ledger_used(&L));
    hv_ledger_close(&L);
    rm();
}

UTEST_MAIN();
