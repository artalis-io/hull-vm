/*
 * test_ledger.c - the slot ledger's pure core (ledger.c): the transition
 * table exhaustively, the canonical encoding, every validation rule at its
 * bounds, and root's acceptance of parse-worker answers, forged ones
 * included.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"
#include "ledger.h"
#include "ledger_parse.h"

#include <stdio.h>
#include <string.h>

#include "utest.h"

static HvSlotRec rec(HvLedgerState st)
{
    HvSlotRec r;
    memset(&r, 0, sizeof r);
    r.slot = 7;
    snprintf(r.generation, sizeof r.generation, "%s", "0123456789abcdef0123456789abcdef");
    r.state = st;
    r.seq = 3;
    snprintf(r.boot_id, sizeof r.boot_id, "%s", "4f3c2a1b-0d9e-4c8b-a7f6-5e4d3c2b1a09");
    r.owner = HV_LO_JOB;
    snprintf(r.owner_id, sizeof r.owner_id, "%s", "j-abc_DEF-123");
    r.evidence = HV_LE_CGROUP;
    snprintf(r.cgroup, sizeof r.cgroup, "%s",
             "/sys/fs/cgroup/system.slice/hull-vm-runner.service/vms/0123456789abcdef0123456789abcdef");
    if (st == HV_LS_LAUNCHED || st == HV_LS_FENCED) {
        r.has_process = 1;
        r.pid = 1234;
        r.starttime = 98765;
    }
    if (st == HV_LS_FENCED) {
        r.fence = HV_LF_RECOVERY;
        r.fence_since = 2;
    }
    r.created_at = 1798612000;
    r.updated_at = 1798612300;
    return r;
}

static const HvLedgerExpect CG = {HV_LE_CGROUP, "/sys/fs/cgroup/system.slice/hull-vm-runner.service/vms", 0, 16};

/* ── transitions (§4), all of them ─────────────────────────────────────── */

UTEST(ledger, transition_table_is_exactly_section_4)
{
    struct { HvLedgerState from; HvLedgerTrans t; HvLedgerState to; } allowed[] = {
        {HV_LS_RELEASED, HV_LT_RESERVE, HV_LS_RESERVED},      {HV_LS_RESERVED, HV_LT_LAUNCH, HV_LS_LAUNCHED},
        {HV_LS_RESERVED, HV_LT_ABANDON, HV_LS_RELEASING},     {HV_LS_LAUNCHED, HV_LT_EXITED_GONE, HV_LS_RELEASING},
        {HV_LS_LAUNCHED, HV_LT_FENCE, HV_LS_FENCED},          {HV_LS_RESERVED, HV_LT_FENCE, HV_LS_FENCED},
        {HV_LS_FENCED, HV_LT_EVIDENCE_GONE, HV_LS_RELEASING}, {HV_LS_RELEASING, HV_LT_RELEASED, HV_LS_RELEASED},
        {HV_LS_RELEASED, HV_LT_REFENCE, HV_LS_FENCED},        {HV_LS_NONE, HV_LT_REFENCE, HV_LS_FENCED},
    };
    int n = 0;
    for (int f = HV_LS_NONE; f <= HV_LS_RELEASED + 1; f++)
        for (int t = 0; t <= HV_LT_REFENCE + 1; t++) {
            HvLedgerState to = (HvLedgerState)99;
            int rc = hv_ledger_step((HvLedgerState)f, (HvLedgerTrans)t, &to);
            int want = -1;
            HvLedgerState wto = (HvLedgerState)99;
            for (size_t i = 0; i < sizeof allowed / sizeof allowed[0]; i++)
                if ((int)allowed[i].from == f && (int)allowed[i].t == t) {
                    want = 0;
                    wto = allowed[i].to;
                }
            EXPECT_EQ(want, rc);
            EXPECT_EQ((int)wto, (int)to);
            n += rc == 0;
        }
    EXPECT_EQ(10, n);
}

UTEST(ledger, nothing_reaches_released_without_releasing)
{
    for (int f = HV_LS_NONE; f <= HV_LS_RELEASED; f++)
        for (int t = HV_LT_RESERVE; t <= HV_LT_REFENCE; t++) {
            HvLedgerState to;
            if (hv_ledger_step((HvLedgerState)f, (HvLedgerTrans)t, &to) == 0 && to == HV_LS_RELEASED)
                EXPECT_EQ((int)HV_LS_RELEASING, f);
        }
    EXPECT_TRUE(hv_ledger_allocatable(HV_LS_RELEASED));
    for (int s = HV_LS_NONE; s < HV_LS_RELEASED; s++) EXPECT_FALSE(hv_ledger_allocatable((HvLedgerState)s));
}

/* ── encoding (§3.2) ───────────────────────────────────────────────────── */

UTEST(ledger, canonical_encoding)
{
    HvSlotRec r = rec(HV_LS_FENCED);
    char b[HV_LEDGER_BYTES_MAX + 1];
    int k = hv_ledger_rec_encode(&r, b, sizeof b);
    ASSERT_GT(k, 0);
    EXPECT_STREQ("{\"schema\":\"hull-vm-slot/1\",\"slot\":7,\"generation\":\"0123456789abcdef0123456789abcdef\","
                 "\"state\":\"fenced\",\"seq\":3,\"boot_id\":\"4f3c2a1b-0d9e-4c8b-a7f6-5e4d3c2b1a09\","
                 "\"owner\":{\"kind\":\"job\",\"id\":\"j-abc_DEF-123\"},\"evidence\":{\"kind\":\"cgroup\",\"path\":"
                 "\"/sys/fs/cgroup/system.slice/hull-vm-runner.service/vms/0123456789abcdef0123456789abcdef\"},"
                 "\"process\":{\"pid\":1234,\"starttime\":98765},\"fence\":{\"reason\":\"recovery\",\"since_seq\":2},"
                 "\"created_at\":1798612000,\"updated_at\":1798612300}\n",
                 b);
    EXPECT_EQ((int)strlen(b), k);
    r = rec(HV_LS_RESERVED);
    r.evidence = HV_LE_POOL;
    r.cgroup[0] = 0;
    r.uid = 7107;
    ASSERT_GT(hv_ledger_rec_encode(&r, b, sizeof b), 0);
    EXPECT_TRUE(strstr(b, "\"evidence\":{\"kind\":\"pool\",\"uid\":7107},\"created_at\"") != NULL);
    EXPECT_TRUE(strstr(b, "process") == NULL && strstr(b, "fence") == NULL);
}

UTEST(ledger, encode_refuses_a_small_buffer_and_invalid_records)
{
    HvSlotRec r = rec(HV_LS_LAUNCHED);
    char b[HV_LEDGER_BYTES_MAX + 1];
    int k = hv_ledger_rec_encode(&r, b, sizeof b);
    ASSERT_GT(k, 0);
    char small[HV_LEDGER_BYTES_MAX + 1];                           /* a real k-byte buffer */
    EXPECT_EQ(-1, hv_ledger_rec_encode(&r, small, (size_t)k));      /* no room for the NUL */
    EXPECT_EQ(k, hv_ledger_rec_encode(&r, b, (size_t)k + 1));
    r.seq = 0;
    EXPECT_EQ(-1, hv_ledger_rec_encode(&r, b, sizeof b));
    EXPECT_EQ(0, (int)b[0]);
}

/* ── validation, each rule at its bounds ───────────────────────────────── */

static int valid(HvSlotRec r) { return hv_ledger_rec_valid(&r, NULL, 0) == 0; }

UTEST(ledger, slot_generation_seq_boot_bounds)
{
    HvSlotRec r = rec(HV_LS_RELEASED);
    EXPECT_TRUE(valid(r));
    r.slot = 4095; EXPECT_TRUE(valid(r));
    r.slot = 4096; EXPECT_FALSE(valid(r));
    r.slot = -1; EXPECT_FALSE(valid(r));
    r = rec(HV_LS_RELEASED);
    r.generation[0] = 'A'; EXPECT_FALSE(valid(r));                    /* uppercase */
    r = rec(HV_LS_RELEASED);
    memset(r.generation, '0', 32); EXPECT_FALSE(valid(r));             /* all zero */
    r = rec(HV_LS_RELEASED);
    r.generation[31] = 0; EXPECT_FALSE(valid(r));                      /* 31 chars */
    r = rec(HV_LS_RELEASED);
    r.seq = 9007199254740991ULL; EXPECT_TRUE(valid(r));
    r.seq = 9007199254740992ULL; EXPECT_FALSE(valid(r));
    r.seq = 0; EXPECT_FALSE(valid(r));
    r = rec(HV_LS_RELEASED);
    r.boot_id[8] = 'x'; EXPECT_FALSE(valid(r));
    r = rec(HV_LS_RELEASED);
    r.boot_id[0] = 'F'; EXPECT_FALSE(valid(r));                        /* macOS's uppercase: lowered first */
    r = rec(HV_LS_RELEASED);
    r.state = HV_LS_NONE; EXPECT_FALSE(valid(r));
    r.state = (HvLedgerState)6; EXPECT_FALSE(valid(r));
}

UTEST(ledger, owner_and_evidence)
{
    HvSlotRec r = rec(HV_LS_RELEASED);
    memset(r.owner_id, 'a', 64); r.owner_id[64] = 0; EXPECT_TRUE(valid(r));
    r.owner_id[0] = 0; EXPECT_FALSE(valid(r));
    r = rec(HV_LS_RELEASED);
    snprintf(r.owner_id, sizeof r.owner_id, "%s", "j-\"x"); EXPECT_FALSE(valid(r));
    r = rec(HV_LS_RELEASED);
    r.owner = (HvLedgerOwner)0; EXPECT_FALSE(valid(r));
    const char *bad[] = {"relative/vms/x", "/a//b", "/a/./b", "/a/../b", "/a/b/", "/a/b\"c", "/a/b c", "", "/.."};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        r = rec(HV_LS_RELEASED);
        snprintf(r.cgroup, sizeof r.cgroup, "%s", bad[i]);
        EXPECT_FALSE(valid(r));
    }
    r = rec(HV_LS_RELEASED);
    r.uid = 5; EXPECT_FALSE(valid(r));                                 /* cgroup evidence with a uid */
    r = rec(HV_LS_RELEASED);
    r.evidence = HV_LE_POOL; EXPECT_FALSE(valid(r));                   /* a path, no uid */
    r.cgroup[0] = 0; r.uid = 7100; EXPECT_TRUE(valid(r));
    r.uid = 0; EXPECT_FALSE(valid(r));
    r.evidence = HV_LE_PID; EXPECT_TRUE(valid(r));
    r.evidence = (HvLedgerEvidence)4; EXPECT_FALSE(valid(r));
}

UTEST(ledger, state_specific_fields)
{
    HvSlotRec r = rec(HV_LS_LAUNCHED);
    EXPECT_TRUE(valid(r));
    r.has_process = 0; r.pid = 0; r.starttime = 0; EXPECT_FALSE(valid(r));   /* launched needs it */
    r = rec(HV_LS_RESERVED);
    r.has_process = 1; r.pid = 2; EXPECT_FALSE(valid(r));                   /* reserved has none */
    r = rec(HV_LS_RELEASED);
    r.pid = 5; EXPECT_FALSE(valid(r));                                       /* fields without one */
    r = rec(HV_LS_RELEASED);
    r.has_process = 1; r.pid = 2; EXPECT_TRUE(valid(r));                     /* kept after T2 */
    r.pid = 1; EXPECT_FALSE(valid(r));
    r.pid = 2147483647LL; EXPECT_TRUE(valid(r));
    r.pid = 2147483648LL; EXPECT_FALSE(valid(r));
    r = rec(HV_LS_FENCED);
    r.fence_since = r.seq; EXPECT_TRUE(valid(r));
    r.fence_since = r.seq + 1; EXPECT_FALSE(valid(r));
    r.fence_since = 0; EXPECT_FALSE(valid(r));
    r = rec(HV_LS_FENCED);
    r.fence = (HvLedgerFence)5; EXPECT_FALSE(valid(r));
    r = rec(HV_LS_RELEASING);
    r.fence = HV_LF_TEARDOWN; r.fence_since = 1; EXPECT_FALSE(valid(r));     /* fence only when fenced */
}

/* ── root's acceptance of a worker answer (§3.3) ───────────────────────── */

typedef struct {
    char bytes[HV_LEDGER_BYTES_MAX + 1];
    int len;
    char digest[65];
    HvLedgerAnswer a;
} Case;

static Case honest(HvLedgerState st)
{
    Case c;
    memset(&c, 0, sizeof c);
    c.a.rec = rec(st);
    c.len = hv_ledger_rec_encode(&c.a.rec, c.bytes, sizeof c.bytes);
    memset(c.digest, 'a', 64);                 /* the digest root computed; the worker echoes it */
    c.digest[64] = 0;
    memcpy(c.a.digest, c.digest, 65);
    c.a.request = 41;
    c.a.slot = 7;
    return c;
}

static int accept(const Case *c, const HvLedgerExpect *x)
{
    return hv_ledger_accept(c->bytes, (size_t)c->len, c->digest, 41, 7, &c->a, x, NULL, 0);
}

UTEST(ledger, accepts_only_the_true_answer)
{
    Case c = honest(HV_LS_LAUNCHED);
    ASSERT_GT(c.len, 0);
    EXPECT_EQ(0, accept(&c, &CG));
    /* A forged state: "released" for a launched file. */
    Case f = c;
    f.a.rec = rec(HV_LS_RELEASED);
    f.a.rec.has_process = 1; f.a.rec.pid = 1234; f.a.rec.starttime = 98765;
    EXPECT_EQ(-1, accept(&f, &CG));
    /* Any single changed field. */
    f = c; f.a.rec.seq = 4; EXPECT_EQ(-1, accept(&f, &CG));
    f = c; f.a.rec.generation[5] = 'e'; EXPECT_EQ(-1, accept(&f, &CG));
    f = c; f.a.rec.pid = 1235; EXPECT_EQ(-1, accept(&f, &CG));
    f = c; f.a.rec.updated_at = 1; EXPECT_EQ(-1, accept(&f, &CG));
}

UTEST(ledger, binding_request_slot_digest)
{
    Case c = honest(HV_LS_FENCED);
    Case f = c; f.a.request = 40; EXPECT_EQ(-1, accept(&f, &CG));             /* a stale request */
    f = c; f.a.slot = 6; EXPECT_EQ(-1, accept(&f, &CG));
    f = c; f.a.digest[31] = 'b'; EXPECT_EQ(-1, accept(&f, &CG));
    /* The record naming another slot than its file. */
    f = c; f.a.rec.slot = 6;
    f.len = hv_ledger_rec_encode(&f.a.rec, f.bytes, sizeof f.bytes);
    EXPECT_EQ(-1, accept(&f, &CG));
}

UTEST(ledger, non_canonical_bytes_refused)
{
    Case c = honest(HV_LS_RELEASED);
    Case f = c;
    f.bytes[f.len - 1] = ' ';                                                   /* trailing byte */
    EXPECT_EQ(-1, accept(&f, &CG));
    f = c; f.len--;                                                             /* no newline */
    EXPECT_EQ(-1, accept(&f, &CG));
    /* A duplicate key, as a hand edit would write it: longer, so it cannot match. */
    f = c;
    char *p = strstr(f.bytes, "\"seq\":3,");
    ASSERT_TRUE(p != NULL);
    char tail[HV_LEDGER_BYTES_MAX + 1];
    snprintf(tail, sizeof tail, "%s", p);
    snprintf(p, sizeof f.bytes - (size_t)(p - f.bytes), "\"seq\":9,%s", tail);
    f.len = (int)strlen(f.bytes);
    EXPECT_EQ(-1, accept(&f, &CG));
    f = c; f.len = HV_LEDGER_BYTES_MAX + 1;
    EXPECT_EQ(-1, accept(&f, &CG));
}

UTEST(ledger, evidence_is_what_root_computes)
{
    Case c = honest(HV_LS_FENCED);
    HvLedgerExpect other = CG;
    other.cgroup_vms = "/sys/fs/cgroup/elsewhere/vms";
    EXPECT_EQ(-1, accept(&c, &other));
    other = CG; other.evidence = HV_LE_POOL;
    EXPECT_EQ(-1, accept(&c, &other));
    other = CG; other.slot_count = 7;                                           /* slot 7 beyond 0..6 */
    EXPECT_EQ(-1, accept(&c, &other));
    /* Pool: uid must be uid_base + slot. */
    Case p = honest(HV_LS_FENCED);
    p.a.rec.evidence = HV_LE_POOL; p.a.rec.cgroup[0] = 0; p.a.rec.uid = 7107;
    p.len = hv_ledger_rec_encode(&p.a.rec, p.bytes, sizeof p.bytes);
    HvLedgerExpect pool = {HV_LE_POOL, NULL, 7100, 16};
    EXPECT_EQ(0, accept(&p, &pool));
    pool.uid_base = 7101;
    EXPECT_EQ(-1, accept(&p, &pool));
    pool.uid_base = 0xFFFFFFFFu;                                                /* no wrap-around */
    EXPECT_EQ(-1, accept(&p, &pool));
}

/* ── the marker (§3.4) ─────────────────────────────────────────────────── */

UTEST(ledger, marker)
{
    HvMarker m;
    memset(&m, 0, sizeof m);
    m.state = HV_LM_MIGRATING;
    m.origin = HV_LMO_PRE_LEDGER;
    m.slot_count = 4;
    m.seq = 1;
    snprintf(m.boot_id, sizeof m.boot_id, "%s", "4f3c2a1b-0d9e-4c8b-a7f6-5e4d3c2b1a09");
    char b[HV_LEDGER_BYTES_MAX + 1];
    ASSERT_GT(hv_ledger_marker_encode(&m, b, sizeof b), 0);
    EXPECT_STREQ("{\"schema\":\"hull-vm-ledger/1\",\"state\":\"migrating\",\"origin\":\"pre-ledger\",\"slot_count\":4,"
                 "\"seq\":1,\"boot_id\":\"4f3c2a1b-0d9e-4c8b-a7f6-5e4d3c2b1a09\",\"created_at\":0,\"updated_at\":0}\n",
                 b);
    m.slot_count = 0; EXPECT_EQ(-1, hv_ledger_marker_valid(&m, NULL, 0));
    m.slot_count = 4097; EXPECT_EQ(-1, hv_ledger_marker_valid(&m, NULL, 0));
    m.slot_count = 4096; EXPECT_EQ(0, hv_ledger_marker_valid(&m, NULL, 0));
    m.state = (HvMarkerState)4; EXPECT_EQ(-1, hv_ledger_marker_valid(&m, NULL, 0));
}

/* ── the parse worker's side (ledger_parse.c) ──────────────────────────── */

static int parse_text(const char *text, HvSlotRec *r)
{
    SHArena *a = NULL;
    ShJsonValue *v = hv_json_parse(text, strlen(text), &a);
    int rc = v ? hv_ledger_parse_rec(v, r, NULL, 0) : -1;
    if (a) sh_arena_free(a);
    return rc;
}

/* The honest record's text with `from` replaced by `to` (once). */
static int parse_edit(const char *from, const char *to, HvSlotRec *r)
{
    HvSlotRec h = rec(HV_LS_FENCED);
    char b[HV_LEDGER_BYTES_MAX + 1], e[HV_LEDGER_BYTES_MAX + 64];
    hv_ledger_rec_encode(&h, b, sizeof b);
    char *p = strstr(b, from);
    if (!p) return 99;
    snprintf(e, sizeof e, "%.*s%s%s", (int)(p - b), b, to, p + strlen(from));
    return parse_text(e, r);
}

UTEST(ledger_parse, round_trip_through_root)
{
    for (int st = HV_LS_RESERVED; st <= HV_LS_RELEASED; st++) {
        Case c = honest((HvLedgerState)st);
        HvSlotRec r;
        ASSERT_EQ(0, parse_text(c.bytes, &r));
        EXPECT_EQ(0, memcmp(&r, &c.a.rec, sizeof r));
        Case w = c;
        w.a.rec = r;
        EXPECT_EQ(0, accept(&w, &CG));
    }
}

UTEST(ledger_parse, strict)
{
    HvSlotRec r;
    EXPECT_EQ(-1, parse_edit("\"seq\":3,", "\"seq\":3,\"seq\":4,", &r));                 /* duplicate key */
    EXPECT_EQ(-1, parse_edit("\"seq\":3,", "\"seq\":3,\"extra\":1,", &r));               /* unknown key */
    EXPECT_EQ(-1, parse_edit("\"id\":\"j-abc_DEF-123\"}", "\"id\":\"j-abc_DEF-123\",\"id\":\"x\"}", &r));
    EXPECT_EQ(-1, parse_edit("\"seq\":3,", "", &r));                                     /* missing */
    EXPECT_EQ(-1, parse_edit("\"seq\":3,", "\"seq\":\"3\",", &r));                       /* a string */
    EXPECT_EQ(-1, parse_edit("\"seq\":3,", "\"seq\":3.5,", &r));                         /* not integral */
    EXPECT_EQ(-1, parse_edit("\"seq\":3,", "\"seq\":-3,", &r));
    EXPECT_EQ(-1, parse_edit("\"seq\":3,", "\"seq\":9007199254740992,", &r));            /* 2^53 */
    EXPECT_EQ(-1, parse_edit("hull-vm-slot/1", "hull-vm-slot/2", &r));                   /* a later schema */
    EXPECT_EQ(-1, parse_edit("\"state\":\"fenced\"", "\"state\":\"free\"", &r));
    EXPECT_EQ(-1, parse_edit("\"kind\":\"cgroup\",", "\"kind\":\"cgroup\",\"uid\":1,", &r));
    EXPECT_EQ(-1, parse_edit("\"since_seq\":2}", "\"since_seq\":2,\"x\":0}", &r));
    EXPECT_EQ(-1, parse_text("[]", &r));
    EXPECT_EQ(-1, parse_text("{}", &r));
}

UTEST(ledger_parse, accepted_parse_but_not_canonical)
{
    /* "3e0" parses as 3, and whitespace is fine to a parser: the fields are
     * right, but root refuses the bytes, which are not its encoding. */
    Case c = honest(HV_LS_FENCED);
    char *p = strstr(c.bytes, "\"seq\":3,");
    ASSERT_TRUE(p != NULL);
    char e[HV_LEDGER_BYTES_MAX + 8];
    snprintf(e, sizeof e, "%.*s\"seq\": 3e0,%s", (int)(p - c.bytes), c.bytes, p + strlen("\"seq\":3,"));
    HvSlotRec r;
    ASSERT_EQ(0, parse_text(e, &r));
    Case w = c;
    snprintf(w.bytes, sizeof w.bytes, "%s", e);
    w.len = (int)strlen(e);
    w.a.rec = r;
    EXPECT_EQ(-1, accept(&w, &CG));
}

UTEST(ledger, unowned_generations)
{
    /* Migration and REFENCE generations have no owner key (T1 never made them). */
    HvSlotRec r = rec(HV_LS_FENCED);
    r.owner = HV_LO_NONE;
    r.owner_id[0] = 0;
    r.has_process = 0;
    r.pid = 0;
    r.starttime = 0;
    r.fence = HV_LF_MIGRATION;
    EXPECT_TRUE(valid(r));
    char b[HV_LEDGER_BYTES_MAX + 1];
    ASSERT_GT(hv_ledger_rec_encode(&r, b, sizeof b), 0);
    EXPECT_TRUE(strstr(b, "\"owner\"") == NULL);
    HvSlotRec back;
    ASSERT_EQ(0, parse_text(b, &back));
    EXPECT_EQ((int)HV_LO_NONE, (int)back.owner);
    r.fence = HV_LF_RECOVERY;
    EXPECT_TRUE(valid(r));
    r.fence = HV_LF_TEARDOWN;              /* teardown and write failure follow a launch */
    EXPECT_FALSE(valid(r));
    r.fence = HV_LF_WRITE_FAILURE;
    EXPECT_FALSE(valid(r));
    r.fence = HV_LF_MIGRATION;
    HvSlotRec x = r;
    snprintf(x.owner_id, sizeof x.owner_id, "r1");   /* an id without an owner */
    EXPECT_FALSE(valid(x));
    x = r;
    x.has_process = 1;                     /* a process without an owner */
    x.pid = 5;
    EXPECT_FALSE(valid(x));
    x = rec(HV_LS_RESERVED);
    x.owner = HV_LO_NONE;
    x.owner_id[0] = 0;
    EXPECT_FALSE(valid(x));
    x = rec(HV_LS_LAUNCHED);
    x.owner = HV_LO_NONE;
    x.owner_id[0] = 0;
    x.has_process = 0;
    x.pid = 0;
    x.starttime = 0;
    EXPECT_FALSE(valid(x));
    x = rec(HV_LS_RELEASED);
    x.owner = HV_LO_NONE;
    x.owner_id[0] = 0;
    EXPECT_TRUE(valid(x));
    /* A migration fence is never owned. */
    x = rec(HV_LS_FENCED);
    x.fence = HV_LF_MIGRATION;
    EXPECT_FALSE(valid(x));
}

UTEST(ledger_parse, marker)
{
    HvMarker m;
    memset(&m, 0, sizeof m);
    m.state = HV_LM_INITIALIZED;
    m.origin = HV_LMO_FRESH;
    m.slot_count = 4;
    m.seq = 2;
    snprintf(m.boot_id, sizeof m.boot_id, "%s", "4f3c2a1b-0d9e-4c8b-a7f6-5e4d3c2b1a09");
    char b[HV_LEDGER_BYTES_MAX + 1];
    int k = hv_ledger_marker_encode(&m, b, sizeof b);
    ASSERT_GT(k, 0);
    SHArena *a = NULL;
    ShJsonValue *v = hv_json_parse(b, (size_t)k, &a);
    HvLedgerMarkerAnswer ans;
    memset(&ans, 0, sizeof ans);
    ASSERT_EQ(0, hv_ledger_parse_marker(v, &ans.m, NULL, 0));
    sh_arena_free(a);
    ans.request = 9;
    memset(ans.digest, 'c', 64);
    EXPECT_EQ(0, hv_ledger_marker_accept(b, (size_t)k, ans.digest, 9, &ans, NULL, 0));
    EXPECT_EQ(-1, hv_ledger_marker_accept(b, (size_t)k, ans.digest, 8, &ans, NULL, 0));
    ans.m.slot_count = 5;                                                               /* forged */
    EXPECT_EQ(-1, hv_ledger_marker_accept(b, (size_t)k, ans.digest, 9, &ans, NULL, 0));
}

UTEST_MAIN();
