/*
 * test_hvj.c - the job guest's reading of its command line (hvj_parse,
 * guest/build/hull-vm-job.c) at its production bound: the unchanged
 * 4096-byte copy. Native tests, not proofs: they cover the cases below
 * exactly and nothing between them. The bounded proofs are in
 * formal/hvj-parse; the independent specification both compare against is
 * formal/hvj-parse/spec.h.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "../../guest/build/hull-vm-job.c"
#include "../../formal/hvj-parse/spec.h"

#include "utest.h"

#define LINE 4096

static char buf[2 * LINE];

/* hvj_parse and the spec agree on buf; returns hvj_parse's result. */
static int both(HvJobSpec *s)
{
    memset(s, 'Q', sizeof *s);
    int r = hvj_parse(buf, s);
    HvjSpecResult w;
    hvj_spec(buf, LINE, &w);
    if ((r == 0) != (w.accept == 1)) return 99;
    if (r != 0) {                              /* every refusal clears *s (#72) */
        if (s->sub) return 95;
        for (int i = 0; i < 3; i++)
            for (size_t j = 0; j < sizeof s->env[i]; j++)
                if (s->env[i][j]) return 95;
    }
    for (int i = 0; i < 3; i++)
        if (!memchr(s->env[i], 0, sizeof s->env[i])) return 98;
    if (r == 0) {
        if (strcmp(s->sub, w.job == 1 ? "test" : "build")) return 97;
        for (int i = 0; i < 3; i++)
            if (strcmp(s->env[i], w.env[i])) return 96;
    }
    return r;
}

/* buf = head, then one 'x' token padding the line to n bytes, then tail
 * (tail's bytes count towards n; head + " " + tail must be shorter than n). */
static void fill(const char *head, size_t n, const char *tail)
{
    size_t h = strlen(head), t = strlen(tail);
    memcpy(buf, head, h);
    buf[h] = ' ';
    for (size_t i = h + 1; i + t + 1 < n; i++) buf[i] = 'x';
    buf[n - t - 1] = ' ';
    memcpy(buf + n - t, tail, t);
    buf[n] = 0;
}

UTEST(hvj, empty_and_malformed)
{
    (void)hv_job_steps;
    (void)hv_build_steps;
    (void)hvj_open;
    (void)hvj_read_all;
    HvJobSpec s;
    const char *bad[] = {
        "", " ", "\n", " \n \n", "hullvm.job=", "hullvm.job", "hullvm.job=tests", "hullvm.job=Test",
        "hullvm.job=build2", "hullvm.job==test", "hullvm.job=test\t", "hullvm.env.LANG=C",
        "hullvm.job=test hullvm.env.", "hullvm.job=test hullvm.env.LANG", "hullvm.job=test hullvm.env.=C",
        "hullvm.job=test hullvm.env.LANG=", "hullvm.job=test hullvm.env.lang=C",
        "hullvm.job=test hullvm.env.LANG=a=b", "hullvm.job=test hullvm.env.LANG=a\tb",
        "hullvm.job=test hullvm.env.LC_ALLX=C", "hullvm.job=test hullvm.env.PATH=/bin",
        "hullvm.job=test hullvm.env.TZ=\x80", "hullvm.job=sh", "hullvm.job=test hullvm.job=x",
        "hullvm.job=x hullvm.job=test", "hullvm.job=test hullvm.job=build", "hullvm.job=test hullvm.job=test",
        "hullvm.job=build hullvm.env.LANG=C hullvm.job=build", "hullvm.job=test hullvm.env.TZ=UTC hullvm.env.TZ=UTC",
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        snprintf(buf, sizeof buf, "%s", bad[i]);
        EXPECT_EQ(-1, both(&s));
    }
    EXPECT_EQ(-1, hvj_parse(NULL, &s));
    EXPECT_EQ(NULL, s.sub);
}

UTEST(hvj, accepted_lines)
{
    HvJobSpec s;
    snprintf(buf, sizeof buf, "%s", "\n\nhullvm.job=test\n");
    EXPECT_EQ(0, both(&s));
    EXPECT_STREQ("test", s.sub);
    snprintf(buf, sizeof buf, "%s", "hullvm.jobs=x hullvm.env=y hullvm.envx.LANG=z hullvm.job=build");
    EXPECT_EQ(0, both(&s));                    /* look-alike tokens are ignored */
    EXPECT_STREQ("build", s.sub);
    snprintf(buf, sizeof buf, "%s", "hullvm.env.TZ=UTC hullvm.env.LC_ALL=C hullvm.env.LANG=en hullvm.job=test");
    EXPECT_EQ(0, both(&s));
    EXPECT_STREQ("en", s.env[0]);
    EXPECT_STREQ("C", s.env[1]);
    EXPECT_STREQ("UTC", s.env[2]);
}

UTEST(hvj, value_lengths)
{
    HvJobSpec s;
    char v[40];
    for (int n = 30; n <= 34; n++) {
        memset(v, 'a', (size_t)n);
        v[n] = 0;
        v[0] = '+';
        v[n - 1] = ':';
        snprintf(buf, sizeof buf, "hullvm.job=build hullvm.env.LC_ALL=%s", v);
        EXPECT_EQ(n <= 32 ? 0 : -1, both(&s));
        if (n <= 32) EXPECT_STREQ(v, s.env[1]);
    }
}

UTEST(hvj, duplicate_env_refused_for_every_key)
{
    HvJobSpec s;
    const char *k[] = {"LANG", "LC_ALL", "TZ"};
    for (int i = 0; i < 3; i++) {
        snprintf(buf, sizeof buf, "hullvm.job=test hullvm.env.%s=a hullvm.env.%s=a", k[i], k[i]);
        EXPECT_EQ(-1, both(&s));
        snprintf(buf, sizeof buf, "hullvm.env.%s=a hullvm.job=test hullvm.env.%s=b", k[i], k[i]);
        EXPECT_EQ(-1, both(&s));
    }
}

/* Lengths 4094..4097 around the copy's end, with the job first and a valid
 * env token last: accepted exactly when the line fits (at most 4095 bytes),
 * and a line cut inside its last token is refused, never read as the cut. */
UTEST(hvj, boundary_4094_to_4097)
{
    HvJobSpec s;
    for (size_t n = LINE - 2; n <= LINE + 1; n++) {
        fill("hullvm.job=build", n, "hullvm.env.TZ=Europe/Budapest");
        EXPECT_EQ(strlen(buf), n);
        EXPECT_EQ(n <= LINE - 1 ? 0 : -1, both(&s));
        if (n <= LINE - 1) EXPECT_STREQ("Europe/Budapest", s.env[2]);
    }
    /* The first 4095 bytes alone would be a valid line ("...TZ=Euro"). */
    fill("hullvm.job=test", LINE, "hullvm.env.TZ=Europe/Budapest");
    buf[LINE - 1] = 0;
    EXPECT_EQ(0, both(&s));                    /* the prefix on its own is valid */
    EXPECT_STREQ("Europe/Budapes", s.env[2]);
    fill("hullvm.job=test", LINE, "hullvm.env.TZ=Europe/Budapest");
    EXPECT_EQ(-1, both(&s));                   /* the whole line is refused */
    /* A job token cut at the boundary. */
    fill("x", LINE + 1, "hullvm.job=test");
    EXPECT_EQ(-1, both(&s));
    fill("x", LINE - 1, "hullvm.job=test");
    EXPECT_EQ(0, both(&s));
    /* One token filling the whole copy. */
    memset(buf, 'y', LINE - 1);
    buf[LINE - 1] = 0;
    EXPECT_EQ(-1, both(&s));                   /* fits, but no job */
    memcpy(buf, "hullvm.job=test ", 16);
    EXPECT_EQ(0, both(&s));
    memset(buf, 'y', LINE);
    buf[LINE] = 0;
    EXPECT_EQ(-1, both(&s));
}

/* Many tokens: the longest token count a 4095-byte line holds (2047 one-byte
 * tokens), and every env slot used. */
UTEST(hvj, token_count_and_capacity)
{
    HvJobSpec s;
    size_t n = 0;
    n += (size_t)snprintf(buf, sizeof buf, "hullvm.job=test hullvm.env.LANG=%s hullvm.env.LC_ALL=%s "
                                           "hullvm.env.TZ=%s",
                          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                          "cccccccccccccccccccccccccccccccc");
    while (n + 2 < LINE) {
        buf[n++] = ' ';
        buf[n++] = 'z';
    }
    buf[n] = 0;
    EXPECT_EQ(0, both(&s));
    EXPECT_EQ(32u, strlen(s.env[0]));
    EXPECT_EQ(32u, strlen(s.env[1]));
    EXPECT_EQ(32u, strlen(s.env[2]));
}

/* Seeded random lines from the parser's vocabulary, lengths 0..4200 (the
 * boundary included), each checked against the spec. */
UTEST(hvj, random_against_spec)
{
    static const char *frag[] = {"hullvm.job=", "test", "build", "hullvm.env.", "LANG", "LC_ALL", "TZ",
                                 "=", " ", "\n", "a", "Z", "9", ".", "-", "@", "/", ":", "+", "_", "%",
                                 "\t", "\x80", "hullvm.job=test", "hullvm.job=build", "hullvm.env.TZ=UTC",
                                 "x", "hullvm.", "==", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"};
    unsigned long long st = 0x68766a2d70617273ull;
    HvJobSpec s;
    long accepted = 0;
    for (int it = 0; it < 200000; it++) {
        st ^= st << 13; st ^= st >> 7; st ^= st << 17;
        size_t want = (it & 7) == 0 ? LINE - 80 + st % 160 : st % 96, n = 0;
        if (want > LINE - 80) {
            while (n < want - 60) buf[n++] = 'x';
            buf[n++] = ' ';
        }
        while (n < want) {
            st ^= st << 13; st ^= st >> 7; st ^= st << 17;
            for (const char *f = frag[st % (sizeof frag / sizeof *frag)]; *f && n < sizeof buf - 1; f++)
                buf[n++] = *f;
        }
        buf[n] = 0;
        int r = both(&s);
        ASSERT_TRUE(r == 0 || r == -1);
        accepted += r == 0;
    }
    EXPECT_GT(accepted, 1000);
}

UTEST_MAIN();
