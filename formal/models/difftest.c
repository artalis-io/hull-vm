/*
 * formal/models/difftest - the libc models (libc_models.c) against the real
 * C library. Authoritative only on the guest's: glibc 2.39
 * (guest/images/deps.lock). Run it with difftest.sh.
 *
 * Each model is compiled as ordinary C under its own name (HVM_RENAME) and
 * called beside the libc function it models, on the same input in separate
 * copies. Compared: return values, every output byte (with canary bytes
 * past the end of each buffer), terminators, *end and saveptr positions, and
 * errno (set to a sentinel before each call). strncmp is compared by sign:
 * the C standard gives only the sign.
 *
 * Inputs, per model (the counts are printed):
 *   exhaustive   every string over a small alphabet up to a length, and for
 *                strtol, snprintf "%s" and strtok every string of up to 2
 *                bytes over all 255 non-NUL bytes;
 *   boundary     lengths 0, 1, size - 1, size, size + 1 around the buffer
 *                sizes the guest uses (16, 33, 300, 4096) and small ones;
 *                LONG_MAX / LONG_MIN and their neighbours; INT_MAX, 65535,
 *                3600 (the init's ranges);
 *   random       seeded (--seed, printed) strings of any bytes;
 *   adversarial  delimiters only, leading and trailing whitespace, signs
 *                alone, overflow, empty strings, size 0 (and a NULL dst),
 *                '%' in the argument, continuing after the end;
 *   rejected     inputs outside a model's subset (another format, another
 *                base, strtok continuing with no string): the model must
 *                abort (an assertion; in CBMC, a failed check) rather than
 *                return something glibc would not. Each runs in a child.
 *
 *   difftest [--seed N] [--random N]
 *   difftest --ext4 IMAGE LABEL   the superblock layout drive-label's pread
 *                                 stub assumes, on a real ext4 image
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE   /* as the guest init is built: strtol is __isoc23_strtol */
#endif

#define HVM_RENAME
#define HVM_MODEL_STRTOL10
#define HVM_MODEL_STRTOK
#define HVM_MODEL_STRTOK_R
#define HVM_MODEL_SNPRINTF_S
#define HVM_MODEL_SNPRINTF_LIT_S
#define HVM_MODEL_STRNCMP
#include "libc_models.c"

#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __GLIBC__
#include <gnu/libc-version.h>
#endif
#ifdef __linux__
#include <sys/prctl.h>
#endif

/* Built as the guest init is (-O2 -D_FORTIFY_SOURCE=3), snprintf is glibc's
 * __snprintf_chk, which aborts when size exceeds the destination's known
 * size. The cases that pass a size larger than their buffer then run only
 * in the unfortified build, which is what the CBMC harnesses see
 * (-D_FORTIFY_SOURCE=0). */
#if defined(__OPTIMIZE__) && defined(_FORTIFY_SOURCE) && _FORTIFY_SOURCE > 0
#define FORTIFIED 1
#else
#define FORTIFIED 0
#endif

#define SENTINEL 12345   /* errno before each call: "unchanged" is visible */
#define CANARY 0xA5
#define MAXSTR 4200

/* ---- bookkeeping --------------------------------------------------------- */

enum { EXH, BND, RND, ADV, REJ, NCAT };
static const char *const CAT[NCAT] = {"exhaustive", "boundary", "random", "adversarial", "rejected"};
enum { F_STRTOL, F_STRTOK, F_STRTOK_R, F_SNP_S, F_SNP_LIT, F_STRNCMP, NFN };
static const char *const FN[NFN] = {"strtol (base 10)", "strtok", "strtok_r", "snprintf \"%s\"",
                                    "snprintf text%stext", "strncmp"};
static unsigned long g_count[NFN][NCAT], g_fail[NFN];
static int g_reported;
#define NKINDS 32
static struct {
    int fn;
    const char *what;
    unsigned long n;
} g_kind[NKINDS];   /* mismatches by model and by what differs */

static void show(FILE *f, const char *s, size_t n)
{
    fputc('"', f);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 0x20 && c < 0x7f && c != '"' && c != '\\') fputc(c, f);
        else fprintf(f, "\\x%02x", c);
    }
    fputc('"', f);
}

static void mismatch(int fn, const char *what, const char *in, size_t n, const char *fmt, ...)
    __attribute__((format(printf, 5, 6)));
static void mismatch(int fn, const char *what, const char *in, size_t n, const char *fmt, ...)
{
    g_fail[fn]++;
    unsigned long seen = 0;
    for (int k = 0; k < NKINDS; k++)
        if (!g_kind[k].what || (g_kind[k].fn == fn && !strcmp(g_kind[k].what, what))) {
            g_kind[k].fn = fn;
            g_kind[k].what = what;
            seen = g_kind[k].n++;
            break;
        }
    if (seen >= 5 || g_reported++ >= 100) return;   /* the first five of each kind */
    fprintf(stderr, "MISMATCH %s: %s: input ", FN[fn], what);
    show(stderr, in, n);
    fputs(": ", stderr);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

static uint64_t g_rng;
static uint64_t rnd(void)   /* splitmix64 */
{
    uint64_t z = (g_rng += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}
static unsigned rndn(unsigned n) { return (unsigned)(rnd() % n); }
static char rndbyte(void) { return (char)(1 + rndn(255)); }

/* Calls f(arg) in a child: the signal that ended it, or 0 if it returned. */
static int dies(void (*f)(const void *), const void *arg)
{
    fflush(stdout);
    fflush(stderr);
    pid_t p = fork();
    if (p < 0) {
        perror("fork");
        exit(2);
    }
    if (p == 0) {
#ifdef __linux__
        (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);   /* no core, no crash reporter */
#endif
        int fd = open("/dev/null", O_WRONLY);
        if (fd >= 0) dup2(fd, 2);   /* the assertion's message */
        f(arg);
        _exit(0);
    }
    int st;
    if (waitpid(p, &st, 0) != p) {
        perror("waitpid");
        exit(2);
    }
    return WIFSIGNALED(st) ? WTERMSIG(st) : 0;
}

static void expect_reject(int fn, const char *what, void (*f)(const void *), const void *arg)
{
    g_count[fn][REJ]++;
    int sig = dies(f, arg);
    if (sig != SIGABRT && sig != SIGSEGV && sig != SIGBUS)
        mismatch(fn, what, "", 0, "the model returned (signal %d) instead of rejecting the input", sig);
}

/* Every string over alphabet `a` of each length 0..maxlen, to f. */
static void each_string(const char *a, int maxlen, void (*f)(const char *, size_t, void *), void *ctx)
{
    size_t k = strlen(a);
    char s[64];
    int idx[64];
    for (int len = 0; len <= maxlen; len++) {
        for (int i = 0; i < len; i++) idx[i] = 0;
        for (;;) {
            for (int i = 0; i < len; i++) s[i] = a[idx[i]];
            s[len] = 0;
            f(s, (size_t)len, ctx);
            int i = len - 1;
            while (i >= 0 && ++idx[i] == (int)k) idx[i--] = 0;
            if (i < 0) break;
        }
    }
}

/* Every string of 0..2 non-NUL bytes, to f. */
static void each_short(void (*f)(const char *, size_t, void *), void *ctx)
{
    char s[3] = {0};
    f(s, 0, ctx);
    for (int a = 1; a < 256; a++) {
        s[0] = (char)a;
        s[1] = 0;
        f(s, 1, ctx);
        for (int b = 1; b < 256; b++) {
            s[1] = (char)b;
            s[2] = 0;
            f(s, 2, ctx);
        }
    }
}

/* ---- strtol -------------------------------------------------------------- */

static void cmp_strtol(const char *s, size_t n, int cat)
{
    g_count[F_STRTOL][cat]++;
    char *em = (char *)&em, *eg = (char *)&eg;
    errno = SENTINEL;
    long rm = hvm_strtol10(s, &em, 10);
    int errm = errno;
    errno = SENTINEL;
    long rg = strtol(s, &eg, 10);
    int errg = errno;
    if (rm != rg) mismatch(F_STRTOL, "value", s, n, "model %ld, libc %ld", rm, rg);
    if (em - s != eg - s) mismatch(F_STRTOL, "*end", s, n, "model +%td, libc +%td", em - s, eg - s);
    if (errm != errg) mismatch(F_STRTOL, "errno", s, n, "model %d, libc %d", errm, errg);
    /* end == NULL is allowed: the same value and errno. */
    errno = 0;
    rm = hvm_strtol10(s, NULL, 10);
    errm = errno;
    errno = 0;
    rg = strtol(s, NULL, 10);
    errg = errno;
    if (rm != rg || errm != errg)
        mismatch(F_STRTOL, "end NULL", s, n, "model %ld/%d, libc %ld/%d", rm, errm, rg, errg);
}

static void strtol_cb(const char *s, size_t n, void *ctx) { cmp_strtol(s, n, *(int *)ctx); }

static void strtol_bad_base(const void *arg)
{
    char *e;
    (void)hvm_strtol10("10", &e, *(const int *)arg);
}

static void test_strtol(unsigned long nrand)
{
    int cat = EXH;
    each_short(strtol_cb, &cat);
    each_string(" \t\r+-0179a", 7, strtol_cb, &cat);

    cat = BND;
    char num[64][48];
    int nn = 0;
    const long vals[] = {LONG_MAX, LONG_MAX - 1, LONG_MIN, LONG_MIN + 1, 0, 1, -1, INT_MAX, (long)INT_MAX + 1,
                         INT_MIN, (long)INT_MIN - 1, 65535, 65536, 3600, 3601, 0x7fffffff, 10, 9, 99};
    for (size_t i = 0; i < sizeof vals / sizeof vals[0]; i++) snprintf(num[nn++], 48, "%ld", vals[i]);
    const char *big[] = {"9223372036854775808", "-9223372036854775809", "9223372036854775807",
                         "-9223372036854775808", "18446744073709551615", "18446744073709551616",
                         "99999999999999999999", "-99999999999999999999", "922337203685477580",
                         "92233720368547758070", "-92233720368547758080", "9223372036854775806",
                         "-9223372036854775807", "9223372036854775809", "-9223372036854775810"};
    for (size_t i = 0; i < sizeof big / sizeof big[0]; i++) snprintf(num[nn++], 48, "%s", big[i]);
    const char *pre[] = {"", " ", "\t\n\v\f\r ", "+", "-", " +", " -", "0000", "+000", "-000", "--", "+-", " - ",
                         "-+", "x", "\x85", "\xa0", "0"};
    const char *suf[] = {"", " ", "x", "\n", "0", "9", "-", "+", "\x80", ".5", "e3"};
    char s[MAXSTR];
    for (int i = 0; i < nn; i++)
        for (size_t p = 0; p < sizeof pre / sizeof pre[0]; p++)
            for (size_t q = 0; q < sizeof suf / sizeof suf[0]; q++) {
                int n = snprintf(s, sizeof s, "%s%s%s", pre[p], num[i], suf[q]);
                cmp_strtol(s, (size_t)n, BND);
            }
    for (int k = 0; k <= 40; k++)   /* runs of 9s, 1 and k zeros, leading zeros */
        for (int sg_i = 0; sg_i < 3; sg_i++) {
            const char *sg = sg_i == 0 ? "" : sg_i == 1 ? "+" : "-";
            int n = snprintf(s, sizeof s, "%s", sg);
            for (int j = 0; j < k; j++) s[n++] = '9';
            s[n] = 0;
            cmp_strtol(s, (size_t)n, BND);
            n = snprintf(s, sizeof s, "%s1", sg);
            for (int j = 0; j < k; j++) s[n++] = '0';
            s[n] = 0;
            cmp_strtol(s, (size_t)n, BND);
            n = snprintf(s, sizeof s, "%s", sg);
            for (int j = 0; j < k; j++) s[n++] = '0';
            n += snprintf(s + n, sizeof s - (size_t)n, "9223372036854775807");
            cmp_strtol(s, (size_t)n, BND);
        }

    const char *adv[] = {"", " ", "+", "-", "   ", " -", " +", "+ 1", "- 1", "0x10", "1e3", "\xd9\xa1",
                         "\xef\xbc\x91", "\xa0" "1", "\x85" "1", "1 ", " 1", "\t-0", "-0", "+0", "00", "-",
                         "++1", "--1", "+-1", "1-", "1+1", "0b1", "\v\f9", "\r\n7", "9\x00" "1",
                         "                                                                1"};
    for (size_t i = 0; i < sizeof adv / sizeof adv[0]; i++) cmp_strtol(adv[i], strlen(adv[i]), ADV);
    for (int k = 0; k < 4096; k += 97) {   /* long whitespace and digit runs */
        memset(s, ' ', (size_t)k);
        snprintf(s + k, sizeof s - (size_t)k, "-42");
        cmp_strtol(s, strlen(s), ADV);
        memset(s, '0', (size_t)k);
        snprintf(s + k, sizeof s - (size_t)k, "7x");
        cmp_strtol(s, strlen(s), ADV);
    }

    for (unsigned long r = 0; r < nrand; r++) {
        size_t n = 0, len = rndn(41);
        int shape = (int)rndn(3);
        if (shape == 0) {   /* any bytes */
            while (n < len) s[n++] = rndbyte();
        } else {   /* whitespace, a sign, digits, junk */
            for (unsigned w = rndn(3); w--;) s[n++] = " \t\n\v\f\r"[rndn(6)];
            if (rndn(2)) s[n++] = "+-"[rndn(2)];
            for (unsigned d = rndn(shape == 1 ? 12 : 30); d--;) s[n++] = (char)('0' + rndn(10));
            if (rndn(3) == 0) s[n++] = rndbyte();
        }
        s[n] = 0;
        cmp_strtol(s, strlen(s), RND);
    }

    const int bases[] = {0, 1, 2, 8, 16, 36, 37, -1, 9, 11};
    for (size_t i = 0; i < sizeof bases / sizeof bases[0]; i++)
        expect_reject(F_STRTOL, "base other than 10", strtol_bad_base, &bases[i]);
}

/* ---- strtok, strtok_r ---------------------------------------------------- */

typedef struct {
    char m[MAXSTR + 16], g[MAXSTR + 16], mr[MAXSTR + 16], gr[MAXSTR + 16];
} TokBufs;
static TokBufs tb;

/* One tokenizing sequence over s (n bytes): the delimiter set for call i is
 * ds[i % nd]. Runs until the end, then twice more (continuing after the end
 * must keep returning NULL and change nothing). */
static void cmp_tok(const char *s, size_t n, const char *const *ds, int nd, int cat)
{
    g_count[F_STRTOK][cat]++;
    g_count[F_STRTOK_R][cat]++;
    memset(&tb, CANARY, sizeof tb);
    memcpy(tb.m, s, n + 1);
    memcpy(tb.g, s, n + 1);
    memcpy(tb.mr, s, n + 1);
    memcpy(tb.gr, s, n + 1);
    char other = 'z';
    char *sm = &other, *sg = &other;   /* a non-NULL s must ignore *save */
    int ended = 0;
    for (int i = 0; ended < 3 && i < (int)n + 8; i++) {
        const char *d = ds[i % nd];
        char *rm = hvm_strtok(i ? NULL : tb.m, d);
        char *rg = strtok(i ? NULL : tb.g, d);
        char *rmr = hvm_strtok_r(i ? NULL : tb.mr, d, &sm);
        char *rgr = strtok_r(i ? NULL : tb.gr, d, &sg);
        ptrdiff_t om = rm ? rm - tb.m : -1, og = rg ? rg - tb.g : -1;
        ptrdiff_t omr = rmr ? rmr - tb.mr : -1, ogr = rgr ? rgr - tb.gr : -1;
        if (om != og) mismatch(F_STRTOK, "token", s, n, "call %d delims %s: model %td, libc %td", i, d, om, og);
        if (omr != ogr) mismatch(F_STRTOK_R, "token", s, n, "call %d: model %td, libc %td", i, omr, ogr);
        if (memcmp(tb.m, tb.g, sizeof tb.m))
            mismatch(F_STRTOK, "buffer", s, n, "call %d: the bytes differ (terminators, canary)", i);
        if (memcmp(tb.mr, tb.gr, sizeof tb.mr))
            mismatch(F_STRTOK_R, "buffer", s, n, "call %d: the bytes differ (terminators, canary)", i);
        if (sm - tb.mr != sg - tb.gr)
            mismatch(F_STRTOK_R, "saveptr", s, n, "call %d: model +%td, libc +%td", i, sm - tb.mr, sg - tb.gr);
        /* strtok's state: glibc's strtok is strtok_r on a hidden pointer, so
         * the model's must be where glibc's strtok_r left its saveptr. */
        ptrdiff_t st = hvm_tok_next ? hvm_tok_next - tb.m : -1;
        if (st != sg - tb.gr)
            mismatch(F_STRTOK, "state", s, n, "call %d: model next +%td, libc saveptr +%td", i, st, sg - tb.gr);
        if (!rg) ended++;
    }
    if (ended < 3) mismatch(F_STRTOK, "termination", s, n, "libc strtok did not end");
}

static const char *const DELIMS[] = {" \n", "", " ", "\n", "a", " \n\t", "ab", "\x80\xff"};
#define NDELIMS ((int)(sizeof DELIMS / sizeof DELIMS[0]))

static void tok_cb(const char *s, size_t n, void *ctx)
{
    (void)ctx;
    for (int d = 0; d < NDELIMS; d++) cmp_tok(s, n, &DELIMS[d], 1, EXH);
}
static void tok_short_cb(const char *s, size_t n, void *ctx)
{
    (void)ctx;
    cmp_tok(s, n, &DELIMS[0], 1, EXH);   /* the production set, on every 2-byte string */
    cmp_tok(s, n, &DELIMS[7], 1, EXH);
}
static void tok_mixed_cb(const char *s, size_t n, void *ctx)
{
    (void)ctx;
    for (int a = 0; a < NDELIMS; a++)
        for (int b = 0; b < NDELIMS; b++) {
            const char *ds[2] = {DELIMS[a], DELIMS[b]};
            cmp_tok(s, n, ds, 2, EXH);
        }
}

static void strtok_fresh(const void *arg)
{
    (void)arg;
    hvm_tok_next = NULL;   /* no earlier call */
    (void)hvm_strtok(NULL, " ");
}
static void strtok_r_fresh(const void *arg)
{
    (void)arg;
    char *save = NULL;
    (void)hvm_strtok_r(NULL, " ", &save);
}
static void libc_strtok_r_fresh(const void *arg)
{
    (void)arg;
    char *save = NULL;
    (void)strtok_r(NULL, " ", &save);
}

static void test_tok(unsigned long nrand)
{
    each_string("ab \n\t", 8, tok_cb, NULL);
    each_short(tok_short_cb, NULL);
    each_string("a \n", 4, tok_mixed_cb, NULL);

    static char s[MAXSTR];
    const size_t lens[] = {4094, 4095, 4096};
    for (size_t i = 0; i < 3; i++) {
        size_t n = lens[i];
        const char *fills[] = {" ", "a", "a ", " \n", "hullvm.port=7 "};
        for (size_t f = 0; f < 5; f++) {
            size_t fl = strlen(fills[f]);
            for (size_t j = 0; j < n; j++) s[j] = fills[f][j % fl];
            s[n] = 0;
            cmp_tok(s, n, &DELIMS[0], 1, BND);
        }
        memset(s, ' ', n);   /* one token at the very end, or the very start */
        s[n - 1] = 'x';
        s[n] = 0;
        cmp_tok(s, n, &DELIMS[0], 1, BND);
        s[n - 1] = ' ';
        s[0] = 'x';
        cmp_tok(s, n, &DELIMS[0], 1, BND);
    }

    const char *adv[] = {"", " ", "\n", " \n \n", "\n\n\n\n", "a", " a", "a ", " a ", "\na\n", "a  b", "a\n\nb",
                         "  hullvm.mode=build  ", "hullvm.port=7\n", "\t", "a\tb", "\x80", "\x80\xff\x80",
                         "a\x80" "b", "\xff" "a\xff", "quiet hullvm.port=7 hullvm.input=1 hullvm.exit=poweroff"};
    for (size_t i = 0; i < sizeof adv / sizeof adv[0]; i++)
        for (int d = 0; d < NDELIMS; d++) cmp_tok(adv[i], strlen(adv[i]), &DELIMS[d], 1, ADV);

    for (unsigned long r = 0; r < nrand; r++) {
        size_t n = rndn(65);
        int full = rndn(4) == 0;
        for (size_t j = 0; j < n; j++) s[j] = full ? rndbyte() : "ab \n\t\x80"[rndn(6)];
        s[n] = 0;
        char dsets[3][5];
        const char *ds[3];
        int nd = 1 + (int)rndn(3);
        for (int k = 0; k < nd; k++) {
            int dl = (int)rndn(5);
            for (int j = 0; j < dl; j++) dsets[k][j] = full ? rndbyte() : "ab \n\t\x80"[rndn(6)];
            dsets[k][dl] = 0;
            ds[k] = dsets[k];
        }
        cmp_tok(s, n, ds, nd, RND);
    }

    expect_reject(F_STRTOK, "strtok(NULL, ..) before any strtok(s, ..)", strtok_fresh, NULL);
    expect_reject(F_STRTOK_R, "strtok_r(NULL, .., &save) with save NULL", strtok_r_fresh, NULL);
    /* What glibc does there: it faults (a NULL dereference). */
    int sig = dies(libc_strtok_r_fresh, NULL);
    printf("  libc strtok_r(NULL, .., &save) with save NULL: %s\n",
           sig ? (sig == SIGSEGV ? "faults (SIGSEGV)" : "faults") : "returns");
}

/* ---- snprintf "%s" ------------------------------------------------------- */

static char g_dm[MAXSTR + 32], g_dg[MAXSTR + 32];

static void cmp_snp_s(const char *src, size_t n, size_t size, int null_dst, int cat)
{
    g_count[F_SNP_S][cat]++;
    size_t room = size < sizeof g_dm - 16 ? size : n + 1;   /* SIZE_MAX: the output's size */
    memset(g_dm, CANARY, room + 16);
    memset(g_dg, CANARY, room + 16);
    errno = SENTINEL;
    int rm = hvm_snprintf_s(null_dst ? NULL : g_dm, size, "%s", src);
    int em = errno;
    errno = SENTINEL;
    int rg = snprintf(null_dst ? NULL : g_dg, size, "%s", src);
    int eg = errno;
    if (rm != rg) mismatch(F_SNP_S, "return", src, n, "size %zu: model %d, libc %d", size, rm, rg);
    if (memcmp(g_dm, g_dg, room + 16))
        mismatch(F_SNP_S, "output", src, n, "size %zu: the bytes differ (terminator, canary)", size);
    if (em != eg) mismatch(F_SNP_S, "errno", src, n, "size %zu: model %d, libc %d", size, em, eg);
}

static void snp_s_short_cb(const char *s, size_t n, void *ctx)
{
    (void)ctx;
    for (size_t size = 0; size <= 4; size++) cmp_snp_s(s, n, size, 0, EXH);
}
static void snp_s_cb(const char *s, size_t n, void *ctx)
{
    (void)ctx;
    for (size_t size = 0; size <= 8; size++) cmp_snp_s(s, n, size, 0, EXH);
}

typedef struct {
    const char *fmt;
    const char *arg;
} FmtArg;
static void snp_s_reject(const void *p)
{
    const FmtArg *fa = p;
    char d[64];
    (void)hvm_snprintf_s(d, sizeof d, fa->fmt, fa->arg);
}

/* A size with dst + size past the end of the address space: outside the
 * models' contract (asserted), and glibc truncates there. */
static void snp_s_wrap(const void *p)
{
    static char d[64];
    (void)hvm_snprintf_s(d, UINTPTR_MAX - (uintptr_t)d + 1, "%s", (const char *)p);
}
static void snp_lit_wrap(const void *p)
{
    static char d[64];
    (void)hvm_snprintf_lit_s(d, UINTPTR_MAX - (uintptr_t)d + 1, "/dev/%s", (const char *)p);
}
static void wrap_libc_child(const void *p)
{
    (void)p;
    static char d[64];
    memset(d, CANARY, sizeof d);
    int r = snprintf(d, UINTPTR_MAX - (uintptr_t)d + 1, "%s", "qqq");
    printf("  libc snprintf(dst, size, \"%%s\", \"qqq\") with dst + size past the end of memory: %d, ", r);
    show(stdout, d, strnlen(d, 8));
    printf(" (the C standard: \"qqq\")\n");
    fflush(stdout);
}
static void wrap_libc(void)
{
    int sig = dies(wrap_libc_child, NULL);
    if (sig)
        printf("  libc snprintf(dst, size, \"%%s\", \"qqq\") with dst + size past the end of memory: "
               "aborts (signal %d%s)\n", sig, FORTIFIED ? ", _FORTIFY_SOURCE" : "");
}

static void test_snp_s(unsigned long nrand)
{
    each_short(snp_s_short_cb, NULL);
    each_string("a%\n\x80\xff", 6, snp_s_cb, NULL);

    static char s[MAXSTR];
    const size_t sizes[] = {1, 2, 3, 15, 16, 17, 32, 33, 34, 299, 300, 301, 4095, 4096, 4097};
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        size_t z = sizes[i];
        size_t lens[] = {0, 1, z - 1, z, z + 1};
        for (size_t j = 0; j < 5; j++) {
            size_t n = lens[j];
            if (n >= sizeof s) continue;
            for (size_t k = 0; k < n; k++) s[k] = (char)('a' + k % 26);
            s[n] = 0;
            cmp_snp_s(s, n, z, 0, BND);
        }
    }
    for (size_t n = 0; n < 6; n++) {   /* size 0: nothing written, NULL dst allowed */
        memset(s, 'q', n);
        s[n] = 0;
        cmp_snp_s(s, n, 0, 1, BND);
        cmp_snp_s(s, n, 0, 0, BND);
        if (!FORTIFIED) {   /* sizes beyond the buffer */
            cmp_snp_s(s, n, (size_t)INT_MAX, 0, BND);
            cmp_snp_s(s, n, (size_t)INT_MAX + 1, 0, BND);
            cmp_snp_s(s, n, SIZE_MAX / 2, 0, BND);
        }
    }

    const char *adv[] = {"", "%s", "%d%n%%", "\n", "%", "\x80\xff", "hullvm.mode=", "build\n"};
    for (size_t i = 0; i < sizeof adv / sizeof adv[0]; i++)
        for (size_t size = 0; size <= 17; size++) cmp_snp_s(adv[i], strlen(adv[i]), size, 0, ADV);

    for (unsigned long r = 0; r < nrand; r++) {
        size_t n = rndn(81);
        for (size_t j = 0; j < n; j++) s[j] = rndbyte();
        s[n] = 0;
        cmp_snp_s(s, n, rndn(97), 0, RND);
    }

    const char *bad[] = {"", "%d", "%s%s", "x%s", "%s\n", "%%", "%5s", "%.2s", "%c", "%ls", "s", "%", "%S"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        FmtArg fa = {bad[i], "arg"};
        expect_reject(F_SNP_S, bad[i], snp_s_reject, &fa);
    }
    FmtArg null_arg = {"%s", NULL};   /* glibc prints "(null)"; C leaves it undefined */
    expect_reject(F_SNP_S, "%s of NULL", snp_s_reject, &null_arg);
    expect_reject(F_SNP_S, "size past the end of the address space", snp_s_wrap, "qqq");
    wrap_libc();
}

/* ---- snprintf "<text>%s<text>" ------------------------------------------- */

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
static void cmp_snp_lit(const char *fmt, const char *arg, size_t size, int null_dst, int cat)
{
    g_count[F_SNP_LIT][cat]++;
    size_t room = size < sizeof g_dm - 16 ? size : sizeof g_dm - 16;
    memset(g_dm, CANARY, room + 16);
    memset(g_dg, CANARY, room + 16);
    errno = SENTINEL;
    int rm = hvm_snprintf_lit_s(null_dst ? NULL : g_dm, size, fmt, arg);
    int em = errno;
    errno = SENTINEL;
    int rg = snprintf(null_dst ? NULL : g_dg, size, fmt, arg);
    int eg = errno;
    int bytes = memcmp(g_dm, g_dg, room + 16) != 0;
    if (rm != rg) mismatch(F_SNP_LIT, "return", fmt, strlen(fmt), "size %zu, arg of %zu bytes: model %d, libc %d", size, strlen(arg), rm, rg);
    if (bytes) mismatch(F_SNP_LIT, "output", fmt, strlen(fmt), "size %zu, arg of %zu bytes: the bytes differ (terminator, canary)", size, strlen(arg));
    if (em != eg) mismatch(F_SNP_LIT, "errno", fmt, strlen(fmt), "size %zu, arg of %zu bytes: model %d, libc %d", size, strlen(arg), em, eg);
}
#pragma GCC diagnostic pop

static void snp_lit_reject(const void *p)
{
    const FmtArg *fa = p;
    char d[64];
    (void)hvm_snprintf_lit_s(d, sizeof d, fa->fmt, fa->arg);
}

static void test_snp_lit(unsigned long nrand)
{
    /* Every format pre%spost with pre, post over "a/ " of up to 3 bytes, every
     * argument over "ab" of up to 3 bytes, every size 0..10. */
    const char *alpha = "a/ ";
    const int pow3[4] = {1, 3, 9, 27};
    char pre[4], post[4], fmt[16], arg[4];
    for (int pl = 0; pl <= 3; pl++)
        for (int pc = 0; pc < pow3[pl]; pc++) {
            for (int i = 0, c = pc; i < pl; i++, c /= 3) pre[i] = alpha[c % 3];
            pre[pl] = 0;
            for (int ql = 0; ql <= 3; ql++)
                for (int qc = 0; qc < pow3[ql]; qc++) {
                    for (int i = 0, c = qc; i < ql; i++, c /= 3) post[i] = alpha[c % 3];
                    post[ql] = 0;
                    snprintf(fmt, sizeof fmt, "%s%%s%s", pre, post);
                    for (int al = 0; al <= 3; al++)
                        for (int ac = 0; ac < (1 << al); ac++) {
                            for (int i = 0; i < al; i++) arg[i] = (ac >> i) & 1 ? 'b' : 'a';
                            arg[al] = 0;
                            for (size_t size = 0; size <= 10; size++) cmp_snp_lit(fmt, arg, size, 0, EXH);
                        }
                }
        }

    static char s[MAXSTR], f[MAXSTR];
    /* find_label: "/dev/%s" into char[300], then "%s" into the caller's 300. */
    for (size_t n = 290; n <= 300; n++) {
        memset(s, 'v', n);
        s[n] = 0;
        cmp_snp_lit("/dev/%s", s, 300, 0, BND);
        cmp_snp_lit("%s", s, 300, 0, BND);
    }
    const char *fmts[] = {"%s", "/dev/%s", "x%s", "%sx", "ab%scd"};
    for (size_t i = 0; i < 5; i++)
        for (size_t n = 0; n < 6; n++) {
            memset(s, 'v', n);
            s[n] = 0;
            cmp_snp_lit(fmts[i], s, 0, 1, BND);
            for (size_t size = 0; size <= 12; size++) cmp_snp_lit(fmts[i], s, size, 0, BND);
            if (!FORTIFIED) cmp_snp_lit(fmts[i], s, (size_t)INT_MAX + 1, 0, BND);
        }
    memset(f, 'p', 4094);   /* a long literal prefix */
    memcpy(f + 4094, "%s", 3);
    cmp_snp_lit(f, "x", 4096, 0, BND);
    cmp_snp_lit(f, "x", 4097, 0, BND);
    cmp_snp_lit(f, "xy", 4097, 0, BND);

    const char *adv[] = {"", "%s", "%d%n", "%%", "%", "\x80\xff", "loop0", "."};
    for (size_t i = 0; i < sizeof adv / sizeof adv[0]; i++)
        for (size_t j = 0; j < 5; j++)
            for (size_t size = 0; size <= 12; size++) cmp_snp_lit(fmts[j], adv[i], size, 0, ADV);

    for (unsigned long r = 0; r < nrand; r++) {
        size_t pl = rndn(20), ql = rndn(20), al = rndn(40), n = 0;
        for (size_t j = 0; j < pl; j++) {
            char c = rndbyte();
            f[n++] = c == '%' ? 'p' : c;
        }
        f[n++] = '%';
        f[n++] = 's';
        for (size_t j = 0; j < ql; j++) {
            char c = rndbyte();
            f[n++] = c == '%' ? 'q' : c;
        }
        f[n] = 0;
        for (size_t j = 0; j < al; j++) s[j] = rndbyte();
        s[al] = 0;
        cmp_snp_lit(f, s, rndn(97), 0, RND);
    }

    const char *bad[] = {"", "lo", "%d", "%%", "%s%s", "a%", "%5s", "%s%d", "%.3s", "%s%", "%%s", "x%dy%s"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        FmtArg fa = {bad[i], "arg"};
        expect_reject(F_SNP_LIT, bad[i], snp_lit_reject, &fa);
    }
    FmtArg null_arg = {"/dev/%s", NULL};
    expect_reject(F_SNP_LIT, "%s of NULL", snp_lit_reject, &null_arg);
    expect_reject(F_SNP_LIT, "size past the end of the address space", snp_lit_wrap, "qqq");
}

/* ---- strncmp ------------------------------------------------------------- */

static int sign(int x) { return (x > 0) - (x < 0); }

static void cmp_strncmp(const char *a, const char *b, size_t n, int cat)
{
    g_count[F_STRNCMP][cat]++;
    errno = SENTINEL;
    int rm = hvm_strncmp(a, b, n);
    int em = errno;
    errno = SENTINEL;
    int rg = strncmp(a, b, n);
    int eg = errno;
    if (sign(rm) != sign(rg)) mismatch(F_STRNCMP, "sign", a, strlen(a), "n %zu, b of %zu bytes: model %d, libc %d", n, strlen(b), rm, rg);
    if (em != eg) mismatch(F_STRNCMP, "errno", a, strlen(a), "n %zu: model %d, libc %d", n, em, eg);
}

static void test_strncmp(unsigned long nrand)
{
    /* Every pair of 4-byte arrays (then a NUL) over {0, 'a', 'b', 0x80, 0xff},
     * every n 0..6. */
    const unsigned char al[5] = {0, 'a', 'b', 0x80, 0xff};
    char a[5], b[5];
    a[4] = b[4] = 0;
    for (int x = 0; x < 625; x++) {
        for (int i = 0, c = x; i < 4; i++, c /= 5) a[i] = (char)al[c % 5];
        for (int y = 0; y < 625; y++) {
            for (int i = 0, c = y; i < 4; i++, c /= 5) b[i] = (char)al[c % 5];
            for (size_t n = 0; n <= 6; n++) cmp_strncmp(a, b, n, EXH);
        }
    }

    const char *names[] = {"", "l", "lo", "loo", "loop", "loop0", "loop12", "ram", "ra", "ram0", "r", "vda",
                           "sda", ".", "..", "LOOP", "loo\x80", "\xff"};
    const size_t ns = sizeof names / sizeof names[0];
    for (size_t i = 0; i < ns; i++)
        for (size_t j = 0; j < ns; j++) {
            size_t la = strlen(names[i]);
            size_t lens[] = {0, 1, 3, 4, la ? la - 1 : 0, la, la + 1, SIZE_MAX, (size_t)INT_MAX + 1};
            for (size_t k = 0; k < sizeof lens / sizeof lens[0]; k++) cmp_strncmp(names[i], names[j], lens[k], BND);
        }

    static char s[MAXSTR], t[MAXSTR];
    const size_t longs[] = {15, 16, 17, 31, 32, 33, 63, 64, 65, 4095};
    for (size_t i = 0; i < sizeof longs / sizeof longs[0]; i++) {
        size_t n = longs[i];
        memset(s, 'x', n);
        s[n] = 0;
        memcpy(t, s, n + 1);
        cmp_strncmp(s, t, n, ADV);
        cmp_strncmp(s, t, SIZE_MAX, ADV);
        t[n - 1] = '\xff';
        cmp_strncmp(s, t, n, ADV);
        cmp_strncmp(s, t, n - 1, ADV);
        cmp_strncmp(t, s, SIZE_MAX, ADV);
        t[n - 1] = 0;
        cmp_strncmp(s, t, SIZE_MAX, ADV);
        cmp_strncmp(t, s, n, ADV);
    }

    for (unsigned long r = 0; r < nrand; r++) {
        size_t la = rndn(41);
        for (size_t j = 0; j < la; j++) s[j] = rndbyte();
        s[la] = 0;
        memcpy(t, s, la + 1);
        size_t lb = la;
        if (rndn(4) == 0) {   /* a different length */
            lb = rndn(41);
            for (size_t j = la; j < lb; j++) t[j] = rndbyte();
            t[lb] = 0;
        }
        if (lb && rndn(2)) t[rndn((unsigned)lb)] = rndbyte();   /* one byte changed */
        size_t n = rndn(8) == 0 ? SIZE_MAX : rndn(48);
        cmp_strncmp(s, t, n, RND);
    }
}

/* ---- the ext4 superblock layout (drive-label's pread stub) --------------- */

/* find_label reads 136 bytes at offset 1024 and takes the magic 0xEF53 at
 * bytes 56-57 and the volume name at 120-135. On an image made by
 * mkfs.ext4 -L LABEL, that must be what is there. */
static int ext4_check(const char *image, const char *label)
{
    int fd = open(image, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        perror(image);
        return 2;
    }
    unsigned char sb[136];
    ssize_t r = pread(fd, sb, sizeof sb, 1024);
    close(fd);
    size_t ll = strlen(label);
    char vol[17];
    memcpy(vol, sb + 120, 16);
    vol[16] = 0;
    int ok = r == (ssize_t)sizeof sb && sb[56] == 0x53 && sb[57] == 0xEF && ll <= 16 &&
             !memcmp(sb + 120, label, ll) && (ll == 16 || sb[120 + ll] == 0) && !strcmp(vol, label);
    printf("ext4 %s: label ", image);
    show(stdout, label, ll);
    printf(": read %zd, magic %02x%02x, volume name ", r, r > 57 ? sb[57] : 0, r > 56 ? sb[56] : 0);
    show(stdout, vol, strlen(vol));
    printf(": %s\n", ok ? "as the stub assumes" : "MISMATCH");
    return ok ? 0 : 1;
}

/* ---- main ---------------------------------------------------------------- */

int main(int argc, char **argv)
{
    uint64_t seed = 0x68756c6c2d766d31ull;   /* "hull-vm1" */
    unsigned long nrand = 200000;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--ext4") && i + 2 < argc) return ext4_check(argv[i + 1], argv[i + 2]);
        if (!strcmp(argv[i], "--seed") && i + 1 < argc) seed = strtoull(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "--random") && i + 1 < argc) nrand = strtoul(argv[++i], NULL, 0);
        else {
            fprintf(stderr, "usage: difftest [--seed N] [--random N] | --ext4 IMAGE LABEL\n");
            return 2;
        }
    }
    struct rlimit nocore = {0, 0};
    (void)setrlimit(RLIMIT_CORE, &nocore);   /* the rejected cases' children */

#ifdef __GLIBC__
    printf("libc: glibc %s (%s)", gnu_get_libc_version(), gnu_get_libc_release());
#if __GLIBC_USE(C2X_STRTOL)
    printf(", strtol is __isoc23_strtol\n");
#else
    printf(", strtol is strtol\n");
#endif
#else
    printf("libc: not glibc: these results are not authoritative (build sanity only)\n");
#endif
    printf("seed 0x%016" PRIx64 ", %lu random cases per model, %s\n", seed, nrand,
           FORTIFIED ? "fortified (_FORTIFY_SOURCE > 0, as the guest init)" : "not fortified (as CBMC sees it)");

    g_rng = seed;
    test_strtol(nrand);
    test_tok(nrand);
    test_snp_s(nrand);
    test_snp_lit(nrand);
    test_strncmp(nrand);

    unsigned long total_fail = 0;
    for (int f = 0; f < NFN; f++) {
        printf("%-22s", FN[f]);
        for (int c = 0; c < NCAT; c++) printf(" %s %lu,", CAT[c], g_count[f][c]);
        printf(" mismatches %lu\n", g_fail[f]);
        total_fail += g_fail[f];
    }
    for (int k = 0; k < NKINDS && g_kind[k].what; k++)
        printf("  mismatches in %s, %s: %lu\n", FN[g_kind[k].fn], g_kind[k].what, g_kind[k].n);
    if (total_fail) printf("difftest: %lu MISMATCHES\n", total_fail);
    else printf("difftest: every model agrees with the C library\n");
    return total_fail ? 1 : 0;
}
