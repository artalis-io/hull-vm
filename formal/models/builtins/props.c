/*
 * formal/models/builtins/props - what the proofs need from CBMC's own models
 * of strlen, strchr, strcmp, strncmp, memcpy and memset, stated once and
 * checked two ways:
 *
 *   CBMC    (cbmc.sh)   each prop_* is an entry point. Every byte is
 *                       unconstrained (any unsigned char), every size_t any
 *                       value, so CBMC proves the property of its built-in
 *                       model for all inputs within the arrays' bound.
 *   native  (difftest.sh, -DPROPS_NATIVE) the same functions against the C
 *                       library, every input enumerated exhaustively over a
 *                       small alphabet (NUL, 0x01, '=', 'a', 'b', 0x7f, 0x80,
 *                       0xff, and the bytes of the literal compared) and a
 *                       set of sizes (0 to the bound + 2, INT_MAX + 1,
 *                       SIZE_MAX). Authoritative on glibc 2.39.
 *
 * So a property here is proved of CBMC 6.11.0's model and tested of glibc
 * on the same statement. The statements are the C standard's contract as
 * glibc implements it, at the shapes the proofs use (formal/README.md,
 * "Assumptions: models"; docs/audits/2026-12-30-cbmc-builtin-models.md):
 * results by sign for the comparisons (bytes compared as unsigned char),
 * exact pointers for strchr, every byte of the destination for memcpy and
 * memset, and no byte read past a terminator or past n (that half is
 * oob.c, CBMC only: glibc does not report it).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifndef PROP_LEN
#define PROP_LEN 4   /* bytes before the terminator */
#endif
#define L PROP_LEN
#if L < 4
#error "PROP_LEN must be at least 4 (the volume name is compared with \"data\")"
#endif

#ifdef PROPS_NATIVE
#include <stdio.h>
static unsigned pick(unsigned k);
static unsigned long g_fail, g_checks;
static const char *g_prop;
#define CHECK(c)                                                                                    \
    do {                                                                                            \
        g_checks++;                                                                                 \
        if (!(c) && g_fail++ < 10) fprintf(stderr, "FAIL %s line %d: %s\n", g_prop, __LINE__, #c); \
    } while (0)
static const unsigned char ALPHA[] = {0, 1, '=', 'a', 'b', 0x7f, 0x80, 0xff};
/* A byte of a string compared against lit: the literal's own byte at i, or
 * one of ALPHA, so that matches and every kind of mismatch are reached. */
static unsigned char byte_like(const char *lit, size_t i)
{
    unsigned k = pick(sizeof ALPHA + (lit != NULL));
    return k == sizeof ALPHA ? (unsigned char)lit[i] : ALPHA[k];
}
/* A byte whose value does not matter to the property (memcpy's and memset's
 * data): natively a fixed, distinct value, in CBMC any. */
static unsigned char fixed_or_any(unsigned char v) { return v; }
static const size_t SIZES[] = {0, 1, 2, 3, 4, 5, 6, (size_t)INT_MAX + 1, SIZE_MAX};
static size_t any_size(void) { return SIZES[pick(sizeof SIZES / sizeof SIZES[0])]; }
static int any_int(const int *set, unsigned n) { return set[pick(n)]; }
#else
#include <assert.h>
#define CHECK(c) assert(c)
unsigned char nondet_uchar(void);
size_t nondet_size_t(void);
unsigned nondet_unsigned(void);
int nondet_int(void);
static unsigned pick(unsigned k)
{
    unsigned v = nondet_unsigned();
    __CPROVER_assume(v < k);
    return v;
}
static unsigned char byte_like(const char *lit, size_t i)
{
    (void)lit;
    (void)i;
    return nondet_uchar();
}
static unsigned char fixed_or_any(unsigned char v)
{
    (void)v;
    return nondet_uchar();
}
static size_t any_size(void) { return nondet_size_t(); }
static int any_int(const int *set, unsigned n)
{
    (void)set;
    (void)n;
    return nondet_int();
}
#endif

static int sign(int x) { return (x > 0) - (x < 0); }

/* s[0..L) any bytes, s[L] = 0: a string of 0 to L bytes, maybe with more
 * bytes after its terminator. lit: see byte_like (NULL: any). */
static void fill(char *s, const char *lit, size_t litlen)
{
    for (size_t i = 0; i < L; i++) s[i] = (char)byte_like(i < litlen ? lit : NULL, i);
    s[L] = 0;
}

/* The spec: the sign of the first difference as unsigned char, comparing at
 * most n bytes and stopping after a NUL common to both. */
static int spec_cmp(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char x = (unsigned char)a[i], y = (unsigned char)b[i];
        if (x != y) return x < y ? -1 : 1;
        if (!x) return 0;
    }
    return 0;
}

/* ---- strlen: parse-worker plain(), the guest-args check_num spec, hvj_value_ok */

void prop_strlen(void)
{
    char s[L + 1];
    fill(s, NULL, 0);
    size_t n = strlen(s);
    CHECK(n <= L);
    CHECK(s[n] == 0);
    for (size_t i = 0; i < n; i++) CHECK(s[i] != 0);
}

/* plain(s, len, max): strlen(s) == len exactly when s[0..len) holds no NUL,
 * given s[len] == 0 (sh_json terminates every string at its length). */
void prop_strlen_plain(void)
{
    char s[L + 1];
    fill(s, NULL, 0);
    size_t len = pick(L + 1);
    s[len] = 0;
    int nul = 0;
    for (size_t i = 0; i < len; i++) nul |= s[i] == 0;
    CHECK((strlen(s) == len) == !nul);
}

/* ---- strchr: parse_cmdline and hvj_parse, strchr(k, '=') */

void prop_strchr(void)
{
    static const int CS[] = {'=', 0, 'a', 0x80, -128, 0xff, -1, '=' + 256, 0x7f};
    char s[L + 1];
    fill(s, "=", 1);
    size_t off = pick(L + 1);   /* k = tok + 7: a pointer into the array */
    const char *k = s + off;
    int c = any_int(CS, sizeof CS / sizeof CS[0]);
    const char *r = strchr(k, c);
    char ch = (char)c;   /* C: c converted to char */
    size_t len = strlen(k), i = 0;
    while (i < len && k[i] != ch) i++;
    if (i < len) CHECK(r == k + i);       /* the first occurrence */
    else if (ch == 0) CHECK(r == k + len); /* the terminator itself */
    else CHECK(r == NULL);
}

/* ---- strcmp: parse_cmdline's keys and values, find_label's volume name,
 * hvj_parse, the guest-args and admission harnesses' own assertions */

void prop_strcmp(void)
{
    char a[L + 1], b[L + 1];
    fill(a, NULL, 0);
    fill(b, a, L);
    int r = strcmp(a, b);
    CHECK(sign(r) == spec_cmp(a, b, SIZE_MAX));
    CHECK((r == 0) == (strlen(a) == strlen(b) && !memcmp(a, b, strlen(a))));
}

/* Against a literal, as the call sites are: equal exactly when the bytes and
 * the length match. */
void prop_strcmp_literal(void)
{
    static const char *const LIT[] = {"mode", "port", "exit", "", "TZ", "a\x80", "test"};
    const char *lit = LIT[pick(sizeof LIT / sizeof LIT[0])];
    size_t ll = strlen(lit);
    char a[L + 1];
    fill(a, lit, ll < L ? ll + 1 : L);
    int r = strcmp(a, lit);
    CHECK(sign(r) == spec_cmp(a, lit, SIZE_MAX));
    CHECK((r == 0) == (strlen(a) == ll && !memcmp(a, lit, ll)));
}

/* find_label: memcpy(vol, sb + 120, 16); vol[16] = 0; strcmp(vol, label).
 * A volume name of any 16 bytes, cut at its first NUL. */
void prop_strcmp_volume(void)
{
    unsigned char sb[L + 2];
    for (size_t i = 0; i < sizeof sb; i++)
        sb[i] = i < 2 ? fixed_or_any(0x53) : byte_like(i < 6 ? "data" : NULL, i < 6 ? i - 2 : 0);
    char vol[L + 1];
    memcpy(vol, sb + 2, L);
    vol[L] = 0;
    size_t ll = 4;
    int eq = !strcmp(vol, "data");
    int want = 1;
    for (size_t i = 0; i < ll; i++) want &= sb[2 + i] == (unsigned char)"data"[i];
    if (ll < L) want &= sb[2 + ll] == 0;
    CHECK(eq == want);
}

/* ---- strncmp: parse_cmdline's "hullvm." prefix, hvj_parse's prefixes */

void prop_strncmp(void)
{
    char a[L + 1], b[L + 1];
    fill(a, NULL, 0);
    fill(b, a, L);
    size_t n = any_size();
    int r = strncmp(a, b, n);
    CHECK(sign(r) == spec_cmp(a, b, n));
    if (n == 0) CHECK(r == 0);
}

/* strncmp(tok, P, len(P)) with tok a pointer into an array: 0 exactly when
 * tok starts with P (shorter tokens differ at their NUL). */
void prop_strncmp_prefix(void)
{
    static const char *const P[] = {"hu.", "ab", "\x80", "a", "loop", "ram"};
    const char *p = P[pick(sizeof P / sizeof P[0])];
    size_t pl = strlen(p);
    size_t off = pick(2);
    char line[L + 2];
    for (size_t i = 0; i < L + 1; i++)
        line[i] = (char)byte_like(i >= off && i - off < pl ? p : NULL, i >= off ? i - off : 0);
    line[L + 1] = 0;
    const char *tok = line + off;
    int want = 1;
    for (size_t i = 0; i < pl; i++) want &= tok[i] == p[i];   /* stops at a NUL: p has none */
    CHECK((strncmp(tok, p, pl) == 0) == want);
}

/* ---- memcpy: find_label's volume name; read_cmdline (not proved) */

void prop_memcpy(void)
{
    unsigned char src[2 * L], dst[L + 2], before[L + 2];
    for (size_t i = 0; i < sizeof src; i++) src[i] = fixed_or_any((unsigned char)(0x11 * (i + 1)));
    for (size_t i = 0; i < sizeof dst; i++) before[i] = dst[i] = fixed_or_any((unsigned char)(0xA0 + i));
    size_t off = pick(L + 1), n = pick(L + 1);
    void *r = memcpy(dst, src + off, n);
    CHECK(r == dst);
    for (size_t i = 0; i < sizeof dst; i++) CHECK(dst[i] == (i < n ? src[off + i] : before[i]));
}

/* ---- memset: hvj_parse's memset(s, 0, sizeof *s) */

void prop_memset(void)
{
    static const int CS[] = {0, 'A', 0x80, -1, 0x1ff};
    unsigned char s[L + 2], before[L + 2];
    for (size_t i = 0; i < sizeof s; i++) before[i] = s[i] = fixed_or_any((unsigned char)(0xA0 + i));
    int c = any_int(CS, sizeof CS / sizeof CS[0]);
    size_t n = pick(L + 2);
    void *r = memset(s, c, n);
    CHECK(r == s);
    for (size_t i = 0; i < sizeof s; i++) CHECK(s[i] == (i < n ? (unsigned char)c : before[i]));
}

#ifdef PROPS_NATIVE
/* Exhaustive enumeration: each run of a property draws its choices from a
 * tape; the next run advances the tape like an odometer over the choices
 * the run made (each choice's range may depend on earlier ones). */
#define MAXT 64
static unsigned g_tape[MAXT], g_radix[MAXT];
static int g_pos, g_depth;

static unsigned pick(unsigned k)
{
    if (g_pos >= MAXT) {
        fprintf(stderr, "props: tape too short\n");
        return 0;
    }
    if (g_pos == g_depth) g_tape[g_depth++] = 0;
    g_radix[g_pos] = k;
    return g_tape[g_pos++];
}

static unsigned long each(void (*f)(void))
{
    unsigned long runs = 0;
    g_depth = 0;
    for (;;) {
        g_pos = 0;
        f();
        runs++;
        g_depth = g_pos;
        while (g_depth > 0 && ++g_tape[g_depth - 1] >= g_radix[g_depth - 1]) g_depth--;
        if (!g_depth) return runs;
    }
}

#ifdef __GLIBC__
#include <gnu/libc-version.h>
#endif

int main(void)
{
    static const struct {
        const char *name;
        void (*f)(void);
    } P[] = {
        {"prop_strlen", prop_strlen},
        {"prop_strlen_plain", prop_strlen_plain},
        {"prop_strchr", prop_strchr},
        {"prop_strcmp", prop_strcmp},
        {"prop_strcmp_literal", prop_strcmp_literal},
        {"prop_strcmp_volume", prop_strcmp_volume},
        {"prop_strncmp", prop_strncmp},
        {"prop_strncmp_prefix", prop_strncmp_prefix},
        {"prop_memcpy", prop_memcpy},
        {"prop_memset", prop_memset},
    };
#ifdef __GLIBC__
    printf("builtins: glibc %s (%s), PROP_LEN %d, char is %s\n", gnu_get_libc_version(),
           gnu_get_libc_release(), L, (char)0x80 < 0 ? "signed" : "unsigned");
#else
    printf("builtins: not glibc: not authoritative (build sanity only), PROP_LEN %d\n", L);
#endif
    unsigned long total = 0;
    for (size_t i = 0; i < sizeof P / sizeof P[0]; i++) {
        unsigned long f0 = g_fail, c0 = g_checks;
        g_prop = P[i].name;
        unsigned long runs = each(P[i].f);
        printf("%-22s inputs %lu, checks %lu, failures %lu\n", P[i].name, runs, g_checks - c0, g_fail - f0);
        total += runs;
    }
    printf("builtins: %lu inputs, %s\n", total, g_fail ? "FAILED" : "glibc satisfies every property");
    return g_fail ? 1 : 0;
}
#endif
