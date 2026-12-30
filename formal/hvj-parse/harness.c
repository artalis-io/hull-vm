/*
 * formal/hvj-parse - CBMC harness for the job guest's reading of its command
 * line: hvj_parse and hvj_value_ok in guest/build/hull-vm-job.c (F3). The
 * production file is included unchanged.
 *
 * hvj_parse copies the line into char line[HVJ_LINE_MAX] (4096 in every
 * production build), splits the copy with strtok_r on " \n", and fills an
 * HvJobSpec. Under CBMC 6.11.0, a symbolic line with the 4096-byte copy does
 * not fit in 32 GiB, even for 8 bytes of input
 * (docs/audits/2026-12-30-hvj-parse.md, "Feasibility"). So the checks come in
 * two configurations, named by each check's "defines" in checks.json:
 *
 *   real_*      HVJ_LINE_MAX 4096, the production build. Fixed lines (every
 *               byte concrete), with --max-field-sensitivity-array-size so
 *               that the copy is 4096 scalars rather than one 4096-byte
 *               array. Each asserts its expected outcome directly.
 *   check_*,    HVJ_VERIFY and HVJ_LINE_MAX 66 (hull-vm-job.c allows a
 *   witness_*,  smaller copy only so). 66 is the smallest copy that holds
 *   cover_*     the longest job line the runner writes with one 32-byte
 *               value of the key these checks can use (LANG, see below):
 *               "hullvm.job=build hullvm.env.LANG=" plus 32 bytes, 65 bytes
 *               and the terminator. So the truncation boundary (65 bytes
 *               fit, 66 do not) sits right next to a real line.
 *
 * Every reduced check compares hvj_parse with an independent specification,
 * spec.h (hvj_spec, one pass over the line with no libc), on the same input:
 * the result (0 exactly when the spec accepts), and on acceptance the job and
 * every env value. Each also checks, on every return:
 *   - *s is fully defined: each env[i] terminated within its 33 bytes, and
 *     sub NULL or one of the two literals (it starts uninitialized, which
 *     CBMC makes arbitrary);
 *   - on every refusal *s is cleared: sub NULL and every env byte 0 (#72);
 *   - an accepted value is empty or passes hvj_value_ok;
 *   - memory safety (checks.json flags).
 *
 * Witnesses ("expect": "reachable") assert that an outcome never happens and
 * must be refuted, so the outcome is reached by the same input construction
 * as the check that claims it. Coverage checks ("expect": "covered") run
 * CBMC's --cover location on a check's own construction: every block of
 * hvj_parse and hvj_value_ok is reached, apart from the lines checks.json
 * names with their reasons.
 *
 * A CBMC fault limits the reduced checks to LANG. CBMC 6.11.0 drops a write
 * through a pointer to row 1 or 2 of a char array of arrays that does not
 * start its struct. That is hvj_parse's snprintf into s->env[i] for LC_ALL
 * (1) and TZ (2), with i symbolic (diffblue/cbmc#9925; formal/README.md,
 * "Known tool issues"; the reproduction is formal/known-defects/cbmc-9925.c,
 * checked before every run). So run() assumes the line has no LC_ALL= or TZ=
 * token at all. Those keys are checked by real_env_keys and real_dup_env
 * (concrete lines, so the index is a constant, which CBMC handles) and by
 * the native tests. The code path is the same statement for every key.
 *
 * The reduced checks (HVJ_LINE_MAX 66). Inputs, by construction:
 *   check_any_line      any HV_CBMC_LEN bytes (a NUL ends the line early).
 *   check_job_value     "hullvm.job=" + any HV_CBMC_LEN bytes.
 *   check_env_value     "hullvm.job=build hullvm.env.LANG=" + any bytes.
 *   check_env_key       "hullvm.job=test hullvm.env." + any bytes (the key,
 *                       '=' and the value).
 *   check_env_dup       "hullvm.job=test hullvm.env.LANG=" + 2 any bytes +
 *                       " hullvm.env.LANG=" + 2 any bytes: refused whenever
 *                       the second token is on the line.
 *   check_job_dup       "hullvm.job=" + any + " hullvm.job=" + any: refused
 *                       whenever the second token is on the line (#72).
 *   check_fits          hvj_fits(r, size) for any int r and any size: true
 *                       exactly when 0 <= r < size. hvj_parse's own call can
 *                       never pass a negative r here: the snprintf model
 *                       returns the string's length, and glibc returns -1
 *                       only for an output over INT_MAX bytes, which no
 *                       bound reaches and the model does not represent. So
 *                       the negative branch is proved on hvj_fits alone.
 *   check_value_max     "hullvm.job=test hullvm.env.LANG=" + 31, 32 or 33
 *                       bytes of the value set: 32 is the longest taken.
 *   check_boundary      a fixed valid 63-byte line + any HV_CBMC_LEN bytes:
 *                       its length straddles 65/66/67, with its last token
 *                       an env value, so whether the line fits, and whether
 *                       a token cut at the boundary is read, are both decided
 *                       against the spec.
 *   check_value_ok      hvj_value_ok alone: 32 bytes of the value set pass,
 *                       33 do not.
 *   check_long          any line of at least 66 bytes (no NUL in the first
 *                       66): refused, *s defined.
 *
 * The real checks (HVJ_LINE_MAX 4096):
 *   real_null_and_empty NULL and "": refused, *s zeroed.
 *   real_fits_4094/4095 a valid line of exactly 4094 / 4095 bytes (4095 is
 *                       the longest that fits): accepted, with its value.
 *   real_refused_4096/4097
 *                       lines of 4096 / 4097 bytes whose first 4095 bytes
 *                       alone are a valid line: refused, *s cleared.
 *   real_env_keys       all three keys set: each value taken.
 *   real_dup_env        LC_ALL and TZ repeated: refused, *s cleared.
 * A symbolic line at 4096 does not fit: any 4096 bytes without a NUL ran out
 * of memory in symbolic execution, even with field sensitivity. So "every
 * line of 4096 bytes or more is refused" is proved at 66 (check_long) and
 * argued for 4096 (the audit, "Generalization").
 *
 * Environment (stubs; each is an assumption, see formal/README.md
 * "Assumptions: models"):
 *   strtok_r            HVM_MODEL_STRTOK_R, glibc 2.39's strtok_r, saveptr
 *                       included; validated against glibc by difftest.c.
 *   snprintf            HVM_MODEL_SNPRINTF_S, "%s" only (asserted), size at
 *                       most the destination's room (asserted); returns the
 *                       string's length, which is what hvj_parse's
 *                       truncation test reads. Validated against glibc.
 *   strncmp, strcmp, strchr, strlen, memset: CBMC's library models (trusted;
 *                       assessed in #70, not proved).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hull-vm-job.c"

#include <assert.h>

#include "spec.h"

#ifndef HV_CBMC_LEN
#define HV_CBMC_LEN 4
#endif

char nondet_char(void);
int nondet_int(void);
const char *nondet_ptr(void);
size_t nondet_size(void);

#define HVM_MODEL_STRTOK_R
#define HVM_MODEL_SNPRINTF_S
#include "../models/libc_models.c"

/* The outcomes the witnesses ask for. */
enum { O_ACCEPT = 1, O_ENV = 2, O_BUILD = 4, O_TEST = 8 };

/* An input buffer large enough for every construction below. */
#define IN_MAX (HVJ_LINE_MAX + 72)
static char in[IN_MAX + 1];
static size_t in_n;

static void put(const char *s)
{
    for (; *s; s++) in[in_n++] = *s;
}

static void put_any(int n)
{
    for (int i = 0; i < n; i++) in[in_n++] = nondet_char();
}

/* n bytes, each any byte of set (set has no NUL, ' ' or '\n'). */
static void put_char_from(const char *set, int n)
{
    for (int i = 0; i < n; i++) {
        char c = nondet_char();
        int ok = 0;
        for (const char *p = set; *p; p++) ok |= c == *p;
        __CPROVER_assume(ok);
        in[in_n++] = c;
    }
}

static void end(void) { in[in_n] = 0; }

/* e holds a NUL within its HVJ_VALUE_MAX + 1 bytes. */
static int env_terminated(const char *e)
{
    int z = 0;
    for (int j = 0; j < HVJ_VALUE_MAX + 1; j++) z |= e[j] == 0;
    return z;
}

/* Every byte of every env value is 0. */
static int cleared(const HvJobSpec *p)
{
    int z = 1;
    for (int i = 0; i < 3; i++)
        for (int j = 0; j < HVJ_VALUE_MAX + 1; j++) z &= p->env[i][j] == 0;
    return z;
}

static int env_eq(const char *a, const char *b)
{
    for (int j = 0; j < HVJ_VALUE_MAX + 1; j++) {
        if (a[j] != b[j]) return 0;
        if (!a[j]) return 1;
    }
    return 1;
}

/* hvj_parse on in[], against the spec; the outcome bits. */
static int run(void)
{
    HvjSpecResult w;
    hvj_spec(in, HVJ_LINE_MAX, &w);
    /* No LC_ALL= or TZ= token (the CBMC fault above). */
    __CPROVER_assume((w.keys & 6) == 0);
    HvJobSpec s;
    int r = hvj_parse(in, &s);

    assert(r == 0 || r == -1);
    /* Defined on every return. */
    assert(s.sub == NULL || !strcmp(s.sub, "test") || !strcmp(s.sub, "build"));
    for (int i = 0; i < 3; i++) assert(env_terminated(s.env[i]));
    /* Soundness and completeness against the spec. */
    assert((r == 0) == (w.accept == 1));
    /* Every refusal leaves *s cleared (#72): no program, no value. */
    if (r != 0) assert(s.sub == NULL && cleared(&s));
    int o = 0;
    if (r == 0) {
        assert(s.sub != NULL);
        assert(!strcmp(s.sub, w.job == 1 ? "test" : "build"));
        for (int i = 0; i < 3; i++) {
            assert(env_eq(s.env[i], w.env[i]));
            assert(s.env[i][0] == 0 || hvj_value_ok(s.env[i]));
            if (s.env[i][0]) o |= O_ENV;
        }
        o |= O_ACCEPT | (w.job == 2 ? O_BUILD : O_TEST);
    }
    return o;
}

/* ---- reduced checks (HVJ_VERIFY, HVJ_LINE_MAX 66) ------------------------ */

static int any_line(void) { put_any(HV_CBMC_LEN); end(); return run(); }
void check_any_line(void) { (void)any_line(); }
void cover_any_line(void) { (void)any_line(); }

static int job_value(void) { put("hullvm.job="); put_any(HV_CBMC_LEN); end(); return run(); }
void check_job_value(void) { (void)job_value(); }
void cover_job_value(void) { (void)job_value(); }
void witness_job_value_build(void) { assert(!(job_value() & O_BUILD)); }
void witness_job_value_test(void) { assert(!(job_value() & O_TEST)); }

static int env_value(void) { put("hullvm.job=build hullvm.env.LANG="); put_any(HV_CBMC_LEN); end(); return run(); }
void check_env_value(void) { (void)env_value(); }
void cover_env_value(void) { (void)env_value(); }
void witness_env_value_set(void) { assert(!(env_value() & O_ENV)); }

static int env_key(void) { put("hullvm.job=test hullvm.env."); put_any(HV_CBMC_LEN); end(); return run(); }
void check_env_key(void) { (void)env_key(); }
void cover_env_key(void) { (void)env_key(); }
void witness_env_key_set(void) { assert(!(env_key() & O_ENV)); }

static int env_dup(void)
{
    put("hullvm.job=test hullvm.env.LANG=");
    put_any(2);
    size_t second = in_n + 1;
    put(" hullvm.env.LANG=");
    put_any(2);
    end();
    int o = run();
    /* A repeated key is refused, whenever the second token is on the line
     * (the first value may hold a NUL, which ends the line). */
    if (strlen(in) > second) assert(!(o & O_ACCEPT));
    return o;
}
void check_env_dup(void) { (void)env_dup(); }
void cover_env_dup(void) { (void)env_dup(); }

/* The first value is exactly "test" or "build", then the separating space:
 * the first token alone is a valid job. */
static int first_job_valid(void)
{
    return (in[11] == 't' && in[12] == 'e' && in[13] == 's' && in[14] == 't' && in[15] == ' ') ||
           (in[11] == 'b' && in[12] == 'u' && in[13] == 'i' && in[14] == 'l' && in[15] == 'd');
}

static int job_dup(void)
{
    put("hullvm.job=");
    put_any(HV_CBMC_LEN);
    size_t second = in_n + 1;
    put(" hullvm.job=");
    put_any(HV_CBMC_LEN);
    end();
    int o = run();
    /* A second hullvm.job refuses the line, whatever either value is (#72),
     * whenever the second token is on the line (the first value may hold a
     * NUL, which ends the line). */
    if (strlen(in) > second) assert(!(o & O_ACCEPT));
    return o;
}
void check_job_dup(void) { (void)job_dup(); }
void cover_job_dup(void) { (void)job_dup(); }
/* The refusal is reached with a valid first job, so it is the repeat that
 * refuses (with HV_CBMC_LEN 5, "build" fills the first value and the
 * separating space is the concrete one). */
void witness_job_dup_refused_after_valid(void)
{
    int o = job_dup();
    assert(!(!(o & O_ACCEPT) && first_job_valid() && strlen(in) > 16));
}

#define VALUE_SET "abcXYZ019._-+/@:"
static int value_max(void)
{
    int n = nondet_int();
    __CPROVER_assume(n >= HVJ_VALUE_MAX - 1 && n <= HVJ_VALUE_MAX + 1);
    put("hullvm.job=test hullvm.env.LANG=");
    size_t v = in_n;
    put_char_from(VALUE_SET, HVJ_VALUE_MAX + 1);
    end();
    for (int i = HVJ_VALUE_MAX - 1; i <= HVJ_VALUE_MAX; i++)
        if (i >= n) in[v + i] = 0;            /* the value is n bytes */
    int o = run();
    /* 32 is the most. With a 33-byte value the line is 65 bytes, which fits
     * the copy, so the value's own test is what refuses it. */
    assert(!!(o & O_ACCEPT) == (n <= HVJ_VALUE_MAX));
    return n == HVJ_VALUE_MAX ? o : 0;
}
void check_value_max(void) { (void)value_max(); }
/* hvj_value_ok on its own: a value of 32 bytes from the set passes, one of
 * 33 does not. (Through hvj_parse, a 33-byte value would also be refused by
 * the copy's own hvj_fits test since #72, so check_value_max alone cannot
 * tell which test refused it.) */
void check_value_ok(void)
{
    int n = nondet_int();
    __CPROVER_assume(n == HVJ_VALUE_MAX || n == HVJ_VALUE_MAX + 1);
    in_n = 0;
    put_char_from(VALUE_SET, HVJ_VALUE_MAX + 1);
    end();
    if (n == HVJ_VALUE_MAX) in[HVJ_VALUE_MAX] = 0;
    assert(hvj_value_ok(in) == (n <= HVJ_VALUE_MAX));
}
/* A 32-byte value is taken. */
void witness_value_max_32(void) { assert(!(value_max() & O_ENV)); }

/* 63 bytes, valid on their own, ending in an env value. */
#define BOUNDARY_LINE "hullvm.job=build xxxxxxxxxxxxxxxxxxxxxx hullvm.env.LANG=C.UTF-8"
static int boundary(void) { put(BOUNDARY_LINE); put_any(HV_CBMC_LEN); end(); return run(); }
void check_boundary(void) { (void)boundary(); }
void cover_boundary(void) { (void)boundary(); }
/* The longest line that fits (65 bytes) is accepted; run() proves that
 * every longer one is refused (the spec refuses HVJ_LINE_MAX bytes or more). */
void witness_boundary_longest_accepted(void)
{
    int o = boundary();
    assert(!((o & O_ACCEPT) && strlen(in) == HVJ_LINE_MAX - 1));
}

static int long_line(void)
{
    for (int i = 0; i < HV_CBMC_LEN; i++) {
        char c = nondet_char();
        if (i < HVJ_LINE_MAX) __CPROVER_assume(c != 0);
        in[in_n++] = c;
    }
    end();
    HvJobSpec s;
    int r = hvj_parse(in, &s);
    assert(r == -1);
    assert(s.sub == NULL);
    for (int i = 0; i < 3; i++) assert(env_terminated(s.env[i]));
    return r;
}
void check_long(void) { (void)long_line(); }
void cover_long(void) { (void)long_line(); }

/* hvj_fits for any snprintf result and any size. */
void check_fits(void)
{
    int r = nondet_int();
    size_t size = nondet_size();
    assert(hvj_fits(r, size) == (r >= 0 && (size_t)r < size));
}

/* ---- real checks (HVJ_LINE_MAX 4096, the production copy) ---------------- */

/* "hullvm.job=build hullvm.env.TZ=UTC " then one token of 'x' (ignored) to
 * n bytes: valid, so accepted exactly when it fits. */
static void real_fits(size_t n)
{
    in_n = 0;
    put("hullvm.job=build hullvm.env.TZ=UTC ");
    while (in_n < n) in[in_n++] = 'x';
    end();
    HvJobSpec s;
    int r = hvj_parse(in, &s);
    assert(r == 0);
    assert(!strcmp(s.sub, "build"));
    assert(!strcmp(s.env[2], "UTC") && s.env[0][0] == 0 && s.env[1][0] == 0);
}
void real_fits_4094(void) { real_fits(HVJ_LINE_MAX - 2); }
void real_fits_4095(void) { real_fits(HVJ_LINE_MAX - 1); }

/* The first 4095 bytes are a valid line ending in a cut env token
 * ("hullvm.env.LANG=C" of a longer value): taking the prefix would accept. */
static void real_refused(size_t n)
{
    in_n = 0;
    put("hullvm.job=test ");
    while (in_n < HVJ_LINE_MAX - 1 - 17 - 1) in[in_n++] = 'x';
    in[in_n++] = ' ';
    put("hullvm.env.LANG=C");                 /* its last byte is byte 4095 */
    while (in_n < n) in[in_n++] = 'u';        /* the rest of the value */
    end();
    HvJobSpec s;
    int r = hvj_parse(in, &s);
    assert(r == -1);
    assert(s.sub == NULL && cleared(&s));
}
void real_refused_4096(void) { real_refused(HVJ_LINE_MAX); }
void real_refused_4097(void) { real_refused(HVJ_LINE_MAX + 1); }

/* No line, and the empty line: refused, *s zeroed (memset first). */
void real_null_and_empty(void)
{
    HvJobSpec s;
    s.sub = nondet_ptr();
    for (int j = 0; j < HVJ_VALUE_MAX + 1; j++) s.env[0][j] = s.env[1][j] = s.env[2][j] = nondet_char();
    assert(hvj_parse(NULL, &s) == -1);
    assert(s.sub == NULL && s.env[0][0] == 0 && s.env[1][0] == 0 && s.env[2][0] == 0);
    in[0] = 0;
    assert(hvj_parse(in, &s) == -1);
    assert(s.sub == NULL && s.env[0][0] == 0 && s.env[1][0] == 0 && s.env[2][0] == 0);
}

/* Every key, with values of 1 and 32 bytes, in a line padded to 4095. */
void real_env_keys(void)
{
    in_n = 0;
    put("hullvm.env.TZ=abcdefghijklmnopqrstuvwxyz012345 hullvm.job=test hullvm.env.LC_ALL=C "
        "hullvm.env.LANG=C.UTF-8 ");
    while (in_n < HVJ_LINE_MAX - 1) in[in_n++] = 'x';
    end();
    HvJobSpec s;
    assert(hvj_parse(in, &s) == 0);
    assert(!strcmp(s.sub, "test"));
    assert(!strcmp(s.env[0], "C.UTF-8"));
    assert(!strcmp(s.env[1], "C"));
    assert(!strcmp(s.env[2], "abcdefghijklmnopqrstuvwxyz012345"));
}

/* LC_ALL, then TZ, repeated (each with a valid first value): refused. */
void real_dup_env(void)
{
    HvJobSpec s;
    in_n = 0;
    put("hullvm.job=test hullvm.env.LC_ALL=C hullvm.env.LC_ALL=C");
    end();
    assert(hvj_parse(in, &s) == -1);
    assert(s.sub == NULL && cleared(&s));       /* "test" and LC_ALL were taken first */
    in_n = 0;
    put("hullvm.env.TZ=UTC hullvm.job=build hullvm.env.TZ=CET");
    end();
    assert(hvj_parse(in, &s) == -1);
    assert(s.sub == NULL && cleared(&s));
}
