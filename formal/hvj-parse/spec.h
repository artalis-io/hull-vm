/*
 * formal/hvj-parse/spec.h - an independent specification of hvj_parse
 * (guest/build/hull-vm-job.c), written from docs/jobs.md and the parser's
 * documented contract, not from its code, and as a different algorithm: one
 * pass over the bytes of the line, in place (const, no copy, no libc), with
 * no nested scans. The CBMC harness (harness.c), the native test
 * (runner/tests/test_hvj.c) and the fuzzer (runner/fuzz/fuzz_hvj.c) compare
 * hvj_parse with it.
 *
 * The rules:
 *   - a line of line_max bytes or more (it and its terminator do not fit the
 *     parser's copy) is refused;
 *   - tokens are the maximal runs of bytes other than ' ', '\n' and NUL;
 *   - a token starting "hullvm.job=" must continue with exactly "test" or
 *     "build", or the line is refused; there is at most one such token: a
 *     second one refuses the line, whatever its value (#72);
 *   - a token starting "hullvm.env." must continue KEY=VALUE, cut at the
 *     first '=': KEY one of LANG, LC_ALL, TZ, not seen before on the line,
 *     VALUE 1..32 bytes of [A-Za-z0-9._+/@:-]; anything else refuses;
 *   - every other token is ignored;
 *   - the line is accepted exactly when nothing refused it and some
 *     hullvm.job token was seen.
 * On acceptance, job is 1 (test) or 2 (build), and env[i] is the value of
 * key i, or "" if the key did not appear. On refusal the parser's *s is
 * all zero (#72); the spec's own fields are then not meaningful.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef HVJ_SPEC_H
#define HVJ_SPEC_H

#include <stddef.h>

#define HVJ_SPEC_VALUE_MAX 32

typedef struct {
    int accept;                                   /* 1: accepted */
    int job;                                      /* 0 none, 1 test, 2 build */
    int keys;                                     /* bit i: some env token has '=' and key i */
    char env[3][HVJ_SPEC_VALUE_MAX + 1];
} HvjSpecResult;

static int hvj_spec_value_char(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
           c == '_' || c == '-' || c == '+' || c == '/' || c == '@' || c == ':';
}

/* The state of the token being read. */
typedef struct {
    size_t p;            /* bytes of the token so far */
    int job, env;        /* still matching "hullvm.job=" / "hullvm.env." (or past it) */
    int t, b;            /* job: the value is still a prefix of "test" / "build" */
    int keyok[3];        /* env: the key is still a prefix of key i */
    size_t key;          /* env: bytes of the key so far */
    int eq;              /* env: the '=' was seen */
    size_t vn;           /* env: bytes of the value so far */
    int vbad;            /* env: a value byte outside the set */
    char v[HVJ_SPEC_VALUE_MAX + 1];
} HvjSpecTok;

static const char HVJ_SPEC_JOB[] = "hullvm.job=", HVJ_SPEC_ENV[] = "hullvm.env.";
static const char *const HVJ_SPEC_KEYS[3] = {"LANG", "LC_ALL", "TZ"};
static const size_t HVJ_SPEC_KEYLEN[3] = {4, 6, 2};

static void hvj_spec_byte(HvjSpecTok *k, char c)
{
    if (k->p < 11) {
        k->job &= c == HVJ_SPEC_JOB[k->p];
        k->env &= c == HVJ_SPEC_ENV[k->p];
    } else if (k->job) {
        size_t q = k->p - 11;
        k->t &= q < 4 && c == "test"[q];
        k->b &= q < 5 && c == "build"[q];
    } else if (k->env) {
        if (!k->eq && c == '=') {
            k->eq = 1;
        } else if (!k->eq) {
            for (int i = 0; i < 3; i++) k->keyok[i] &= k->key < HVJ_SPEC_KEYLEN[i] && c == HVJ_SPEC_KEYS[i][k->key];
            k->key++;
        } else {
            k->vbad |= !hvj_spec_value_char(c);
            if (k->vn < HVJ_SPEC_VALUE_MAX) k->v[k->vn] = c;
            k->vn++;
        }
    }
    k->p++;
}

/* The token just ended: 0 if it refuses the line. */
static int hvj_spec_end(const HvjSpecTok *k, HvjSpecResult *r)
{
    if (k->p >= 11 && k->job) {
        size_t q = k->p - 11;
        if (r->job) return 0;                     /* a second hullvm.job */
        if (k->t && q == 4) r->job = 1;
        else if (k->b && q == 5) r->job = 2;
        else return 0;
    } else if (k->p >= 11 && k->env) {
        int i = -1;
        for (int c = 0; c < 3; c++)
            if (k->keyok[c] && k->key == HVJ_SPEC_KEYLEN[c]) i = c;
        if (k->eq && i >= 0) r->keys |= 1 << i;
        if (!k->eq || i < 0 || r->env[i][0]) return 0;
        if (k->vn == 0 || k->vn > HVJ_SPEC_VALUE_MAX || k->vbad) return 0;
        for (size_t j = 0; j <= HVJ_SPEC_VALUE_MAX; j++) r->env[i][j] = j < k->vn ? k->v[j] : 0;
    }
    return 1;
}

static void hvj_spec_start(HvjSpecTok *k)
{
    k->p = 0;
    k->job = k->env = k->t = k->b = 1;
    k->keyok[0] = k->keyok[1] = k->keyok[2] = 1;
    k->key = 0;
    k->eq = 0;
    k->vn = 0;
    k->vbad = 0;
}

static void hvj_spec(const char *line, size_t line_max, HvjSpecResult *r)
{
    r->accept = 0;
    r->job = 0;
    r->keys = 0;
    for (int i = 0; i < 3; i++)
        for (size_t j = 0; j <= HVJ_SPEC_VALUE_MAX; j++) r->env[i][j] = 0;
    if (!line) return;
    HvjSpecTok k;
    hvj_spec_start(&k);
    int ok = 1;
    size_t len = 0;
    for (;; len++) {
        char c = line[len];
        if (c == 0 || c == ' ' || c == '\n') {
            if (k.p) ok &= hvj_spec_end(&k, r);
            hvj_spec_start(&k);
            if (c == 0) break;
        } else {
            hvj_spec_byte(&k, c);
        }
    }
    /* Refusal by length comes first: the parser never reads such a line. */
    if (len + 1 > line_max) return;
    r->accept = ok && r->job != 0;
}

#endif
