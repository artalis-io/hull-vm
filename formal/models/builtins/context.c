/*
 * formal/models/builtins/context - CBMC's own strncmp, strchr and strcmp in
 * the shape parse_cmdline (guest-args) and hvj_parse use them: on tokens the
 * strtok / strtok_r models (formal/models) cut from one stack array, so the
 * pointers are into the middle of an object already written in place. CBMC
 * only (cbmc.sh). Each entry must verify.
 *
 * Why: CBMC 6.11.0 evaluates strncmp wrongly in one other shape (a char[256]
 * struct member through a returned pointer; diffblue/cbmc#9777, and the
 * drive-label harness, which therefore uses HVM_MODEL_STRNCMP). The
 * properties in props.c hold of the model on fresh arrays; these check that
 * the same model gives the C result on the guest-args and hvj_parse shape,
 * with the areas' flags and no --no-simplify, so a wrong comparison cannot
 * hide a fault in those proofs.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include <stddef.h>
#include <string.h>

#define HVM_MODEL_STRTOK
#define HVM_MODEL_STRTOK_R
#include "../libc_models.c"

#ifndef CTX_LEN
#define CTX_LEN 10
#endif

char nondet_char(void);

static void line_of(char *line, size_t n)
{
    for (size_t i = 0; i < n; i++) line[i] = nondet_char();
    line[n] = 0;
}

/* The C result, written out. */
static int starts(const char *t, const char *p)
{
    for (; *p; t++, p++)
        if (*t != *p) return 0;
    return 1;
}

static int same(const char *a, const char *b)
{
    for (; *a && *a == *b; a++, b++) {}
    return *a == *b;
}

static const char *find(const char *s, char c)
{
    for (;; s++) {
        if (*s == c) return s;
        if (!*s) return NULL;
    }
}

/* Every token of a line of CTX_LEN arbitrary bytes, as parse_cmdline sees
 * it: the "hullvm." prefix (here "hv." so short tokens can match), the '='
 * and the key. */
void ctx_parse_cmdline(void)
{
    char line[CTX_LEN + 1];
    line_of(line, CTX_LEN);
    for (char *tok = strtok(line, " \n"); tok; tok = strtok(NULL, " \n")) {
        int pre = strncmp(tok, "hv.", 3) == 0;
        __CPROVER_assert(pre == starts(tok, "hv."), "strncmp: the prefix test");
        if (!pre) continue;
        char *k = tok + 3, *v = strchr(k, '=');
        __CPROVER_assert(v == find(k, '='), "strchr: the first '='");
        if (!v) continue;
        *v++ = 0;
        __CPROVER_assert((strcmp(k, "p") == 0) == same(k, "p"), "strcmp: the key");
        __CPROVER_assert((strcmp(v, "x") == 0) == same(v, "x"), "strcmp: the value");
    }
}

/* The same through strtok_r, with hvj_parse's 11-byte prefixes shortened to
 * fit the bound ("j=" and "e."), and its key lookup. */
void ctx_hvj_parse(void)
{
    static const char *const KEYS[3] = {"L", "LC", "T"};
    char line[CTX_LEN + 1];
    line_of(line, CTX_LEN);
    char *save = NULL;
    for (char *tok = strtok_r(line, " \n", &save); tok; tok = strtok_r(NULL, " \n", &save)) {
        int job = !strncmp(tok, "j=", 2);
        __CPROVER_assert(job == starts(tok, "j="), "strncmp: the job prefix");
        if (job) {
            __CPROVER_assert((strcmp(tok + 2, "t") == 0) == same(tok + 2, "t"), "strcmp: the job");
            continue;
        }
        int env = !strncmp(tok, "e.", 2);
        __CPROVER_assert(env == starts(tok, "e."), "strncmp: the env prefix");
        if (!env) continue;
        char *k = tok + 2, *v = strchr(k, '=');
        __CPROVER_assert(v == find(k, '='), "strchr: the first '='");
        if (!v) continue;
        *v++ = 0;
        int i = 0;
        while (i < 3 && strcmp(k, KEYS[i])) i++;
        __CPROVER_assert(i == 3 || same(k, KEYS[i]), "strcmp: the key found");
        for (int j = 0; j < i; j++) __CPROVER_assert(!same(k, KEYS[j]), "strcmp: no earlier key");
        __CPROVER_assert(strlen(v) == (size_t)(find(v, 0) - v), "strlen: the value");
    }
}
