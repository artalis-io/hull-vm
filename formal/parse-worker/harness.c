/*
 * formal/parse-worker - CBMC harness for the parse worker's summary checks
 * (runner/src/parse_worker.c): the code that decides which bytes of an
 * untrusted package.sig or build-guest result.json reach the root runner as
 * the worker's summary. The production file is included unchanged.
 *
 * Checks (one harness entry each; memory safety from the flags in checks.json):
 *   check_plain        plain(s, len, max) == 1 exactly when len <= max and s is
 *                      NUL-terminated at len with no NUL before it.
 *   check_names_ok     names_ok(o) == 1 exactly when o is NULL, or an object
 *                      whose every key is non-empty, <= PW_MAX_NAME bytes, and
 *                      NUL-free at its stated length.
 *   check_count_nodes_{leaf,array,object}
 *                      count_nodes(v, budget), N the nodes of v:
 *                        budget <= 0       -> budget (nothing read);
 *                        0 < budget <= N   -> 0 (the caller refuses the document);
 *                        budget > N        -> budget - N.
 *   check_kv_scalar    kv_scalar writes exactly one member, and a string only
 *                      when the value is a JSON string passing
 *                      plain(.., PW_MAX_SCALAR); otherwise null.
 *
 * Environment (stubs, each with its contract):
 *   sh_json_type(v)                libhull's accessor: v->type; NULL -> SH_JSON_NULL.
 *   sh_json_write_kv_string/_null  record what was written; nothing else.
 * Bounds: strings of HV_CBMC_LEN bytes (checks.json "length"); trees of depth
 * <= 1 with <= 2 children (<= 3 nodes; count_nodes recurses once per child).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "parse_worker.c"

#include <assert.h>

#ifndef HV_CBMC_LEN
#define HV_CBMC_LEN 4
#endif

/* ---- stubs ------------------------------------------------------------- */

ShJsonType sh_json_type(const ShJsonValue *v) { return v ? v->type : SH_JSON_NULL; }

static int wrote_string, wrote_null;
static const char *wrote_val;
int sh_json_write_kv_string(ShJsonWriter *w, const char *key, const char *val)
{
    (void)w;
    (void)key;
    wrote_string++;
    wrote_val = val;
    return 0;
}
int sh_json_write_kv_null(ShJsonWriter *w, const char *key)
{
    (void)w;
    (void)key;
    wrote_null++;
    return 0;
}

/* ---- nondeterministic inputs ------------------------------------------- */

size_t nondet_size(void);
long nondet_long(void);
int nondet_int(void);
char nondet_char(void);

/* HV_CBMC_LEN arbitrary bytes, then a NUL. */
static char *nondet_str(char buf[HV_CBMC_LEN + 1])
{
    for (int i = 0; i < HV_CBMC_LEN; i++) buf[i] = nondet_char();
    buf[HV_CBMC_LEN] = 0;
    return buf;
}

#define POOL 8
static ShJsonValue pool[POOL];
static ShJsonValue *kids[POOL][2];
static ShJsonMember members[POOL][2];
static char strs[POOL][HV_CBMC_LEN + 1], keys[POOL][2][HV_CBMC_LEN + 1];
static int used;

/* A tree of depth <= d: null, a string, or an array or object of <= 2. */
static ShJsonValue *nondet_tree(int d)
{
    __CPROVER_assume(used < POOL);
    int me = used++;
    ShJsonValue *v = &pool[me];
    int kind = nondet_int();
    __CPROVER_assume(kind >= 0 && kind <= 3);
    if (d == 0 || kind <= 1) {
        v->type = kind == 0 ? SH_JSON_NULL : SH_JSON_STRING;
        if (v->type == SH_JSON_STRING) {
            v->u.string_val.str = nondet_str(strs[me]);
            v->u.string_val.len = nondet_size();
        }
        return v;
    }
    size_t n = nondet_size();
    __CPROVER_assume(n <= 2);
    if (kind == 2) {
        v->type = SH_JSON_ARRAY;
        v->u.array_val.items = kids[me];
        v->u.array_val.count = n;
        for (size_t i = 0; i < n; i++) kids[me][i] = nondet_tree(d - 1);
    } else {
        v->type = SH_JSON_OBJECT;
        v->u.object_val.members = members[me];
        v->u.object_val.count = n;
        for (size_t i = 0; i < n; i++) {
            members[me][i].key = nondet_str(keys[me][i]);
            members[me][i].key_len = nondet_size();
            members[me][i].value = nondet_tree(d - 1);
        }
    }
    return v;
}

/* ---- specifications (independent of the code under check) ------------- */

static long spec_nodes(const ShJsonValue *v)
{
    if (!v) return 0;
    long n = 1;
    if (v->type == SH_JSON_ARRAY)
        for (size_t i = 0; i < v->u.array_val.count; i++) n += spec_nodes(v->u.array_val.items[i]);
    else if (v->type == SH_JSON_OBJECT)
        for (size_t i = 0; i < v->u.object_val.count; i++)
            n += spec_nodes(v->u.object_val.members[i].value);
    return n;
}

/* NUL-terminated at exactly len, no NUL before it, len <= max. */
static int spec_plain(const char *s, size_t len, size_t max)
{
    if (!s || len > max || len > HV_CBMC_LEN) return 0;
    for (size_t i = 0; i < len; i++)
        if (s[i] == 0) return 0;
    return s[len] == 0;
}

/* ---- checks ------------------------------------------------------------ */

void check_plain(void)
{
    char buf[HV_CBMC_LEN + 1];
    char *s = nondet_str(buf);
    size_t len = nondet_size(), max = nondet_size();
    __CPROVER_assume(len <= HV_CBMC_LEN + 2 && max <= HV_CBMC_LEN + 2);
    assert(plain(s, len, max) == spec_plain(s, len, max));
    assert(plain(NULL, len, max) == 0);
}

void check_names_ok(void)
{
    used = 0;
    ShJsonValue *o = nondet_int() ? nondet_tree(1) : NULL;
    int want = 1;
    if (o && o->type != SH_JSON_OBJECT) want = 0;
    if (o && o->type == SH_JSON_OBJECT)
        for (size_t i = 0; i < o->u.object_val.count; i++) {
            const ShJsonMember *m = &o->u.object_val.members[i];
            if (m->key_len == 0 || !spec_plain(m->key, m->key_len, PW_MAX_NAME)) want = 0;
        }
    assert(names_ok(o) == want);
}

/* count_nodes on a root of one kind (a leaf, an array, or an object) with up
 * to two leaf children, built without recursion. One entry per kind: a root
 * that may be either container makes CBMC model both readings of the union,
 * and the formula grows past any useful bound. The production count_nodes
 * still recurses into each child. */
static void count_case(int kind)
{
    static ShJsonValue root, leaf[2];
    static ShJsonValue *items[2];
    static ShJsonMember mem[2];
    size_t n = nondet_size();
    __CPROVER_assume(n <= 2);
    for (int i = 0; i < 2; i++) {
        leaf[i].type = SH_JSON_NULL;   /* any non-container: count_nodes treats all alike */
        items[i] = &leaf[i];
        mem[i].value = &leaf[i];
    }
    long nodes = 1;
    if (kind == 0) {
        root.type = nondet_int() ? SH_JSON_NULL : SH_JSON_STRING;
    } else if (kind == 1) {
        root.type = SH_JSON_ARRAY;
        root.u.array_val.items = items;
        root.u.array_val.count = n;
        nodes += (long)n;
    } else {
        root.type = SH_JSON_OBJECT;
        root.u.object_val.members = mem;
        root.u.object_val.count = n;
        nodes += (long)n;
    }
    long budget = nondet_long();
    __CPROVER_assume(budget >= -2 && budget <= 5);
    long r = count_nodes(&root, budget);
    if (budget <= 0) assert(r == budget);
    else if (budget <= nodes) assert(r == 0);
    else assert(r == budget - nodes);
    assert(count_nodes(NULL, budget) == budget);
}

void check_count_nodes_leaf(void) { count_case(0); }
void check_count_nodes_array(void) { count_case(1); }
void check_count_nodes_object(void) { count_case(2); }

void check_kv_scalar(void)
{
    used = 0;
    ShJsonValue *v = nondet_int() ? nondet_tree(1) : NULL;
    wrote_string = wrote_null = 0;
    wrote_val = NULL;
    ShJsonWriter w;
    kv_scalar(&w, "k", v);
    assert(wrote_string + wrote_null == 1);
    int ok = v && v->type == SH_JSON_STRING &&
             spec_plain(v->u.string_val.str, v->u.string_val.len, PW_MAX_SCALAR);
    assert(wrote_string == ok);
    if (wrote_string) assert(wrote_val == v->u.string_val.str);
}
