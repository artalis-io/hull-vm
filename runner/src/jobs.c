/*
 * jobs.c - hull-vm-jobs/1, its first part (docs/jobs.md): capability
 * discovery, operation records, inputs, and the checks that run before any
 * input is staged. Jobs themselves (POST /v1/jobs and the guest's job mode)
 * come next; /v1/runs is untouched.
 *
 * Operation records. A mutation carries a client-chosen op id. The record is
 * keyed by (caller uid, op) and bound to the verb and the SHA-256 of the
 * canonical request body. The same op, verb and digest replays the original
 * receipt (or the pending state); the same op with a different verb or digest
 * is op_conflict; another uid has its own namespace. Each record is written
 * and synced (state/ops/<uid>/<op>.json) before its step takes effect:
 *
 *   J1  pending, with the object id assigned in advance: nothing allocated
 *   J2  done, with the receipt (or failed, with the refusal)
 *
 * At startup, before the API serves, a pending record becomes failed
 * (runner_restarted_before_admission) and whatever it began is removed.
 * Inputs do not survive a restart: their records keep the original receipt
 * and gain a cleanup note. Records stay 24 hours after their object is
 * cleaned up, or after they failed.
 *
 * Threading: the loop thread owns every record and input; the stage worker's
 * job runs on the pool against its own struct.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <dirent.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PROTO "hull-vm-jobs/1"
#define PROTO_HDR "Hull-VM-Protocol"
#define OP_MIN 16
#define OP_MAX 64
#define OPS_PER_USER 1024
#define INPUTS_IN_FLIGHT_PER_USER 2
#define INPUT_TTL_MS (3600ull * 1000ull)
#define RECORD_KEEP_S (24.0 * 3600.0)
#define JOBS_BODY_MAX (64u << 10)
#define EXPORTS_MAX 16
#define RECEIPT_MAX (64u << 10)

/* ── profiles ───────────────────────────────────────────────────────────── */

/* The program table and its argument rules belong to the runner (trust
 * decisions stay in the privileged service). v1 has one profile: the signed
 * build guest image, `hull test .` and `hull build .` (D2). */
typedef struct {
    const char *name;
    const char *program;
    const char *rules[2][2];             /* argv rules, literal */
    const char *env[3];                  /* keys a job may set */
    int import_mib;                      /* the input's size cap, before disk_mib */
    unsigned import_files, import_depth;
} Profile;

static const Profile PROFILES[] = {
    {"hull-build-test-v1", "hull", {{"test", "."}, {"build", "."}}, {"LANG", "LC_ALL", "TZ"}, 256,
     8192, 32},
};
#define NPROFILES ((int)(sizeof PROFILES / sizeof PROFILES[0]))

static const Profile *profile_named(const char *name)
{
    for (int i = 0; name && i < NPROFILES; i++)
        if (!strcmp(PROFILES[i].name, name)) return &PROFILES[i];
    return NULL;
}

/* ── state ──────────────────────────────────────────────────────────────── */

enum { OP_PENDING, OP_DONE, OP_FAILED };
static const char *const OP_STATE[] = {"pending", "done", "failed"};

typedef struct Op {
    uid_t uid;
    char op[OP_MAX + 1];
    char verb[48];
    char object[32];               /* assigned at J1; "" if none */
    char digest[72];               /* sha256:<hex> of verb + canonical body */
    int state;
    int status;                    /* HTTP status of the receipt */
    char *receipt;                 /* JSON object, once finished */
    char *cleanup;                 /* JSON object, once the object is gone */
    double created, finished, cleaned;
    struct Op *next;
} Op;

typedef struct Input {
    char id[32];
    uid_t owner;
    char dir[600];
    char manifest[72];
    int64_t bytes;
    int files;
    uint64_t created_ms;
    char op[OP_MAX + 1];
    struct Input *next;
} Input;

static struct {
    HvManager *m;
    const HvConfig *c;
    HvHostFacts facts;
    HvLimitTable table;
    char image_sha[65];            /* the build guest image, or "" */
    Op *ops;
    Input *inputs;
    HvInFlight staging[HV_INFLIGHT_SLOTS];
} J;

/* ── records ────────────────────────────────────────────────────────────── */

static int valid_op(const char *s)
{
    size_t n = s ? strlen(s) : 0;
    if (n < OP_MIN || n > OP_MAX) return 0;
    for (size_t i = 0; i < n; i++) {
        char ch = s[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
              ch == '_' || ch == '-'))
            return 0;
    }
    return 1;
}

static int op_path(const Op *o, char *out, size_t n, int dir_only)
{
    char base[700];
    hv_state(J.c, base, sizeof base, "ops", NULL);
    int w = dir_only ? snprintf(out, n, "%s/%d", base, (int)o->uid)
                     : snprintf(out, n, "%s/%d/%s.json", base, (int)o->uid, o->op);
    return w > 0 && (size_t)w < n ? 0 : -1;
}

static void member_raw(ShJsonWriter *w, const char *key, const char *raw)
{
    if (!raw) {
        sh_json_write_kv_null(w, key);
        return;
    }
    HvBuf b = {0};
    hv_buf_fmt(&b, "\"%s\":%s", key, raw);
    hv_json_splice(w, b.p, b.len);
    hv_buf_free(&b);
}

static int op_write(const Op *o)
{
    char dir[800], p[900];
    if (op_path(o, dir, sizeof dir, 1) != 0 || op_path(o, p, sizeof p, 0) != 0) return -1;
    if (hv_mkdirs(dir, 0700) != 0) return -1;
    HvJson j;
    hv_json_init(&j);
    sh_json_write_object_start(&j.w);
    sh_json_write_kv_string(&j.w, "op", o->op);
    sh_json_write_kv_int(&j.w, "uid", (int64_t)o->uid);
    sh_json_write_kv_string(&j.w, "verb", o->verb);
    sh_json_write_kv_string(&j.w, "object", o->object);
    sh_json_write_kv_string(&j.w, "request_digest", o->digest);
    sh_json_write_kv_string(&j.w, "state", OP_STATE[o->state]);
    sh_json_write_kv_int(&j.w, "status", o->status);
    hv_json_kv_fixed(&j.w, "created", o->created, 3);
    hv_json_kv_fixed(&j.w, "finished", o->finished, 3);
    hv_json_kv_fixed(&j.w, "cleaned", o->cleaned, 3);
    member_raw(&j.w, "receipt", o->receipt);
    member_raw(&j.w, "cleanup", o->cleanup);
    sh_json_write_object_end(&j.w);
    char *t = hv_json_take(&j);
    int rc = t ? hv_write_file_sync(p, t, strlen(t), 0600) : -1;
    free(t);
    return rc;
}

static void op_free(Op *o)
{
    if (!o) return;
    free(o->receipt);
    free(o->cleanup);
    free(o);
}

static Op *op_find(uid_t uid, const char *op)
{
    for (Op *o = J.ops; o; o = o->next)
        if (o->uid == uid && !strcmp(o->op, op)) return o;
    return NULL;
}

static int ops_of(uid_t uid)
{
    int n = 0;
    for (Op *o = J.ops; o; o = o->next) n += o->uid == uid;
    return n;
}

/* J2: the operation's outcome, synced. -1 if it could not be written (the
 * record then stays pending on disk, and a restart fails it). */
static int op_finish(Op *o, int state, int status, char *receipt /* taken */)
{
    free(o->receipt);
    o->receipt = receipt;
    o->state = state;
    o->status = status;
    o->finished = hv_wall();
    return op_write(o);
}

static void op_fail(Op *o, const HvErr *e)
{
    if (op_finish(o, OP_FAILED, hv_code_http(e->code), hv_api_err_json(e)) != 0)
        hv_log("cannot record an operation's failure", "\"op\":\"%s\"", o->op);
}

/* ── replies ────────────────────────────────────────────────────────────── */

static void respond(KlHttpResponse *res, int status, char *body /* taken */)
{
    kl_http_response_status(res, status);
    kl_http_response_header(res, "Content-Type", "application/json");
    kl_http_response_header(res, PROTO_HDR, PROTO);
    kl_http_response_body_copy(res, body ? body : "{}", body ? strlen(body) : 2);
    free(body);
}

static void respond_err(KlHttpResponse *res, HvErr *e)
{
    respond(res, hv_code_http(e->code), hv_api_err_json(e));
    hv_err_clear(e);
}

/* A missing or unknown major gets unsupported_protocol, before anything
 * else is evaluated. Minor versions (hull-vm-jobs/1.N) are additive. */
static int protocol_ok(KlHttpRequest *req, HvErr *e)
{
    const char *h = kl_http_request_header(req, PROTO_HDR);
    size_t pl = strlen(PROTO);
    if (h && !strncmp(h, PROTO, pl)) {
        const char *rest = h + pl;
        if (!*rest) return 0;
        if (rest[0] == '.' && rest[1]) {
            const char *p = rest + 1;
            while (*p >= '0' && *p <= '9') p++;
            if (!*p && p - rest <= 6) return 0;
        }
    }
    hv_err_set(e, HV_USAGE, "unsupported_protocol", "send %s: %s", PROTO_HDR, PROTO);
    return -1;
}

static int no_query(KlHttpRequest *req, HvErr *e)
{
    if (req->query && req->query_len) {
        hv_err_set(e, HV_USAGE, "bad_query", "this route takes no query parameters");
        return -1;
    }
    return 0;
}

/* The common front of every route: protocol, then caller. */
static int front(KlHttpRequest *req, uid_t *uid, gid_t *gid, HvErr *e)
{
    if (protocol_ok(req, e) != 0) return -1;
    return hv_api_caller(J.m, req, uid, gid, e);
}

/* ── capabilities ───────────────────────────────────────────────────────── */

static void write_limits(ShJsonWriter *w)
{
    sh_json_write_object_start(w);
    for (int i = 0; i < HV_LIM_COUNT; i++) {
        sh_json_write_key(w, hv_limit_name(i));
        sh_json_write_object_start(w);
        sh_json_write_kv_string(w, "enforcement", hv_enforce_name(hv_limit_enforcement(&J.facts, i)));
        if (i < HV_LIM_VALUED) {
            sh_json_write_kv_int(w, "default", J.table.def[i]);
            sh_json_write_kv_int(w, "max", J.table.max[i]);
        }
        sh_json_write_object_end(w);
    }
    sh_json_write_object_end(w);
}

static void write_enforcement(ShJsonWriter *w)
{
    sh_json_write_object_start(w);
    for (int i = 0; i < HV_LIM_COUNT; i++)
        sh_json_write_kv_string(w, hv_limit_name(i), hv_enforce_name(hv_limit_enforcement(&J.facts, i)));
    sh_json_write_object_end(w);
}

static void h_capabilities(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvErr e = {0};
    uid_t uid;
    gid_t gid;
    if (front(req, &uid, &gid, &e) != 0 || no_query(req, &e) != 0) return respond_err(res, &e);
    const HvBackend *be = hv_manager_backend(J.m);
    HvJson j;
    hv_json_init(&j);
    ShJsonWriter *w = &j.w;
    sh_json_write_object_start(w);
    sh_json_write_kv_bool(w, "ok", true);
    sh_json_write_key(w, "protocols");
    sh_json_write_array_start(w);
    sh_json_write_string(w, PROTO);
    sh_json_write_array_end(w);
    sh_json_write_key(w, "routes");
    sh_json_write_array_start(w);
    sh_json_write_string(w, "GET /v1/jobs/capabilities");
    sh_json_write_string(w, "POST /v1/inputs");
    sh_json_write_string(w, "GET /v1/operations/{op}");
    sh_json_write_array_end(w);
    sh_json_write_key(w, "host");
    sh_json_write_object_start(w);
    sh_json_write_kv_string(w, "backend", be->name);
    sh_json_write_kv_string(w, "confinement", J.c->vm.isolation);
    sh_json_write_kv_string(w, "hypervisor", J.c->hypervisor);
    sh_json_write_kv_bool(w, "guest_vm", J.facts.guest_vm);
    sh_json_write_object_end(w);
    sh_json_write_key(w, "limits");
    write_limits(w);
    sh_json_write_key(w, "profiles");
    sh_json_write_array_start(w);
    for (int i = 0; i < NPROFILES; i++) {
        const Profile *p = &PROFILES[i];
        sh_json_write_object_start(w);
        sh_json_write_kv_string(w, "name", p->name);
        sh_json_write_key(w, "image");
        sh_json_write_object_start(w);
        sh_json_write_kv_string(w, "role", "build");
        if (J.image_sha[0]) sh_json_write_kv_string(w, "sha256", J.image_sha);
        else sh_json_write_kv_null(w, "sha256");
        sh_json_write_object_end(w);
        sh_json_write_key(w, "programs");
        sh_json_write_array_start(w);
        sh_json_write_object_start(w);
        sh_json_write_kv_string(w, "program", p->program);
        sh_json_write_key(w, "argv");
        sh_json_write_array_start(w);
        for (int r = 0; r < 2; r++) {
            sh_json_write_array_start(w);
            for (int k = 0; k < 2; k++) sh_json_write_string(w, p->rules[r][k]);
            sh_json_write_array_end(w);
        }
        sh_json_write_array_end(w);
        sh_json_write_object_end(w);
        sh_json_write_array_end(w);
        sh_json_write_key(w, "env");
        sh_json_write_array_start(w);
        for (int k = 0; k < 3; k++) sh_json_write_string(w, p->env[k]);
        sh_json_write_array_end(w);
        sh_json_write_key(w, "import");
        sh_json_write_object_start(w);
        sh_json_write_kv_int(w, "max_mib", p->import_mib);
        sh_json_write_kv_int(w, "max_files", p->import_files);
        sh_json_write_kv_int(w, "max_depth", p->import_depth);
        sh_json_write_object_end(w);
        sh_json_write_key(w, "exports");
        sh_json_write_object_start(w);
        sh_json_write_kv_int(w, "max_files", EXPORTS_MAX);
        sh_json_write_kv_int(w, "max_bytes", J.table.max[HV_LIM_EXPORT_BYTES]);
        sh_json_write_object_end(w);
        sh_json_write_object_end(w);
    }
    sh_json_write_array_end(w);
    sh_json_write_key(w, "retention");
    sh_json_write_object_start(w);
    sh_json_write_kv_int(w, "input_s", (int64_t)(INPUT_TTL_MS / 1000));
    sh_json_write_kv_int(w, "operation_s_after_cleanup", (int64_t)RECORD_KEEP_S);
    sh_json_write_object_end(w);
    sh_json_write_key(w, "quotas");
    sh_json_write_object_start(w);
    sh_json_write_kv_int(w, "inputs_per_user", J.c->limits.max_stages_per_user);
    sh_json_write_kv_int(w, "input_mib_per_user", J.c->limits.max_stage_mib_per_user);
    sh_json_write_kv_int(w, "operations_per_user", OPS_PER_USER);
    sh_json_write_object_end(w);
    sh_json_write_key(w, "op");
    sh_json_write_object_start(w);
    sh_json_write_kv_int(w, "min_length", OP_MIN);
    sh_json_write_kv_int(w, "max_length", OP_MAX);
    sh_json_write_kv_string(w, "charset", "A-Za-z0-9_-");
    sh_json_write_object_end(w);
    sh_json_write_object_end(w);
    respond(res, 200, hv_json_take(&j));
}

/* ── operations ─────────────────────────────────────────────────────────── */

static char *op_json(const Op *o)
{
    HvJson j;
    hv_json_init(&j);
    sh_json_write_object_start(&j.w);
    sh_json_write_kv_bool(&j.w, "ok", true);
    sh_json_write_kv_string(&j.w, "op", o->op);
    sh_json_write_kv_string(&j.w, "state", OP_STATE[o->state]);
    sh_json_write_kv_string(&j.w, "verb", o->verb);
    sh_json_write_kv_string(&j.w, "request_digest", o->digest);
    if (o->object[0] && o->state == OP_DONE) {
        sh_json_write_kv_string(&j.w, "object", o->object);
        if (!strncmp(o->object, "i-", 2)) sh_json_write_kv_string(&j.w, "input", o->object);
    }
    /* Explicit, so a recorded success is never read as an available object. */
    sh_json_write_kv_bool(&j.w, "cleaned_up", o->cleanup != NULL);
    if (o->receipt) member_raw(&j.w, "receipt", o->receipt);
    if (o->cleanup) member_raw(&j.w, "cleanup", o->cleanup);
    sh_json_write_object_end(&j.w);
    return hv_json_take(&j);
}

/* A done operation's original receipt, with "cleaned_up" (and the cleanup
 * note once its object is gone) added: the receipt's members are unchanged. */
static char *done_replay_json(const Op *o)
{
    SHArena *a = NULL;
    ShJsonValue *v = o->receipt ? hv_json_parse(o->receipt, strlen(o->receipt), &a) : NULL;
    HvJson j;
    hv_json_init(&j);
    sh_json_write_object_start(&j.w);
    for (size_t i = 0; v && sh_json_type(v) == SH_JSON_OBJECT && i < v->u.object_val.count; i++) {
        const char *k = v->u.object_val.members[i].key;
        if (!strcmp(k, "cleaned_up") || !strcmp(k, "cleanup")) continue;
        sh_json_write_key(&j.w, k);
        hv_json_write_value(&j.w, v->u.object_val.members[i].value);
    }
    sh_json_write_kv_bool(&j.w, "cleaned_up", o->cleanup != NULL);
    if (o->cleanup) member_raw(&j.w, "cleanup", o->cleanup);
    sh_json_write_object_end(&j.w);
    if (a) sh_arena_free(a);
    return hv_json_take(&j);
}

static void h_operation(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvErr e = {0};
    uid_t uid;
    gid_t gid;
    if (front(req, &uid, &gid, &e) != 0 || no_query(req, &e) != 0) return respond_err(res, &e);
    char op[OP_MAX + 2] = "";
    size_t l = 0;
    const char *v = kl_http_request_param(req, "op", &l);
    if (v && l < sizeof op) {
        memcpy(op, v, l);
        op[l] = 0;
    }
    Op *o = valid_op(op) ? op_find(uid, op) : NULL;
    if (!o) {
        hv_err_set(&e, HV_NOT_FOUND, "not_found", "no such operation");
        return respond_err(res, &e);
    }
    respond(res, 200, op_json(o));
}

/* The original operation (same uid, op, verb and digest): its receipt, or
 * its pending state. Anything else under that op: op_conflict. */
static void replay(KlHttpResponse *res, const Op *o, const char *verb, const char *digest)
{
    if (strcmp(o->verb, verb) || strcmp(o->digest, digest)) {
        HvErr e = {0};
        hv_err_set(&e, HV_EXISTS, "op_conflict", "op %s was used with a different request", o->op);
        return respond_err(res, &e);
    }
    if (o->state == OP_PENDING) return respond(res, 202, op_json(o));
    if (o->state == OP_DONE) return respond(res, o->status, done_replay_json(o));
    respond(res, o->status, hv_strdup(o->receipt ? o->receipt : "{}"));
}

/* sha256 over the verb, a newline, and the canonical body. -1 if the body
 * has no canonical form (a repeated key). */
static int request_digest(const char *verb, const ShJsonValue *body, char out[72])
{
    HvJson j;
    hv_json_init(&j);
    if (hv_json_write_canonical(&j.w, body) != 0) {
        hv_json_free(&j);
        return -1;
    }
    char *t = hv_json_take(&j);
    HvBuf b = {0};
    hv_buf_fmt(&b, "%s\n%s", verb, t);
    free(t);
    char hex[65];
    int rc = hv_sha256_buf(b.p, b.len, hex);
    hv_buf_free(&b);
    snprintf(out, 72, "sha256:%s", hex);
    return rc;
}

/* ── inputs ─────────────────────────────────────────────────────────────── */

typedef struct {
    char path[4096];
    const Profile *profile;
    int64_t req[HV_LIM_VALUED];
    int req_set[HV_LIM_VALUED];
    int mandatory[HV_LIM_COUNT];
} InputReq;

typedef struct {
    Op *op;
    HvReply *reply;
    uid_t uid;
    gid_t gid;
    char path[4096];
    char dir[600];
    HvStageCaps caps;
    const Profile *profile;
    int64_t eff[HV_LIM_VALUED];
    int mandatory[HV_LIM_COUNT];
    HvFileSet files;
    char manifest[72];
    int64_t bytes;
    HvErr err;
} InputJob;

static int is_int(const ShJsonValue *v, int64_t *out)
{
    if (!v || sh_json_type(v) != SH_JSON_NUMBER) return 0;
    double d = v->u.num_val;
    if (!isfinite(d) || d != floor(d) || d < -9007199254740992.0 || d > 9007199254740992.0) return 0;
    *out = (int64_t)d;
    return 1;
}

/* Step 4: the request's shape. Unknown fields are refused, not ignored. */
static int input_shape(const ShJsonValue *v, InputReq *r, HvErr *e)
{
    static const char *const KNOWN[] = {"protocol", "op", "path", "profile", "limits", "mandatory", NULL};
    memset(r, 0, sizeof *r);
    for (size_t i = 0; i < v->u.object_val.count; i++) {
        const char *k = v->u.object_val.members[i].key;
        int ok = 0;
        for (int n = 0; KNOWN[n]; n++) ok |= !strcmp(k, KNOWN[n]);
        if (!ok) {
            hv_err_set(e, HV_USAGE, "bad_field", "unknown field %.64s", k);
            return -1;
        }
    }
    const char *path = hv_json_str(v, "path");
    if (!path || !*path || strlen(path) >= sizeof r->path || !hv_is_abs_clean(path)) {
        hv_err_set(e, HV_USAGE, "bad_field", "path must be an absolute, clean path");
        return -1;
    }
    snprintf(r->path, sizeof r->path, "%s", path);
    const char *prof = hv_json_str(v, "profile");
    if (!prof || !*prof || strlen(prof) > 64) {
        hv_err_set(e, HV_USAGE, "bad_field", "profile must be a profile name");
        return -1;
    }
    const ShJsonValue *lim = sh_json_get(v, "limits");
    if (lim) {
        if (sh_json_type(lim) != SH_JSON_OBJECT) {
            hv_err_set(e, HV_USAGE, "bad_field", "limits must be an object");
            return -1;
        }
        for (size_t i = 0; i < lim->u.object_val.count; i++) {
            const char *k = lim->u.object_val.members[i].key;
            int idx = hv_limit_index(k);
            int64_t n = 0;
            if (idx < 0 || idx >= HV_LIM_VALUED) {
                hv_err_set(e, HV_USAGE, "bad_field", "unknown limit %.64s", k);
                return -1;
            }
            if (!is_int(lim->u.object_val.members[i].value, &n) || n < 1) {
                hv_err_set(e, HV_USAGE, "bad_field", "limits.%s must be a positive integer", k);
                return -1;
            }
            r->req[idx] = n;
            r->req_set[idx] = 1;
        }
    }
    const ShJsonValue *man = sh_json_get(v, "mandatory");
    if (man) {
        if (sh_json_type(man) != SH_JSON_ARRAY || man->u.array_val.count > HV_LIM_COUNT) {
            hv_err_set(e, HV_USAGE, "bad_field", "mandatory must be an array of limit names");
            return -1;
        }
        for (size_t i = 0; i < man->u.array_val.count; i++) {
            const ShJsonValue *it = man->u.array_val.items[i];
            const char *k = it && sh_json_type(it) == SH_JSON_STRING ? sh_json_as_string(it, NULL) : NULL;
            int idx = hv_limit_index(k);
            if (idx < 0 || r->mandatory[idx]) {
                hv_err_set(e, HV_USAGE, "bad_field", "mandatory names an unknown or repeated limit");
                return -1;
            }
            r->mandatory[idx] = 1;
        }
    }
    /* Step 5 here too, so the receipt can name it: every backend runs the
     * build guest (the process backend simulates it), so a known profile is
     * supported. */
    r->profile = profile_named(prof);
    if (!r->profile) {
        hv_err_set(e, HV_USAGE, "unsupported_profile", "no profile %.64s on this host", prof);
        return -1;
    }
    return 0;
}

static int input_bytes_mib(uid_t uid)
{
    int64_t b = 0;
    for (Input *in = J.inputs; in; in = in->next)
        if (in->owner == uid) b += in->bytes;
    return (int)(b >> 20);
}

static int inputs_of(uid_t uid)
{
    int n = 0;
    for (Input *in = J.inputs; in; in = in->next) n += in->owner == uid;
    return n;
}

/* Step 8: room for one more input of at most cap_mib. */
static int input_quota(uid_t uid, HvErr *e)
{
    int n = inputs_of(uid) + hv_inflight_count(J.staging, uid);
    if (n >= J.c->limits.max_stages_per_user) {
        hv_err_set(e, HV_BUSY, "over_quota", "you have %d inputs staged or staging (limit %d)", n,
                   J.c->limits.max_stages_per_user);
        return -1;
    }
    if (hv_inflight_count(J.staging, uid) >= INPUTS_IN_FLIGHT_PER_USER) {
        hv_err_set(e, HV_BUSY, "over_quota", "you have %d inputs being staged; wait for them",
                   INPUTS_IN_FLIGHT_PER_USER);
        return -1;
    }
    int mib = input_bytes_mib(uid);
    if (mib >= J.c->limits.max_stage_mib_per_user) {
        hv_err_set(e, HV_BUSY, "over_quota", "your inputs hold %d MiB (limit %d MiB)", mib,
                   J.c->limits.max_stage_mib_per_user);
        return -1;
    }
    return 0;
}

static void input_work(void *ud)
{
    InputJob *j = ud;
    char tree[700];
    snprintf(tree, sizeof tree, "%s/tree", j->dir);
    if (hv_mkdirs(j->dir, 0711) != 0 || chmod(j->dir, 0711) != 0) {
        hv_err_set(&j->err, HV_FAILED, "input_dir", "cannot create the input's directory");
        return;
    }
    /* Dev-mode test hook: something exists that recovery must remove. */
    if (J.c->test_input_hold_s) sleep((unsigned)J.c->test_input_hold_s);
    int drop = J.c->system && j->uid != geteuid();
    if (hv_priv_stage_capped(j->path, 0, tree, j->uid, j->gid, drop, &j->caps, &j->files, &j->err) != 0)
        return;
    if (hv_priv_seal(tree, &j->files, (gid_t)-1, 1, &j->err) != 0) return;
    hv_files_digest(&j->files, j->manifest);
    j->bytes = 0;
    for (int i = 0; i < j->files.n; i++) j->bytes += j->files.f[i].size;
}

static char *input_receipt(const InputJob *j, const Input *in)
{
    HvJson x;
    hv_json_init(&x);
    ShJsonWriter *w = &x.w;
    sh_json_write_object_start(w);
    sh_json_write_kv_bool(w, "ok", true);
    sh_json_write_kv_string(w, "op", j->op->op);
    sh_json_write_kv_string(w, "input", in->id);
    sh_json_write_kv_string(w, "manifest", in->manifest);
    sh_json_write_kv_int(w, "files", in->files);
    sh_json_write_kv_int(w, "bytes", in->bytes);
    sh_json_write_kv_string(w, "profile", j->profile->name);
    sh_json_write_key(w, "limits");
    sh_json_write_object_start(w);
    for (int i = 0; i < HV_LIM_VALUED; i++) sh_json_write_kv_int(w, hv_limit_name(i), j->eff[i]);
    sh_json_write_object_end(w);
    sh_json_write_key(w, "mandatory");
    sh_json_write_array_start(w);
    for (int i = 0; i < HV_LIM_COUNT; i++)
        if (j->mandatory[i]) sh_json_write_string(w, hv_limit_name(i));
    sh_json_write_array_end(w);
    sh_json_write_key(w, "enforcement");
    write_enforcement(w);
    sh_json_write_kv_int(w, "import_cap_bytes", (int64_t)j->caps.max_bytes);
    sh_json_write_kv_int(w, "expires_in_s", (int64_t)(INPUT_TTL_MS / 1000));
    sh_json_write_kv_bool(w, "cleaned_up", false);
    sh_json_write_object_end(w);
    return hv_json_take(&x);
}

typedef struct { char path[600]; } RmJob;
static void rm_work(void *ud) { hv_rmtree(((RmJob *)ud)->path); }
static void rm_done(void *ud) { free(ud); }

/* Off the loop thread when the pool takes it; inline otherwise. */
static void remove_tree(const char *path)
{
    RmJob *r = hv_xcalloc(1, sizeof *r);
    snprintf(r->path, sizeof r->path, "%s", path);
    if (hv_manager_submit(J.m, rm_work, rm_done, r) != 0) {
        hv_rmtree(r->path);
        free(r);
    }
}

static void input_done(void *ud)
{
    InputJob *j = ud;
    hv_inflight_add(J.staging, j->uid, -1);
    if (!j->err.code) {
        int mib = input_bytes_mib(j->uid) + (int)(j->bytes >> 20);
        if (mib > J.c->limits.max_stage_mib_per_user)
            hv_err_set(&j->err, HV_BUSY, "over_quota", "this input would hold %d MiB for you (limit %d MiB)",
                       mib, J.c->limits.max_stage_mib_per_user);
    }
    if (!j->err.code) {
        Input *in = hv_xcalloc(1, sizeof *in);
        snprintf(in->id, sizeof in->id, "%s", j->op->object);
        in->owner = j->uid;
        snprintf(in->dir, sizeof in->dir, "%s", j->dir);
        snprintf(in->manifest, sizeof in->manifest, "%s", j->manifest);
        in->bytes = j->bytes;
        in->files = j->files.n;
        in->created_ms = hv_now_ms();
        snprintf(in->op, sizeof in->op, "%s", j->op->op);
        char *receipt = input_receipt(j, in);
        if (op_finish(j->op, OP_DONE, 200, hv_strdup(receipt)) == 0) {
            in->next = J.inputs;
            J.inputs = in;
            hv_reply_finish(j->reply, 200, receipt);
            hv_files_free(&j->files);
            free(j);
            return;
        }
        free(receipt);
        free(in);
        hv_err_set(&j->err, HV_FAILED, "journal", "cannot record the operation");
    }
    remove_tree(j->dir);
    op_fail(j->op, &j->err);
    hv_reply_finish(j->reply, hv_code_http(j->err.code), hv_api_err_json(&j->err));
    hv_files_free(&j->files);
    free(j);
}

/* POST /v1/inputs: the checks of docs/jobs.md, in order, each a refusal with
 * no effect; only then the stage worker reads the tree as the caller. */
static void h_inputs(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    static const char VERB[] = "POST /v1/inputs";
    HvErr e = {0};
    uid_t uid;
    gid_t gid;
    if (front(req, &uid, &gid, &e) != 0 || no_query(req, &e) != 0) return respond_err(res, &e);
    KlHttpBufReader *br = (KlHttpBufReader *)req->body_reader;
    SHArena *a = NULL;
    ShJsonValue *v = br && br->len ? hv_json_parse(br->data, br->len, &a) : NULL;
    if (!v || sh_json_type(v) != SH_JSON_OBJECT) {
        if (a) sh_arena_free(a);
        hv_err_set(&e, HV_USAGE, "bad_json", "the request body must be a JSON object");
        return respond_err(res, &e);
    }
    const char *bp = hv_json_str(v, "protocol");
    const char *hp = kl_http_request_header(req, PROTO_HDR);
    const char *op = hv_json_str(v, "op");
    char digest[72];
    if (!bp || !hp || strcmp(bp, hp))
        hv_err_set(&e, HV_USAGE, "unsupported_protocol", "the body's protocol must match %s", PROTO_HDR);
    else if (!valid_op(op))
        hv_err_set(&e, HV_USAGE, "bad_field", "op must be %d to %d characters of A-Za-z0-9_-", OP_MIN, OP_MAX);
    else if (request_digest(VERB, v, digest) != 0)
        hv_err_set(&e, HV_USAGE, "bad_json", "the request repeats a key");
    if (e.code) {
        sh_arena_free(a);
        return respond_err(res, &e);
    }
    /* Step 3: the operation. */
    Op *o = op_find(uid, op);
    if (o) {
        sh_arena_free(a);
        return replay(res, o, VERB, digest);
    }
    if (ops_of(uid) >= OPS_PER_USER) {
        sh_arena_free(a);
        hv_err_set(&e, HV_BUSY, "over_quota", "you have %d operation records (limit %d)", OPS_PER_USER,
                   OPS_PER_USER);
        return respond_err(res, &e);
    }
    o = hv_xcalloc(1, sizeof *o);
    o->uid = uid;
    snprintf(o->op, sizeof o->op, "%s", op);
    snprintf(o->verb, sizeof o->verb, "%s", VERB);
    snprintf(o->digest, sizeof o->digest, "%s", digest);
    hv_random_id("i-", o->object, sizeof o->object);
    o->state = OP_PENDING;
    o->created = hv_wall();
    if (op_write(o) != 0) {            /* J1 */
        sh_arena_free(a);
        op_free(o);
        hv_err_set(&e, HV_FAILED, "journal", "cannot record the operation");
        return respond_err(res, &e);
    }
    o->next = J.ops;
    J.ops = o;
    /* Steps 4 to 8: shape, profile, enforceability, ceilings, quota. */
    InputReq r;
    int64_t eff[HV_LIM_VALUED];
    if (input_shape(v, &r, &e) != 0 ||
        hv_admit_limits(&J.facts, &J.table, r.req, r.req_set, r.mandatory, eff, &e) != 0 ||
        input_quota(uid, &e) != 0) {
        sh_arena_free(a);
        op_fail(o, &e);
        return respond_err(res, &e);
    }
    sh_arena_free(a);
    InputJob *j = hv_xcalloc(1, sizeof *j);
    j->op = o;
    j->uid = uid;
    j->gid = gid;
    snprintf(j->path, sizeof j->path, "%s", r.path);
    hv_state(J.c, j->dir, sizeof j->dir, "inputs", o->object);
    j->profile = r.profile;
    memcpy(j->eff, eff, sizeof eff);
    memcpy(j->mandatory, r.mandatory, sizeof r.mandatory);
    /* The private copy is charged to the job's disk (D3). */
    int64_t cap_mib = r.profile->import_mib < eff[HV_LIM_DISK_MIB] ? r.profile->import_mib : eff[HV_LIM_DISK_MIB];
    j->caps.max_bytes = (uint64_t)cap_mib << 20;
    j->caps.max_files = r.profile->import_files;
    j->caps.max_depth = r.profile->import_depth;
    if (hv_inflight_add(J.staging, uid, 1) != 0) {
        free(j);
        hv_err_set(&e, HV_BUSY, "busy", "the runner is busy; retry with the same op");
        op_fail(o, &e);
        return respond_err(res, &e);
    }
    j->reply = hv_reply_suspend(J.m, req, PROTO_HDR, PROTO);
    if (!j->reply) {
        hv_inflight_add(J.staging, uid, -1);
        free(j);
        hv_err_set(&e, HV_FAILED, "suspend", "cannot suspend the request");
        op_fail(o, &e);
        return respond_err(res, &e);
    }
    if (hv_manager_submit(J.m, input_work, input_done, j) != 0) {
        hv_inflight_add(J.staging, uid, -1);
        hv_err_set(&j->err, HV_BUSY, "busy", "the runner is busy; retry with a new op");
        op_fail(o, &j->err);
        hv_reply_finish(j->reply, hv_code_http(j->err.code), hv_api_err_json(&j->err));
        free(j);
    }
}

/* ── lifecycle ──────────────────────────────────────────────────────────── */

static char *cleanup_note(const char *reason, int64_t bytes)
{
    HvJson j;
    hv_json_init(&j);
    sh_json_write_object_start(&j.w);
    sh_json_write_kv_string(&j.w, "reason", reason);
    sh_json_write_kv_string(&j.w, "input", "removed");
    if (bytes >= 0) sh_json_write_kv_int(&j.w, "bytes_reclaimed", bytes);
    hv_json_kv_fixed(&j.w, "at", hv_wall(), 3);
    sh_json_write_object_end(&j.w);
    return hv_json_take(&j);
}

static void op_cleaned(Op *o, const char *reason, int64_t bytes)
{
    free(o->cleanup);
    o->cleanup = cleanup_note(reason, bytes);
    o->cleaned = hv_wall();
    if (op_write(o) != 0) hv_log("cannot record an operation's cleanup", "\"op\":\"%s\"", o->op);
}

void hv_jobs_gc(void)
{
    uint64_t now = hv_now_ms();
    for (Input **pp = &J.inputs; *pp;) {
        Input *in = *pp;
        if (now - in->created_ms > INPUT_TTL_MS) {
            *pp = in->next;
            remove_tree(in->dir);
            Op *o = op_find(in->owner, in->op);
            if (o) op_cleaned(o, "expired", in->bytes);
            free(in);
        } else {
            pp = &in->next;
        }
    }
    double t = hv_wall();
    for (Op **pp = &J.ops; *pp;) {
        Op *o = *pp;
        double since = o->state == OP_FAILED ? o->finished : o->cleaned;
        if (o->state != OP_PENDING && since > 0 && t - since > RECORD_KEEP_S) {
            *pp = o->next;
            char p[900];
            if (op_path(o, p, sizeof p, 0) == 0) unlink(p);
            op_free(o);
        } else {
            pp = &o->next;
        }
    }
}

/* One record from disk, or NULL if it is not one of ours. */
static Op *op_load(const char *path, uid_t uid, const char *name)
{
    char *t = NULL;
    size_t n = 0;
    if (hv_read_file(path, RECEIPT_MAX * 3, &t, &n) != 0) return NULL;
    SHArena *a = NULL;
    ShJsonValue *v = hv_json_parse(t, n, &a);
    free(t);
    Op *o = NULL;
    const char *op = v ? hv_json_str(v, "op") : NULL, *verb = v ? hv_json_str(v, "verb") : NULL;
    const char *dg = v ? hv_json_str(v, "request_digest") : NULL, *st = v ? hv_json_str(v, "state") : NULL;
    const char *obj = v ? hv_json_str(v, "object") : NULL;
    int64_t u = -1;
    if (v && op && verb && dg && st && valid_op(op) && !strcmp(op, name) && is_int(sh_json_get(v, "uid"), &u) &&
        u == (int64_t)uid && strlen(verb) < sizeof o->verb && strlen(dg) < sizeof o->digest &&
        (!obj || strlen(obj) < sizeof o->object)) {
        o = hv_xcalloc(1, sizeof *o);
        o->uid = uid;
        snprintf(o->op, sizeof o->op, "%s", op);
        snprintf(o->verb, sizeof o->verb, "%s", verb);
        snprintf(o->digest, sizeof o->digest, "%s", dg);
        if (obj) snprintf(o->object, sizeof o->object, "%s", obj);
        o->state = !strcmp(st, "done") ? OP_DONE : !strcmp(st, "failed") ? OP_FAILED : OP_PENDING;
        int64_t s = 0;
        o->status = is_int(sh_json_get(v, "status"), &s) ? (int)s : 0;
        o->created = sh_json_as_double(sh_json_get(v, "created"), 0);
        o->finished = sh_json_as_double(sh_json_get(v, "finished"), 0);
        o->cleaned = sh_json_as_double(sh_json_get(v, "cleaned"), 0);
        const ShJsonValue *rc = sh_json_get(v, "receipt"), *cl = sh_json_get(v, "cleanup");
        HvJson j;
        if (rc && sh_json_type(rc) == SH_JSON_OBJECT) {
            hv_json_init(&j);
            hv_json_write_value(&j.w, rc);
            o->receipt = hv_json_take(&j);
        }
        if (cl && sh_json_type(cl) == SH_JSON_OBJECT) {
            hv_json_init(&j);
            hv_json_write_value(&j.w, cl);
            o->cleanup = hv_json_take(&j);
        }
    }
    if (a) sh_arena_free(a);
    return o;
}

int hv_jobs_recover(void)
{
    int failed = 0;
    char base[700], inputs[700];
    hv_state(J.c, base, sizeof base, "ops", NULL);
    hv_state(J.c, inputs, sizeof inputs, "inputs", NULL);
    DIR *d = opendir(base);
    struct dirent *de;
    while (d && (de = readdir(d))) {
        char *end = NULL;
        long u = strtol(de->d_name, &end, 10);
        if (de->d_name[0] == '.' || *end || u < 0) continue;
        char ud[800];
        snprintf(ud, sizeof ud, "%s/%s", base, de->d_name);
        DIR *od = opendir(ud);
        struct dirent *oe;
        while (od && (oe = readdir(od))) {
            size_t l = strlen(oe->d_name);
            if (l < 6 || strcmp(oe->d_name + l - 5, ".json")) continue;
            char name[OP_MAX + 1], p[900];
            if (l - 5 > OP_MAX) continue;
            memcpy(name, oe->d_name, l - 5);
            name[l - 5] = 0;
            snprintf(p, sizeof p, "%s/%s", ud, oe->d_name);
            Op *o = op_load(p, (uid_t)u, name);
            if (!o) {
                hv_log("ignoring an unreadable operation record", "\"file\":\"%s\"", oe->d_name);
                continue;
            }
            o->next = J.ops;
            J.ops = o;
            if (o->state == OP_PENDING) {
                /* Between J1 and J2: nothing was admitted. What it began goes. */
                HvErr e = {0};
                hv_err_set(&e, HV_FAILED, "runner_restarted_before_admission",
                           "the runner restarted before this operation finished; nothing it began remains");
                op_fail(o, &e);
                failed++;
            } else if (o->state == OP_DONE && !o->cleanup && !strncmp(o->object, "i-", 2)) {
                op_cleaned(o, "runner_restarted", -1);   /* inputs do not survive a restart */
            }
        }
        if (od) closedir(od);
    }
    if (d) closedir(d);
    /* No input survives a restart; whatever is left of one goes. */
    hv_rmtree(inputs);
    hv_mkdirs(inputs, 0711);
    return failed;
}

static void hash_image(void)
{
    J.image_sha[0] = 0;
    struct stat st;
    if (!J.c->vm.build_rootfs[0] || stat(J.c->vm.build_rootfs, &st) != 0 || !S_ISREG(st.st_mode)) return;
    if (hv_sha256_file(J.c->vm.build_rootfs, J.image_sha, NULL) != 0) J.image_sha[0] = 0;
}

void hv_jobs_init(HvManager *m)
{
    memset(&J, 0, sizeof J);
    J.m = m;
    J.c = hv_manager_config(m);
    hv_priv_facts(&J.facts);
    HvLimitTable *t = &J.table;
    t->def[HV_LIM_WALL_MS] = 600000, t->max[HV_LIM_WALL_MS] = 3600000;
    t->def[HV_LIM_MEM_MIB] = t->max[HV_LIM_MEM_MIB] = J.facts.guest_mem_mib;
    t->def[HV_LIM_VCPUS] = t->max[HV_LIM_VCPUS] = J.facts.guest_vcpus;
    t->def[HV_LIM_DISK_MIB] = 1024, t->max[HV_LIM_DISK_MIB] = 4096;
    t->def[HV_LIM_STDOUT_BYTES] = t->max[HV_LIM_STDOUT_BYTES] = 1 << 20;
    t->def[HV_LIM_STDERR_BYTES] = t->max[HV_LIM_STDERR_BYTES] = 1 << 20;
    t->def[HV_LIM_EXPORT_BYTES] = t->max[HV_LIM_EXPORT_BYTES] = 64 << 20;
    char dir[700];
    hv_mkdirs(hv_state(J.c, dir, sizeof dir, "ops", NULL), 0700);
    hv_mkdirs(hv_state(J.c, dir, sizeof dir, "inputs", NULL), 0711);
    hash_image();
}

int hv_jobs_register(KlHttpServer *s)
{
    void *max = (void *)(size_t)JOBS_BODY_MAX;
    KlHttpBodyReaderFactory buf = kl_http_body_reader_buffer;
    int rc = 0;
    rc |= kl_http_server_route(s, "GET", "/v1/jobs/capabilities", h_capabilities, NULL, NULL);
    rc |= kl_http_server_route(s, "POST", "/v1/inputs", h_inputs, max, buf);
    rc |= kl_http_server_route(s, "GET", "/v1/operations/:op", h_operation, NULL, NULL);
    return rc;
}
