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
#include <fcntl.h>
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
#define OPS_PER_USER HV_OPS_PER_USER_DEFAULT
#define INPUTS_IN_FLIGHT_PER_USER 2
#define INPUT_TTL_MS (3600ull * 1000ull)
#define RECORD_KEEP_S HV_OP_RECORD_KEEP_S
#define JOBS_BODY_MAX (64u << 10)
#define EXPORTS_MAX 16
#define RECEIPT_MAX (64u << 10)
#define JOBS_ACTIVE_PER_USER 1
#define JOB_RETENTION_S 3600.0
#define JOB_RESULT_MAX (64u << 10)
#define ENV_VALUE_MAX 32
/* Guest contract (docs/architecture.md): a job's stdout and stderr arrive as
 * two guest-initiated streams, raw bytes. */
#define JOB_STDOUT_PORT HV_PORT_JOB_STDOUT
#define JOB_STDERR_PORT HV_PORT_JOB_STDERR
#define OUTPUT_READ_DEFAULT (64u << 10)
#define OUTPUT_READ_MAX (256u << 10)
static const char *const STREAM_NAME[2] = {"stdout", "stderr"};
/* Events (docs/jobs.md "Events"): output is coalesced into events of at most
 * EVENT_CHUNK bytes, flushed every EVENT_FLUSH_MS while the job runs, so a
 * job writes at most 2 * wall_ms / EVENT_FLUSH_MS + caps / EVENT_CHUNK + a
 * few output events, whatever its write pattern. */
#define EVENT_CHUNK (64u << 10)
#define EVENT_FLUSH_MS 100
#define EVENTS_READ_BYTES (256u << 10)   /* output bytes in one reply */
#define EVENTS_READ_COUNT 512
#define EVENTS_WAIT_MAX 30000
#define EVENT_WAITERS_MAX 64             /* long-polls held at once, runner-wide */
#define EVENT_TICK_MS 250

/* ── profiles ───────────────────────────────────────────────────────────── */

/* The program table and its argument rules belong to the runner (trust
 * decisions stay in the privileged service). v1 has one profile: the signed
 * build guest image, `hull test .` and `hull build .` (D2). */
typedef struct Profile {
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
    char verb[64];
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
    HvFileSet set;                 /* its files, as sealed */
    uint64_t created_ms;           /* staged, or its last job's end: expiry counts from it */
    char op[OP_MAX + 1];
    /* The binding it was checked for: a job must match it. */
    const struct Profile *profile;
    int64_t eff[HV_LIM_VALUED];
    int mandatory[HV_LIM_COUNT];
    int pins;                      /* jobs copying it; expiry waits */
    struct Input *next;
} Input;

struct Job;

static struct {
    HvManager *m;
    const HvConfig *c;
    HvHostFacts facts;
    HvLimitTable table;
    char image_sha[65];            /* the build guest image, or "" */
    /* The build image's pin (image_pin.c): checked on a worker at startup
     * and before every job's VM is prepared. image_state: 0 not checked
     * yet, 1 matches, -1 does not (jobs refused until a restart). */
    HvImagePin *pin;
    int image_state;
    Op *ops;
    Input *inputs;
    struct Job *jobs;
    int loaded;                    /* hv_jobs_reap has loaded them */
    HvInFlight staging[HV_INFLIGHT_SLOTS];
    int waiters;                   /* event long-polls held */
    int64_t ev_tick;               /* their deadline sweep, or -1 */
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

static int ops_limit_max(void)
{
    return (J.c && !J.c->system && J.c->test_ops_per_user > 0) ? J.c->test_ops_per_user : OPS_PER_USER;
}

static double record_keep_s(void)
{
    return (J.c && !J.c->system && J.c->test_record_keep_s > 0) ? (double)J.c->test_record_keep_s : RECORD_KEEP_S;
}

static int64_t ts_to_ms(double s)
{
    if (!isfinite(s) || s <= 0.0 || s > 9.0e15) return 0;
    return (int64_t)llround(s * 1000.0);
}

static double ms_to_ts(int64_t ms)
{
    return ms > 0 ? (double)ms / 1000.0 : 0.0;
}

static double clean_ts(double s)
{
    return (isfinite(s) && s > 0.0 && s <= 9.0e15) ? s : 0.0;
}

static int jobs_retirement_obligations(uid_t uid);

/* Atomically persist field updates on an operation record; on write failure,
 * restore the previous durable in-memory state so unpersisted updates can
 * never be treated as committed by GC or API queries. */
static int op_persist_update(Op *o, int set_fin, double fin, int set_cln, double cln,
                             int set_note, char *note /* taken */)
{
    double old_fin = o->finished, old_cln = o->cleaned;
    char *old_note = o->cleanup;
    if (set_fin) o->finished = fin;
    if (set_cln) o->cleaned = cln;
    if (set_note) o->cleanup = note;
    if (op_write(o) != 0) {
        o->finished = old_fin;
        o->cleaned = old_cln;
        o->cleanup = old_note;
        if (set_note) free(note);
        hv_log("cannot persist operation record update", "\"op\":\"%s\"", o->op);
        return -1;
    }
    if (set_note) free(old_note);
    return 0;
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

/* J2 for a cancel or delete operation: sets o->cleaned at completion only when
 * the target job is already cleaned (never prematurely while active). */
static int op_finish_job_op(Op *o, int status, char *receipt /* taken */, int job_is_cleaned)
{
    free(o->receipt);
    o->receipt = receipt;
    o->state = OP_DONE;
    o->status = status;
    o->finished = hv_wall();
    int64_t cms = hv_op_done_cleaned_at_ms(hv_op_kind(o->verb), ts_to_ms(o->finished), job_is_cleaned);
    if (cms > 0) o->cleaned = ms_to_ts(cms);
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
    sh_json_write_string(w, "POST /v1/jobs");
    sh_json_write_string(w, "GET /v1/jobs/{j}");
    sh_json_write_string(w, "GET /v1/jobs/{j}/output/{stream}");
    sh_json_write_string(w, "GET /v1/jobs/{j}/events");
    sh_json_write_string(w, "GET /v1/jobs/{j}/artifacts/{name}");
    sh_json_write_string(w, "POST /v1/jobs/{j}/cancel");
    sh_json_write_string(w, "DELETE /v1/jobs/{j}");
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
        /* A backend runs jobs once its job path is qualified (HvBackend.jobs):
         * the process double runs the steps on the host, a guest VM runs them
         * in the image's job mode. */
        sh_json_write_kv_bool(w, "jobs", J.facts.jobs && J.image_state >= 0);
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
    sh_json_write_kv_int(w, "operation_s_after_cleanup", (int64_t)record_keep_s());
    sh_json_write_kv_int(w, "job_s", (int64_t)JOB_RETENTION_S);
    sh_json_write_object_end(w);
    sh_json_write_key(w, "quotas");
    sh_json_write_object_start(w);
    sh_json_write_kv_int(w, "inputs_per_user", J.c->limits.max_stages_per_user);
    sh_json_write_kv_int(w, "input_mib_per_user", J.c->limits.max_stage_mib_per_user);
    sh_json_write_kv_int(w, "operations_per_user", ops_limit_max());
    sh_json_write_kv_string(w, "operations_accounting", "obligation_aware");
    sh_json_write_kv_int(w, "active_jobs_per_user", JOBS_ACTIVE_PER_USER);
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

static int job_cleaned(uid_t uid, const char *id);

/* Whether the operation's object is gone. For a cancel or a delete, the
 * object is the job it named. */
static int op_object_cleaned(const Op *o)
{
    if (!strcmp(o->verb, "POST /v1/inputs") || !strcmp(o->verb, "POST /v1/jobs")) return o->cleanup != NULL;
    return o->object[0] && job_cleaned(o->uid, o->object);
}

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
        if (!strncmp(o->object, "j-", 2)) sh_json_write_kv_string(&j.w, "job", o->object);
    }
    /* Explicit, so a recorded success is never read as an available object. */
    sh_json_write_kv_bool(&j.w, "cleaned_up", op_object_cleaned(o));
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
    /* An operation that created an object says whether the object is still
     * there; a cancel's or a delete's receipt is returned as it was. */
    if (o->state == OP_DONE && (!strcmp(o->verb, "POST /v1/inputs") || !strcmp(o->verb, "POST /v1/jobs")))
        return respond(res, o->status, done_replay_json(o));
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

/* Unknown fields are refused, not ignored. */
static int known_fields(const ShJsonValue *v, const char *const *known, HvErr *e)
{
    for (size_t i = 0; i < v->u.object_val.count; i++) {
        const char *k = v->u.object_val.members[i].key;
        int ok = 0;
        for (int n = 0; known[n]; n++) ok |= !strcmp(k, known[n]);
        if (!ok) {
            hv_err_set(e, HV_USAGE, "bad_field", "unknown field %.64s", k);
            return -1;
        }
    }
    return 0;
}

static int limits_shape(const ShJsonValue *v, InputReq *r, HvErr *e);

/* Step 4: the request's shape. */
static int input_shape(const ShJsonValue *v, InputReq *r, HvErr *e)
{
    static const char *const KNOWN[] = {"protocol", "op", "path", "profile", "limits", "mandatory", NULL};
    memset(r, 0, sizeof *r);
    if (known_fields(v, KNOWN, e) != 0) return -1;
    const char *path = hv_json_str(v, "path");
    if (!path || !*path || strlen(path) >= sizeof r->path || !hv_is_abs_clean(path)) {
        hv_err_set(e, HV_USAGE, "bad_field", "path must be an absolute, clean path");
        return -1;
    }
    snprintf(r->path, sizeof r->path, "%s", path);
    return limits_shape(v, r, e);
}

/* The profile, limits and mandatory list: an input's and its job's. */
static int limits_shape(const ShJsonValue *v, InputReq *r, HvErr *e)
{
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
        in->profile = j->profile;
        memcpy(in->eff, j->eff, sizeof in->eff);
        memcpy(in->mandatory, j->mandatory, sizeof in->mandatory);
        char *receipt = input_receipt(j, in);
        if (op_finish(j->op, OP_DONE, 200, hv_strdup(receipt)) == 0) {
            in->set = j->files;            /* the job copies exactly these */
            in->next = J.inputs;
            J.inputs = in;
            hv_reply_finish(j->reply, 200, receipt);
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
    int lim = ops_limit_max();
    int cur_ops = ops_of(uid);
    int obl = jobs_retirement_obligations(uid);
    if (hv_op_quota_decide(HV_OP_INPUT, cur_ops, obl, lim, 0) != HV_OP_QUOTA_ALLOW) {
        sh_arena_free(a);
        hv_err_set(&e, HV_BUSY, "over_quota",
                   "you have %d operation records and %d reserved for job retirement (limit %d)",
                   cur_ops, obl, lim);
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

/* ── jobs ───────────────────────────────────────────────────────────────── */

/* A job is one VM booted from its profile's image over a private copy of its
 * input. Its journal (state/jobs/<id>/job.json, 0600) is written and synced
 * at each step, before the step takes effect:
 *
 *   J2  admitted, with its limits and receipt (then the operation is done)
 *   J3  starting, with its slot, before the VMM is prepared or started
 *   J4  running, with the VMM's record (pid and start time)
 *   J5  terminal, with its outcome
 *
 * A job is never launched again: recovery (hv_jobs_recover) ends every job a
 * previous runner left, with an established outcome, aborted, or unknown
 * with its slot fenced. */

enum {
    JS_ADMITTED, JS_STARTING, JS_RUNNING, JS_EXPORTING,
    JS_EXITED, JS_SIGNALLED, JS_CANCELLED, JS_TIMED_OUT, JS_OUTPUT_LIMITED, JS_ABORTED, JS_UNKNOWN,
    JS_COUNT
};
static const char *const JS_NAME[JS_COUNT] = {
    "admitted", "starting", "running", "exporting", "exited", "signalled", "cancelled", "timed_out",
    "output_limited", "aborted", "unknown",
};
#define JS_TERMINAL(s) ((s) >= JS_EXITED)


/* One declared export, once the job's exports are collected. */
enum { ART_EXPORTED, ART_MISSING, ART_REFUSED };
static const char *const ART_NAME[3] = {"exported", "missing", "refused"};
typedef struct {
    int state;
    uint64_t bytes;
    char sha256[65];
    char reason[32];                       /* refused: export_bytes, not_a_file, unreadable */
} Artifact;

typedef struct Job {
    char id[32];
    uid_t owner;
    char op[OP_MAX + 1];
    char dir[600];
    const Profile *profile;
    int rule;                              /* index into profile->rules */
    char env[3][ENV_VALUE_MAX + 1];        /* by profile->env index; "" if unset */
    int64_t lim[HV_LIM_VALUED];
    int mandatory[HV_LIM_COUNT];
    char exports[EXPORTS_MAX][256];
    int nexports;
    Artifact art[EXPORTS_MAX];             /* by export index, once collected */
    int collected;
    char input[32], manifest[72];
    Input *in;                             /* pinned while the job copies it */
    int state;
    char reason[64];
    int exit_code, has_exit, signal_no, has_signal, recovered;
    double admitted_at, started_at, ended_at;
    int slot, fenced;
    HvVmSpec spec;
    HvVmRef vm;
    pid_t vm_pid;
    int vm_started, vm_exited;
    char *vm_record;                       /* the backend's record, from J4 */
    int stale_gone;                        /* recovery: its VMM confirmed gone (hv_jobs_reap) */
    int64_t timer;
    int forced;                            /* the stop recorded first (journaled), or -1 */
    int result;                            /* what result.json reported (a pool job sets it) */
    int cancel_requested;
    int working;                           /* a pool job holds a pointer */
    HvLogSink *sink;
    HvSpool *sp[2];                        /* stdout, stderr while the VM runs */
    uint64_t out_bytes[2], out_trunc[2];   /* what they kept and dropped, from J5 */
    HvEvLog ev;                            /* the event log; fd -1 once cleaned */
    int64_t flush_timer;                   /* output to events while it runs, or -1 */
    struct EvWaiter *waiters;              /* long-polls for events after the last */
    char *receipt;                         /* the admission receipt */
    char *cleanup;                         /* the cleanup receipt, once cleaned */
    double cleaned_at;
    int drives_removed;
    int64_t bytes_reclaimed;
    Op *delete_op;                         /* a DELETE waiting for the job to end */
    HvReply *delete_reply;
    HvErr err;
    struct Job *next;
} Job;

static Job *job_find(const char *id, uid_t uid)
{
    for (Job *j = J.jobs; j; j = j->next)
        if (j->owner == uid && !strcmp(j->id, id)) return j;
    return NULL;
}

static int job_cleaned(uid_t uid, const char *id)
{
    const Job *j = job_find(id, uid);
    return !j || j->cleanup != NULL;       /* a job no longer held was cleaned */
}

static int jobs_active_of(uid_t uid)
{
    int n = 0;
    for (Job *j = J.jobs; j; j = j->next) n += j->owner == uid && !JS_TERMINAL(j->state);
    return n;
}

static int jobs_retirement_obligations(uid_t uid)
{
    int n = 0;
    for (Job *j = J.jobs; j; j = j->next) {
        if (j->owner != uid) continue;
        n += hv_op_job_obligation(JS_TERMINAL(j->state), j->cancel_requested,
                                  j->cleanup != NULL, j->delete_op != NULL);
    }
    return n;
}

int hv_jobs_vms(void)
{
    int n = 0;
    for (Job *j = J.jobs; j; j = j->next) n += j->slot >= 0 && !j->fenced;
    return n;
}

static int env_value_ok(const char *v)
{
    size_t n = strlen(v);
    if (n == 0 || n > ENV_VALUE_MAX) return 0;
    for (size_t i = 0; i < n; i++) {
        char c = v[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
              c == '_' || c == '-' || c == '+' || c == '/' || c == '@' || c == ':'))
            return 0;
    }
    return 1;
}

/* A relative path under /work: no empty, "." or ".." component, printable,
 * at most 255 bytes. Links and devices are checked on extraction. */
static int export_ok(const char *p)
{
    size_t n = strlen(p);
    if (n == 0 || n > 255 || p[0] == '/' || p[n - 1] == '/') return 0;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)p[i] < 0x20 || p[i] == 0x7f || p[i] == '\\') return 0;
    const char *c = p;
    while (*c) {
        const char *e = strchr(c, '/');
        size_t l = e ? (size_t)(e - c) : strlen(c);
        if (l == 0 || (l == 1 && c[0] == '.') || (l == 2 && c[0] == '.' && c[1] == '.')) return 0;
        c += l + (e ? 1 : 0);
    }
    return 1;
}

static void write_json_limits(ShJsonWriter *w, const int64_t *lim)
{
    sh_json_write_object_start(w);
    for (int i = 0; i < HV_LIM_VALUED; i++) sh_json_write_kv_int(w, hv_limit_name(i), lim[i]);
    sh_json_write_object_end(w);
}

static void write_mandatory(ShJsonWriter *w, const int *mand)
{
    sh_json_write_array_start(w);
    for (int i = 0; i < HV_LIM_COUNT; i++)
        if (mand[i]) sh_json_write_string(w, hv_limit_name(i));
    sh_json_write_array_end(w);
}

static void write_job_request(ShJsonWriter *w, const Job *j)
{
    sh_json_write_kv_string(w, "profile", j->profile->name);
    sh_json_write_kv_string(w, "input", j->input);
    sh_json_write_kv_string(w, "program", j->profile->program);
    sh_json_write_key(w, "argv");
    sh_json_write_array_start(w);
    for (int k = 0; k < 2; k++) sh_json_write_string(w, j->profile->rules[j->rule][k]);
    sh_json_write_array_end(w);
    sh_json_write_key(w, "env");
    sh_json_write_object_start(w);
    for (int k = 0; k < 3; k++)
        if (j->env[k][0]) sh_json_write_kv_string(w, j->profile->env[k], j->env[k]);
    sh_json_write_object_end(w);
    sh_json_write_key(w, "limits");
    write_json_limits(w, j->lim);
    sh_json_write_key(w, "mandatory");
    write_mandatory(w, j->mandatory);
    sh_json_write_kv_string(w, "on_output_limit", "stop");
    sh_json_write_key(w, "exports");
    sh_json_write_array_start(w);
    for (int k = 0; k < j->nexports; k++) sh_json_write_string(w, j->exports[k]);
    sh_json_write_array_end(w);
}

static void write_outcome(ShJsonWriter *w, const Job *j)
{
    if (j->reason[0]) sh_json_write_kv_string(w, "reason", j->reason);
    else sh_json_write_kv_null(w, "reason");
    if (j->has_exit) sh_json_write_kv_int(w, "exit_code", j->exit_code);
    else sh_json_write_kv_null(w, "exit_code");
    if (j->has_signal) sh_json_write_kv_int(w, "signal", j->signal_no);
    else sh_json_write_kv_null(w, "signal");
    sh_json_write_kv_bool(w, "recovered", j->recovered);
}

/* What each stream kept and dropped: live counts while the VM runs, the
 * journaled ones after. */
static uint64_t out_bytes(const Job *j, int k) { return j->sp[k] ? hv_spool_size(j->sp[k]) : j->out_bytes[k]; }
static uint64_t out_trunc(const Job *j, int k) { return j->sp[k] ? hv_spool_truncated(j->sp[k]) : j->out_trunc[k]; }

static void write_output(ShJsonWriter *w, const Job *j)
{
    sh_json_write_object_start(w);
    for (int k = 0; k < 2; k++) {
        sh_json_write_key(w, STREAM_NAME[k]);
        sh_json_write_object_start(w);
        sh_json_write_kv_int(w, "bytes", (int64_t)out_bytes(j, k));
        sh_json_write_kv_int(w, "truncated", (int64_t)out_trunc(j, k));
        sh_json_write_object_end(w);
    }
    sh_json_write_object_end(w);
}

/* Every declared export and what became of it, once collected; [] before. */
static void write_artifacts(ShJsonWriter *w, const Job *j)
{
    sh_json_write_array_start(w);
    for (int k = 0; j->collected && k < j->nexports; k++) {
        const Artifact *a = &j->art[k];
        sh_json_write_object_start(w);
        sh_json_write_kv_string(w, "name", j->exports[k]);
        sh_json_write_kv_string(w, "state", ART_NAME[a->state]);
        if (a->state == ART_EXPORTED) {
            sh_json_write_kv_int(w, "bytes", (int64_t)a->bytes);
            sh_json_write_kv_string(w, "sha256", a->sha256);
        }
        if (a->state == ART_REFUSED) sh_json_write_kv_string(w, "reason", a->reason);
        sh_json_write_object_end(w);
    }
    sh_json_write_array_end(w);
}

/* The journal: everything recovery needs, and nothing it must not trust. */
static int job_write(Job *j)
{
    char p[700];
    snprintf(p, sizeof p, "%s/job.json", j->dir);
    HvJson x;
    hv_json_init(&x);
    ShJsonWriter *w = &x.w;
    sh_json_write_object_start(w);
    sh_json_write_kv_string(w, "job", j->id);
    sh_json_write_kv_int(w, "owner", (int64_t)j->owner);
    sh_json_write_kv_string(w, "op", j->op);
    write_job_request(w, j);
    sh_json_write_kv_int(w, "rule", j->rule);
    sh_json_write_kv_string(w, "manifest", j->manifest);
    sh_json_write_kv_string(w, "state", JS_NAME[j->state]);
    write_outcome(w, j);
    if (j->forced >= 0) sh_json_write_kv_string(w, "stopping", JS_NAME[j->forced]);
    else sh_json_write_kv_null(w, "stopping");
    sh_json_write_key(w, "output");
    write_output(w, j);
    sh_json_write_kv_bool(w, "collected", j->collected);
    sh_json_write_key(w, "artifacts");
    write_artifacts(w, j);
    sh_json_write_kv_int(w, "slot", j->slot);
    sh_json_write_kv_bool(w, "fenced", j->fenced);
    sh_json_write_key(w, "drives");
    sh_json_write_object_start(w);
    for (int i = 0; i < j->spec.ndrives; i++)
        sh_json_write_kv_string(w, j->spec.drives[i].name, j->spec.drives[i].host_path);
    sh_json_write_object_end(w);
    /* While its jail may hold the drives: recovery reaps it and keeps the
     * out drive (hv_jobs_reap). */
    member_raw(w, "backend",
               j->state == JS_RUNNING || j->state == JS_STARTING || j->state == JS_EXPORTING ? j->vm_record
                                                                                             : NULL);
    hv_json_kv_fixed(w, "admitted_at", j->admitted_at, 3);
    hv_json_kv_fixed(w, "started_at", j->started_at, 3);
    hv_json_kv_fixed(w, "ended_at", j->ended_at, 3);
    hv_json_kv_fixed(w, "cleaned_at", j->cleaned_at, 3);
    member_raw(w, "receipt", j->receipt);
    member_raw(w, "cleanup", j->cleanup);
    sh_json_write_object_end(w);
    char *t = hv_json_take(&x);
    int rc = t ? hv_write_file_sync(p, t, strlen(t), 0600) : -1;
    free(t);
    if (rc != 0) hv_log("cannot write a job's journal", "\"job\":\"%s\"", j->id);
    return rc;
}

static char *job_json(const Job *j)
{
    HvJson x;
    hv_json_init(&x);
    ShJsonWriter *w = &x.w;
    sh_json_write_object_start(w);
    sh_json_write_kv_bool(w, "ok", true);
    sh_json_write_kv_string(w, "job", j->id);
    sh_json_write_kv_string(w, "op", j->op);
    sh_json_write_kv_string(w, "state", JS_NAME[j->state]);
    sh_json_write_kv_bool(w, "terminal", JS_TERMINAL(j->state));
    write_job_request(w, j);
    sh_json_write_key(w, "enforcement");
    write_enforcement(w);
    write_outcome(w, j);
    hv_json_kv_fixed(w, "admitted_at", j->admitted_at, 3);
    if (j->started_at > 0) hv_json_kv_fixed(w, "started_at", j->started_at, 3);
    else sh_json_write_kv_null(w, "started_at");
    if (j->ended_at > 0) hv_json_kv_fixed(w, "ended_at", j->ended_at, 3);
    else sh_json_write_kv_null(w, "ended_at");
    if (j->started_at > 0) {
        double end = j->ended_at > 0 ? j->ended_at : hv_wall();
        sh_json_write_kv_int(w, "elapsed_ms", (int64_t)((end - j->started_at) * 1000.0));
    }
    sh_json_write_key(w, "output");
    write_output(w, j);
    sh_json_write_kv_int(w, "events", j->ev.n);
    if (j->ev.ended) sh_json_write_kv_int(w, "final_seq", j->ev.n);
    else sh_json_write_kv_null(w, "final_seq");
    sh_json_write_key(w, "artifacts");
    write_artifacts(w, j);
    sh_json_write_kv_bool(w, "cleaned_up", j->cleanup != NULL);
    if (j->cleanup) member_raw(w, "cleanup", j->cleanup);
    sh_json_write_object_end(w);
    return hv_json_take(&x);
}

/* ── events ── */

typedef struct EvWaiter {
    HvReply *r;
    uint32_t after;
    uint64_t deadline;
    struct EvWaiter *next;
} EvWaiter;

static uint32_t job_t_ms(const Job *j)
{
    double d = (hv_wall() - j->admitted_at) * 1000.0;
    return d <= 0 ? 0 : d >= 4294967295.0 ? UINT32_MAX : (uint32_t)d;
}

static void job_event(Job *j, int type, int arg, uint64_t off, uint32_t len)
{
    HvEvent ev = {off, job_t_ms(j), len, (uint8_t)type, (uint8_t)arg};
    if (j->ev.fd >= 0 && hv_evlog_append(&j->ev, &ev) != 0)
        hv_log("cannot record a job event", "\"job\":\"%s\",\"errno\":%d", j->id, errno);
}

/* The bytes each stream has kept since the last output event, as events of
 * at most EVENT_CHUNK bytes: every kept byte is in exactly one event, in
 * order. */
static int job_flush_output(Job *j)
{
    int n = 0;
    for (int k = 0; k < 2; k++) {
        uint64_t size = out_bytes(j, k);
        while (j->ev.fd >= 0 && !j->ev.ended && j->ev.emitted[k] < size) {
            uint64_t left = size - j->ev.emitted[k];
            uint32_t len = left < EVENT_CHUNK ? (uint32_t)left : EVENT_CHUNK;
            uint64_t before = j->ev.emitted[k];
            job_event(j, HV_EV_OUTPUT, k, before, len);
            if (j->ev.emitted[k] == before) break;          /* not recorded */
            n++;
        }
    }
    return n;
}

static char *events_json(Job *j, uint32_t after, HvErr *e);

/* Answers every long-poll on the job: there is something new for each. */
static void ev_wake(Job *j)
{
    while (j->waiters) {
        EvWaiter *w = j->waiters;
        j->waiters = w->next;
        J.waiters--;
        HvErr e = {0};
        char *b = events_json(j, w->after, &e);
        if (b) hv_reply_finish(w->r, 200, b);
        else hv_reply_finish(w->r, hv_code_http(e.code), hv_api_err_json(&e));
        hv_err_clear(&e);
        free(w);
    }
}

/* A state, after every byte the host read before it: output never shows up
 * after a state it preceded (all of it precedes exporting and the end). */
static void job_state_event(Job *j)
{
    job_flush_output(j);
    job_event(j, HV_EV_STATE, j->state, 0, 0);
    ev_wake(j);
}

/* The last events: what the streams kept that no event holds yet, then the
 * end. Once per job; a later call does nothing. */
static void job_end_events(Job *j)
{
    if (j->flush_timer >= 0) kl_timer_cancel(hv_manager_ev(J.m), j->flush_timer);
    j->flush_timer = -1;
    if (j->ev.fd < 0 || j->ev.ended) return ev_wake(j);
    job_flush_output(j);
    job_event(j, HV_EV_END, j->state, 0, 0);
    ev_wake(j);
    /* Nothing more is written: readers open the log for themselves, so a
     * retained job holds no descriptor. */
    if (j->ev.ended) hv_evlog_close(&j->ev);
}

static void job_flush_tick(void *ud)
{
    Job *j = ud;
    j->flush_timer = -1;
    if (JS_TERMINAL(j->state)) return;
    if (job_flush_output(j)) ev_wake(j);
    j->flush_timer = kl_timer_add(hv_manager_ev(J.m), EVENT_FLUSH_MS, job_flush_tick, j);
}

static void ev_tick(void *ud);

/* Long-polls whose wait is over get what there is (usually nothing). */
static void ev_service(void)
{
    uint64_t now = hv_now_ms();
    for (Job *j = J.jobs; j; j = j->next) {
        for (EvWaiter **pp = &j->waiters; *pp;) {
            EvWaiter *w = *pp;
            if (now < w->deadline) {
                pp = &w->next;
                continue;
            }
            *pp = w->next;
            J.waiters--;
            HvErr e = {0};
            char *b = events_json(j, w->after, &e);
            if (b) hv_reply_finish(w->r, 200, b);
            else hv_reply_finish(w->r, hv_code_http(e.code), hv_api_err_json(&e));
            hv_err_clear(&e);
            free(w);
        }
    }
    if (J.waiters > 0 && J.ev_tick < 0) J.ev_tick = kl_timer_add(hv_manager_ev(J.m), EVENT_TICK_MS, ev_tick, NULL);
}

static void ev_tick(void *ud)
{
    (void)ud;
    J.ev_tick = -1;
    ev_service();
}

static void write_event(ShJsonWriter *w, const Job *j, uint32_t seq, const HvEvent *ev, const unsigned char *data)
{
    sh_json_write_object_start(w);
    sh_json_write_kv_int(w, "seq", seq);
    sh_json_write_kv_int(w, "t_ms", ev->t_ms);
    if (ev->type == HV_EV_OUTPUT) {
        sh_json_write_kv_string(w, "type", "output");
        sh_json_write_kv_int(w, "fd", ev->arg + 1);
        sh_json_write_kv_int(w, "offset", (int64_t)ev->offset);
        char *b64 = hv_base64(data, ev->len);
        sh_json_write_kv_string(w, "data", b64 ? b64 : "");
        free(b64);
    } else if (ev->type == HV_EV_STATE) {
        sh_json_write_kv_string(w, "type", "state");
        sh_json_write_kv_string(w, "state", ev->arg < JS_COUNT ? JS_NAME[ev->arg] : "unknown");
    } else {
        /* The end: the outcome as the journal has it (J5 is written first). */
        sh_json_write_kv_string(w, "type", "end");
        sh_json_write_kv_string(w, "outcome", ev->arg < JS_COUNT ? JS_NAME[ev->arg] : "unknown");
        write_outcome(w, j);
        sh_json_write_key(w, "truncated");
        sh_json_write_object_start(w);
        for (int k = 0; k < 2; k++) sh_json_write_kv_int(w, STREAM_NAME[k], (int64_t)out_trunc(j, k));
        sh_json_write_object_end(w);
        sh_json_write_kv_int(w, "final_seq", seq);
    }
    sh_json_write_object_end(w);
}

/* The events after `after`, as many as fit one reply. NULL with e set if
 * the cursor is not one of this job's. */
static char *events_json(Job *j, uint32_t after, HvErr *e)
{
    HvEvLog l = j->ev;                     /* the counts; a descriptor of its own once ended */
    if (!j->cleanup && l.fd < 0 && l.ended) {
        char p[700];
        snprintf(p, sizeof p, "%s/events", j->dir);
        l.fd = open(p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    }
    if (j->cleanup || l.fd < 0) {
        hv_err_set(e, HV_NOT_FOUND, "cursor_expired",
                   j->cleanup ? "the job's events were removed when it was cleaned up" : "the job has no events");
        hv_err_extra(e, "\"earliest\":null");
        return NULL;
    }
    if (after > j->ev.n) {
        hv_err_set(e, HV_USAGE, "bad_cursor", "after=%u is past the last event (%u)", after, j->ev.n);
        return NULL;
    }
    HvJson x;
    hv_json_init(&x);
    ShJsonWriter *w = &x.w;
    sh_json_write_object_start(w);
    sh_json_write_kv_bool(w, "ok", true);
    sh_json_write_kv_string(w, "job", j->id);
    sh_json_write_key(w, "events");
    sh_json_write_array_start(w);
    int fds[2] = {-1, -1};
    uint32_t seq = after, count = 0;
    uint64_t bytes = 0;
    unsigned char *buf = NULL;
    int failed = 0;
    while (seq < l.n && count < EVENTS_READ_COUNT) {
        HvEvent ev;
        if (hv_evlog_get(&l, seq + 1, &ev) != 0) {
            failed = 1;
            break;
        }
        if (ev.type == HV_EV_OUTPUT) {
            if (ev.arg > 1 || ev.len > EVENT_CHUNK) {
                failed = 1;
                break;
            }
            if (count && bytes + ev.len > EVENTS_READ_BYTES) break;
            if (fds[ev.arg] < 0) {
                char p[700];
                snprintf(p, sizeof p, "%s/%s", j->dir, STREAM_NAME[ev.arg]);
                fds[ev.arg] = open(p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
            }
            if (!buf) buf = hv_xcalloc(1, EVENT_CHUNK);
            size_t got = 0;
            while (fds[ev.arg] >= 0 && got < ev.len) {
                ssize_t r = pread(fds[ev.arg], buf + got, ev.len - got, (off_t)(ev.offset + got));
                if (r < 0 && errno == EINTR) continue;
                if (r <= 0) break;
                got += (size_t)r;
            }
            if (got < ev.len) {
                failed = 1;
                break;
            }
            bytes += ev.len;
        }
        write_event(w, j, seq + 1, &ev, buf);
        seq++;
        count++;
    }
    for (int k = 0; k < 2; k++)
        if (fds[k] >= 0) close(fds[k]);
    if (l.fd != j->ev.fd) close(l.fd);
    free(buf);
    if (failed) {
        hv_json_free(&x);
        hv_err_set(e, HV_FAILED, "events_unreadable", "cannot read the job's events");
        return NULL;
    }
    sh_json_write_array_end(w);
    sh_json_write_kv_int(w, "next", seq);
    sh_json_write_kv_bool(w, "more", seq < l.n);
    sh_json_write_kv_string(w, "state", JS_NAME[j->state]);
    if (j->ev.ended) sh_json_write_kv_int(w, "final_seq", j->ev.n);
    else sh_json_write_kv_null(w, "final_seq");
    sh_json_write_object_end(w);
    return hv_json_take(&x);
}

static char *job_receipt(const Job *j)
{
    HvJson x;
    hv_json_init(&x);
    ShJsonWriter *w = &x.w;
    sh_json_write_object_start(w);
    sh_json_write_kv_bool(w, "ok", true);
    sh_json_write_kv_string(w, "op", j->op);
    sh_json_write_kv_string(w, "job", j->id);
    sh_json_write_kv_string(w, "state", "admitted");
    write_job_request(w, j);
    sh_json_write_key(w, "enforcement");
    write_enforcement(w);
    sh_json_write_object_end(w);
    return hv_json_take(&x);
}

/* ── the job's request ── */

typedef struct {
    InputReq lim;                          /* profile, limits, mandatory (as for an input) */
    char input[32];
    int rule;
    char env[3][ENV_VALUE_MAX + 1];
    char exports[EXPORTS_MAX][256];
    int nexports;
} JobReq;

/* Step 4 for a job: no unknown fields; the program, argv, env and exports
 * from the profile's table. The profile, limits and mandatory list are read
 * as for an input. */
static int job_shape(const ShJsonValue *v, JobReq *r, HvErr *e)
{
    static const char *const KNOWN[] = {"protocol", "op", "profile", "input", "program", "argv", "env",
                                        "limits", "mandatory", "on_output_limit", "exports", NULL};
    memset(r, 0, sizeof *r);
    if (known_fields(v, KNOWN, e) != 0 || limits_shape(v, &r->lim, e) != 0) return -1;
    const Profile *p = r->lim.profile;
    const char *in = hv_json_str(v, "input");
    if (!in || strncmp(in, "i-", 2) || strlen(in) >= sizeof r->input) {
        hv_err_set(e, HV_USAGE, "bad_field", "input must be an input id");
        return -1;
    }
    snprintf(r->input, sizeof r->input, "%s", in);
    const char *prog = hv_json_str(v, "program");
    if (!prog || strcmp(prog, p->program)) {
        hv_err_set(e, HV_REFUSED, "bad_program", "program must be %s for profile %s", p->program, p->name);
        return -1;
    }
    const ShJsonValue *av = sh_json_get(v, "argv");
    r->rule = -1;
    if (av && sh_json_type(av) == SH_JSON_ARRAY && av->u.array_val.count == 2) {
        for (int rr = 0; rr < 2 && r->rule < 0; rr++) {
            int same = 1;
            for (int k = 0; k < 2; k++) {
                const ShJsonValue *it = av->u.array_val.items[k];
                const char *s = it && sh_json_type(it) == SH_JSON_STRING ? sh_json_as_string(it, NULL) : NULL;
                if (!s || strcmp(s, p->rules[rr][k])) same = 0;
            }
            if (same) r->rule = rr;
        }
    }
    if (r->rule < 0) {
        hv_err_set(e, HV_REFUSED, "bad_argv", "argv must be one of the profile's argument rules");
        return -1;
    }
    const ShJsonValue *ev = sh_json_get(v, "env");
    if (ev) {
        if (sh_json_type(ev) != SH_JSON_OBJECT) {
            hv_err_set(e, HV_USAGE, "bad_field", "env must be an object");
            return -1;
        }
        for (size_t i = 0; i < ev->u.object_val.count; i++) {
            const char *k = ev->u.object_val.members[i].key;
            const ShJsonValue *val = ev->u.object_val.members[i].value;
            const char *s = val && sh_json_type(val) == SH_JSON_STRING ? sh_json_as_string(val, NULL) : NULL;
            int idx = -1;
            for (int n = 0; n < 3; n++)
                if (!strcmp(k, p->env[n])) idx = n;
            if (idx < 0) {
                hv_err_set(e, HV_REFUSED, "bad_env", "env key %.64s is not allowed by profile %s", k, p->name);
                return -1;
            }
            if (!s || !env_value_ok(s) || r->env[idx][0]) {
                hv_err_set(e, HV_USAGE, "bad_field",
                           "env.%s must be 1 to %d characters of A-Za-z0-9._-+/@:", k, ENV_VALUE_MAX);
                return -1;
            }
            snprintf(r->env[idx], sizeof r->env[idx], "%s", s);
        }
    }
    const char *ool = hv_json_str(v, "on_output_limit");
    if (sh_json_get(v, "on_output_limit") && (!ool || strcmp(ool, "stop"))) {
        hv_err_set(e, HV_USAGE, "bad_field", "on_output_limit must be \"stop\"");
        return -1;
    }
    const ShJsonValue *xv = sh_json_get(v, "exports");
    if (xv) {
        if (sh_json_type(xv) != SH_JSON_ARRAY || xv->u.array_val.count > EXPORTS_MAX) {
            hv_err_set(e, HV_USAGE, "bad_field", "exports must be an array of at most %d paths", EXPORTS_MAX);
            return -1;
        }
        for (size_t i = 0; i < xv->u.array_val.count; i++) {
            const ShJsonValue *it = xv->u.array_val.items[i];
            const char *s = it && sh_json_type(it) == SH_JSON_STRING ? sh_json_as_string(it, NULL) : NULL;
            if (!s || !export_ok(s)) {
                hv_err_set(e, HV_USAGE, "bad_field", "exports must be relative paths under /work");
                return -1;
            }
            for (int k = 0; k < r->nexports; k++)
                if (!strcmp(r->exports[k], s)) {
                    hv_err_set(e, HV_USAGE, "bad_field", "exports names %.64s twice", s);
                    return -1;
                }
            snprintf(r->exports[r->nexports++], sizeof r->exports[0], "%s", s);
        }
    }
    return 0;
}

/* The job's input, and its binding: the same profile, effective limits and
 * mandatory list the input was checked for. */
static Input *job_input(uid_t uid, const JobReq *r, const int64_t *eff, HvErr *e)
{
    Input *in = NULL;
    for (Input *x = J.inputs; x; x = x->next)
        if (x->owner == uid && !strcmp(x->id, r->input)) in = x;
    if (!in) {
        hv_err_set(e, HV_NOT_FOUND, "not_found", "no such input (staged inputs do not survive a restart)");
        return NULL;
    }
    if (in->profile != r->lim.profile || memcmp(in->eff, eff, sizeof in->eff) ||
        memcmp(in->mandatory, r->lim.mandatory, sizeof in->mandatory)) {
        hv_err_set(e, HV_REFUSED, "input_binding",
                   "the job's profile, limits or mandatory list differ from the input's");
        return NULL;
    }
    return in;
}

/* ── the job's life ── */

static void job_finish(Job *j, int state, const char *reason);
static int  op_cleaned_with_at(Op *o, char *note, double at);
static void job_delete_now(Job *j, Op *o, HvReply *reply, const char *why);

static void job_prep_work(void *ud)
{
    Job *j = ud;
    HvErr *e = &j->err;
    const HvBackend *be = hv_manager_backend(J.m);
    char src[700], tree[800], ddir[700], base[800], got[72];
    snprintf(src, sizeof src, "%s/tree", j->in->dir);
    snprintf(tree, sizeof tree, "%s/src-tree", j->dir);
    /* The private copy, checked against the input's manifest: what the job
     * gets is what was staged and reported. */
    if (hv_copy_plain(src, tree, &j->in->set, e) != 0) return;
    if (hv_rehash(tree, &j->in->set, got, e) != 0) return;
    if (strcmp(got, j->manifest)) {
        hv_err_set(e, HV_VERIFY, "input_changed", "the input no longer matches its manifest");
        return;
    }
    snprintf(ddir, sizeof ddir, "%s/drives", j->dir);
    if (hv_mkdirs(ddir, 0700) != 0) {
        hv_err_set(e, HV_FAILED, "disk_make", "cannot create the job's drives");
        return;
    }
    HvDrive *d = j->spec.drives;
    snprintf(base, sizeof base, "%s/src", ddir);
    d[0] = (HvDrive){"src", "", 1};
    if (be->drive_from_tree(J.c, tree, base, "src", 1, (int)(j->in->bytes * 5 / 4 / (1 << 20)) + 32, 0,
                            d[0].host_path, sizeof d[0].host_path, e) != 0)
        return;
    snprintf(base, sizeof base, "%s/out", ddir);
    d[1] = (HvDrive){"out", "", 0};
    /* The private copy and everything the job writes share disk_mib (D3). */
    if (be->drive_from_tree(J.c, NULL, base, "out", 0, (int)j->lim[HV_LIM_DISK_MIB], 1000, d[1].host_path,
                            sizeof d[1].host_path, e) != 0)
        return;
    j->spec.ndrives = 2;
    hv_rmtree(tree);
}

static void job_prepare_work(void *ud)
{
    Job *j = ud;
    /* The image this VM boots is the pinned one, checked on this worker. */
    if (J.pin && J.c->vm.build_rootfs_sha256[0]) {
        char got[65];
        if (hv_image_pin_check(J.pin, got, &j->err) != 0) {
            j->vm.slot = -1;               /* nothing prepared: nothing to remove */
            j->vm.gen = 0;
            return;
        }
    }
    if (hv_priv_prepare(&j->spec, &j->vm, &j->err) != 0 && !j->err.code)
        hv_err_set(&j->err, HV_FAILED, "prepare", "cannot prepare the job's VM");
}

/* A stop: the cancel, the deadline or the first byte over an output cap.
 * The first one recorded is the outcome; it is journaled at once, so a
 * restart before J5 ends the job with it too. Later ones change nothing. */
static void job_stop(Job *j, int state, const char *reason)
{
    if (JS_TERMINAL(j->state)) return;
    if (j->forced < 0) {
        j->forced = state;
        snprintf(j->reason, sizeof j->reason, "%s", reason);
        /* While a pool job holds it, the journal is written by the step
         * that follows (J3 or J5), with the stop in it. */
        if (!j->working) job_write(j);
    }
    if (j->vm_started && !j->vm_exited) hv_priv_kill(j->vm);
}

static void job_timeout(void *ud)
{
    Job *j = ud;
    j->timer = -1;
    job_stop(j, JS_TIMED_OUT, "wall_ms");
}

static void job_output_over(HvSpool *s, void *ud)
{
    Job *j = ud;
    job_stop(j, JS_OUTPUT_LIMITED, s == j->sp[0] ? "stdout_bytes" : "stderr_bytes");
}

/* The two output streams: listeners on this VM's guest-initiated ports and
 * a spool each. Before the VM starts, so the guest's first byte has a
 * reader. */
static int job_streams(Job *j)
{
    static const uint32_t ports[2] = {JOB_STDOUT_PORT, JOB_STDERR_PORT};
    static const int lims[2] = {HV_LIM_STDOUT_BYTES, HV_LIM_STDERR_BYTES};
    for (int k = 0; k < 2; k++) {
        char p[700];
        snprintf(p, sizeof p, "%s/%s", j->dir, STREAM_NAME[k]);
        unlink(p);
        int lfd = hv_priv_listen(j->vm, ports[k], &j->err);
        if (lfd < 0) return -1;
        j->sp[k] = hv_spool_new(hv_manager_ev(J.m), p, (uint64_t)j->lim[lims[k]], lfd, job_output_over, j);
        if (!j->sp[k]) {
            hv_err_set(&j->err, HV_FAILED, "transport", "cannot set up the job's %s", STREAM_NAME[k]);
            return -1;
        }
    }
    return 0;
}

/* The streams' final counts, kept in the journal from J5 on. */
static void job_streams_end(Job *j)
{
    for (int k = 0; k < 2; k++) {
        if (!j->sp[k]) continue;
        hv_spool_drain(j->sp[k]);
        j->out_bytes[k] = hv_spool_size(j->sp[k]);
        j->out_trunc[k] = hv_spool_truncated(j->sp[k]);
        hv_spool_free(j->sp[k]);
        j->sp[k] = NULL;
    }
}

static void job_vm_exit(pid_t pid, int status, void *ud);
static void job_extract_work(void *ud);
static void job_extract_done(void *ud);

static void image_refused(const HvErr *e);

static void job_start(void *ud)
{
    Job *j = ud;
    j->working = 0;
    int cfd = -1;
    if (j->err.code && (!strcmp(j->err.reason, "image_mismatch") || !strcmp(j->err.reason, "image_unreadable")))
        image_refused(&j->err);
    if (j->err.code) {
        j->vm_started = 1;                 /* so removal undoes what prepare made */
        job_finish(j, JS_ABORTED, j->err.reason);
        return;
    }
    if (j->cancel_requested) {
        j->vm_started = 1;
        job_finish(j, JS_CANCELLED, "cancelled before the VM started");
        return;
    }
    if (job_streams(j) != 0) {
        j->vm_started = 1;
        job_finish(j, JS_ABORTED, j->err.reason[0] ? j->err.reason : "transport");
        return;
    }
    if (hv_priv_start(j->vm, &j->vm_pid, &cfd, &j->err) != 0) {
        j->vm_started = 1;
        job_finish(j, JS_ABORTED, j->err.reason[0] ? j->err.reason : "vmm_start");
        return;
    }
    j->vm_started = 1;
    HvJson x;
    hv_json_init(&x);
    if (hv_priv_record(j->vm, &x.w) == 0) j->vm_record = hv_json_take(&x);
    else hv_json_free(&x);
    j->state = JS_RUNNING;                 /* J4 */
    j->started_at = hv_wall();
    job_write(j);
    job_state_event(j);
    j->flush_timer = kl_timer_add(hv_manager_ev(J.m), EVENT_FLUSH_MS, job_flush_tick, j);
    hv_logsink_attach(j->sink, cfd);
    hv_children_watch(j->vm_pid, job_vm_exit, j);
    j->timer = kl_timer_add(hv_manager_ev(J.m), (uint64_t)j->lim[HV_LIM_WALL_MS], job_timeout, j);
}

static void job_prep_done(void *ud)
{
    Job *j = ud;
    j->working = 0;
    if (j->in) {
        j->in->pins--;
        j->in->created_ms = hv_now_ms();
        j->in = NULL;
    }
    if (j->err.code) return job_finish(j, JS_ABORTED, j->err.reason);
    if (j->cancel_requested) return job_finish(j, JS_CANCELLED, "cancelled before the VM started");
    HvVmSpec *sp = &j->spec;
    snprintf(sp->run_id, sizeof sp->run_id, "%s", j->id);
    snprintf(sp->kind, sizeof sp->kind, "job");
    snprintf(sp->kernel, sizeof sp->kernel, "%s", J.c->vm.kernel);
    snprintf(sp->rootfs, sizeof sp->rootfs, "%s", J.c->vm.build_rootfs);
    sp->vcpus = (int)j->lim[HV_LIM_VCPUS];
    sp->mem_mib = (int)j->lim[HV_LIM_MEM_MIB];
    sp->slot = j->slot;
    HvBuf g = {0};
    hv_buf_fmt(&g, "init=/sbin/hull-vm-init hullvm.mode=job hullvm.job=%s", j->profile->rules[j->rule][0]);
    for (int k = 0; k < 3; k++)
        if (j->env[k][0]) hv_buf_fmt(&g, " hullvm.env.%s=%s", j->profile->env[k], j->env[k]);
    int fits = g.len < sizeof sp->guest_args;
    if (fits) snprintf(sp->guest_args, sizeof sp->guest_args, "%s", g.p);
    hv_buf_free(&g);
    if (!fits) {
        hv_err_set(&j->err, HV_FAILED, "guest_args", "the job's settings do not fit the command line");
        return job_finish(j, JS_ABORTED, j->err.reason);
    }
    snprintf(sp->log_path, sizeof sp->log_path, "%s/console.log", j->dir);
    j->state = JS_STARTING;                /* J3: a VM may exist from here */
    if (job_write(j) != 0) {
        hv_err_set(&j->err, HV_FAILED, "journal", "cannot record the job");
        return job_finish(j, JS_ABORTED, j->err.reason);
    }
    job_state_event(j);
    j->working = 1;
    if (hv_manager_submit(J.m, job_prepare_work, job_start, j) != 0) {
        j->working = 0;
        job_finish(j, JS_ABORTED, "busy");
    }
}

static void job_vm_exit(pid_t pid, int status, void *ud)
{
    (void)pid;
    (void)status;
    Job *j = ud;
    j->vm_exited = 1;
    hv_priv_exited(j->vm);
    hv_logsink_close(j->sink);
    if (j->timer >= 0) kl_timer_cancel(hv_manager_ev(J.m), j->timer);
    j->timer = -1;
    /* What the guest wrote before it exited counts: a byte over a cap still
     * in the socket stops the job here, before result.json is read. */
    for (int k = 0; k < 2; k++) hv_spool_drain(j->sp[k]);
    if (j->forced >= 0) return job_finish(j, j->forced, NULL);
    j->working = 1;
    if (hv_manager_submit(J.m, job_extract_work, job_extract_done, j) != 0) {
        j->working = 0;
        job_finish(j, JS_ABORTED, "busy");
    }
}

/* The step a job's guest reports it could not set up (guest/build/hull-vm-job.c),
 * for the log. Guest data: only a known step is logged as itself. */
static const char *setup_step(const char *s)
{
    static const char *const known[] = {"spec", "streams", "workspace", "copy", "fork", "wait"};
    for (size_t i = 0; s && i < sizeof known / sizeof known[0]; i++)
        if (!strcmp(s, known[i])) return known[i];
    return "other";
}

/* Step "streams": which stream did not connect, from the guest's report. Guest
 * data: only a known name is logged as itself, and numbers only in range
 * (else -1). */
static const char *setup_stream(const char *s)
{
    static const char *const known[] = {"stdout", "stderr", "both"};
    for (size_t i = 0; s && i < sizeof known / sizeof known[0]; i++)
        if (!strcmp(s, known[i])) return known[i];
    return "other";
}

static int64_t setup_num(const ShJsonValue *doc, const char *key, int64_t max)
{
    int64_t n = 0;
    return is_int(sh_json_get(doc, key), &n) && n >= 0 && n <= max ? n : -1;
}

/* What the guest reported in result.json, from the parse worker's summary
 * (never parsed as root). Returns the terminal state, or -1 if there is no
 * complete report. */
static int job_read_result(Job *j, HvVmRef vm, const char *scratch_dir)
{
    char out[800], rp[900];
    snprintf(out, sizeof out, "%s/out-files", scratch_dir);
    hv_rmtree(out);
    static const char *const gpaths[] = {"/result.json"};
    static const char *const gnames[] = {"result.json"};
    static const uint64_t gcaps[] = {JOB_RESULT_MAX};
    HvErr e = {0};
    if (hv_priv_extract(vm, "out", j->dir, gpaths, gnames, gcaps, 1, out, &e) != 0) {
        /* The stable reason only: the detail can hold paths. */
        hv_log("a job's result could not be extracted", "\"job\":\"%s\",\"reason\":\"%s\"", j->id,
               e.reason[0] ? e.reason : "disk_extract");
        hv_err_clear(&e);
        return -1;
    }
    snprintf(rp, sizeof rp, "%s/result.json", out);
    struct stat sb;
    if (lstat(rp, &sb) != 0) {
        hv_log("a job's guest wrote no result", "\"job\":\"%s\"", j->id);
        hv_rmtree(out);
        return -1;
    }
    SHArena *a = NULL;
    ShJsonValue *v = NULL;
    int state = -1;
    if (hv_priv_parse("result", rp, &vm, &a, &v, &e) == 0) {
        const ShJsonValue *valid = sh_json_get(v, "valid");
        const ShJsonValue *doc = sh_json_get(v, "document");
        const char *st = valid && sh_json_type(valid) == SH_JSON_BOOL && valid->u.bool_val
                             ? hv_json_str(v, "status") : NULL;
        int64_t n = 0;
        if (st && !strcmp(st, "exited") && is_int(sh_json_get(doc, "exit_code"), &n) && n >= 0 && n <= 255) {
            state = JS_EXITED;
            j->exit_code = (int)n;
            j->has_exit = 1;
        } else if (st && !strcmp(st, "signalled") && is_int(sh_json_get(doc, "signal"), &n) && n >= 1 &&
                   n <= 128) {
            state = JS_SIGNALLED;
            j->signal_no = (int)n;
            j->has_signal = 1;
        } else if (st && !strcmp(st, "failed")) {
            state = JS_ABORTED;
            snprintf(j->reason, sizeof j->reason, "guest_setup_failed");
            const char *step = setup_step(hv_json_str(doc, "step"));
            if (!strcmp(step, "streams"))
                hv_log("a job's guest could not set it up",
                       "\"job\":\"%s\",\"step\":\"streams\",\"stream\":\"%s\",\"errno_stdout\":%lld,"
                       "\"errno_stderr\":%lld,\"connect_ms_stdout\":%lld,\"connect_ms_stderr\":%lld",
                       j->id, setup_stream(hv_json_str(doc, "stream")),
                       (long long)setup_num(doc, "errno_stdout", 4095), (long long)setup_num(doc, "errno_stderr", 4095),
                       (long long)setup_num(doc, "connect_ms_stdout", 86400000),
                       (long long)setup_num(doc, "connect_ms_stderr", 86400000));
            else
                hv_log("a job's guest could not set it up", "\"job\":\"%s\",\"step\":\"%s\"", j->id, step);
        }
    }
    hv_err_clear(&e);
    if (a) sh_arena_free(a);
    hv_rmtree(out);
    return state;
}

/* The job's declared exports, from /work on its out drive, in the order
 * declared. Each is extracted unprivileged (as the VM's identity), under
 * what is left of export_bytes, then copied into a file of the runner's own
 * and hashed: the runner never reads a guest-owned file it has not opened
 * itself without following a link. Absent: missing. Not a plain file, behind
 * a link, or over what is left: refused. Never changes the outcome. Safe to
 * run again (recovery): it starts from an empty artifacts directory. Reads
 * only what does not change after admission, and fills `art`, not the job:
 * a pool job runs it while the loop may be reading the job. */
static void job_collect_exports(const Job *j, HvVmRef vm, Artifact *art)
{
    char adir[700], tmp[700];
    snprintf(adir, sizeof adir, "%s/artifacts", j->dir);
    snprintf(tmp, sizeof tmp, "%s/export-tmp", j->dir);
    hv_rmtree(adir);
    hv_rmtree(tmp);
    int ok = hv_mkdirs(adir, 0700) == 0;
    uint64_t left = (uint64_t)j->lim[HV_LIM_EXPORT_BYTES];
    for (int k = 0; k < j->nexports; k++) {
        Artifact *a = &art[k];
        memset(a, 0, sizeof *a);
        char gp[300], name[16], got[800], dst[800];
        snprintf(gp, sizeof gp, "/work/%s", j->exports[k]);
        snprintf(name, sizeof name, "%d", k);
        snprintf(got, sizeof got, "%s/%d", tmp, k);
        snprintf(dst, sizeof dst, "%s/%d", adir, k);
        const char *gps[1] = {gp}, *names[1] = {name};
        uint64_t caps[1] = {left};
        HvErr e = {0};
        if (!ok) {
            a->state = ART_REFUSED;
            snprintf(a->reason, sizeof a->reason, "unreadable");
        } else if (hv_priv_extract(vm, "out", j->dir, gps, names, caps, 1, tmp, &e) != 0) {
            a->state = ART_REFUSED;
            snprintf(a->reason, sizeof a->reason, "%s",
                     !strcmp(e.reason, "extract_over_cap")   ? "export_bytes"
                     : !strcmp(e.reason, "extract_not_file") ? "not_a_file"
                                                             : "unreadable");
        } else {
            int in = open(got, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            struct stat sb;
            if (in < 0 && errno == ENOENT) {
                a->state = ART_MISSING;
            } else if (in < 0 || fstat(in, &sb) != 0 || !S_ISREG(sb.st_mode) || (uint64_t)sb.st_size > left) {
                a->state = ART_REFUSED;
                snprintf(a->reason, sizeof a->reason, in >= 0 && S_ISREG(sb.st_mode) ? "export_bytes" : "not_a_file");
            } else {
                int out = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
                char buf[65536];
                ssize_t r = 0;
                uint64_t total = 0;
                while (out >= 0 && (r = read(in, buf, sizeof buf)) > 0) {
                    total += (uint64_t)r;
                    if (total > left || write(out, buf, (size_t)r) != r) {
                        r = -1;
                        break;
                    }
                }
                int closed = out >= 0 ? close(out) : -1;
                uint64_t size = 0;
                if (out < 0 || r < 0 || closed != 0 || hv_sha256_file(dst, a->sha256, &size) != 0 || size != total) {
                    unlink(dst);
                    a->state = ART_REFUSED;
                    snprintf(a->reason, sizeof a->reason, total > left ? "export_bytes" : "unreadable");
                    a->sha256[0] = 0;
                } else {
                    a->state = ART_EXPORTED;
                    a->bytes = total;
                    left -= total;
                }
            }
            if (in >= 0) close(in);
        }
        hv_err_clear(&e);
        hv_rmtree(tmp);
    }
}

typedef struct {
    Job *j;
    Artifact art[EXPORTS_MAX];
} ExportJob;
static void job_export_work(void *ud)
{
    Job *j = ((ExportJob *)ud)->j;
    /* Dev-mode test hook: the job is in `exporting`; nothing is collected yet. */
    if (J.c->test_export_hold_s) sleep((unsigned)J.c->test_export_hold_s);
    job_collect_exports(j, j->vm, ((ExportJob *)ud)->art);
}
static void job_export_done(void *ud)
{
    ExportJob *x = ud;
    Job *j = x->j;
    memcpy(j->art, x->art, sizeof j->art);
    j->collected = 1;
    free(x);
    j->working = 0;
    job_finish(j, j->result, NULL);
}

static void job_extract_work(void *ud)
{
    Job *j = ud;
    /* Dev-mode test hook: the guest has written its result; J5 is not yet. */
    if (J.c->test_job_hold_s) sleep((unsigned)J.c->test_job_hold_s);
    j->result = job_read_result(j, j->vm, j->dir);
}

static void job_extract_done(void *ud)
{
    Job *j = ud;
    j->working = 0;
    int st = j->result;
    if (st < 0) return job_finish(j, JS_ABORTED, "no_result");
    if ((st == JS_EXITED || st == JS_SIGNALLED) && j->nexports > 0 && j->forced < 0) {
        /* The program ended on its own: its declared exports are collected
         * before the outcome is recorded. The outcome is already decided
         * (j->result); exporting never changes it. */
        j->state = JS_EXPORTING;
        job_write(j);
        job_state_event(j);
        ExportJob *x = hv_xcalloc(1, sizeof *x);
        x->j = j;
        j->working = 1;
        if (hv_manager_submit(J.m, job_export_work, job_export_done, x) != 0) {
            free(x);
            j->working = 0;
            j->collected = 1;              /* none collected: each is listed as refused */
            for (int k = 0; k < j->nexports; k++) {
                j->art[k] = (Artifact){ART_REFUSED, 0, "", "unreadable"};
            }
            job_finish(j, st, NULL);
        }
        return;
    }
    job_finish(j, st, st == JS_ABORTED ? j->reason : NULL);
}

static int64_t tree_bytes(const char *path, int depth)
{
    struct stat sb;
    if (depth > 64 || lstat(path, &sb) != 0) return 0;
    if (!S_ISDIR(sb.st_mode)) return S_ISREG(sb.st_mode) ? (int64_t)sb.st_blocks * 512 : 0;
    int64_t n = 0;
    DIR *d = opendir(path);
    struct dirent *de;
    while (d && (de = readdir(d))) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char p[1200];
        if (snprintf(p, sizeof p, "%s/%s", path, de->d_name) >= (int)sizeof p) continue;
        n += tree_bytes(p, depth + 1);
    }
    if (d) closedir(d);
    return n;
}

/* The job's drives and scratch trees: what it held while it ran. Counted
 * into its cleanup receipt. Safe to run again (recovery). */
static void job_reclaim(Job *j)
{
    static const char *const names[] = {"drives", "src-tree", "out-files", "export-tmp", NULL};
    for (int i = 0; names[i]; i++) {
        char p[800];
        snprintf(p, sizeof p, "%s/%s", j->dir, names[i]);
        struct stat sb;
        if (lstat(p, &sb) != 0) continue;
        if (!strcmp(names[i], "drives")) {
            DIR *d = opendir(p);
            struct dirent *de;
            while (d && (de = readdir(d))) j->drives_removed += de->d_name[0] != '.';
            if (d) closedir(d);
        }
        j->bytes_reclaimed += tree_bytes(p, 0);
        hv_rmtree(p);
    }
}

typedef struct { Job *j; } ReclaimJob;
static void job_reclaim_work(void *ud) { job_reclaim(((ReclaimJob *)ud)->j); }
static void job_reclaim_done(void *ud)
{
    ReclaimJob *r = ud;
    Job *j = r->j;
    free(r);
    j->working = 0;
    if (j->delete_op) {
        Op *o = j->delete_op;
        HvReply *rep = j->delete_reply;
        j->delete_op = NULL;
        j->delete_reply = NULL;
        job_delete_now(j, o, rep, "deleted");
    }
}

/* J5: the outcome, recorded; then the VM, its slot and its drives go. */
static void job_finish(Job *j, int state, const char *reason)
{
    if (JS_TERMINAL(j->state)) return;
    if (j->in) {
        j->in->pins--;
        j->in = NULL;
    }
    /* An input expires an hour after its last job ends. */
    for (Input *in = J.inputs; in; in = in->next)
        if (in->owner == j->owner && !strcmp(in->id, j->input)) in->created_ms = hv_now_ms();
    j->state = state;                      /* first: a stop seen while the streams end is too late */
    job_streams_end(j);
    if (reason && !j->reason[0]) snprintf(j->reason, sizeof j->reason, "%s", reason);
    j->ended_at = hv_wall();
    hv_log("a job ended", "\"job\":\"%s\",\"outcome\":\"%s\",\"reason\":\"%s\"", j->id, JS_NAME[state],
           j->reason);
    if (j->timer >= 0) kl_timer_cancel(hv_manager_ev(J.m), j->timer);
    j->timer = -1;
    job_write(j);
    job_end_events(j);                     /* after J5: the end event reports it */
    if (j->vm_started) hv_priv_remove(j->vm);
    j->vm_started = 0;
    if (j->slot >= 0 && !j->fenced) hv_manager_slot_free(J.m, j->slot);
    if (!j->fenced) j->slot = -1;
    if (j->sink) {
        hv_logsink_free(j->sink);
        j->sink = NULL;
    }
    ReclaimJob *r = hv_xcalloc(1, sizeof *r);
    r->j = j;
    j->working = 1;
    if (hv_manager_submit(J.m, job_reclaim_work, job_reclaim_done, r) != 0) {
        job_reclaim(j);
        job_reclaim_done(r);
    }
}

/* Stop a job that has not ended, for a cancel or a delete: the outcome is
 * recorded when its VMM is gone (or at once if it never started). */
static void job_cancel(Job *j)
{
    if (JS_TERMINAL(j->state)) return;
    /* Once the guest has exited its outcome is what it did (or a stop
     * recorded before): a cancel then changes nothing. */
    if (j->vm_exited) return;
    j->cancel_requested = 1;
    job_stop(j, JS_CANCELLED, "cancelled");
    /* Not started yet: the step in flight sees cancel_requested and ends it. */
}

/* ── cleanup ── */

static char *job_cleanup_receipt(Job *j, const char *why, int64_t extra_bytes, int artifacts)
{
    HvJson x;
    hv_json_init(&x);
    ShJsonWriter *w = &x.w;
    sh_json_write_object_start(w);
    sh_json_write_kv_string(w, "reason", why);
    sh_json_write_kv_string(w, "vm", j->fenced ? "fenced" : j->state == JS_UNKNOWN ? "unknown" : "reaped");
    sh_json_write_kv_string(w, "slot", j->fenced ? "fenced" : "freed");
    sh_json_write_kv_int(w, "drives_removed", j->drives_removed);
    sh_json_write_kv_int(w, "bytes_reclaimed", j->bytes_reclaimed + extra_bytes);
    sh_json_write_kv_int(w, "artifacts_removed", artifacts);
    hv_json_kv_fixed(w, "at", hv_wall(), 3);
    sh_json_write_object_end(w);
    return hv_json_take(&x);
}

/* A terminal job's files go; its journal stays, with the cleanup receipt,
 * as long as its operation record (24 hours). */
static void job_clean(Job *j, const char *why)
{
    if (j->cleanup) return;
    hv_evlog_close(&j->ev);
    int64_t bytes = 0;
    DIR *d = opendir(j->dir);
    struct dirent *de;
    while (d && (de = readdir(d))) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..") || !strcmp(de->d_name, "job.json")) continue;
        char p[900];
        snprintf(p, sizeof p, "%s/%s", j->dir, de->d_name);
        bytes += tree_bytes(p, 0);
        struct stat sb;
        if (lstat(p, &sb) == 0 && S_ISDIR(sb.st_mode)) hv_rmtree(p);
        else unlink(p);
    }
    if (d) closedir(d);
    int arts = 0;
    for (int k = 0; j->collected && k < j->nexports; k++) arts += j->art[k].state == ART_EXPORTED;
    j->cleanup = job_cleanup_receipt(j, why, bytes, arts);
    j->cleaned_at = hv_wall();
    ev_wake(j);                            /* none should wait on a terminal job; any get cursor_expired */
    hv_log("a job was cleaned up", "\"job\":\"%s\",\"reason\":\"%s\",\"outcome\":\"%s\"", j->id, why,
           JS_NAME[j->state]);
    job_write(j);
    for (Op *o = J.ops; o; o = o->next) {
        if (o->uid != j->owner || o->state != OP_DONE || strcmp(o->object, j->id) != 0) continue;
        HvOpKind k = hv_op_kind(o->verb);
        if (k == HV_OP_JOB) {
            if (!o->cleanup || o->cleaned <= 0) op_cleaned_with_at(o, hv_strdup(j->cleanup), j->cleaned_at);
        } else if (k == HV_OP_CANCEL || k == HV_OP_DELETE) {
            if (o->cleaned <= 0) {
                double ts = o->finished > j->cleaned_at ? o->finished : j->cleaned_at;
                (void)op_persist_update(o, 0, 0.0, 1, ts, 0, NULL);
            }
        }
    }
}

static char *job_delete_json(const Job *j, const Op *o)
{
    HvJson x;
    hv_json_init(&x);
    sh_json_write_object_start(&x.w);
    sh_json_write_kv_bool(&x.w, "ok", true);
    sh_json_write_kv_string(&x.w, "op", o->op);
    sh_json_write_kv_string(&x.w, "job", j->id);
    sh_json_write_kv_string(&x.w, "state", JS_NAME[j->state]);
    member_raw(&x.w, "cleanup", j->cleanup);
    sh_json_write_object_end(&x.w);
    return hv_json_take(&x);
}

static void job_delete_now(Job *j, Op *o, HvReply *reply, const char *why)
{
    job_clean(j, why);
    char *body = job_delete_json(j, o);
    if (op_finish_job_op(o, 200, hv_strdup(body), j->cleanup != NULL) != 0)
        hv_log("cannot record an operation's outcome", "\"op\":\"%s\"", o->op);
    if (reply) hv_reply_finish(reply, 200, body);
    else free(body);
}

/* ── routes ── */

static ShJsonValue *jobs_body(KlHttpRequest *req, SHArena **a, HvErr *e)
{
    KlHttpBufReader *br = (KlHttpBufReader *)req->body_reader;
    ShJsonValue *v = br && br->len ? hv_json_parse(br->data, br->len, a) : NULL;
    if (!v || sh_json_type(v) != SH_JSON_OBJECT) {
        hv_err_set(e, HV_USAGE, "bad_json", "the request body must be a JSON object");
        return NULL;
    }
    return v;
}

/* Protocol (body), op id and digest; then replay/conflict if the op already
 * exists (returns 1). Returns 0 for a new op with op_out and digest copied
 * into caller-owned buffers (independent of the JSON arena), or -1 on error.
 * Replay always succeeds regardless of quota. */
static int op_parse_or_replay(KlHttpRequest *req, KlHttpResponse *res, ShJsonValue *v, uid_t uid,
                              const char *verb, char op_out[OP_MAX + 1], char digest[72], HvErr *e)
{
    const char *bp = hv_json_str(v, "protocol");
    const char *hp = kl_http_request_header(req, PROTO_HDR);
    const char *op = hv_json_str(v, "op");
    if (!bp || !hp || strcmp(bp, hp))
        hv_err_set(e, HV_USAGE, "unsupported_protocol", "the body's protocol must match %s", PROTO_HDR);
    else if (!valid_op(op))
        hv_err_set(e, HV_USAGE, "bad_field", "op must be %d to %d characters of A-Za-z0-9_-", OP_MIN, OP_MAX);
    else if (request_digest(verb, v, digest) != 0)
        hv_err_set(e, HV_USAGE, "bad_json", "the request repeats a key");
    if (e->code) return -1;
    Op *o = op_find(uid, op);
    if (o) {
        replay(res, o, verb, digest);
        return 1;
    }
    snprintf(op_out, OP_MAX + 1, "%s", op);
    return 0;
}

static int op_create_j1(uid_t uid, const char *op, const char *verb, const char *digest,
                        const char *object, Op **out, HvErr *e)
{
    Op *o = hv_xcalloc(1, sizeof *o);
    o->uid = uid;
    snprintf(o->op, sizeof o->op, "%s", op);
    snprintf(o->verb, sizeof o->verb, "%s", verb);
    snprintf(o->digest, sizeof o->digest, "%s", digest);
    snprintf(o->object, sizeof o->object, "%s", object);
    o->state = OP_PENDING;
    o->created = hv_wall();
    if (op_write(o) != 0) {            /* J1 */
        op_free(o);
        hv_err_set(e, HV_FAILED, "journal", "cannot record the operation");
        return -1;
    }
    o->next = J.ops;
    J.ops = o;
    *out = o;
    return 0;
}

/* Protocol (body), op id and digest; then the operation: a replay or a
 * conflict is answered here (returns 1), a new one gets J1 (*out). */
static int op_begin(KlHttpRequest *req, KlHttpResponse *res, ShJsonValue *v, uid_t uid, const char *verb,
                    const char *object, Op **out, HvErr *e)
{
    char op[OP_MAX + 1];
    char digest[72];
    int rc = op_parse_or_replay(req, res, v, uid, verb, op, digest, e);
    if (rc != 0) return rc;
    int lim = ops_limit_max();
    int cur = ops_of(uid);
    int obl = jobs_retirement_obligations(uid);
    if (hv_op_quota_decide(hv_op_kind(verb), cur, obl, lim, 0) != HV_OP_QUOTA_ALLOW) {
        hv_err_set(e, HV_BUSY, "over_quota",
                   "you have %d operation records and %d reserved for job retirement (limit %d)",
                   cur, obl, lim);
        return -1;
    }
    return op_create_j1(uid, op, verb, digest, object, out, e);
}

/* POST /v1/jobs: checks 1 to 8 again (capacity can change after staging),
 * the input's binding, one active job per user and a free slot, all before
 * anything is allocated. Answers 202 at J2 and never waits for the job. */
static void h_jobs(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    static const char VERB[] = "POST /v1/jobs";
    HvErr e = {0};
    uid_t uid;
    gid_t gid;
    SHArena *a = NULL;
    if (front(req, &uid, &gid, &e) != 0 || no_query(req, &e) != 0) return respond_err(res, &e);
    ShJsonValue *v = jobs_body(req, &a, &e);
    if (!v) {
        if (a) sh_arena_free(a);
        return respond_err(res, &e);
    }
    char id[32];
    hv_random_id("j-", id, sizeof id);
    Op *o = NULL;
    int rc = op_begin(req, res, v, uid, VERB, id, &o, &e);
    if (rc != 0) {
        sh_arena_free(a);
        if (rc < 0) respond_err(res, &e);
        return;
    }
    JobReq r;
    int64_t eff[HV_LIM_VALUED];
    Input *in = NULL;
    int slot = -1;
    if (job_shape(v, &r, &e) == 0 &&
        hv_admit_limits(&J.facts, &J.table, r.lim.req, r.lim.req_set, r.lim.mandatory, eff, &e) == 0) {
        if (!J.facts.jobs)
            hv_err_set(&e, HV_USAGE, "unsupported_profile",
                       "profile %s: this host's backend does not run jobs yet", r.lim.profile->name);
        else if (J.image_state < 0)
            hv_err_set(&e, HV_USAGE, "unsupported_profile",
                       "profile %s: the build image does not match its pin", r.lim.profile->name);
        else if (jobs_active_of(uid) >= JOBS_ACTIVE_PER_USER)
            hv_err_set(&e, HV_BUSY, "over_quota", "you have %d active job (limit %d)", jobs_active_of(uid),
                       JOBS_ACTIVE_PER_USER);
        else if ((in = job_input(uid, &r, eff, &e)) == NULL)
            ;
        else if (hv_manager_vms_total(J.m) >= J.c->limits.max_runs ||
                 (slot = hv_manager_slot_alloc(J.m)) < 0)
            hv_err_set(&e, HV_BUSY, "no_slots", "no free VM slot; retry later with a new op");
    }
    sh_arena_free(a);
    if (e.code) {
        op_fail(o, &e);
        return respond_err(res, &e);
    }
    Job *j = hv_xcalloc(1, sizeof *j);
    snprintf(j->id, sizeof j->id, "%s", id);
    j->owner = uid;
    snprintf(j->op, sizeof j->op, "%s", o->op);
    hv_state(J.c, j->dir, sizeof j->dir, "jobs", j->id);
    j->profile = r.lim.profile;
    j->rule = r.rule;
    memcpy(j->env, r.env, sizeof j->env);
    memcpy(j->lim, eff, sizeof j->lim);
    memcpy(j->mandatory, r.lim.mandatory, sizeof j->mandatory);
    memcpy(j->exports, r.exports, sizeof j->exports);
    j->nexports = r.nexports;
    snprintf(j->input, sizeof j->input, "%s", in->id);
    snprintf(j->manifest, sizeof j->manifest, "%s", in->manifest);
    j->state = JS_ADMITTED;
    j->slot = slot;
    j->timer = -1;
    j->flush_timer = -1;
    j->ev.fd = -1;
    j->forced = -1;
    j->admitted_at = hv_wall();
    j->receipt = job_receipt(j);
    char evp[700];
    snprintf(evp, sizeof evp, "%s/events", j->dir);
    /* J2: the job, then the operation. A crash between the two leaves a job
     * whose operation recovery completes, so a retry still finds it. The
     * event log exists from the start: its first event is the admission. */
    if (hv_mkdirs(j->dir, 0711) != 0 || chmod(j->dir, 0711) != 0 || hv_evlog_open(&j->ev, evp, 1) != 0 ||
        job_write(j) != 0) {
        hv_evlog_close(&j->ev);
        hv_rmtree(j->dir);
        hv_manager_slot_free(J.m, slot);
        free(j->receipt);
        free(j);
        hv_err_set(&e, HV_FAILED, "journal", "cannot record the job");
        op_fail(o, &e);
        return respond_err(res, &e);
    }
    j->next = J.jobs;
    J.jobs = j;
    job_state_event(j);
    if (op_finish(o, OP_DONE, 202, hv_strdup(j->receipt)) != 0)
        hv_log("cannot record an operation's outcome; recovery completes it", "\"op\":\"%s\"", o->op);
    {
        char lp[700];
        snprintf(lp, sizeof lp, "%s/console.log", j->dir);
        j->sink = hv_logsink_new(hv_manager_ev(J.m), lp, (uint64_t)J.c->vm.max_log_mib << 20);
    }
    j->in = in;
    in->pins++;
    respond(res, 202, hv_strdup(j->receipt));
    j->working = 1;
    if (hv_manager_submit(J.m, job_prep_work, job_prep_done, j) != 0) {
        j->working = 0;
        job_finish(j, JS_ABORTED, "busy");
    }
}

static int job_param(KlHttpRequest *req, char *out, size_t n)
{
    size_t l = 0;
    const char *v = kl_http_request_param(req, "id", &l);
    if (!v || l == 0 || l >= n) return -1;
    memcpy(out, v, l);
    out[l] = 0;
    if (strncmp(out, "j-", 2) || l < 3) return -1;
    for (size_t i = 2; i < l; i++)
        if (!((out[i] >= '0' && out[i] <= '9') || (out[i] >= 'a' && out[i] <= 'f'))) return -1;
    return 0;
}

static void h_job_get(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvErr e = {0};
    uid_t uid;
    gid_t gid;
    if (front(req, &uid, &gid, &e) != 0 || no_query(req, &e) != 0) return respond_err(res, &e);
    char id[32];
    Job *j = job_param(req, id, sizeof id) == 0 ? job_find(id, uid) : NULL;
    if (!j) {
        hv_err_set(&e, HV_NOT_FOUND, "not_found", "no such job");
        return respond_err(res, &e);
    }
    respond(res, 200, job_json(j));
}

/* A strict query: only the keys named, each at most once, each a decimal
 * integer in [0, max]. */
static int query_ints(KlHttpRequest *req, const char *const *keys, int64_t *vals, const int64_t *max, HvErr *e)
{
    char q[256];
    int seen[4] = {0};
    if (!req->query || !req->query_len) return 0;
    if (req->query_len >= sizeof q) goto bad;
    memcpy(q, req->query, req->query_len);
    q[req->query_len] = 0;
    char *save = NULL;
    for (char *t = strtok_r(q, "&", &save); t; t = strtok_r(NULL, "&", &save)) {
        char *eq = strchr(t, '=');
        if (!eq) goto bad;
        *eq = 0;
        int k = 0;
        while (keys[k] && strcmp(keys[k], t)) k++;
        if (!keys[k] || seen[k]++) goto bad;
        const char *d = eq + 1;
        if (!*d || strlen(d) > 18) goto bad;
        int64_t n = 0;
        for (; *d; d++) {
            if (*d < '0' || *d > '9') goto bad;
            n = n * 10 + (*d - '0');
        }
        if (n > max[k]) goto bad;
        vals[k] = n;
    }
    return 0;
bad:
    hv_err_set(e, HV_USAGE, "bad_query", "unknown, repeated or malformed query parameter");
    return -1;
}

/* GET /v1/jobs/{j}/output/{stdout|stderr}?offset=N&max=M: the bytes one
 * stream kept, from a byte offset. Each stream is a file that only grows,
 * to at most its cap, and stays until the job is cleaned up: a client that
 * resumes at the `next` it was given gets the following bytes, with no gap
 * and nothing twice, however late it comes back. `complete` says nothing
 * more will be kept. */
static void h_job_output(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvErr e = {0};
    uid_t uid;
    gid_t gid;
    if (front(req, &uid, &gid, &e) != 0) return respond_err(res, &e);
    static const char *const keys[] = {"offset", "max", NULL};
    int64_t vals[2] = {0, OUTPUT_READ_DEFAULT};
    static const int64_t maxs[2] = {INT64_C(1) << 40, OUTPUT_READ_MAX};
    if (query_ints(req, keys, vals, maxs, &e) != 0) return respond_err(res, &e);
    char id[32];
    Job *j = job_param(req, id, sizeof id) == 0 ? job_find(id, uid) : NULL;
    size_t sl = 0;
    const char *sn = kl_http_request_param(req, "stream", &sl);
    int k = sn && sl == 6 && !memcmp(sn, "stdout", 6) ? 0 : sn && sl == 6 && !memcmp(sn, "stderr", 6) ? 1 : -1;
    if (!j || k < 0) {
        hv_err_set(&e, HV_NOT_FOUND, "not_found", j ? "no such stream" : "no such job");
        return respond_err(res, &e);
    }
    if (j->cleanup) {
        hv_err_set(&e, HV_NOT_FOUND, "cursor_expired", "the job's output was removed when it was cleaned up");
        return respond_err(res, &e);
    }
    uint64_t size = out_bytes(j, k), off = (uint64_t)vals[0];
    if (off > size) {
        hv_err_set(&e, HV_USAGE, "bad_offset", "offset %llu is past the %llu bytes kept", (unsigned long long)off,
                   (unsigned long long)size);
        return respond_err(res, &e);
    }
    size_t want = (size_t)(size - off < (uint64_t)vals[1] ? size - off : (uint64_t)vals[1]);
    unsigned char *buf = hv_xcalloc(1, want + 1);
    size_t got = 0;
    if (want) {
        char p[700];
        snprintf(p, sizeof p, "%s/%s", j->dir, STREAM_NAME[k]);
        int fd = open(p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        while (fd >= 0 && got < want) {
            ssize_t r = pread(fd, buf + got, want - got, (off_t)(off + got));
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) break;
            got += (size_t)r;
        }
        if (fd >= 0) close(fd);
        if (got < want) {
            free(buf);
            hv_err_set(&e, HV_FAILED, "output_unreadable", "cannot read the job's %s", STREAM_NAME[k]);
            return respond_err(res, &e);
        }
    }
    char *b64 = hv_base64(buf, got);
    free(buf);
    HvJson x;
    hv_json_init(&x);
    ShJsonWriter *w = &x.w;
    sh_json_write_object_start(w);
    sh_json_write_kv_bool(w, "ok", true);
    sh_json_write_kv_string(w, "job", j->id);
    sh_json_write_kv_string(w, "stream", STREAM_NAME[k]);
    sh_json_write_kv_int(w, "offset", (int64_t)off);
    sh_json_write_kv_int(w, "next", (int64_t)(off + got));
    sh_json_write_kv_string(w, "data", b64);
    sh_json_write_kv_int(w, "bytes", (int64_t)size);
    sh_json_write_kv_int(w, "truncated", (int64_t)out_trunc(j, k));
    sh_json_write_kv_bool(w, "complete", JS_TERMINAL(j->state) || (j->sp[k] && hv_spool_ended(j->sp[k])));
    sh_json_write_kv_string(w, "state", JS_NAME[j->state]);
    sh_json_write_object_end(w);
    free(b64);
    respond(res, 200, hv_json_take(&x));
}

/* GET /v1/jobs/{j}/events?after=N&wait_ms=W: the events after seq N, in
 * order. With wait_ms and nothing new, the reply waits until there is
 * something, the job ends, or the wait is over (then `events` is empty).
 * Disconnecting changes nothing for the job. Events are kept until the job
 * is cleaned up; after that the cursor is expired. */
static void h_job_events(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvErr e = {0};
    uid_t uid;
    gid_t gid;
    if (front(req, &uid, &gid, &e) != 0) return respond_err(res, &e);
    static const char *const keys[] = {"after", "wait_ms", NULL};
    int64_t vals[2] = {0, 0};
    static const int64_t maxs[2] = {HV_EVLOG_MAX, EVENTS_WAIT_MAX};
    if (query_ints(req, keys, vals, maxs, &e) != 0) return respond_err(res, &e);
    char id[32];
    Job *j = job_param(req, id, sizeof id) == 0 ? job_find(id, uid) : NULL;
    if (!j) {
        hv_err_set(&e, HV_NOT_FOUND, "not_found", "no such job");
        return respond_err(res, &e);
    }
    uint32_t after = (uint32_t)vals[0];
    /* Wait only for a job that can still have events, on a valid cursor
     * with nothing after it. */
    int wait = vals[1] > 0 && !j->cleanup && j->ev.fd >= 0 && !j->ev.ended && after == j->ev.n &&
               J.waiters < EVENT_WAITERS_MAX;
    EvWaiter *w = NULL;
    if (wait) {
        w = hv_xcalloc(1, sizeof *w);
        w->r = hv_reply_suspend(J.m, req, PROTO_HDR, PROTO);
        if (!w->r) {
            free(w);
            w = NULL;
        }
    }
    if (!w) {
        char *b = events_json(j, after, &e);
        if (!b) return respond_err(res, &e);
        return respond(res, 200, b);
    }
    w->after = after;
    w->deadline = hv_now_ms() + (uint64_t)vals[1];
    w->next = j->waiters;
    j->waiters = w;
    J.waiters++;
    ev_service();
}

static int hexv(char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

/* GET /v1/jobs/{j}/artifacts/{name}: the bytes of one exported file, with
 * Content-Length and X-Hull-VM-SHA256. {name} is the declared export path,
 * percent-encoded as one segment (`/` as %2F). Served from the runner's own
 * copy, never from the guest's drive. */
static void h_job_artifact(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvErr e = {0};
    uid_t uid;
    gid_t gid;
    if (front(req, &uid, &gid, &e) != 0) return respond_err(res, &e);
    char id[32], name[256];
    Job *j = job_param(req, id, sizeof id) == 0 ? job_find(id, uid) : NULL;
    size_t rl = 0, n = 0;
    const char *raw = kl_http_request_param(req, "name", &rl);
    int bad = !raw || rl == 0;
    for (size_t i = 0; !bad && i < rl; i++) {
        int c = (unsigned char)raw[i];
        if (c == '%') {
            int h = i + 2 < rl ? hexv(raw[i + 1]) : -1, l = i + 2 < rl ? hexv(raw[i + 2]) : -1;
            if (h < 0 || l < 0) bad = 1;
            c = h * 16 + l;
            i += 2;
        }
        if (bad || c == 0 || n + 1 >= sizeof name) bad = 1;
        else name[n++] = (char)c;
    }
    name[bad ? 0 : n] = 0;
    int k = -1;
    for (int i = 0; j && !bad && i < j->nexports; i++)
        if (!strcmp(j->exports[i], name)) k = i;
    if (!j || k < 0) {
        hv_err_set(&e, HV_NOT_FOUND, "not_found", j ? "the job declared no such export" : "no such job");
        return respond_err(res, &e);
    }
    if (j->cleanup) {
        hv_err_set(&e, HV_NOT_FOUND, "artifact_removed", "the job's artifacts were removed when it was cleaned up");
        return respond_err(res, &e);
    }
    if (!j->collected) {
        hv_err_set(&e, JS_TERMINAL(j->state) ? HV_NOT_FOUND : HV_BUSY,
                   JS_TERMINAL(j->state) ? "not_exported" : "not_ready",
                   JS_TERMINAL(j->state) ? "the job's exports were not collected (it did not end on its own)"
                                         : "the job has not finished exporting");
        return respond_err(res, &e);
    }
    const Artifact *a = &j->art[k];
    if (a->state != ART_EXPORTED) {
        hv_err_set(&e, HV_NOT_FOUND, "not_exported", "%s was %s%s%s", j->exports[k], ART_NAME[a->state],
                   a->state == ART_REFUSED ? ": " : "", a->state == ART_REFUSED ? a->reason : "");
        return respond_err(res, &e);
    }
    char p[700];
    snprintf(p, sizeof p, "%s/artifacts/%d", j->dir, k);
    int fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat sb;
    if (fd < 0 || fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode) || (uint64_t)sb.st_size != a->bytes) {
        if (fd >= 0) close(fd);
        hv_err_set(&e, HV_FAILED, "artifact_unreadable", "cannot read %s", j->exports[k]);
        return respond_err(res, &e);
    }
    kl_http_response_status(res, 200);
    kl_http_response_header(res, "Content-Type", "application/octet-stream");
    kl_http_response_header(res, PROTO_HDR, PROTO);
    kl_http_response_header(res, "X-Hull-VM-SHA256", a->sha256);
    kl_http_response_file(res, fd, a->bytes);
}

/* POST /v1/jobs/{j}/cancel: records intent; the outcome is the job's
 * terminal state. Idempotent, with op. */
static void h_job_cancel(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvErr e = {0};
    uid_t uid;
    gid_t gid;
    SHArena *a = NULL;
    if (front(req, &uid, &gid, &e) != 0 || no_query(req, &e) != 0) return respond_err(res, &e);
    char id[32] = "", verb[64];
    int idok = job_param(req, id, sizeof id) == 0;
    snprintf(verb, sizeof verb, "POST /v1/jobs/%s/cancel", idok ? id : "?");
    ShJsonValue *v = jobs_body(req, &a, &e);
    if (!v) {
        if (a) sh_arena_free(a);
        return respond_err(res, &e);
    }
    char op_id[OP_MAX + 1];
    char digest[72];
    int rc = op_parse_or_replay(req, res, v, uid, verb, op_id, digest, &e);
    if (rc != 0) {
        sh_arena_free(a);
        if (rc < 0) respond_err(res, &e);
        return;
    }
    int lim = ops_limit_max();
    int cur = ops_of(uid);
    int obl = jobs_retirement_obligations(uid);
    int bad_shape = v->u.object_val.count != 2;
    Job *j = (!bad_shape && idok) ? job_find(id, uid) : NULL;
    Op *o = NULL;
    if (hv_op_quota_decide(HV_OP_CANCEL, cur, obl, lim, 0) == HV_OP_QUOTA_ALLOW) {
        if (op_create_j1(uid, op_id, verb, digest, idok ? id : "", &o, &e) != 0) {
            sh_arena_free(a);
            return respond_err(res, &e);
        }
        sh_arena_free(a);
        if (bad_shape) hv_err_set(&e, HV_USAGE, "bad_field", "a cancel carries only protocol and op");
        else if (!j) hv_err_set(&e, HV_NOT_FOUND, "not_found", "no such job");
        if (e.code) {
            op_fail(o, &e);
            return respond_err(res, &e);
        }
    } else {
        /* At or above obligation-aware admission headroom: validate shape,
         * ownership and retirement eligibility BEFORE creating any J1 record so
         * unauthorized or redundant requests consume zero reserved slots. */
        sh_arena_free(a);
        if (bad_shape) {
            hv_err_set(&e, HV_USAGE, "bad_field", "a cancel carries only protocol and op");
            return respond_err(res, &e);
        }
        if (!j) {
            hv_err_set(&e, HV_NOT_FOUND, "not_found", "no such job");
            return respond_err(res, &e);
        }
        int retirable = !JS_TERMINAL(j->state) && !j->cancel_requested && j->delete_op == NULL;
        HvOpQuotaDecision qd = hv_op_quota_decide(HV_OP_CANCEL, cur, obl, lim, retirable);
        if (qd != HV_OP_QUOTA_ALLOW_RESERVE) {
            hv_err_set(&e, HV_BUSY, "over_quota",
                       "you have %d operation records and %d reserved for job retirement (limit %d)",
                       cur, obl, lim);
            return respond_err(res, &e);
        }
        if (op_create_j1(uid, op_id, verb, digest, id, &o, &e) != 0) return respond_err(res, &e);
    }
    int was_terminal = JS_TERMINAL(j->state);
    job_cancel(j);
    HvJson x;
    hv_json_init(&x);
    sh_json_write_object_start(&x.w);
    sh_json_write_kv_bool(&x.w, "ok", true);
    sh_json_write_kv_string(&x.w, "op", o->op);
    sh_json_write_kv_string(&x.w, "job", j->id);
    sh_json_write_kv_string(&x.w, "cancel", was_terminal ? "already_terminal" : "requested");
    sh_json_write_object_end(&x.w);
    char *body = hv_json_take(&x);
    if (op_finish_job_op(o, 202, hv_strdup(body), j->cleanup != NULL) != 0)
        hv_log("cannot record an operation's outcome", "\"op\":\"%s\"", o->op);
    respond(res, 202, body);
}

/* DELETE /v1/jobs/{j}: cancels a job that has not ended, removes its files,
 * and returns the cleanup receipt once all of it is gone. Idempotent, with
 * op; a job already cleaned returns its receipt again. */
static void h_job_delete(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvErr e = {0};
    uid_t uid;
    gid_t gid;
    SHArena *a = NULL;
    if (front(req, &uid, &gid, &e) != 0 || no_query(req, &e) != 0) return respond_err(res, &e);
    char id[32] = "", verb[64];
    int idok = job_param(req, id, sizeof id) == 0;
    snprintf(verb, sizeof verb, "DELETE /v1/jobs/%s", idok ? id : "?");
    ShJsonValue *v = jobs_body(req, &a, &e);
    if (!v) {
        if (a) sh_arena_free(a);
        return respond_err(res, &e);
    }
    char op_id[OP_MAX + 1];
    char digest[72];
    int rc = op_parse_or_replay(req, res, v, uid, verb, op_id, digest, &e);
    if (rc != 0) {
        sh_arena_free(a);
        if (rc < 0) respond_err(res, &e);
        return;
    }
    int lim = ops_limit_max();
    int cur = ops_of(uid);
    int obl = jobs_retirement_obligations(uid);
    int bad_shape = v->u.object_val.count != 2;
    Job *j = (!bad_shape && idok) ? job_find(id, uid) : NULL;
    Op *o = NULL;
    if (hv_op_quota_decide(HV_OP_DELETE, cur, obl, lim, 0) == HV_OP_QUOTA_ALLOW) {
        if (op_create_j1(uid, op_id, verb, digest, idok ? id : "", &o, &e) != 0) {
            sh_arena_free(a);
            return respond_err(res, &e);
        }
        sh_arena_free(a);
        if (bad_shape) hv_err_set(&e, HV_USAGE, "bad_field", "a delete carries only protocol and op");
        else if (!j) hv_err_set(&e, HV_NOT_FOUND, "not_found", "no such job");
        else if (j->delete_op) hv_err_set(&e, HV_BUSY, "busy", "a delete of this job is in progress");
        if (e.code) {
            op_fail(o, &e);
            return respond_err(res, &e);
        }
    } else {
        /* At or above obligation-aware admission headroom: validate shape,
         * ownership and retirement eligibility BEFORE creating any J1 record so
         * unauthorized or redundant requests consume zero reserved slots. */
        sh_arena_free(a);
        if (bad_shape) {
            hv_err_set(&e, HV_USAGE, "bad_field", "a delete carries only protocol and op");
            return respond_err(res, &e);
        }
        if (!j) {
            hv_err_set(&e, HV_NOT_FOUND, "not_found", "no such job");
            return respond_err(res, &e);
        }
        if (j->delete_op) {
            hv_err_set(&e, HV_BUSY, "busy", "a delete of this job is in progress");
            return respond_err(res, &e);
        }
        int retirable = j->cleanup == NULL;
        HvOpQuotaDecision qd = hv_op_quota_decide(HV_OP_DELETE, cur, obl, lim, retirable);
        if (qd != HV_OP_QUOTA_ALLOW_RESERVE) {
            hv_err_set(&e, HV_BUSY, "over_quota",
                       "you have %d operation records and %d reserved for job retirement (limit %d)",
                       cur, obl, lim);
            return respond_err(res, &e);
        }
        if (op_create_j1(uid, op_id, verb, digest, id, &o, &e) != 0) return respond_err(res, &e);
    }
    if (JS_TERMINAL(j->state) && !j->working) {
        char *body;
        job_clean(j, "deleted");
        body = job_delete_json(j, o);
        if (op_finish_job_op(o, 200, hv_strdup(body), j->cleanup != NULL) != 0)
            hv_log("cannot record an operation's outcome", "\"op\":\"%s\"", o->op);
        return respond(res, 200, body);
    }
    /* Not ended yet, or its drives are still being reclaimed: answered when
     * they are (job_reclaim_done). */
    j->delete_op = o;
    j->delete_reply = hv_reply_suspend(J.m, req, PROTO_HDR, PROTO);
    if (!j->delete_reply) respond(res, 202, op_json(o));   /* pending: GET /v1/operations follows it */
    job_cancel(j);
}

/* ── lifecycle ──────────────────────────────────────────────────────────── */

static char *cleanup_note_at(const char *kind, const char *reason, int64_t bytes, double at)
{
    HvJson j;
    hv_json_init(&j);
    sh_json_write_object_start(&j.w);
    sh_json_write_kv_string(&j.w, "reason", reason);
    sh_json_write_kv_string(&j.w, kind, "removed");
    if (bytes >= 0) sh_json_write_kv_int(&j.w, "bytes_reclaimed", bytes);
    hv_json_kv_fixed(&j.w, "at", at, 3);
    sh_json_write_object_end(&j.w);
    return hv_json_take(&j);
}

static int op_cleaned_with_at(Op *o, char *note /* taken */, double at)
{
    double ts = at > 0.0 ? at : hv_wall();
    return op_persist_update(o, 0, 0.0, 1, ts, 1, note);
}

static int op_cleaned_at(Op *o, const char *kind, const char *reason, int64_t bytes, double at)
{
    double ts = at > 0.0 ? at : hv_wall();
    return op_cleaned_with_at(o, cleanup_note_at(kind, reason, bytes, ts), ts);
}

void hv_jobs_gc_at(uint64_t now_ms, double wall_s)
{
    double keep = record_keep_s();
    int64_t keep_ms = (int64_t)llround(keep * 1000.0);
    int64_t wall_ms = ts_to_ms(wall_s);
    for (Input **pp = &J.inputs; *pp;) {
        Input *in = *pp;
        if (in->pins == 0 && now_ms - in->created_ms > INPUT_TTL_MS) {
            *pp = in->next;
            remove_tree(in->dir);
            Op *o = op_find(in->owner, in->op);
            if (o) op_cleaned_at(o, "input", "expired", in->bytes, wall_s);
            hv_files_free(&in->set);
            free(in);
        } else {
            pp = &in->next;
        }
    }
    for (Job **pp = &J.jobs; *pp;) {
        Job *j = *pp;
        if (JS_TERMINAL(j->state) && !j->working && !j->delete_op) {
            if (!j->cleanup && wall_s - j->ended_at > JOB_RETENTION_S) job_clean(j, "expired");
            if (j->cleanup && j->cleaned_at > 0 && wall_s - j->cleaned_at > keep && !j->fenced && !j->waiters) {
                *pp = j->next;
                hv_evlog_close(&j->ev);
                hv_rmtree(j->dir);
                free(j->vm_record);
                free(j->receipt);
                free(j->cleanup);
                free(j);
                continue;
            }
        }
        pp = &j->next;
    }
    for (Op **pp = &J.ops; *pp;) {
        Op *o = *pp;
        if (hv_op_gc_expired((HvOpState)o->state, ts_to_ms(o->finished), ts_to_ms(o->cleaned),
                             wall_ms, keep_ms)) {
            *pp = o->next;
            char p[900];
            if (op_path(o, p, sizeof p, 0) == 0) unlink(p);
            op_free(o);
        } else {
            pp = &o->next;
        }
    }
}

void hv_jobs_gc(void)
{
    hv_jobs_gc_at(hv_now_ms(), hv_wall());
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
        o->created = clean_ts(sh_json_as_double(sh_json_get(v, "created"), 0));
        o->finished = clean_ts(sh_json_as_double(sh_json_get(v, "finished"), 0));
        o->cleaned = clean_ts(sh_json_as_double(sh_json_get(v, "cleaned"), 0));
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

/* ── recovery ── */

static Job *job_load(const char *dir, const char *name)
{
    char p[900];
    snprintf(p, sizeof p, "%s/%s/job.json", dir, name);
    char *t = NULL;
    size_t n = 0;
    if (hv_read_file(p, 1u << 20, &t, &n) != 0) return NULL;
    SHArena *a = NULL;
    ShJsonValue *v = hv_json_parse(t, n, &a);
    free(t);
    Job *j = NULL;
    const char *id = v ? hv_json_str(v, "job") : NULL, *op = v ? hv_json_str(v, "op") : NULL;
    const char *st = v ? hv_json_str(v, "state") : NULL, *prof = v ? hv_json_str(v, "profile") : NULL;
    const char *input = v ? hv_json_str(v, "input") : NULL, *man = v ? hv_json_str(v, "manifest") : NULL;
    int64_t owner = -1, rule = -1, slot = -1;
    int state = -1;
    for (int i = 0; st && i < JS_COUNT; i++)
        if (!strcmp(st, JS_NAME[i])) state = i;
    const Profile *pr = profile_named(prof);
    if (!v || !id || strcmp(id, name) || !op || !valid_op(op) || state < 0 || !pr || !input || !man ||
        strlen(input) >= sizeof j->input || strlen(man) >= sizeof j->manifest ||
        !is_int(sh_json_get(v, "owner"), &owner) || owner < 0 || !is_int(sh_json_get(v, "rule"), &rule) ||
        rule < 0 || rule > 1 || !is_int(sh_json_get(v, "slot"), &slot)) {
        if (a) sh_arena_free(a);
        return NULL;
    }
    j = hv_xcalloc(1, sizeof *j);
    snprintf(j->id, sizeof j->id, "%s", id);
    j->owner = (uid_t)owner;
    snprintf(j->op, sizeof j->op, "%s", op);
    snprintf(j->dir, sizeof j->dir, "%s/%s", dir, name);
    j->profile = pr;
    j->rule = (int)rule;
    snprintf(j->input, sizeof j->input, "%s", input);
    snprintf(j->manifest, sizeof j->manifest, "%s", man);
    j->state = state;
    j->slot = (int)slot;
    j->timer = -1;
    j->flush_timer = -1;
    j->ev.fd = -1;
    j->forced = -1;
    const ShJsonValue *fv = sh_json_get(v, "fenced");
    j->fenced = fv && sh_json_type(fv) == SH_JSON_BOOL && fv->u.bool_val;
    const ShJsonValue *env = sh_json_get(v, "env");
    for (int k = 0; k < 3; k++) {
        const char *ev = env ? hv_json_str(env, pr->env[k]) : NULL;
        if (ev && env_value_ok(ev)) snprintf(j->env[k], sizeof j->env[k], "%s", ev);
    }
    const ShJsonValue *lim = sh_json_get(v, "limits");
    for (int k = 0; k < HV_LIM_VALUED; k++) {
        int64_t x = 0;
        if (lim && is_int(sh_json_get(lim, hv_limit_name(k)), &x)) j->lim[k] = x;
    }
    const ShJsonValue *man_l = sh_json_get(v, "mandatory");
    for (size_t k = 0; man_l && sh_json_type(man_l) == SH_JSON_ARRAY && k < man_l->u.array_val.count; k++) {
        int idx = hv_limit_index(sh_json_as_string(man_l->u.array_val.items[k], ""));
        if (idx >= 0) j->mandatory[idx] = 1;
    }
    const ShJsonValue *xs = sh_json_get(v, "exports");
    for (size_t k = 0; xs && sh_json_type(xs) == SH_JSON_ARRAY && k < xs->u.array_val.count &&
                       j->nexports < EXPORTS_MAX; k++) {
        const char *x = sh_json_as_string(xs->u.array_val.items[k], "");
        if (export_ok(x)) snprintf(j->exports[j->nexports++], sizeof j->exports[0], "%s", x);
    }
    const ShJsonValue *cv = sh_json_get(v, "collected");
    const ShJsonValue *av = sh_json_get(v, "artifacts");
    if (cv && sh_json_type(cv) == SH_JSON_BOOL && cv->u.bool_val && av && sh_json_type(av) == SH_JSON_ARRAY &&
        av->u.array_val.count == (size_t)j->nexports) {
        j->collected = 1;
        for (int k = 0; k < j->nexports; k++) {
            const ShJsonValue *it = av->u.array_val.items[k];
            const char *nm = hv_json_str(it, "name"), *as = hv_json_str(it, "state");
            const char *sha = hv_json_str(it, "sha256"), *ar = hv_json_str(it, "reason");
            int64_t b = 0;
            Artifact *x = &j->art[k];
            x->state = ART_REFUSED;
            snprintf(x->reason, sizeof x->reason, "unreadable");
            if (!nm || strcmp(nm, j->exports[k]) || !as) continue;
            if (!strcmp(as, "missing")) {
                x->state = ART_MISSING;
                x->reason[0] = 0;
            } else if (!strcmp(as, "exported") && sha && strlen(sha) == 64 && is_int(sh_json_get(it, "bytes"), &b) &&
                       b >= 0) {
                x->state = ART_EXPORTED;
                x->bytes = (uint64_t)b;
                snprintf(x->sha256, sizeof x->sha256, "%s", sha);
                x->reason[0] = 0;
            } else if (!strcmp(as, "refused") && ar) {
                snprintf(x->reason, sizeof x->reason, "%s", ar);
            }
        }
    }
    const char *rs = hv_json_str(v, "reason");
    if (rs) snprintf(j->reason, sizeof j->reason, "%s", rs);
    int64_t x = 0;
    if (is_int(sh_json_get(v, "exit_code"), &x)) j->exit_code = (int)x, j->has_exit = 1;
    if (is_int(sh_json_get(v, "signal"), &x)) j->signal_no = (int)x, j->has_signal = 1;
    const ShJsonValue *rec = sh_json_get(v, "recovered");
    j->recovered = rec && sh_json_type(rec) == SH_JSON_BOOL && rec->u.bool_val;
    const char *stp = hv_json_str(v, "stopping");
    for (int k = JS_CANCELLED; stp && k <= JS_OUTPUT_LIMITED; k++)
        if (!strcmp(stp, JS_NAME[k])) j->forced = k;
    const ShJsonValue *outv = sh_json_get(v, "output");
    for (int k = 0; k < 2; k++) {
        const ShJsonValue *sv = outv ? sh_json_get(outv, STREAM_NAME[k]) : NULL;
        int64_t b = 0;
        if (sv && is_int(sh_json_get(sv, "bytes"), &b) && b >= 0) j->out_bytes[k] = (uint64_t)b;
        if (sv && is_int(sh_json_get(sv, "truncated"), &b) && b >= 0) j->out_trunc[k] = (uint64_t)b;
    }
    j->admitted_at = clean_ts(sh_json_as_double(sh_json_get(v, "admitted_at"), 0));
    j->started_at = clean_ts(sh_json_as_double(sh_json_get(v, "started_at"), 0));
    j->ended_at = clean_ts(sh_json_as_double(sh_json_get(v, "ended_at"), 0));
    j->cleaned_at = clean_ts(sh_json_as_double(sh_json_get(v, "cleaned_at"), 0));
    const ShJsonValue *dr = sh_json_get(v, "drives");
    static const char *const DN[2] = {"src", "out"};
    for (int k = 0; k < 2; k++) {
        const char *hp = dr ? hv_json_str(dr, DN[k]) : NULL;
        if (!hp || strlen(hp) >= sizeof j->spec.drives[0].host_path) break;
        j->spec.drives[k] = (HvDrive){"", "", k == 0};
        snprintf(j->spec.drives[k].name, sizeof j->spec.drives[k].name, "%s", DN[k]);
        snprintf(j->spec.drives[k].host_path, sizeof j->spec.drives[k].host_path, "%s", hp);
        j->spec.ndrives = k + 1;
    }
    HvJson w;
    const ShJsonValue *o;
    if ((o = sh_json_get(v, "receipt")) && sh_json_type(o) == SH_JSON_OBJECT) {
        hv_json_init(&w);
        hv_json_write_value(&w.w, o);
        j->receipt = hv_json_take(&w);
    }
    if ((o = sh_json_get(v, "cleanup")) && sh_json_type(o) == SH_JSON_OBJECT) {
        hv_json_init(&w);
        hv_json_write_value(&w.w, o);
        j->cleanup = hv_json_take(&w);
    }
    if ((o = sh_json_get(v, "backend")) && sh_json_type(o) == SH_JSON_OBJECT) {
        hv_json_init(&w);
        hv_json_write_value(&w.w, o);
        j->vm_record = hv_json_take(&w);
    }
    if (a) sh_arena_free(a);
    if (!j->cleanup) {
        char evp[700];
        snprintf(evp, sizeof evp, "%s/events", j->dir);
        if (hv_evlog_open(&j->ev, evp, 0) != 0) hv_log("a job's events are unreadable", "\"job\":\"%s\"", j->id);
        if (j->ev.ended) hv_evlog_close(&j->ev);
    }
    return j;
}

/* A job a previous runner left starting, running or exporting. Its VMM was
 * reaped by its record and its out drive kept (hv_jobs_reap); then a
 * complete result.json on that drive means it finished. */
static void job_recover_live(Job *j)
{
    /* What reached the spools before the runner stopped is the output. */
    static const int lims[2] = {HV_LIM_STDOUT_BYTES, HV_LIM_STDERR_BYTES};
    for (int k = 0; k < 2; k++) {
        char p[700];
        struct stat sb;
        snprintf(p, sizeof p, "%s/%s", j->dir, STREAM_NAME[k]);
        if (lstat(p, &sb) == 0 && S_ISREG(sb.st_mode)) {
            uint64_t n = (uint64_t)sb.st_size, cap = (uint64_t)j->lim[lims[k]];
            j->out_bytes[k] = n < cap ? n : cap;
        }
    }
    if (!j->stale_gone) {
        /* Not confirmed gone: never reuse its slot until it is. */
        j->fenced = j->slot >= 0 && hv_manager_slot_take(J.m, j->slot) >= 0;
        j->state = JS_UNKNOWN;
        snprintf(j->reason, sizeof j->reason, "vmm_not_confirmed_gone");
        j->ended_at = hv_wall();
        return;
    }
    int st = -1;
    if (j->spec.ndrives == 2 && j->slot >= 0 && hv_manager_slot_take(J.m, j->slot) >= 0) {
        /* The same slot, so extraction runs as the uid the job ran as. Only
         * the out drive was kept, and only it is read: the VM is prepared
         * with it alone (a copy: the journal keeps naming both). */
        HvVmSpec spc = j->spec, *sp = &spc;
        sp->drives[0] = sp->drives[1];
        sp->ndrives = 1;
        snprintf(sp->run_id, sizeof sp->run_id, "%s", j->id);
        snprintf(sp->kind, sizeof sp->kind, "job");
        snprintf(sp->kernel, sizeof sp->kernel, "%s", J.c->vm.kernel);
        snprintf(sp->rootfs, sizeof sp->rootfs, "%s", J.c->vm.build_rootfs);
        sp->vcpus = (int)j->lim[HV_LIM_VCPUS];
        sp->mem_mib = (int)j->lim[HV_LIM_MEM_MIB];
        sp->slot = j->slot;
        HvVmRef vm;
        HvErr e = {0};
        struct stat sb;
        if (lstat(sp->drives[0].host_path, &sb) == 0 && hv_priv_prepare(sp, &vm, &e) == 0) {
            st = job_read_result(j, vm, j->dir);
            /* As a live job would have: its exports, if it ended on its own. */
            if ((st == JS_EXITED || st == JS_SIGNALLED) && j->forced < 0 && j->nexports > 0) {
                job_collect_exports(j, vm, j->art);   /* recovery: before the API serves */
                j->collected = 1;
            }
            hv_priv_remove(vm);
        }
        hv_err_clear(&e);
        hv_manager_slot_free(J.m, j->slot);
    }
    if (j->forced >= 0) {
        /* A stop was recorded first: it is the outcome, whatever the guest
         * reported after it. */
        j->state = j->forced;
        j->recovered = 1;
    } else if (st >= 0) {
        j->state = st;
        j->recovered = 1;
    } else {
        j->state = JS_ABORTED;
        snprintf(j->reason, sizeof j->reason, "runner_restarted");
    }
    j->ended_at = hv_wall();
}

/* A pending operation on a job, finished against the job as recovery left it
 * (terminal). Returns 0 if it was one; -1 if the operation began nothing. */
static int op_recover_job(Op *o)
{
    Job *j = NULL;
    for (Job *x = J.jobs; x; x = x->next)
        if (x->owner == o->uid && !strcmp(x->id, o->object)) j = x;
    if (!j) return -1;
    if (!strcmp(o->verb, "POST /v1/jobs")) {
        /* J2 was written for the job: the operation is its admission. */
        if (op_finish(o, OP_DONE, 202, hv_strdup(j->receipt ? j->receipt : "{}")) != 0)
            hv_log("cannot record an operation's outcome", "\"op\":\"%s\"", o->op);
        if (j->cleanup) op_cleaned_with_at(o, hv_strdup(j->cleanup), j->cleaned_at > 0 ? j->cleaned_at : hv_wall());
        return 0;
    }
    if (hv_op_kind(o->verb) == HV_OP_DELETE) {
        job_delete_now(j, o, NULL, "deleted");
        return 0;
    }
    if (hv_op_kind(o->verb) == HV_OP_CANCEL) {
        HvBuf b = {0};
        hv_buf_fmt(&b, "{\"ok\":true,\"op\":\"%s\",\"job\":\"%s\",\"cancel\":\"already_terminal\"}", o->op, j->id);
        if (op_finish_job_op(o, 202, hv_buf_take(&b), j->cleanup != NULL) != 0)
            hv_log("cannot record an operation's outcome", "\"op\":\"%s\"", o->op);
        return 0;
    }
    return -1;
}

/* Startup, first: before the purge and the backend's sweep remove what VMs
 * left, every job is loaded, and each one a previous runner left starting,
 * running or exporting has its VMM reaped by its record, with its out drive
 * kept: moved back to jobs/<id>/drives/ from the VM's files (HvKeep), so
 * recovery can read the result the guest wrote. Without a record no VMM was
 * started. */
void hv_jobs_reap(void)
{
    if (J.loaded) return;
    J.loaded = 1;
    char jobs[700];
    hv_state(J.c, jobs, sizeof jobs, "jobs", NULL);
    DIR *jd = opendir(jobs);
    struct dirent *je;
    while (jd && (je = readdir(jd))) {
        if (je->d_name[0] == '.') continue;
        Job *j = job_load(jobs, je->d_name);
        if (!j) {
            char p[900];
            snprintf(p, sizeof p, "%s/%s", jobs, je->d_name);
            hv_log("removing a job directory with no readable journal", "\"job\":\"%s\"", je->d_name);
            hv_rmtree(p);
            continue;
        }
        j->stale_gone = 1;
        if (!JS_TERMINAL(j->state) && j->state != JS_ADMITTED && j->vm_record) {
            SHArena *a = NULL;
            ShJsonValue *meta = hv_json_parse(j->vm_record, strlen(j->vm_record), &a);
            char want[700];
            snprintf(want, sizeof want, "%s/drives/", j->dir);
            /* Only the drive this job's journal names, in its own directory. */
            const char *dest = j->spec.ndrives == 2 ? j->spec.drives[1].host_path : NULL;
            HvKeep keep = {"out", dest, 0};
            int own = dest && !strncmp(dest, want, strlen(want)) && !strchr(dest + strlen(want), '/');
            j->stale_gone = meta && hv_priv_reap(meta, own ? &keep : NULL) >= 0;
            if (a) sh_arena_free(a);
            if (own && !keep.kept)
                hv_log("a job's out drive was not kept through the restart", "\"job\":\"%s\"", j->id);
        }
        j->next = J.jobs;
        J.jobs = j;
    }
    if (jd) closedir(jd);
}

int hv_jobs_recover(int *jobs_ended)
{
    int failed = 0;
    *jobs_ended = 0;
    char base[700], inputs[700];
    hv_state(J.c, base, sizeof base, "ops", NULL);
    hv_state(J.c, inputs, sizeof inputs, "inputs", NULL);
    hv_jobs_reap();                        /* normally already done, before the sweep */
    /* Jobs first: a pending operation may name one. */
    for (Job *j = J.jobs; j; j = j->next) {
        if (!JS_TERMINAL(j->state)) {
            if (j->state == JS_ADMITTED) {
                /* J2, never started: no VM was ever started. A cancel
                 * recorded before the restart is its outcome. */
                j->state = j->forced == JS_CANCELLED ? JS_CANCELLED : JS_ABORTED;
                if (j->state == JS_ABORTED) snprintf(j->reason, sizeof j->reason, "runner_restarted");
                j->ended_at = hv_wall();
            } else {
                job_recover_live(j);
            }
            (*jobs_ended)++;
            if (!j->fenced) j->slot = -1;
            job_write(j);
        } else if (j->fenced) {
            hv_manager_slot_take(J.m, j->slot);
        }
        /* Its output to events, then its end: a job that ended before the
         * restart and has no end event yet (a crash between J5 and the end)
         * gets one too. */
        if (JS_TERMINAL(j->state) && !j->cleanup) job_end_events(j);
        /* A fenced job's VMM may still hold its drives: they stay with it. */
        if (!j->fenced) job_reclaim(j);
    }
    int reconciled = 0;
    double now_wall = hv_wall();
    int64_t now_ms = ts_to_ms(now_wall);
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
            if (o->state == OP_PENDING && op_recover_job(o) == 0) {
                continue;
            } else if (o->state == OP_PENDING) {
                /* Between J1 and J2: nothing was admitted. What it began goes. */
                HvErr e = {0};
                hv_err_set(&e, HV_FAILED, "runner_restarted_before_admission",
                           "the runner restarted before this operation finished; nothing it began remains");
                op_fail(o, &e);
                failed++;
            } else {
                Job *j = o->object[0] ? job_find(o->object, o->uid) : NULL;
                int64_t out_ms = 0;
                int has_del_receipt = (o->status == 200 && o->receipt != NULL);
                HvOpReconcileAction act = hv_op_reconcile(
                    hv_op_kind(o->verb), (HvOpState)o->state, o->cleanup != NULL, has_del_receipt,
                    ts_to_ms(o->finished), ts_to_ms(o->cleaned),
                    j != NULL, j != NULL && j->cleanup != NULL, j ? ts_to_ms(j->cleaned_at) : 0,
                    now_ms, &out_ms);
                switch (act) {
                case HV_OP_RECONCILE_NONE:
                    break;
                case HV_OP_RECONCILE_SET_FINISHED:
                    if (op_persist_update(o, 1, ms_to_ts(out_ms), 0, 0.0, 0, NULL) == 0) reconciled++;
                    break;
                case HV_OP_RECONCILE_SET_CLEANED:
                    if (op_persist_update(o, 0, 0.0, 1, ms_to_ts(out_ms), 0, NULL) == 0) reconciled++;
                    break;
                case HV_OP_RECONCILE_RESTART_INPUT:
                    if (op_cleaned_at(o, "input", "runner_restarted", -1, ms_to_ts(out_ms)) == 0) reconciled++;
                    break;
                case HV_OP_RECONCILE_COPY_JOB_CLEANUP:
                    if (j && j->cleanup && op_cleaned_with_at(o, hv_strdup(j->cleanup), ms_to_ts(out_ms)) == 0)
                        reconciled++;
                    break;
                case HV_OP_RECONCILE_ORPHAN_JOB:
                    if (op_cleaned_at(o, "job", "reconciled", -1, ms_to_ts(out_ms)) == 0) reconciled++;
                    break;
                }
            }
        }
        if (od) closedir(od);
    }
    if (d) closedir(d);
    /* No input survives a restart; whatever is left of one goes. */
    hv_rmtree(inputs);
    hv_mkdirs(inputs, 0711);
    chmod(inputs, 0711);                   /* traverse only, whatever the umask */
    /* Reap already-expired historical records before serving so upgraded
     * runners reclaim leaked quota immediately at startup. */
    hv_jobs_gc();
    if (reconciled)
        hv_log("historical operation records reconciled at recovery", "\"operations\":%d", reconciled);
    return failed;
}

void hv_jobs_shutdown(void)
{
    for (Job *j = J.jobs; j; j = j->next) {
        if (JS_TERMINAL(j->state)) continue;
        if (j->vm_started && !j->vm_exited) {
            hv_priv_kill(j->vm);
            int st;
            hv_reap_bounded(j->vm_pid, 0, &st, hv_now_ms() + 5000);
            j->vm_exited = 1;
            hv_priv_exited(j->vm);
        }
        if (j->vm_started) hv_priv_remove(j->vm);
        j->vm_started = 0;
        job_streams_end(j);
        /* A stop recorded before the shutdown is the outcome; otherwise
         * the shutdown ended it. */
        j->state = j->forced >= 0 ? j->forced : JS_ABORTED;
        if (j->state == JS_ABORTED) snprintf(j->reason, sizeof j->reason, "runner_shutdown");
        j->ended_at = hv_wall();
        if (!j->fenced) j->slot = -1;
        job_write(j);
        job_end_events(j);
    }
    for (Job *j = J.jobs; j; j = j->next) ev_wake(j);
    if (J.ev_tick >= 0) kl_timer_cancel(hv_manager_ev(J.m), J.ev_tick);
    J.ev_tick = -1;
}

/* Once the pin has failed, jobs are refused until the runner restarts with a
 * matching image: capabilities say jobs: false, and admission refuses. */
static void image_refused(const HvErr *e)
{
    if (J.image_state < 0) return;
    J.image_state = -1;
    hv_log("the build image failed its check: jobs are refused until the runner restarts with the pinned image",
           "\"reason\":\"%s\",\"pin\":\"%s\"", e->reason, J.c->vm.build_rootfs_sha256);
}

/* The startup check, on a worker: the event loop never hashes the image.
 * Pinned, the pin is advertised from the start and this verifies it.
 * Unpinned (dev), the digest is advertised once this has hashed it. */
static struct {
    int rc;
    char got[65];
    HvErr e;
} IMG;

static void image_work(void *ud)
{
    (void)ud;
    IMG.rc = hv_image_pin_check(J.pin, IMG.got, &IMG.e);
}

static void image_done(void *ud)
{
    (void)ud;
    if (J.c->vm.build_rootfs_sha256[0]) {
        if (IMG.rc == 0) {
            if (J.image_state == 0) J.image_state = 1;
        } else {
            image_refused(&IMG.e);
        }
    } else if (IMG.rc == 0) {
        memcpy(J.image_sha, IMG.got, sizeof J.image_sha);
    }
    hv_err_clear(&IMG.e);
}

static void image_check_start(void)
{
    J.image_sha[0] = 0;
    J.image_state = 0;
    if (!J.c->vm.build_rootfs[0]) return;
    struct stat st;
    const char *pin = J.c->vm.build_rootfs_sha256;
    if (!pin[0] && (stat(J.c->vm.build_rootfs, &st) != 0 || !S_ISREG(st.st_mode))) return;  /* dev, no image */
    if (pin[0]) memcpy(J.image_sha, pin, sizeof J.image_sha);
    J.pin = hv_image_pin_new(J.c->vm.build_rootfs, pin);
    /* Not submitted: a pinned image is still checked before each VM. */
    if (hv_manager_submit(J.m, image_work, image_done, NULL) != 0)
        hv_log("the build image check could not be queued; each job checks it before its VM", NULL);
}

void hv_jobs_init(HvManager *m)
{
    memset(&J, 0, sizeof J);
    J.m = m;
    J.c = hv_manager_config(m);
    J.ev_tick = -1;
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
    /* Traverse only, whatever the umask (the runner's is 077): a job's
     * extractor runs as the VM's slot uid and must reach the drive and the
     * output directory in jobs/<id>/. */
    const char *trav[] = {"inputs", "jobs"};
    for (int i = 0; i < 2; i++) {
        hv_mkdirs(hv_state(J.c, dir, sizeof dir, trav[i], NULL), 0711);
        chmod(dir, 0711);
    }
    image_check_start();
}

int hv_jobs_register(KlHttpServer *s)
{
    void *max = (void *)(size_t)JOBS_BODY_MAX;
    KlHttpBodyReaderFactory buf = kl_http_body_reader_buffer;
    int rc = 0;
    rc |= kl_http_server_route(s, "GET", "/v1/jobs/capabilities", h_capabilities, NULL, NULL);
    rc |= kl_http_server_route(s, "POST", "/v1/inputs", h_inputs, max, buf);
    rc |= kl_http_server_route(s, "GET", "/v1/operations/:op", h_operation, NULL, NULL);
    rc |= kl_http_server_route(s, "POST", "/v1/jobs", h_jobs, max, buf);
    rc |= kl_http_server_route(s, "GET", "/v1/jobs/:id", h_job_get, NULL, NULL);
    rc |= kl_http_server_route(s, "GET", "/v1/jobs/:id/output/:stream", h_job_output, NULL, NULL);
    rc |= kl_http_server_route(s, "GET", "/v1/jobs/:id/events", h_job_events, NULL, NULL);
    rc |= kl_http_server_route(s, "GET", "/v1/jobs/:id/artifacts/:name", h_job_artifact, NULL, NULL);
    rc |= kl_http_server_route(s, "POST", "/v1/jobs/:id/cancel", h_job_cancel, max, buf);
    rc |= kl_http_server_route(s, "DELETE", "/v1/jobs/:id", h_job_delete, max, buf);
    return rc;
}
