/*
 * manager.c - stages, reviews, builds, runs and grants; and the local API.
 *
 * Review binding (docs/design.md §5):
 *
 *   review_digest = sha256({"artifact": A, "input": I | null, "policy": P,
 *                           "signature": {"public_key", "signer", "status"}})
 *
 * At launch the runner recomputes every part from scratch on the exact tree
 * that becomes the guest's package image: copy the staged package into the
 * image tree and require the reviewed file set (artifact unchanged); decide
 * signature and trust again with the CURRENT trust file (must be `trusted`);
 * recompute the effective policy from the CURRENT policy file; require the
 * same digest. Any difference refuses the launch (`review_stale`) before
 * anything boots. The caller's original path is never reopened.
 *
 * Run lifecycle: starting -> ready -> stopping -> stopped | exited, or failed;
 * after a runner restart, aborted. Every exit path takes one teardown:
 * ingress closed, broker closed (every grant ended, every brokered stream
 * aborted), VMM killed if alive; then, once the VMM is gone, jail and images
 * removed, state persisted, waiters answered.
 *
 * Threading: this file runs on the Keel loop thread except the *_work
 * functions, which run on the thread pool against their own job structs.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define BODY_MAX (8u << 20)
#define STAGE_TTL_MS (3600u * 1000u)
#define LOG_CHUNK 65536
#define LOG_WAIT_MS 25000
#define EGRESS_PORT HV_PORT_EGRESS
#define CONTROL_PORT 7         /* guest contract: the host's stop request */

static const char *const SOURCE_SKIP[] = {".git", ".hull", "node_modules", "toolchain", NULL};

/* ── replies (suspended requests) ───────────────────────────────────────── */

typedef struct Reply {
    KlAsyncOp op;              /* first: the op pointer is the reply */
    KlHttpServer *srv;
    int cancelled;
    int status;
    char *body;
    struct Reply *next;        /* waiter lists */
    char hname[32], hvalue[64];   /* an extra reply header, if hname is set */
    /* log long-poll */
    char run_id[32];
    uint64_t offset;
    uint64_t deadline_ms;
} Reply;

static void reply_on_resume(KlAsyncOp *op, void *ud)
{
    (void)ud;
    Reply *r = (Reply *)op;
    KlHttpResponse *res = kl_http_conn_response(op->conn);
    kl_http_response_status(res, r->status);
    kl_http_response_header(res, "Content-Type", "application/json");
    if (r->hname[0]) kl_http_response_header(res, r->hname, r->hvalue);
    kl_http_response_body_copy(res, r->body ? r->body : "{}", r->body ? strlen(r->body) : 2);
    free(r->body);
    free(r);
}

static void reply_on_cancel(KlAsyncOp *op, void *ud)
{
    (void)ud;
    ((Reply *)op)->cancelled = 1;   /* the owner still holds it and frees on finish */
}

static Reply *reply_suspend(KlHttpServer *srv, KlHttpRequest *req)
{
    Reply *r = calloc(1, sizeof *r);
    if (!r) return NULL;
    r->srv = srv;
    r->op.on_resume = reply_on_resume;
    r->op.on_cancel = reply_on_cancel;
    if (kl_async_suspend(srv, kl_http_request_conn(req), &r->op) != 0) {
        free(r);
        return NULL;
    }
    return r;
}

static void reply_finish(Reply *r, int status, char *body /* taken */)
{
    if (r->cancelled) {
        free(body);
        free(r);
        return;
    }
    r->status = status;
    r->body = body;
    kl_async_complete(r->srv, &r->op);
}

static char *err_json(const HvErr *e)
{
    HvJson j;
    hv_json_init(&j);
    sh_json_write_object_start(&j.w);
    sh_json_write_kv_bool(&j.w, "ok", false);
    sh_json_write_kv_string(&j.w, "error", hv_code_name(e->code));
    sh_json_write_kv_int(&j.w, "code", e->code);
    sh_json_write_kv_string(&j.w, "reason", e->reason[0] ? e->reason : "failed");
    sh_json_write_kv_string(&j.w, "detail", e->detail);
    if (e->extra_json && *e->extra_json) {
        hv_json_splice(&j.w, e->extra_json, strlen(e->extra_json));
    }
    sh_json_write_object_end(&j.w);
    return hv_json_take(&j);
}

void hv_reply_finish(HvReply *r, int status, char *body) { reply_finish(r, status, body); }

char *hv_api_err_json(const HvErr *e) { return err_json(e); }

static void reply_err(Reply *r, HvErr *e)
{
    reply_finish(r, hv_code_http(e->code), err_json(e));
    hv_err_clear(e);
}

static void respond(KlHttpResponse *res, int status, char *body /* taken */)
{
    kl_http_response_status(res, status);
    kl_http_response_header(res, "Content-Type", "application/json");
    kl_http_response_body_copy(res, body, strlen(body));
    free(body);
}

static void respond_err(KlHttpResponse *res, HvErr *e)
{
    respond(res, hv_code_http(e->code), err_json(e));
    hv_err_clear(e);
}

/* ── model ──────────────────────────────────────────────────────────────── */

typedef struct Stage {
    char id[32];
    uid_t owner;
    int is_package;
    char dir[600], pkg[700];
    HvFileSet files;
    char artifact[72];
    int has_input;
    char input_name[256], input_sha[65];
    int64_t input_size;
    HvSigReport sig;
    HvReview review;
    char review_digest[72];
    char *provenance;          /* JSON object */
    char *ignored;             /* JSON array */
    char *manifest_text;       /* JSON object (copy of the signed manifest) */
    uint64_t created_ms;
    int pins;                  /* jobs holding a pointer; GC skips while > 0 */
    struct Stage *next;
} Stage;

typedef struct Run {
    char id[32];
    uid_t owner;
    char dir[600], log[700];
    char status[16], reason[64];
    double created, ready_at, ended_at;
    int exit_code, has_exit;
    char url[64];
    char artifact[72], review_digest[72];
    char *signer_json, *provenance, *effective, *manifest_text;
    SHArena *manifest_arena;
    ShJsonValue *manifest;
    HvVmSpec spec;             /* what the core asks for */
    HvVmRef vm;                /* the VM on the privileged side */
    pid_t vm_pid;
    int vm_started, vm_gone;
    char *vm_record;           /* its backend record, kept past its removal */
    HvBroker *broker;
    HvIngress *ingress;
    int slot;                  /* hold.slot while held, else -1 */
    HvSlotHold hold;           /* its slot generation in the ledger */
    int torn_down, finalized;
    int launching;             /* a LaunchJob owns the run until launch_done */
    int stop_requested;        /* stop arrived while launching */
    uint64_t boot_deadline;
    int64_t probe_timer, kill_timer;
    int probing;              /* a readiness probe holds a pointer to this run */
    HvLogSink *sink;
    Reply *launch_reply;
    Reply *end_waiters;
    Reply *log_waiters;
    struct Run *next;
} Run;

typedef struct Build {
    char id[32];
    uid_t owner;
    char dir[600];
    char source_stage[32], source_artifact[72];
    HvFileSet files;           /* built package files (incl. package.sig) */
    char *sig_doc;             /* the build's package.sig, as the parse worker's summary
                                * re-encoded it: what signing compares against */
    uint64_t created_ms;
    int pins;
    struct Build *next;
} Build;

struct HvManager {
    HvConfig *c;
    const HvBackend *be;
    KlHttpServer *srv;
    KlEventCtx *ev;
    KlThreadPool *pool;
    Stage *stages;
    Run *runs;
    Build *builds;
    int builds_holding;        /* builds in flight that hold a slot (vms_total) */
    int64_t log_tick;
    int64_t gc_timer, ledger_timer;
    HvInFlight building[HV_INFLIGHT_SLOTS];   /* builds in flight, per owner */
    HvInFlight staging[HV_INFLIGHT_SLOTS];    /* stage jobs in flight, per owner */
    KlThreadPool *dns_pool;    /* the brokers' resolver, apart from staging and launches */
    struct BuildJob *live_builds;   /* builds whose VMM was started and not cleaned up */
};

static HvManager *g_m;


static Stage *find_stage(HvManager *m, const char *id, uid_t uid)
{
    for (Stage *s = m->stages; s; s = s->next)
        if (!strcmp(s->id, id) && (s->owner == uid || uid == 0)) return s;
    return NULL;
}

static Run *find_run(HvManager *m, const char *id, uid_t uid)
{
    for (Run *r = m->runs; r; r = r->next)
        if (!strcmp(r->id, id) && (r->owner == uid || uid == 0)) return r;
    return NULL;
}

/* Removing a tree (drive images of several GiB) blocks: move it into the
 * state dir's trash (a rename on the same filesystem, instant) and remove it
 * on a worker. Recovery purges the trash at startup. */
static int submit(HvManager *m, void (*work)(void *), void (*done)(void *), void *job);
static void rmtree_work(void *ud) { hv_rmtree(ud); }
static void rmtree_done(void *ud) { free(ud); }

void hv_rmtree_deferred(const char *path, const char *trash)
{
    HvManager *m = g_m;
    struct stat sb;
    if (!path || !path[0] || lstat(path, &sb) != 0) return;
    char id[40], dst[800];
    hv_random_id("t-", id, sizeof id);
    if (!m || !m->pool || snprintf(dst, sizeof dst, "%s/%s", trash, id) >= (int)sizeof dst ||
        hv_mkdirs(trash, 0700) != 0 || chmod(trash, 0700) != 0 || rename(path, dst) != 0) {
        hv_rmtree(path);                 /* another filesystem, or start-up: in place */
        return;
    }
    char *d = hv_strdup(dst);
    if (!d || submit(m, rmtree_work, rmtree_done, d) != 0) {
        hv_rmtree(dst);
        free(d);
    }
}

static void rmtree_async(const char *path)
{
    char trash[700];
    hv_state(g_m->c, trash, sizeof trash, "trash", NULL);
    hv_rmtree_deferred(path, trash);
}

static void stage_free(Stage *s)
{
    if (!s) return;
    hv_files_free(&s->files);
    hv_sigreport_free(&s->sig);
    hv_review_free(&s->review);
    free(s->provenance);
    free(s->ignored);
    free(s->manifest_text);
    if (s->dir[0]) rmtree_async(s->dir);
    free(s);
}

static void gc_stages(HvManager *m)
{
    uint64_t now = hv_now_ms();
    for (Stage **pp = &m->stages; *pp;) {
        Stage *s = *pp;
        if (now - s->created_ms > STAGE_TTL_MS && s->pins == 0) {
            *pp = s->next;
            stage_free(s);
        } else {
            pp = &s->next;
        }
    }
}

/* Build records (and their built/ files) expire like stages; a build that
 * was signed has already become a stage of its own. */
static void gc_builds(HvManager *m)
{
    uint64_t now = hv_now_ms();
    for (Build **pp = &m->builds; *pp;) {
        Build *b = *pp;
        if (now - b->created_ms > STAGE_TTL_MS && b->pins == 0) {
            *pp = b->next;
            rmtree_async(b->dir);
            hv_files_free(&b->files);
            free(b->sig_doc);
            free(b);
        } else {
            pp = &b->next;
        }
    }
}

/* ── quotas ─────────────────────────────────────────────────────────────── */

static int stage_bytes(const Stage *s)
{
    int64_t b = s->has_input ? s->input_size : 0;
    for (int i = 0; i < s->files.n; i++) b += s->files.f[i].size;
    return (int)(b >> 20);
}

static int quota_stage(HvManager *m, uid_t uid, HvErr *e)
{
    int n = 0, mib = 0;
    for (Stage *s = m->stages; s; s = s->next)
        if (s->owner == uid) {
            n++;
            mib += stage_bytes(s);
        }
    if (n >= m->c->limits.max_stages_per_user) {
        hv_err_set(e, HV_BUSY, "quota_stages", "you have %d staged reviews (limit %d); they expire "
                   "after an hour", n, m->c->limits.max_stages_per_user);
        return -1;
    }
    if (mib >= m->c->limits.max_stage_mib_per_user) {
        hv_err_set(e, HV_BUSY, "quota_stage_bytes", "your staged reviews hold %d MiB (limit %d MiB)",
                   mib, m->c->limits.max_stage_mib_per_user);
        return -1;
    }
    return 0;
}

static int active(const char *status)
{
    return !strcmp(status, "starting") || !strcmp(status, "ready") || !strcmp(status, "stopping");
}

/* The VMM's stop request may block (an API call to the VMM): it runs on a
 * worker, on a copy of the VM descriptor, so the run may end meanwhile. The
 * stop grace timer kills the VMM if the request does not work. */
static int submit(HvManager *m, void (*work)(void *), void (*done)(void *), void *job);
typedef struct { HvManager *m; HvVmRef vm; } StopReq;

static void stop_req_work(void *ud)
{
    StopReq *s = ud;
    hv_priv_stop(s->vm);
}

static void stop_req_done(void *ud) { free(ud); }

/* First the guest contract's own stop ("stop" on the control port, any VMM);
 * if the guest cannot be reached that way, the VMM's stop on a worker. */
static void stop_ctl_dialled(int fd, void *ud)
{
    StopReq *s = ud;
    if (fd >= 0) {
        ssize_t w = send(fd, "stop\n", 5, 0);
        close(fd);
        if (w == 5) {
            free(s);
            return;
        }
    }
    if (submit(s->m, stop_req_work, stop_req_done, s) != 0) free(s);   /* the grace kill remains */
}

static void request_stop_async(HvManager *m, HvVmRef vm)
{
    StopReq *s = hv_xcalloc(1, sizeof *s);
    s->m = m;
    s->vm = vm;
    if (hv_priv_dial(m->ev, s->vm, CONTROL_PORT, 2000, stop_ctl_dialled, s) != 0)
        stop_ctl_dialled(-1, s);
}

static int quota_run(HvManager *m, uid_t uid, HvErr *e);

#define building_count(m, uid) hv_inflight_count((m)->building, uid)
#define building_add(m, uid, d) hv_inflight_add((m)->building, uid, d)
#define MAX_STAGING_PER_USER 2

/* ── JSON views ─────────────────────────────────────────────────────────── */

static void write_raw(ShJsonWriter *w, const char *key, const char *raw)
{
    sh_json_write_key(w, key);
    if (raw && *raw) sh_json_write_raw(w, raw, strlen(raw));
    else sh_json_write_null(w);
}

static void write_signer(ShJsonWriter *w, const HvSigner *s)
{
    sh_json_write_object_start(w);
    sh_json_write_kv_string(w, "kind", s->kind);
    sh_json_write_kv_string(w, "name", s->name);
    sh_json_write_kv_string(w, "public_key", s->public_key);
    sh_json_write_object_end(w);
}

static char *signer_json(const HvSigReport *r)
{
    if (!r->has_signer) return hv_strdup("null");
    HvJson j;
    hv_json_init(&j);
    write_signer(&j.w, &r->signer);
    return hv_json_take(&j);
}

static void write_sig(ShJsonWriter *w, const HvSigReport *r)
{
    sh_json_write_object_start(w);
    sh_json_write_kv_string(w, "status", r->status);
    sh_json_write_kv_string(w, "reason", r->reason);
    sh_json_write_key(w, "detail");
    sh_json_write_array_start(w);
    if (r->detail.p) hv_json_splice(w, r->detail.p, r->detail.len);
    sh_json_write_array_end(w);
    sh_json_write_key(w, "signer");
    if (r->has_signer) write_signer(w, &r->signer);
    else sh_json_write_null(w);
    if (r->public_key[0]) sh_json_write_kv_string(w, "public_key", r->public_key);
    else sh_json_write_kv_null(w, "public_key");
    if (r->binary_sha256[0]) sh_json_write_kv_string(w, "binary_sha256", r->binary_sha256);
    if (r->platform[0]) sh_json_write_kv_string(w, "platform", r->platform);
    sh_json_write_kv_bool(w, "local_dev_signer", r->has_signer && !strcmp(r->signer.kind, "local-dev"));
    sh_json_write_object_end(w);
}

static void review_digest_of(const Stage *s, char out[72])
{
    HvJson j;
    hv_json_init(&j);
    ShJsonWriter *w = &j.w;
    sh_json_write_object_start(w);
    sh_json_write_kv_string(w, "artifact", s->artifact);
    sh_json_write_key(w, "input");
    if (s->has_input) {
        sh_json_write_object_start(w);
        sh_json_write_kv_string(w, "name", s->input_name);
        sh_json_write_kv_string(w, "sha256", s->input_sha);
        sh_json_write_kv_int(w, "size", s->input_size);
        sh_json_write_object_end(w);
    } else {
        sh_json_write_null(w);
    }
    sh_json_write_kv_string(w, "policy", s->review.policy_digest);
    sh_json_write_key(w, "signature");
    sh_json_write_object_start(w);
    if (s->sig.public_key[0]) sh_json_write_kv_string(w, "public_key", s->sig.public_key);
    else sh_json_write_kv_null(w, "public_key");
    sh_json_write_key(w, "signer");
    if (s->sig.has_signer) write_signer(w, &s->sig.signer);
    else sh_json_write_null(w);
    sh_json_write_kv_string(w, "status", s->sig.status);
    sh_json_write_object_end(w);
    sh_json_write_object_end(w);
    char *t = hv_json_take(&j);
    char hex[65];
    hv_sha256_buf(t, strlen(t), hex);
    free(t);
    snprintf(out, 72, "sha256:%s", hex);
}


static void write_build_policy(ShJsonWriter *w, const HvConfig *c)
{
    sh_json_write_object_start(w);
    sh_json_write_key(w, "network");
    sh_json_write_raw(w, "[]", 2);
    sh_json_write_key(w, "grants");
    sh_json_write_raw(w, "[]", 2);
    sh_json_write_key(w, "host_directories");
    sh_json_write_raw(w, "[]", 2);
    sh_json_write_kv_int(w, "vcpus", c->vm.build_vcpus);
    sh_json_write_kv_int(w, "mem_mib", c->vm.build_mem_mib);
    sh_json_write_kv_int(w, "timeout_s", c->vm.build_timeout_s);
    sh_json_write_object_end(w);
}

static void source_review_digest(Stage *s, const HvConfig *c)
{
    HvJson j;
    hv_json_init(&j);
    sh_json_write_object_start(&j.w);
    sh_json_write_kv_string(&j.w, "build_of", s->artifact);
    sh_json_write_key(&j.w, "build_policy");
    write_build_policy(&j.w, c);
    sh_json_write_object_end(&j.w);
    char *t = hv_json_take(&j);
    char hex[65];
    hv_sha256_buf(t, strlen(t), hex);
    free(t);
    snprintf(s->review_digest, sizeof s->review_digest, "sha256:%s", hex);
}

static char *stage_json(HvManager *m, const Stage *s)
{
    HvJson j;
    hv_json_init(&j);
    ShJsonWriter *w = &j.w;
    sh_json_write_object_start(w);
    sh_json_write_kv_bool(w, "ok", true);
    sh_json_write_kv_string(w, "stage_id", s->id);
    sh_json_write_kv_string(w, "kind", s->is_package ? "package" : "source");
    sh_json_write_kv_string(w, "artifact_digest", s->artifact);
    sh_json_write_kv_int(w, "files", s->files.n);
    write_raw(w, "ignored_files", s->ignored ? s->ignored : "[]");
    sh_json_write_key(w, "input");
    if (s->has_input) {
        sh_json_write_object_start(w);
        sh_json_write_kv_string(w, "name", s->input_name);
        sh_json_write_kv_int(w, "size", s->input_size);
        sh_json_write_kv_string(w, "sha256", s->input_sha);
        sh_json_write_object_end(w);
    } else {
        sh_json_write_null(w);
    }
    sh_json_write_key(w, "signature");
    if (s->is_package) write_sig(w, &s->sig);
    else sh_json_write_null(w);
    sh_json_write_key(w, "review");
    sh_json_write_object_start(w);
    if (s->is_package) {
        write_raw(w, "permissions", s->review.permissions_json);
        write_raw(w, "effective_policy", s->review.effective_json);
        sh_json_write_kv_string(w, "policy_digest", s->review.policy_digest);
        /* problems: the review's, plus signature / binary problems */
        sh_json_write_key(w, "problems");
        sh_json_write_array_start(w);
        int launchable = 1;
        if (strcmp(s->sig.status, "trusted")) {
            char reason[64];
            snprintf(reason, sizeof reason, "signature_%s", s->sig.status);
            sh_json_write_object_start(w);
            sh_json_write_kv_string(w, "reason", reason);
            sh_json_write_kv_string(w, "detail", "launch requires a valid signature from a trusted "
                                                 "signer; approval cannot override this");
            sh_json_write_object_end(w);
            launchable = 0;
        }
        if (!strcmp(s->sig.status, "trusted") || !strcmp(s->sig.status, "untrusted")) {
            char why[256], app[800];
            snprintf(app, sizeof app, "%s/app", s->pkg);
            if (hv_host_can_boot(m->be, app, why, sizeof why) != 0) {
                sh_json_write_object_start(w);
                sh_json_write_kv_string(w, "reason", "binary_unsupported");
                sh_json_write_kv_string(w, "detail", why);
                sh_json_write_object_end(w);
                launchable = 0;
            }
        }
        const char *pj = s->review.problems_json;
        if (pj && strlen(pj) > 2) {
            hv_json_splice(w, pj + 1, strlen(pj) - 2);
        }
        if (s->review.problems) launchable = 0;
        sh_json_write_array_end(w);
        sh_json_write_kv_bool(w, "launchable", launchable);
    } else {
        sh_json_write_key(w, "build_policy");
        write_build_policy(w, m->c);
        sh_json_write_key(w, "build_permissions");
        {
            static const char bp[] = "[{\"kind\":\"build_network\",\"value\":\"none\",\"decision\":"
                "\"none_requested\",\"note\":\"Hull's build needs no network; the build guest "
                "has no route at all\"}]";
            sh_json_write_raw(w, bp, sizeof bp - 1);
        }
        sh_json_write_kv_bool(w, "launchable", false);
    }
    sh_json_write_object_end(w);
    sh_json_write_kv_string(w, "review_digest", s->review_digest);
    write_raw(w, "provenance", s->provenance);
    sh_json_write_object_end(w);
    return hv_json_take(&j);
}

static void run_write(Run *r, ShJsonWriter *w, int with_backend, const HvBackend *be)
{
    sh_json_write_object_start(w);
    sh_json_write_kv_string(w, "run_id", r->id);
    sh_json_write_kv_string(w, "status", r->status);
    sh_json_write_kv_string(w, "reason", r->reason);
    sh_json_write_kv_int(w, "owner_uid", (int64_t)r->owner);
    hv_json_kv_fixed(w, "created", r->created, 3);
    if (r->ready_at > 0) hv_json_kv_fixed(w, "ready_at", r->ready_at, 3);
    else sh_json_write_kv_null(w, "ready_at");
    if (r->ended_at > 0) hv_json_kv_fixed(w, "ended_at", r->ended_at, 3);
    else sh_json_write_kv_null(w, "ended_at");
    if (r->has_exit) sh_json_write_kv_int(w, "exit_code", r->exit_code);
    else sh_json_write_kv_null(w, "exit_code");
    if (r->url[0]) sh_json_write_kv_string(w, "url", r->url);
    else sh_json_write_kv_null(w, "url");
    sh_json_write_kv_string(w, "artifact_digest", r->artifact);
    sh_json_write_kv_string(w, "review_digest", r->review_digest);
    write_raw(w, "signer", r->signer_json);
    write_raw(w, "provenance", r->provenance);
    write_raw(w, "effective_policy", r->effective);
    sh_json_write_key(w, "grants");
    hv_broker_write_grants(r->broker, w);
    if (with_backend) {
        write_raw(w, "backend", r->vm_started ? r->vm_record : NULL);
        sh_json_write_kv_int(w, "slot", r->slot);
    }
    sh_json_write_object_end(w);
}

static char *run_json(HvManager *m, Run *r)
{
    HvJson j;
    hv_json_init(&j);
    sh_json_write_object_start(&j.w);
    sh_json_write_kv_bool(&j.w, "ok", true);
    sh_json_write_key(&j.w, "run");
    run_write(r, &j.w, 0, m->be);
    sh_json_write_object_end(&j.w);
    return hv_json_take(&j);
}

/* The run now holds a VM (prepared, perhaps started): keep its backend record
 * for state.json, which is written again after finalize has removed the VM.
 * Called once start has finished (or failed), when the record is complete. */
static void run_vm_held(Run *r)
{
    r->vm_started = 1;
    free(r->vm_record);
    HvJson j;
    hv_json_init(&j);
    if (hv_priv_record(r->vm, &j.w) == 0) {
        r->vm_record = hv_json_take(&j);
    } else {
        hv_json_free(&j);
        r->vm_record = NULL;
    }
}

static void run_persist(HvManager *m, Run *r)
{
    HvJson j;
    hv_json_init(&j);
    run_write(r, &j.w, 1, m->be);
    char *t = hv_json_take(&j);
    char p[800];
    snprintf(p, sizeof p, "%s/state.json", r->dir);
    if (hv_write_file(p, t, strlen(t), 0600) != 0)
        hv_log("cannot write a run's state; recovery may not find it", "\"run\":\"%s\"", r->id);
    free(t);
}

static void run_event(void *ud, const char *json)
{
    Run *r = ud;
    char line[4200];
    int n = snprintf(line, sizeof line, "hull-vm: %s\n", json);
    if (n < 0) return;
    if ((size_t)n >= sizeof line) {
        n = (int)sizeof line - 1;
        line[n - 1] = '\n';
    }
    hv_logsink_write(r->sink, line, (size_t)n);
}

static void run_eventf(Run *r, const char *event, const char *kv_fmt, ...)
    __attribute__((format(printf, 3, 4)));
static void run_eventf(Run *r, const char *event, const char *kv_fmt, ...)
{
    char kv[2048] = "";
    if (kv_fmt) {
        va_list ap;
        va_start(ap, kv_fmt);
        vsnprintf(kv, sizeof kv, kv_fmt, ap);
        va_end(ap);
    }
    char line[2300];
    snprintf(line, sizeof line, "{\"event\":\"%s\",\"run\":\"%s\",\"at\":%.3f%s%s}", event, r->id,
             hv_wall(), kv[0] ? "," : "", kv);
    run_event(r, line);
}

/* The last lines of a log file as a JSON array of strings. */
static char *log_tail_json(const char *path, int lines)
{
    char *data = NULL;
    size_t n = 0;
    HvJson j;
    hv_json_init(&j);
    sh_json_write_array_start(&j.w);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        off_t size = lseek(fd, 0, SEEK_END);
        off_t from = size > 32768 ? size - 32768 : 0;
        lseek(fd, from, SEEK_SET);
        data = malloc((size_t)(size - from) + 1);
        if (data) {
            ssize_t r = read(fd, data, (size_t)(size - from));
            n = r > 0 ? (size_t)r : 0;
            data[n] = 0;
        }
        close(fd);
    }
    if (data) {
        int count = 0;
        size_t start = n;
        while (start > 0 && count <= lines) {
            start--;
            if (data[start] == '\n' && start + 1 < n) count++;
        }
        if (count > lines) start++;
        char *s = data + start;
        while (*s) {
            char *nl = strchr(s, '\n');
            size_t l = nl ? (size_t)(nl - s) : strlen(s);
            while (l && s[l - 1] == '\r') l--;
            if (l) sh_json_write_string_n(&j.w, s, l);
            if (!nl) break;
            s = nl + 1;
        }
        free(data);
    }
    sh_json_write_array_end(&j.w);
    return hv_json_take(&j);
}

/* ── jobs ───────────────────────────────────────────────────────────────── */

static int submit(HvManager *m, void (*work)(void *), void (*done)(void *), void *job)
{
    KlWorkItem it = {work, done, NULL, job};
    return kl_thread_pool_submit(m->pool, &it);
}

HvReply *hv_reply_suspend(HvManager *m, KlHttpRequest *req, const char *hname, const char *hvalue)
{
    Reply *r = reply_suspend(m->srv, req);
    if (r && hname) {
        snprintf(r->hname, sizeof r->hname, "%s", hname);
        snprintf(r->hvalue, sizeof r->hvalue, "%s", hvalue ? hvalue : "");
    }
    return r;
}

int hv_manager_submit(HvManager *m, void (*work)(void *), void (*done)(void *), void *job)
{
    return submit(m, work, done, job);
}

const HvConfig *hv_manager_config(HvManager *m) { return m->c; }
const HvBackend *hv_manager_backend(HvManager *m) { return m->be; }
KlEventCtx *hv_manager_ev(HvManager *m) { return m->ev; }

static void ensure_dirs(HvManager *m)
{
    const HvConfig *c = m->c;
    char p[700];
    hv_mkdirs(c->state_dir, 0711);
    chmod(c->state_dir, 0711);
    const char *subs[] = {"stages", "runs", "builds", "vms", "work", NULL};
    const mode_t modes[] = {0711, 0711, 0711, 0711, 0711};   /* traverse only: the helper reaches files it was given */
    for (int i = 0; subs[i]; i++) {
        hv_state(c, p, sizeof p, subs[i], NULL);
        hv_mkdirs(p, modes[i]);
        chmod(p, modes[i]);
    }
}

/* --- stage job --- */

typedef struct {
    HvManager *m;
    Reply *reply;
    uid_t uid;
    gid_t gid;
    char path[4096], input[4096];
    char as[16];
    Stage *st;
    HvErr err;
} StageJob;

/* package: package.sig / hull.sig present, or an executable `app` (then the
 * signature is reported missing); source: an entry file and no app binary,
 * or `as` = "source". `as` = "package" never builds. */
static void classify_prune(Stage *st, const char *as, HvErr *e)
{
    char p[800];
    struct stat sb;
    snprintf(p, sizeof p, "%s/package.sig", st->pkg);
    int has_sig = lstat(p, &sb) == 0;
    snprintf(p, sizeof p, "%s/hull.sig", st->pkg);
    int has_legacy = lstat(p, &sb) == 0;
    /* The staged copy is 0600 until sealed: the caller's executable bit
     * travels in the file set. */
    int ai = hv_files_find(&st->files, "app");
    int has_app = ai >= 0 && st->files.f[ai].exec;
    st->is_package = has_sig || has_legacy || has_app;
    if (!strcmp(as, "source")) st->is_package = 0;
    if (!strcmp(as, "package") && !st->is_package) {
        hv_err_set(e, HV_USAGE, "not_a_package", "no package.sig and no app binary");
        return;
    }
    if (!st->is_package) {
        int src = 0;
        const char *entries[] = {"app.ts", "app.js", "app.lua"};
        for (int i = 0; i < 3; i++) {
            snprintf(p, sizeof p, "%s/%s", st->pkg, entries[i]);
            if (lstat(p, &sb) == 0 && S_ISREG(sb.st_mode)) src = 1;
        }
        if (!src)
            hv_err_set(e, HV_USAGE, "not_a_hull_app",
                       "neither package.sig (a package) nor app.ts / app.js / app.lua "
                       "(a source tree)");
    }
}

/* Keep exactly what the signature speaks for: package.sig, app, sig.files. */
static void prune_to_signed(const HvConfig *c, Stage *st)
{
    SHArena *a = NULL;
    ShJsonValue *sig = NULL;       /* the parse worker's summary of package.sig */
    char p[800];
    snprintf(p, sizeof p, "%s/package.sig", st->pkg);
    HvErr pe = {0};
    if (hv_priv_parse("sig", p, NULL, &a, &sig, &pe) != 0)
        hv_err_clear(&pe);
    const ShJsonValue *valid = sig ? sh_json_get(sig, "valid") : NULL;
    const ShJsonValue *files = valid && sh_json_type(valid) == SH_JSON_BOOL && valid->u.bool_val
                                   ? sh_json_get(sig, "files") : NULL;
    HvJson ig;
    hv_json_init(&ig);
    sh_json_write_array_start(&ig.w);
    HvFileSet keep = {0};
    for (int i = 0; i < st->files.n; i++) {
        const char *name = st->files.f[i].name;
        int k = !strcmp(name, "package.sig") || !strcmp(name, "app") ||
                (files && sh_json_type(files) == SH_JSON_OBJECT && sh_json_get(files, name));
        if (k) {
            if (keep.n == keep.cap) {
                keep.cap = keep.cap ? keep.cap * 2 : 32;
                keep.f = hv_xrealloc(keep.f, (size_t)keep.cap, sizeof *keep.f);
            }
            keep.f[keep.n++] = st->files.f[i];
        } else {
            snprintf(p, sizeof p, "%s/%s", st->pkg, name);
            unlink(p);
            sh_json_write_string(&ig.w, name);
            free(st->files.f[i].name);
        }
    }
    free(st->files.f);
    st->files = keep;
    sh_json_write_array_end(&ig.w);
    st->ignored = hv_json_take(&ig);
    if (a) sh_arena_free(a);
}

static void evaluate_package(HvManager *m, Stage *st, HvErr *e)
{
    HvTrust t;
    HvLocalPolicy lp;
    if (hv_trust_load(m->c, &t, e) != 0) return;
    if (hv_policy_load(m->c, &lp, e) != 0) return;
    if (hv_verify_decide(m->c, &t, st->pkg, &st->sig, e) != 0) {
        hv_policy_free(&lp);
        return;
    }
    HvInputInfo in = {st->input_name, st->input_size, st->input_sha};
    hv_review_build(st->sig.manifest, &lp, m->c, st->has_input ? &in : NULL, &st->review);
    hv_policy_free(&lp);
    if (st->sig.manifest) {
        HvJson j;
        hv_json_init(&j);
        hv_json_write_value(&j.w, st->sig.manifest);
        st->manifest_text = hv_json_take(&j);
    } else {
        st->manifest_text = hv_strdup("{}");
    }
    review_digest_of(st, st->review_digest);
}

static void stage_work(void *ud)
{
    StageJob *j = ud;
    HvManager *m = j->m;
    Stage *st = hv_xcalloc(1, sizeof *st);
    j->st = st;
    hv_random_id("s-", st->id, sizeof st->id);
    st->owner = j->uid;
    st->created_ms = hv_now_ms();
    hv_state(m->c, st->dir, sizeof st->dir, "stages", st->id);
    snprintf(st->pkg, sizeof st->pkg, "%s/pkg", st->dir);
    if (hv_mkdirs(st->dir, 0711) != 0) {
        hv_err_set(&j->err, HV_FAILED, "stage_dir", "cannot create %s", st->dir);
        return;
    }
    chmod(st->dir, 0711);
    int drop = m->c->system && j->uid != geteuid();
    if (hv_priv_stage(j->path, 0, st->pkg, j->uid, j->gid, drop, SOURCE_SKIP, &st->files,
                      &j->err) != 0)
        return;
    classify_prune(st, j->as, &j->err);
    if (j->err.code) return;
    if (st->is_package) prune_to_signed(m->c, st);
    if (j->input[0]) {
        char idir[700];
        snprintf(idir, sizeof idir, "%s/input", st->dir);
        HvFileSet in = {0};
        if (hv_priv_stage(j->input, 1, idir, j->uid, j->gid, drop, NULL, &in, &j->err) != 0)
            return;
        if (in.n != 1 || strchr(in.f[0].name, '/') || !in.f[0].name[0]) {
            hv_files_free(&in);
            hv_err_set(&j->err, HV_FAILED, "stage_worker", "the staging worker returned a bad input");
            return;
        }
        st->has_input = 1;
        snprintf(st->input_name, sizeof st->input_name, "%s", in.f[0].name);
        snprintf(st->input_sha, sizeof st->input_sha, "%s", in.f[0].sha256);
        st->input_size = in.f[0].size;
        hv_priv_seal(idir, &in, (gid_t)-1, 1, &j->err);
        hv_files_free(&in);
        if (j->err.code) return;
    }
    /* Packages are verified by the helper uid, so its group may read them. A
     * source tree is never handed to the helper: private. */
    if (hv_priv_seal(st->pkg, &st->files,
                     m->c->system && st->is_package ? m->c->helper_gid : (gid_t)-1,
                     st->is_package ? 0 : 1, &j->err) != 0)
        return;
    hv_files_digest(&st->files, st->artifact);
    HvJson pj;
    hv_json_init(&pj);
    sh_json_write_object_start(&pj.w);
    sh_json_write_kv_string(&pj.w, "origin", "caller");
    sh_json_write_kv_string(&pj.w, "path", j->path);
    sh_json_write_object_end(&pj.w);
    st->provenance = hv_json_take(&pj);
    if (st->is_package) evaluate_package(m, st, &j->err);
    else source_review_digest(st, m->c);
}

static void stage_done(void *ud)
{
    StageJob *j = ud;
    HvManager *m = j->m;
    hv_inflight_add(m->staging, j->uid, -1);
    if (!j->err.code) {
        int mib = stage_bytes(j->st);
        for (Stage *s = m->stages; s; s = s->next)
            if (s->owner == j->uid) mib += stage_bytes(s);
        if (mib > m->c->limits.max_stage_mib_per_user)
            hv_err_set(&j->err, HV_BUSY, "quota_stage_bytes",
                       "staging this would hold %d MiB for you (limit %d MiB)", mib,
                       m->c->limits.max_stage_mib_per_user);
    }
    if (j->err.code) {
        stage_free(j->st);
        reply_err(j->reply, &j->err);
    } else {
        j->st->next = m->stages;
        m->stages = j->st;
        reply_finish(j->reply, 200, stage_json(m, j->st));
    }
    free(j);
}

/* ── runs: teardown ─────────────────────────────────────────────────────── */

static void answer_waiters(HvManager *m, Run *r)
{
    while (r->end_waiters) {
        Reply *w = r->end_waiters;
        r->end_waiters = w->next;
        reply_finish(w, 200, run_json(m, r));
    }
}

static void finalize(HvManager *m, Run *r)
{
    if (r->finalized) return;
    r->finalized = 1;
    if (r->kill_timer >= 0) kl_timer_cancel(m->ev, r->kill_timer);
    r->kill_timer = -1;
    if (r->vm_started) hv_priv_remove(r->vm);
    const char *names[] = {"drives", "pkg-tree", "private", NULL};
    for (int i = 0; names[i]; i++) {
        char p[800];
        snprintf(p, sizeof p, "%s/%s", r->dir, names[i]);
        struct stat sb;
        if (lstat(p, &sb) == 0) {
            if (S_ISDIR(sb.st_mode)) rmtree_async(p);
            else unlink(p);
        }
    }
    /* A VMM that has not reported its exit (killed, but not yet reaped) keeps
     * its uid slot: a new VM must never get the uid of a live VMM. on_vm_exit
     * releases it. */
    if (hv_slot_release_at_finalize(&r->slot, r->vm_started, r->vm_gone)) hv_priv_slot_end(&r->hold, r->vm_started);
    if (!strcmp(r->status, "starting") || !strcmp(r->status, "ready")) {
        snprintf(r->status, sizeof r->status, "%s", r->ready_at > 0 ? "exited" : "failed");
        if (!r->reason[0]) snprintf(r->reason, sizeof r->reason, "guest_exited");
    } else if (!strcmp(r->status, "stopping")) {
        snprintf(r->status, sizeof r->status, "stopped");
    }
    r->ended_at = hv_wall();
    r->url[0] = 0;
    run_eventf(r, "teardown", "\"status\":\"%s\"", r->status);
    hv_logsink_close(r->sink);
    run_persist(m, r);
    answer_waiters(m, r);
}

static void on_kill_timeout(void *ud)
{
    Run *r = ud;
    r->kill_timer = -1;
    /* The VMM did not report its exit after SIGKILL: finish anyway. */
    finalize(g_m, r);
}

/* Close every way in and out, end every grant, stop the VMM. */
static void teardown(HvManager *m, Run *r, const char *why)
{
    if (r->torn_down) return;
    r->torn_down = 1;
    if (why && !r->reason[0]) snprintf(r->reason, sizeof r->reason, "%s", why);
    if (r->probe_timer >= 0) kl_timer_cancel(m->ev, r->probe_timer);
    r->probe_timer = -1;
    if (r->ingress) hv_ingress_close(r->ingress);
    if (r->broker) hv_broker_close(r->broker);
    r->url[0] = 0;
    if (r->vm_started && !r->vm_gone) {
        hv_priv_kill(r->vm);
        if (r->kill_timer >= 0) kl_timer_cancel(m->ev, r->kill_timer);
        r->kill_timer = kl_timer_add(m->ev, 10000, on_kill_timeout, r);
        return;          /* finalize when the child exit is seen */
    }
    finalize(m, r);
}

static void fail_launch(HvManager *m, Run *r, HvErr *e)
{
    snprintf(r->status, sizeof r->status, "failed");
    snprintf(r->reason, sizeof r->reason, "%s", e->reason);
    run_eventf(r, "launch_failed", "\"reason\":\"%s\"", e->reason);
    teardown(m, r, e->reason);
    if (r->launch_reply) {
        char *tail = log_tail_json(r->log, 40);
        char extra[160];
        snprintf(extra, sizeof extra, "\"run_id\":\"%s\",\"log_tail\":", r->id);
        HvBuf b = {0};
        hv_buf_str(&b, extra);
        hv_buf_str(&b, tail);
        free(tail);
        hv_err_extra(e, b.p);
        hv_buf_free(&b);
        reply_err(r->launch_reply, e);
        r->launch_reply = NULL;
    } else {
        hv_err_clear(e);
    }
}

static void on_vm_exit(pid_t pid, int status, void *ud)
{
    (void)pid;
    Run *r = ud;
    HvManager *m = g_m;
    r->vm_gone = 1;
    hv_priv_exited(r->vm);
    r->has_exit = 1;
    r->exit_code = status < 0 ? -1 : (WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status));
    run_eventf(r, "vmm_exited", "\"code\":%d", r->exit_code);
    if (!strcmp(r->status, "starting") && r->launch_reply) {
        HvErr e = {0};
        hv_err_set(&e, HV_UNHEALTHY, "guest_exited_during_startup",
                   "the guest stopped before its HTTP service was ready (VMM exit %d)", r->exit_code);
        fail_launch(m, r, &e);
    }
    if (!r->torn_down) teardown(m, r, "guest_exited");
    /* finalized after a kill timeout */
    if (hv_slot_release_at_exit(&r->slot, r->finalized)) hv_priv_slot_end(&r->hold, 1);
    finalize(m, r);
}

/* ── runs: readiness ────────────────────────────────────────────────────── */

static void probe_again(void *ud);

static void on_probe(int ok, void *ud)
{
    Run *r = ud;
    HvManager *m = g_m;
    r->probing = 0;
    if (r->torn_down || strcmp(r->status, "starting")) return;
    if (!ok) {
        if (hv_now_ms() > r->boot_deadline) {
            HvErr e = {0};
            hv_err_set(&e, HV_TIMEOUT, "readiness_timeout",
                       "the guest's HTTP service did not answer within %ds", m->c->vm.boot_timeout_s);
            fail_launch(m, r, &e);
            return;
        }
        r->probe_timer = kl_timer_add(m->ev, 500, probe_again, r);
        return;
    }
    HvErr e = {0};
    r->ingress = hv_ingress_new(m->ev, r->vm);
    int port = 0;
    if (!r->ingress || hv_ingress_listen(r->ingress, &port, &e) != 0) {
        if (!e.code) hv_err_set(&e, HV_FAILED, "ingress", "cannot publish the guest service");
        fail_launch(m, r, &e);
        return;
    }
    snprintf(r->url, sizeof r->url, "http://127.0.0.1:%d/", port);
    snprintf(r->status, sizeof r->status, "ready");
    r->ready_at = hv_wall();
    hv_priv_expose(r->vm);
    run_eventf(r, "ready", "\"url\":\"%s\"", r->url);
    run_persist(m, r);
    if (r->launch_reply) {
        reply_finish(r->launch_reply, 200, run_json(m, r));
        r->launch_reply = NULL;
    }
}

static void probe_again(void *ud)
{
    Run *r = ud;
    r->probe_timer = -1;
    if (r->torn_down) return;
    if (hv_probe_start(g_m->ev, r->vm, 2000, on_probe, r) == 0) r->probing = 1;
    else on_probe(0, r);     /* counts as a failed probe: retry, or the boot deadline */
}

/* ── runs: launch ───────────────────────────────────────────────────────── */

typedef struct {
    HvManager *m;
    Run *r;
    Stage *st;                 /* read-only from the worker */
    char approved[72];
    HvFileSet files;           /* copy of the staged set */
    HvSigReport sig;
    HvReview review;
    char digest[72];
    HvDrive drives[4];
    int ndrives;
    HvErr err;
    int prepare_failed;        /* set by launch_prepare_work */
} LaunchJob;

static void launch_work(void *ud)
{
    LaunchJob *j = ud;
    HvManager *m = j->m;
    Run *r = j->r;
    Stage *st = j->st;
    HvErr *e = &j->err;
    char tree[800], got[72];
    /* 1. The image tree, and the reviewed file set on it. */
    snprintf(tree, sizeof tree, "%s/pkg-tree", r->dir);
    if (hv_copy_plain(st->pkg, tree, &j->files, e) != 0) return;
    if (hv_rehash(tree, &j->files, got, e) != 0) return;
    if (strcmp(got, st->artifact)) {
        hv_err_set(e, HV_VERIFY, "artifact_changed", "the staged artifact changed");
        return;
    }
    /* 2. Signature and trust again, on that tree, with the current trust file. */
    HvTrust t;
    if (hv_trust_load(m->c, &t, e) != 0) return;
    if (hv_verify_decide(m->c, &t, tree, &j->sig, e) != 0) return;
    if (strcmp(j->sig.status, "trusted")) {
        hv_err_set(e, HV_VERIFY, "signature_refused", "launch refused: the signature is %s (%s)",
                   j->sig.status, j->sig.reason);
        return;
    }
    if (st->has_input) {
        char ip[800], h[65];
        snprintf(ip, sizeof ip, "%s/input/%s", st->dir, st->input_name);
        if (hv_sha256_file(ip, h, NULL) != 0 || strcmp(h, st->input_sha)) {
            hv_err_set(e, HV_VERIFY, "artifact_changed", "the staged input changed");
            return;
        }
    }
    /* 3-4. Current policy; the whole review must be the approved one. */
    HvLocalPolicy lp;
    if (hv_policy_load(m->c, &lp, e) != 0) return;
    HvInputInfo in = {st->input_name, st->input_size, st->input_sha};
    hv_review_build(j->sig.manifest, &lp, m->c, st->has_input ? &in : NULL, &j->review);
    hv_policy_free(&lp);
    Stage tmp = *st;
    tmp.sig = j->sig;
    tmp.review = j->review;
    review_digest_of(&tmp, j->digest);
    if (strcmp(j->digest, j->approved)) {
        hv_err_set(e, HV_REFUSED, "review_stale",
                   "the artifact, signer or effective policy changed since the review; "
                   "review it again");
        char extra[200];
        snprintf(extra, sizeof extra, "\"approved\":\"%s\",\"current\":\"%s\"", j->approved, j->digest);
        hv_err_extra(e, extra);
        return;
    }
    if (j->review.problems || !j->review.workload_http) {
        hv_err_set(e, HV_REFUSED, "not_launchable", "the review lists problems: %s",
                   j->review.problems_json);
        return;
    }
    char why[256], app[900];
    snprintf(app, sizeof app, "%s/app", tree);
    if (hv_host_can_boot(m->be, app, why, sizeof why) != 0) {
        hv_err_set(e, HV_REFUSED, "binary_unsupported", "%s", why);
        return;
    }
    /* Drives: the package (plus the trusted key for --verify-sig), a fresh data
     * volume, and the input file in a private tree. */
    char sp[900];
    snprintf(sp, sizeof sp, "%s/signer.pub", tree);
    char key[70];
    snprintf(key, sizeof key, "%s\n", j->sig.public_key);
    chmod(tree, 0755);
    if (hv_write_file(sp, key, strlen(key), 0444) != 0) {
        hv_err_set(e, HV_FAILED, "image_tree", "cannot write signer.pub");
        return;
    }
    chmod(tree, 0555);
    int64_t bytes = 0;
    for (int i = 0; i < j->files.n; i++) bytes += j->files.f[i].size;
    int pkg_mib = (int)(bytes * 5 / 4 / (1 << 20)) + 32;
    /* Every drive lives in <dir>/drives (private), in whatever format the
     * backend makes: cleanup removes the directory, never named files. */
    char base[800], ddir[800];
    snprintf(ddir, sizeof ddir, "%s/drives", r->dir);
    if (hv_mkdirs(ddir, 0700) != 0) {
        hv_err_set(e, HV_FAILED, "disk_make", "cannot create %s", ddir);
        return;
    }
    snprintf(base, sizeof base, "%s/pkg", ddir);
    j->drives[0] = (HvDrive){"pkg", "", 1};
    if (m->be->drive_from_tree(m->c, tree, base, "pkg", 1, pkg_mib, 0, j->drives[0].host_path,
                               sizeof j->drives[0].host_path, e) != 0)
        return;
    snprintf(base, sizeof base, "%s/data", ddir);
    j->drives[1] = (HvDrive){"data", "", 0};
    if (m->be->drive_from_tree(m->c, NULL, base, "data", 0, m->c->vm.data_mib, 1000,
                               j->drives[1].host_path, sizeof j->drives[1].host_path, e) != 0)
        return;
    j->ndrives = 2;
    if (st->has_input) {
        char priv[800], itree[900], src[900];
        snprintf(priv, sizeof priv, "%s/private", r->dir);
        hv_mkdirs(priv, 0700);
        snprintf(itree, sizeof itree, "%s/input-tree", priv);
        snprintf(src, sizeof src, "%s/input", st->dir);
        HvFileSet one = {0};
        HvFile f = {.name = st->input_name, .size = st->input_size, .exec = 0};
        snprintf(f.sha256, sizeof f.sha256, "%s", st->input_sha);
        one.f = &f;
        one.n = 1;
        if (hv_copy_plain(src, itree, &one, e) != 0) return;
        snprintf(base, sizeof base, "%s/input", ddir);
        j->drives[2] = (HvDrive){"input", "", 1};
        int in_mib = (int)(st->input_size * 5 / 4 / (1 << 20)) + 16;
        if (m->be->drive_from_tree(m->c, itree, base, "input", 1, in_mib, 0,
                                   j->drives[2].host_path, sizeof j->drives[2].host_path, e) != 0)
            return;
        j->ndrives = 3;
        hv_rmtree(itree);
    }
    if (m->c->test_dup_label) {
        /* Qualification hook: a second drive labelled "data" (hv.h). */
        snprintf(base, sizeof base, "%s/dup", ddir);
        HvDrive *d = &j->drives[j->ndrives];
        *d = (HvDrive){"dup", "", 0};
        if (m->be->drive_from_tree(m->c, NULL, base, "data", 0, m->c->vm.data_mib, 1000,
                                   d->host_path, sizeof d->host_path, e) != 0)
            return;
        j->ndrives++;
    }
    hv_rmtree(tree);
}

static void launch_job_free(LaunchJob *j)
{
    j->st->pins--;
    hv_files_free(&j->files);
    hv_sigreport_free(&j->sig);
    hv_review_free(&j->review);
    free(j);
}

static void launch_prepare_work(void *ud);
static void launch_prepare_done(void *ud);

static void launch_done(void *ud)
{
    LaunchJob *j = ud;
    HvManager *m = j->m;
    Run *r = j->r;
    HvErr *e = &j->err;
    r->launching = 0;
    if (!e->code && r->stop_requested)
        hv_err_set(e, HV_REFUSED, "stopped", "the run was stopped during startup");
    if (e->code) {
        fail_launch(m, r, e);
        goto out;
    }
    free(r->effective);
    r->effective = hv_strdup(j->review.effective_json);
    free(r->signer_json);
    r->signer_json = signer_json(&j->sig);
    run_eventf(r, "verified", "\"signer\":%s,\"artifact\":\"%s\",\"policy\":\"%s\"", r->signer_json,
               r->artifact, j->review.policy_digest);
    /* VM spec */
    if (hv_priv_slot_reserve(HV_LO_RUN, r->id, &r->hold, e) != 0) {
        fail_launch(m, r, e);
        goto out;
    }
    r->slot = r->hold.slot;
    HvVmSpec *sp = &r->spec;
    snprintf(sp->run_id, sizeof sp->run_id, "%s", r->id);
    snprintf(sp->instance, sizeof sp->instance, "%s", r->hold.gen);
    snprintf(sp->kind, sizeof sp->kind, "run");
    snprintf(sp->kernel, sizeof sp->kernel, "%s", m->c->vm.kernel);
    snprintf(sp->rootfs, sizeof sp->rootfs, "%s", m->c->vm.rootfs);
    int has_input = 0;
    for (int i = 0; i < j->ndrives; i++) {
        sp->drives[i] = j->drives[i];
        if (!strcmp(j->drives[i].name, "input")) has_input = 1;
    }
    sp->ndrives = j->ndrives;
    sp->vcpus = m->c->vm.vcpus;
    sp->mem_mib = m->c->vm.mem_mib;
    sp->slot = r->slot;
    /* The guest contract's arguments (the same for every VMM). */
    snprintf(sp->guest_args, sizeof sp->guest_args,
             "init=/sbin/hull-vm-init hullvm.mode=run hullvm.port=8080 hullvm.ingress=80 "
             "hullvm.egress=%d hullvm.control=%d hullvm.input=%d",
             EGRESS_PORT, CONTROL_PORT, has_input);
    if (m->c->test_guest_exit_s > 0) {
        size_t used = strlen(sp->guest_args);
        snprintf(sp->guest_args + used, sizeof sp->guest_args - used, " hullvm.test_exit_s=%d",
                 m->c->test_guest_exit_s);
    }
    snprintf(sp->log_path, sizeof sp->log_path, "%s", r->log);
    /* prepare places images and drives (copies across filesystems): on a
     * worker, never on the loop. The run stays "launching" until it is back. */
    r->launching = 1;
    if (submit(m, launch_prepare_work, launch_prepare_done, j) != 0) {
        r->launching = 0;
        hv_err_set(e, HV_BUSY, "busy", "the runner is busy; retry");
        fail_launch(m, r, e);
        goto out;
    }
    return;
out:
    launch_job_free(j);
}

static void launch_prepare_work(void *ud)
{
    LaunchJob *j = ud;
    if (hv_priv_prepare(&j->r->spec, &j->r->vm, &j->err) != 0) j->prepare_failed = 1;
}

static void launch_prepare_done(void *ud)
{
    LaunchJob *j = ud;
    HvManager *m = j->m;
    Run *r = j->r;
    HvErr *e = &j->err;
    r->launching = 0;
    if (!j->prepare_failed && r->stop_requested)
        hv_err_set(e, HV_REFUSED, "stopped", "the run was stopped during startup");
    if (j->prepare_failed || e->code) {
        run_vm_held(r);         /* so cleanup removes what prepare made */
        r->vm_gone = 1;
        fail_launch(m, r, e);
        goto out;
    }
    /* The broker endpoint exists before the guest boots. */
    r->broker = hv_broker_new(m->ev, m->dns_pool, m->c, r->id, run_event, r);
    int lfd = r->broker ? hv_priv_listen(r->vm, EGRESS_PORT, e) : -1;
    if (lfd < 0 || hv_broker_listen(r->broker, lfd, e) != 0) {
        if (!e->code) hv_err_set(e, HV_FAILED, "broker", "cannot prepare the broker endpoint");
        run_vm_held(r);
        r->vm_gone = 1;
        fail_launch(m, r, e);
        goto out;
    }
    int cfd = -1;
    if (hv_priv_start(r->vm, &r->hold, &r->vm_pid, &cfd, e) != 0) {
        run_vm_held(r);
        r->vm_gone = 1;
        fail_launch(m, r, e);
        goto out;
    }
    run_vm_held(r);
    hv_logsink_attach(r->sink, cfd);
    hv_children_watch(r->vm_pid, on_vm_exit, r);
    run_eventf(r, "vmm_started", "\"pid\":%d,\"backend\":\"%s\"", (int)r->vm_pid, m->be->name);
    run_persist(m, r);
    r->boot_deadline = hv_now_ms() + (uint64_t)m->c->vm.boot_timeout_s * 1000u;
    r->probe_timer = kl_timer_add(m->ev, 300, probe_again, r);
out:
    launch_job_free(j);
}

/* VMs on this host: active runs plus builds in flight (a build boots a VM). */
static int vms_total(HvManager *m)
{
    int all = 0;
    for (Run *r = m->runs; r; r = r->next)
        if (active(r->status) && r->hold.slot < 0) all++;
    /* The ledger's `used` (every slot not durably released: runs, builds,
     * jobs and fenced slots), plus what is admitted but holds none yet. The
     * ledger enforces max_runs again, atomically, at the reservation. */
    int pending = hv_inflight_total(m->building) - m->builds_holding;
    return hv_priv_slots_used() + all + (pending > 0 ? pending : 0);
}

int hv_manager_vms_total(HvManager *m) { return vms_total(m); }

static int quota_run(HvManager *m, uid_t uid, HvErr *e)
{
    int mine = 0, all = vms_total(m);
    for (Run *r = m->runs; r; r = r->next) {
        if (!active(r->status)) continue;
        if (r->owner == uid) mine++;
    }
    switch (hv_admit_run(mine, all, m->c->limits.max_runs_per_user, m->c->limits.max_runs)) {
    case HV_ADMIT_USER_LIMIT:
        hv_err_set(e, HV_BUSY, "quota_runs", "you have %d active runs (limit %d)", mine,
                   m->c->limits.max_runs_per_user);
        return -1;
    case HV_ADMIT_HOST_LIMIT:
        hv_err_set(e, HV_BUSY, "quota_runs_total", "the host runs %d VMs (limit %d)", all,
                   m->c->limits.max_runs);
        return -1;
    case HV_ADMIT_OK:
        break;
    }
    return 0;
}

static Run *run_new(HvManager *m, Stage *st, uid_t owner)
{
    Run *r = hv_xcalloc(1, sizeof *r);
    if (!r) return NULL;
    hv_random_id("r-", r->id, sizeof r->id);
    r->hold.slot = -1;
    r->owner = owner;
    r->slot = -1;
    r->probe_timer = r->kill_timer = -1;
    hv_state(m->c, r->dir, sizeof r->dir, "runs", r->id);
    hv_mkdirs(r->dir, 0711);
    chmod(r->dir, 0711);
    snprintf(r->log, sizeof r->log, "%s/run.log", r->dir);
    r->sink = hv_logsink_new(m->ev, r->log, (uint64_t)m->c->vm.max_log_mib << 20);
    snprintf(r->status, sizeof r->status, "starting");
    r->created = hv_wall();
    snprintf(r->artifact, sizeof r->artifact, "%s", st->artifact);
    snprintf(r->review_digest, sizeof r->review_digest, "%s", st->review_digest);
    r->signer_json = signer_json(&st->sig);
    r->provenance = hv_strdup(st->provenance);
    r->effective = hv_strdup(st->review.effective_json);
    r->manifest_text = hv_strdup(st->manifest_text ? st->manifest_text : "{}");
    r->manifest = hv_json_parse(r->manifest_text, strlen(r->manifest_text), &r->manifest_arena);
    r->next = m->runs;
    m->runs = r;
    return r;
}

/* ── builds ─────────────────────────────────────────────────────────────── */

typedef struct BuildJob {
    HvManager *m;
    struct BuildJob *next_live;
    Reply *reply;
    Stage *st;
    uid_t uid;
    char id[32], dir[600];
    int phase;                 /* 0 prep, 1 extract */
    HvVmSpec spec;
    HvVmRef vm;
    pid_t vm_pid;
    int vm_exited;
    int slot, vm_started;
    HvSlotHold hold;
    int64_t timer;
    HvFileSet built;
    char *sig_text, *result_text;
    HvLogSink *sink;
    HvErr err;
} BuildJob;

static void build_fail(BuildJob *b, int keep_dir);

static void build_prep_work(void *ud)
{
    BuildJob *b = ud;
    HvManager *m = b->m;
    HvErr *e = &b->err;
    char tree[700], got[72], base[700];
    snprintf(tree, sizeof tree, "%s/src-tree", b->dir);
    if (hv_copy_plain(b->st->pkg, tree, &b->st->files, e) != 0) return;
    if (hv_rehash(tree, &b->st->files, got, e) != 0) return;
    int64_t bytes = 0;
    for (int i = 0; i < b->st->files.n; i++) bytes += b->st->files.f[i].size;
    HvDrive *d = b->spec.drives;
    char ddir[800];
    snprintf(ddir, sizeof ddir, "%s/drives", b->dir);
    if (hv_mkdirs(ddir, 0700) != 0) {
        hv_err_set(e, HV_FAILED, "disk_make", "cannot create %s", ddir);
        return;
    }
    snprintf(base, sizeof base, "%s/src", ddir);
    d[0] = (HvDrive){"src", "", 1};
    if (m->be->drive_from_tree(m->c, tree, base, "src", 1, (int)(bytes * 5 / 4 / (1 << 20)) + 32, 0,
                               d[0].host_path, sizeof d[0].host_path, e) != 0)
        return;
    snprintf(base, sizeof base, "%s/out", ddir);
    d[1] = (HvDrive){"out", "", 0};
    if (m->be->drive_from_tree(m->c, NULL, base, "out", 0, 1024, 1000, d[1].host_path,
                               sizeof d[1].host_path, e) != 0)
        return;
    b->spec.ndrives = 2;
}

static void build_extract_work(void *ud)
{
    BuildJob *b = ud;
    HvErr *e = &b->err;
    char out[800], pkg[900], built[800];
    /* Only what signing needs leaves the guest-written drive, each file under
     * its own cap: a drive's sparse files would otherwise expand without
     * bound on the host. The sources are not read back: the binding check
     * below proves the build signed exactly the staged ones, and those are
     * taken from the host's own stage. */
    static const char *const gpaths[] = {"/result.json", "/pkg/app", "/pkg/package.sig"};
    static const char *const gnames[] = {"result.json", "app", "package.sig"};
    static const uint64_t gcaps[] = {64u << 10, 512u << 20, 4u << 20};
    snprintf(out, sizeof out, "%s/out-files", b->dir);
    if (hv_priv_extract(b->vm, "out", b->dir, gpaths, gnames, gcaps, 3, out, e) != 0)
        return;
    char rp[900];
    snprintf(rp, sizeof rp, "%s/result.json", out);
    /* Guest text: parsed by the sealed parse worker as the extracting uid;
     * only its re-encoded summary reaches root and the reply. */
    {
        SHArena *ra = NULL;
        ShJsonValue *rv = NULL;
        HvErr pe = {0};
        if (hv_priv_parse("result", rp, &b->vm, &ra, &rv, &pe) != 0) {
            hv_err_clear(&pe);
            if (ra) sh_arena_free(ra);
            hv_err_set(e, HV_FAILED, "build_failed", "the build guest reported no result");
            return;
        }
        const ShJsonValue *valid = sh_json_get(rv, "valid");
        int vok = valid && sh_json_type(valid) == SH_JSON_BOOL && valid->u.bool_val;
        const char *rs = vok ? hv_json_str(rv, "status") : NULL;
        int ok = rs && !strcmp(rs, "ok");
        const ShJsonValue *doc = vok ? sh_json_get(rv, "document") : NULL;
        if (doc && sh_json_type(doc) == SH_JSON_OBJECT) {
            HvJson j;
            hv_json_init(&j);
            hv_json_write_value(&j.w, doc);
            b->result_text = hv_json_take(&j);
        }
        if (ra) sh_arena_free(ra);
        if (!ok) {
            hv_err_set(e, HV_FAILED, "build_failed", "hull build failed in the build guest");
            if (b->result_text) {
                HvBuf x = {0};
                hv_buf_str(&x, "\"result\":");
                hv_buf_str(&x, b->result_text);
                hv_err_extra(e, x.p);
                hv_buf_free(&x);
            }
            return;
        }
    }
    unlink(rp);
    snprintf(pkg, sizeof pkg, "%s", out);
    snprintf(built, sizeof built, "%s/built", b->dir);
    /* The stage worker reads guest output as that uid too. */
    if (hv_priv_stage_extracted(b->vm, pkg, built, &b->built, e) != 0)
        return;
    if (hv_files_find(&b->built, "app") < 0) {
        hv_err_set(e, HV_FAILED, "build_unsigned", "the build produced no app");
        return;
    }
    /* The staged sources, from the host's own copy (not from the guest). */
    {
        HvFileSet src = {0};
        for (int i = 0; i < b->st->files.n; i++) {
            const char *nm = b->st->files.f[i].name;
            if (!strcmp(nm, "app") || !strcmp(nm, "package.sig")) continue;
            if (src.n == src.cap) {
                src.cap = src.cap ? src.cap * 2 : 32;
                src.f = hv_xrealloc(src.f, (size_t)src.cap, sizeof *src.f);
            }
            src.f[src.n] = b->st->files.f[i];
            src.f[src.n++].name = hv_strdup(nm);
        }
        int rc = src.n ? hv_copy_plain(b->st->pkg, built, &src, e) : 0;
        for (int i = 0; rc == 0 && i < src.n; i++) {
            if (b->built.n == b->built.cap) {
                b->built.cap = b->built.cap ? b->built.cap * 2 : 32;
                b->built.f = hv_xrealloc(b->built.f, (size_t)b->built.cap, sizeof *b->built.f);
            }
            b->built.f[b->built.n] = src.f[i];
            b->built.f[b->built.n++].name = src.f[i].name;
            src.f[i].name = NULL;
        }
        hv_files_free(&src);
        if (rc != 0) return;
        hv_files_sort(&b->built);
    }
    char sp[900];
    snprintf(sp, sizeof sp, "%s/package.sig", built);
    /* Binding: the ephemeral package.sig must describe the built binary and
     * exactly the staged sources before a developer key will sign it. It is
     * parsed by the parse worker (as the extracting uid); sig is its summary,
     * whose files/generated/binary_hash keep package.sig's own names. */
    SHArena *a = NULL;
    ShJsonValue *sig = NULL;
    {
        HvErr pe = {0};
        if (hv_priv_parse("sig", sp, &b->vm, &a, &sig, &pe) != 0) {
            hv_err_clear(&pe);
            hv_err_set(e, HV_FAILED, "build_unsigned", "the build produced no readable package.sig");
            goto done;
        }
    }
    const ShJsonValue *valid = sh_json_get(sig, "valid");
    const ShJsonValue *doc = sh_json_get(sig, "document");
    if (!valid || sh_json_type(valid) != SH_JSON_BOOL || !valid->u.bool_val || !doc ||
        sh_json_type(doc) != SH_JSON_OBJECT) {
        hv_err_set(e, HV_VERIFY, "build_binding", "package.sig is not a well-formed JSON object");
        goto done;
    }
    {
        HvJson j;           /* the reply carries the re-encoded document */
        hv_json_init(&j);
        hv_json_write_value(&j.w, doc);
        b->sig_text = hv_json_take(&j);
    }
    const char *bh = hv_json_str(sig, "binary_hash");
    char app[900], h[65];
    snprintf(app, sizeof app, "%s/app", built);
    if (!bh || hv_sha256_file(app, h, NULL) != 0 || strcasecmp(h, bh)) {
        hv_err_set(e, HV_VERIFY, "build_binding", "binary_hash does not match the built app");
        goto done;
    }
    const ShJsonValue *files = sh_json_get(sig, "files"), *gen = sh_json_get(sig, "generated");
    if (!files || sh_json_type(files) != SH_JSON_OBJECT || files->u.object_val.count == 0) {
        hv_err_set(e, HV_VERIFY, "build_binding", "the build signed no source files");
        goto done;
    }
    int named = 0;
    for (size_t i = 0; files && sh_json_type(files) == SH_JSON_OBJECT && i < files->u.object_val.count; i++) {
        const char *name = files->u.object_val.members[i].key;
        const char *want = sh_json_as_string(files->u.object_val.members[i].value, "");
        const ShJsonValue *g = (gen && sh_json_type(gen) == SH_JSON_OBJECT) ? sh_json_get(gen, name) : NULL;
        if (g) {
            want = hv_json_str(g, "source");
            if (!want) continue;      /* exists only in the binary */
        }
        named++;
        int k = hv_files_find(&b->st->files, name);
        if (k < 0 || strcasecmp(b->st->files.f[k].sha256, want)) {
            hv_err_set(e, HV_VERIFY, "build_binding",
                       "the build signed %s with a hash that is not the staged source's", name);
            goto done;
        }
    }
    if (named == 0) {
        hv_err_set(e, HV_VERIFY, "build_binding", "the build signed none of the staged sources");
        goto done;
    }
done:
    if (a) sh_arena_free(a);
}

static void build_vm_exit(pid_t pid, int status, void *ud);

/* A build's VMM, for recovery after a runner crash: the same backend record a
 * run persists (runs/<id>/state.json "backend"), in builds/<id>/vm-record.json. */
static void build_persist_vm(BuildJob *b)
{
    HvJson j;
    hv_json_init(&j);
    hv_priv_record(b->vm, &j.w);
    char *t = hv_json_take(&j);
    char p[700];
    snprintf(p, sizeof p, "%s/vm-record.json", b->dir);
    if (!t || hv_write_file(p, t, strlen(t), 0600) != 0)
        hv_log("cannot record a build's VMM; recovery may not find it", "\"build\":\"%s\"", b->id);
    free(t);
}

static void build_timeout(void *ud)
{
    BuildJob *b = ud;
    b->timer = -1;
    hv_err_set(&b->err, HV_TIMEOUT, "build_timeout", "the build guest did not finish in %ds",
               b->m->c->vm.build_timeout_s);
    hv_priv_kill(b->vm);
}

static void build_extract_done(void *ud);
static void build_prepare_vm_work(void *ud);
static void build_start_vm(void *ud);

static void build_prep_done(void *ud)
{
    BuildJob *b = ud;
    HvManager *m = b->m;
    if (b->err.code) {
        build_fail(b, 0);
        return;
    }
    if (hv_priv_slot_reserve(HV_LO_BUILD, b->id, &b->hold, &b->err) == 0) {
        b->slot = b->hold.slot;
        m->builds_holding++;
    }
    if (b->slot < 0) {
        build_fail(b, 0);
        return;
    }
    HvVmSpec *sp = &b->spec;
    snprintf(sp->run_id, sizeof sp->run_id, "%s", b->id);
    snprintf(sp->instance, sizeof sp->instance, "%s", b->hold.gen);
    snprintf(sp->kind, sizeof sp->kind, "build");
    snprintf(sp->kernel, sizeof sp->kernel, "%s", m->c->vm.kernel);
    snprintf(sp->rootfs, sizeof sp->rootfs, "%s", m->c->vm.build_rootfs);
    sp->vcpus = m->c->vm.build_vcpus;
    sp->mem_mib = m->c->vm.build_mem_mib;
    sp->slot = b->slot;
    snprintf(sp->guest_args, sizeof sp->guest_args, "init=/sbin/hull-vm-init hullvm.mode=build");
    snprintf(sp->log_path, sizeof sp->log_path, "%s/build.log", b->dir);
    /* prepare on a worker (it may copy images and drives), start back here. */
    if (submit(m, build_prepare_vm_work, build_start_vm, b) != 0) {
        hv_err_set(&b->err, HV_BUSY, "busy", "the runner is busy; retry");
        build_fail(b, 0);
    }
}

static void build_prepare_vm_work(void *ud)
{
    BuildJob *b = ud;
    if (hv_priv_prepare(&b->spec, &b->vm, &b->err) != 0 && !b->err.code)
        hv_err_set(&b->err, HV_FAILED, "prepare", "cannot prepare the build VM");
}

static void build_start_vm(void *ud)
{
    BuildJob *b = ud;
    HvManager *m = b->m;
    int cfd = -1;
    if (b->err.code || hv_priv_start(b->vm, &b->hold, &b->vm_pid, &cfd, &b->err) != 0) {
        b->vm_started = 1;      /* so cleanup removes what prepare made */
        build_fail(b, 0);
        return;
    }
    b->vm_started = 1;
    b->next_live = m->live_builds;
    m->live_builds = b;
    build_persist_vm(b);
    hv_logsink_attach(b->sink, cfd);
    hv_children_watch(b->vm_pid, build_vm_exit, b);
    b->timer = kl_timer_add(m->ev, (uint64_t)m->c->vm.build_timeout_s * 1000u, build_timeout, b);
}

static void build_vm_exit(pid_t pid, int status, void *ud)
{
    (void)pid;
    (void)status;
    BuildJob *b = ud;
    b->vm_exited = 1;
    hv_priv_exited(b->vm);
    hv_logsink_close(b->sink);
    if (b->timer >= 0) kl_timer_cancel(b->m->ev, b->timer);
    b->timer = -1;
    if (b->err.code) {
        build_fail(b, 0);
        return;
    }
    if (submit(b->m, build_extract_work, build_extract_done, b) != 0) {
        hv_err_set(&b->err, HV_BUSY, "busy", "the runner is busy");
        build_fail(b, 0);
    }
}

static void build_cleanup_vm(BuildJob *b)
{
    for (BuildJob **pp = &b->m->live_builds; *pp; pp = &(*pp)->next_live)
        if (*pp == b) {
            *pp = b->next_live;
            break;
        }
    if (b->vm_started) hv_priv_remove(b->vm);
    b->vm_started = 0;
    char vj[700];
    snprintf(vj, sizeof vj, "%s/vm-record.json", b->dir);
    unlink(vj);                    /* the VMM record goes with the VMM */
    if (b->slot >= 0) {
        /* The ledger releases the slot only on evidence: a VMM not seen to
         * exit leaves it fenced. */
        hv_priv_slot_end(&b->hold, b->vm_exited);
        b->m->builds_holding--;
    }
    b->slot = -1;
}

static void build_fail(BuildJob *b, int keep_dir)
{
    char p[700];
    snprintf(p, sizeof p, "%s/build.log", b->dir);
    char *tail = log_tail_json(p, 40);
    HvBuf x = {0};
    hv_buf_str(&x, "\"log_tail\":");
    hv_buf_str(&x, tail);
    free(tail);
    hv_err_extra(&b->err, x.p);
    hv_buf_free(&x);
    build_cleanup_vm(b);
    building_add(b->m, b->uid, -1);
    b->st->pins--;
    reply_err(b->reply, &b->err);
    hv_logsink_free(b->sink);
    if (!keep_dir) hv_rmtree(b->dir);
    hv_files_free(&b->built);
    free(b->sig_text);
    free(b->result_text);
    free(b);
}

/* Everything but built/ (and the log): the source tree and images, and the
 * extracted output, once the built files are staged. */
static void build_remove_intermediates(const char *dir)
{
    const char *names[] = {"src-tree", "drives", "out-files", NULL};
    for (int i = 0; names[i]; i++) {
        char p[800];
        struct stat sb;
        snprintf(p, sizeof p, "%s/%s", dir, names[i]);
        if (lstat(p, &sb) != 0) continue;
        if (S_ISDIR(sb.st_mode)) rmtree_async(p);
        else unlink(p);
    }
}

static void build_extract_done(void *ud)
{
    BuildJob *b = ud;
    HvManager *m = b->m;
    /* Intermediates go while the slot (and so its uid) is still this build's. */
    build_remove_intermediates(b->dir);
    build_cleanup_vm(b);
    if (b->err.code) {
        build_fail(b, 0);
        return;
    }
    Build *rec = hv_xcalloc(1, sizeof *rec);
    snprintf(rec->id, sizeof rec->id, "%s", b->id);
    rec->owner = b->uid;
    snprintf(rec->dir, sizeof rec->dir, "%s", b->dir);
    snprintf(rec->source_stage, sizeof rec->source_stage, "%s", b->st->id);
    snprintf(rec->source_artifact, sizeof rec->source_artifact, "%s", b->st->artifact);
    rec->files = b->built;
    memset(&b->built, 0, sizeof b->built);
    rec->created_ms = hv_now_ms();
    rec->next = m->builds;
    m->builds = rec;
    char logp[700];
    snprintf(logp, sizeof logp, "%s/build.log", b->dir);
    char *tail = log_tail_json(logp, 20);
    HvBuf o = {0};
    hv_buf_fmt(&o, "{\"ok\":true,\"build_id\":\"%s\",\"source_artifact\":\"%s\","
                   "\"unsigned_signature_document\":", rec->id, rec->source_artifact);
    hv_buf_str(&o, b->sig_text);
    hv_buf_str(&o, ",\"result\":");
    hv_buf_str(&o, b->result_text);
    hv_buf_str(&o, ",\"log_tail\":");
    hv_buf_str(&o, tail);
    hv_buf_str(&o, "}");
    free(tail);
    building_add(m, b->uid, -1);
    b->st->pins--;
    reply_finish(b->reply, 200, hv_buf_take(&o));
    hv_logsink_free(b->sink);
    rec->sig_doc = b->sig_text;    /* kept for signing (never re-read from built/) */
    b->sig_text = NULL;
    free(b->result_text);
    free(b);
}

/* --- sign a build: the developer-signed package.sig becomes a new stage --- */

static int json_equal(const ShJsonValue *a, const ShJsonValue *b, const char *const *skip);

static int json_equal(const ShJsonValue *a, const ShJsonValue *b, const char *const *skip)
{
    if (!a || !b) return a == b;
    if (sh_json_type(a) != sh_json_type(b)) return 0;
    switch (sh_json_type(a)) {
    case SH_JSON_NULL: return 1;
    case SH_JSON_BOOL: return a->u.bool_val == b->u.bool_val;
    case SH_JSON_NUMBER: return a->u.num_val == b->u.num_val;
    case SH_JSON_STRING:
        return a->u.string_val.len == b->u.string_val.len &&
               !memcmp(a->u.string_val.str, b->u.string_val.str, a->u.string_val.len);
    case SH_JSON_ARRAY:
        if (a->u.array_val.count != b->u.array_val.count) return 0;
        for (size_t i = 0; i < a->u.array_val.count; i++)
            if (!json_equal(a->u.array_val.items[i], b->u.array_val.items[i], NULL)) return 0;
        return 1;
    case SH_JSON_OBJECT: {
        size_t ca = 0, cb = 0;
        for (size_t i = 0; i < a->u.object_val.count; i++) {
            const char *k = a->u.object_val.members[i].key;
            int sk = 0;
            for (const char *const *s = skip; s && *s; s++) if (!strcmp(*s, k)) sk = 1;
            if (sk) continue;
            ca++;
            if (!json_equal(a->u.object_val.members[i].value, sh_json_get(b, k), NULL)) return 0;
        }
        for (size_t i = 0; i < b->u.object_val.count; i++) {
            const char *k = b->u.object_val.members[i].key;
            int sk = 0;
            for (const char *const *s = skip; s && *s; s++) if (!strcmp(*s, k)) sk = 1;
            if (!sk) cb++;
        }
        return ca == cb;
    }
    }
    return 0;
}

typedef struct {
    HvManager *m;
    Reply *reply;
    Build *b;
    uid_t uid;
    char *sig_text;
    Stage *st;
    HvErr err;
} SignJob;

static void sign_work(void *ud)
{
    SignJob *j = ud;
    HvManager *m = j->m;
    HvErr *e = &j->err;
    char built[700], p[900];
    snprintf(built, sizeof built, "%s/built", j->b->dir);
    SHArena *a1 = NULL, *a2 = NULL;
    ShJsonValue *old = NULL, *nw = NULL;
    /* The build guest wrote built/package.sig: root never parses it. Compare
     * with the document the parse worker re-encoded at extraction instead. */
    if (j->b->sig_doc) old = hv_json_parse(j->b->sig_doc, strlen(j->b->sig_doc), &a1);
    nw = hv_json_parse(j->sig_text, strlen(j->sig_text), &a2);
    static const char *const top_skip[] = {"signature", "public_key", "platform", NULL};
    static const char *const plat_skip[] = {"signature", "public_key", NULL};
    if (!old || !nw || sh_json_type(nw) != SH_JSON_OBJECT) {
        hv_err_set(e, HV_USAGE, "bad_signature_document", "package.sig is not a JSON object");
        goto out;
    }
    if (!json_equal(old, nw, top_skip) ||
        !json_equal(sh_json_get(old, "platform"), sh_json_get(nw, "platform"), plat_skip)) {
        hv_err_set(e, HV_REFUSED, "signature_changes_content",
                   "the signed document changes more than the signatures and keys");
        goto out;
    }
    Stage *st = hv_xcalloc(1, sizeof *st);
    j->st = st;
    hv_random_id("s-", st->id, sizeof st->id);
    st->owner = j->uid;
    st->is_package = 1;
    st->created_ms = hv_now_ms();
    hv_state(m->c, st->dir, sizeof st->dir, "stages", st->id);
    snprintf(st->pkg, sizeof st->pkg, "%s/pkg", st->dir);
    hv_mkdirs(st->pkg, 0700);
    chmod(st->dir, 0711);
    HvFileSet set = {0};
    for (int i = 0; i < j->b->files.n; i++) {
        const char *name = j->b->files.f[i].name;
        if (!strcmp(name, "package.sig")) continue;
        char s[900], d[900];
        snprintf(s, sizeof s, "%s/%s", built, name);
        snprintf(d, sizeof d, "%s/%s", st->pkg, name);
        char dir[900];
        snprintf(dir, sizeof dir, "%s", d);
        char *sl = strrchr(dir, '/');
        if (sl) { *sl = 0; hv_mkdirs(dir, 0700); }
        char *data = NULL;
        size_t dn = 0;
        if (hv_read_file(s, 1u << 30, &data, &dn) != 0 ||
            hv_write_file(d, data, dn, j->b->files.f[i].exec ? 0500 : 0400) != 0) {
            free(data);
            hv_err_set(e, HV_FAILED, "sign_assemble", "cannot copy %s", name);
            goto out;
        }
        free(data);
    }
    snprintf(p, sizeof p, "%s/package.sig", st->pkg);
    if (hv_write_file(p, j->sig_text, strlen(j->sig_text), 0400) != 0) {
        hv_err_set(e, HV_FAILED, "sign_assemble", "cannot write package.sig");
        goto out;
    }
    /* Re-hash what we assembled into the stage's file set. */
    for (int i = 0; i < j->b->files.n; i++) {
        HvFile *nf;
        if (set.n == set.cap) {
            set.cap = set.cap ? set.cap * 2 : 32;
            set.f = hv_xrealloc(set.f, (size_t)set.cap, sizeof *set.f);
        }
        nf = &set.f[set.n++];
        memset(nf, 0, sizeof *nf);
        nf->name = hv_strdup(j->b->files.f[i].name);
        nf->exec = j->b->files.f[i].exec;
        char fp[900];
        snprintf(fp, sizeof fp, "%s/%s", st->pkg, nf->name);
        uint64_t sz = 0;
        if (hv_sha256_file(fp, nf->sha256, &sz) != 0) {
            hv_err_set(e, HV_FAILED, "sign_assemble", "cannot hash the signed package");
            hv_files_free(&set);
            goto out;
        }
        nf->size = (int64_t)sz;
        /* Bound to the extraction: every file but package.sig (now the caller's)
         * must be byte for byte what was extracted alongside sig_doc. */
        if (strcmp(nf->name, "package.sig") != 0 &&
            strcasecmp(nf->sha256, j->b->files.f[i].sha256) != 0) {
            hv_err_set(e, HV_VERIFY, "build_binding", "%s changed since the build was extracted", nf->name);
            hv_files_free(&set);
            goto out;
        }
    }
    hv_files_sort(&set);
    st->files = set;
    prune_to_signed(m->c, st);
    if (hv_priv_seal(st->pkg, &st->files, m->c->system ? m->c->helper_gid : (gid_t)-1, 0, e) != 0)
        goto out;
    hv_files_digest(&st->files, st->artifact);
    HvJson pj;
    hv_json_init(&pj);
    sh_json_write_object_start(&pj.w);
    sh_json_write_kv_string(&pj.w, "origin", "local_build");
    sh_json_write_kv_string(&pj.w, "build_id", j->b->id);
    sh_json_write_kv_string(&pj.w, "source_stage", j->b->source_stage);
    sh_json_write_kv_string(&pj.w, "source_artifact", j->b->source_artifact);
    sh_json_write_kv_string(&pj.w, "note", "built from source in a disposable build guest and "
                            "signed on this host; no claim about upstream provenance");
    sh_json_write_object_end(&pj.w);
    st->provenance = hv_json_take(&pj);
    evaluate_package(m, st, e);
out:
    if (a1) sh_arena_free(a1);
    if (a2) sh_arena_free(a2);
}

static void sign_done(void *ud)
{
    SignJob *j = ud;
    HvManager *m = j->m;
    j->b->pins--;
    if (j->err.code) {
        stage_free(j->st);
        reply_err(j->reply, &j->err);
    } else {
        j->st->next = m->stages;
        m->stages = j->st;
        reply_finish(j->reply, 200, stage_json(m, j->st));
    }
    free(j->sig_text);
    free(j);
}

/* ── logs (long-poll) ───────────────────────────────────────────────────── */

static char *log_chunk_json(const char *path, uint64_t off, int ended, uint64_t *next)
{
    struct stat lst;
    if (stat(path, &lst) == 0 && off > (uint64_t)lst.st_size) off = 0;   /* rotated */
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    char *buf = malloc(LOG_CHUNK + 1);
    ssize_t n = 0;
    if (fd >= 0 && buf) {
        n = pread(fd, buf, LOG_CHUNK, (off_t)off);
        if (n < 0) n = 0;
    }
    if (fd >= 0) close(fd);
    /* Hand back whole UTF-8 sequences only. */
    size_t keep = (size_t)n;
    while (keep > 0 && ((unsigned char)buf[keep - 1] & 0xC0) == 0x80) keep--;
    if (keep > 0 && (unsigned char)buf[keep - 1] >= 0xC0) keep--;
    else if (keep < (size_t)n && keep > 0) keep = (size_t)n;
    if ((size_t)n < LOG_CHUNK) keep = (size_t)n;
    /* The guest's serial console ends lines with CR LF: drop the CRs; any
     * other control byte becomes '?' (the CLI escapes what is left). */
    size_t w = 0;
    for (size_t i = 0; i < keep; i++) {
        if (buf[i] == '\r') continue;
        buf[w++] = ((unsigned char)buf[i] < 0x20 && buf[i] != '\n' && buf[i] != '\t') ? '?' : buf[i];
    }
    size_t consumed = keep;
    keep = w;
    *next = off + consumed;
    HvJson j;
    hv_json_init(&j);
    sh_json_write_object_start(&j.w);
    sh_json_write_kv_bool(&j.w, "ok", true);
    sh_json_write_key(&j.w, "data");
    sh_json_write_string_n(&j.w, buf ? buf : "", keep);
    sh_json_write_kv_int(&j.w, "next_offset", (int64_t)*next);
    sh_json_write_kv_bool(&j.w, "ended", ended && consumed == 0);
    sh_json_write_object_end(&j.w);
    free(buf);
    return hv_json_take(&j);
}

static void log_tick(void *ud);

static void log_service(HvManager *m)
{
    int any = 0;
    uint64_t now = hv_now_ms();
    for (Run *r = m->runs; r; r = r->next) {
        Reply **pp = &r->log_waiters;
        while (*pp) {
            Reply *w = *pp;
            struct stat st;
            uint64_t size = stat(r->log, &st) == 0 ? (uint64_t)st.st_size : 0;
            int ended = r->finalized;
            if (w->cancelled || size != w->offset || ended || now >= w->deadline_ms) {
                *pp = w->next;
                uint64_t next;
                reply_finish(w, 200, log_chunk_json(r->log, w->offset, ended, &next));
            } else {
                pp = &w->next;
                any = 1;
            }
        }
    }
    if (any && m->log_tick < 0) m->log_tick = kl_timer_add(m->ev, 250, log_tick, m);
}

static void log_tick(void *ud)
{
    HvManager *m = ud;
    m->log_tick = -1;
    log_service(m);
}

/* ── ended runs on disk (from this or an earlier runner) ────────────────── */

static char *read_state(HvManager *m, const char *id, uid_t uid, HvErr *e)
{
    char p[800];
    if (!hv_safe_relname(id) || strchr(id, '/')) {
        hv_err_set(e, HV_NOT_FOUND, "run_not_found", "no such run");
        return NULL;
    }
    hv_state(m->c, p, sizeof p, "runs", id);
    strncat(p, "/state.json", sizeof p - strlen(p) - 1);
    char *t = NULL;
    size_t n = 0;
    if (hv_read_file(p, 1u << 20, &t, &n) != 0) {
        hv_err_set(e, HV_NOT_FOUND, "run_not_found", "no such run");
        return NULL;
    }
    SHArena *a = NULL;
    ShJsonValue *v = hv_json_parse(t, n, &a);
    int owner = v ? sh_json_as_int(sh_json_get(v, "owner_uid"), -1) : -1;
    if (a) sh_arena_free(a);
    if (!v || (owner != (int)uid && uid != 0)) {
        free(t);
        hv_err_set(e, HV_NOT_FOUND, "run_not_found", "no such run");
        return NULL;
    }
    return t;
}

/* ── API ────────────────────────────────────────────────────────────────── */

typedef struct {
    uid_t uid;
    gid_t gid;
} Caller;

static int authorize(HvManager *m, KlHttpRequest *req, Caller *c, HvErr *e)
{
    KlPeerCred pc;
    if (kl_http_request_peer_cred(req, &pc) != 0) {
        hv_err_set(e, HV_PRIV, "no_peer_credentials", "the caller's identity is unavailable");
        return -1;
    }
    c->uid = (uid_t)pc.uid;
    c->gid = (gid_t)pc.gid;
    if (!m->c->system) {
        if (c->uid != getuid()) {
            hv_err_set(e, HV_PRIV, "not_owner", "this dev runner serves uid %d only", (int)getuid());
            return -1;
        }
        return 0;
    }
    if (c->uid == 0) return 0;
    /* Reentrant: pool threads look users up at the same time. */
    struct group gb, *g = NULL;
    struct passwd pwb, *pw = NULL;
    char gbuf[16384], pwbuf[16384];
    if (getgrnam_r(m->c->socket_group, &gb, gbuf, sizeof gbuf, &g) != 0) g = NULL;
    if (getpwuid_r(c->uid, &pwb, pwbuf, sizeof pwbuf, &pw) != 0) pw = NULL;
    if (g && pw) {
        gid_t groups[256];
        int n = 256;
#if defined(__APPLE__)
        if (getgrouplist(pw->pw_name, (int)c->gid, (int *)groups, &n) == 0)
#else
        if (getgrouplist(pw->pw_name, c->gid, groups, &n) >= 0)
#endif
            for (int i = 0; i < n; i++)
                if (groups[i] == g->gr_gid) return 0;
    }
    hv_err_set(e, HV_PRIV, "not_authorized", "uid %d is not in group %s", (int)c->uid,
               m->c->socket_group);
    return -1;
}

int hv_api_caller(HvManager *m, KlHttpRequest *req, uid_t *uid, gid_t *gid, HvErr *e)
{
    Caller c;
    if (authorize(m, req, &c, e) != 0) return -1;
    *uid = c.uid;
    *gid = c.gid;
    return 0;
}

static ShJsonValue *body_json(KlHttpRequest *req, SHArena **a, HvErr *e)
{
    KlHttpBufReader *br = (KlHttpBufReader *)req->body_reader;
    *a = NULL;
    ShJsonValue *v = (br && br->len) ? hv_json_parse(br->data, br->len, a) : NULL;
    if (!v || sh_json_type(v) != SH_JSON_OBJECT) {
        if (*a) sh_arena_free(*a);
        *a = NULL;
        hv_err_set(e, HV_USAGE, "bad_json", "the request body must be a JSON object");
        return NULL;
    }
    return v;
}

static const char *field(const ShJsonValue *o, const char *k, int required, HvErr *e)
{
    const char *s = hv_json_str(o, k);
    if (!s && required) {
        hv_err_set(e, HV_USAGE, "bad_field", "%s must be a string", k);
        return NULL;
    }
    if (s && (strlen(s) > 4000 || !*s)) {
        hv_err_set(e, HV_USAGE, "bad_field", "%s is empty or too long", k);
        return NULL;
    }
    return s;
}

static void param(KlHttpRequest *req, const char *name, char *out, size_t n)
{
    size_t l = 0;
    const char *v = kl_http_request_param(req, name, &l);
    if (!v || l >= n) l = 0;
    if (v) memcpy(out, v, l);
    out[l] = 0;
}

static int query_int(KlHttpRequest *req, const char *key, long long def)
{
    if (!req->query) return (int)def;
    char q[512];
    size_t l = req->query_len < sizeof q - 1 ? req->query_len : sizeof q - 1;
    memcpy(q, req->query, l);
    q[l] = 0;
    size_t kl = strlen(key);
    for (char *t = strtok(q, "&"); t; t = strtok(NULL, "&"))
        if (!strncmp(t, key, kl) && t[kl] == '=') return (int)strtoll(t + kl + 1, NULL, 10);
    return (int)def;
}

static void h_health(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvManager *m = g_m;
    HvErr e = {0};
    Caller c;
    if (authorize(m, req, &c, &e) != 0) return respond_err(res, &e);
    HvJson j;
    hv_json_init(&j);
    sh_json_write_object_start(&j.w);
    sh_json_write_kv_bool(&j.w, "ok", 1);
    sh_json_write_kv_string(&j.w, "version", HV_VERSION);
    sh_json_write_kv_string(&j.w, "mode", m->c->system ? "system" : "dev");
    sh_json_write_kv_string(&j.w, "backend", m->be->name);
    sh_json_write_kv_string(&j.w, "isolation", m->c->vm.isolation);
    sh_json_write_kv_string(&j.w, "hypervisor", m->c->hypervisor);
    sh_json_write_kv_int(&j.w, "uid", (int64_t)c.uid);
    sh_json_write_key(&j.w, "ledger");        /* the slot ledger (proposal §8) */
    hv_priv_ledger_health(&j.w, hv_now_ms());
    sh_json_write_object_end(&j.w);
    respond(res, 200, hv_json_take(&j));
}

/* The ledger admin commands that act on the running runner (proposal §9,
 * §10): root only in system mode. */
static int ledger_admin_ok(HvManager *m, KlHttpRequest *req, HvErr *e)
{
    Caller c;
    if (authorize(m, req, &c, e) != 0) return -1;
    if (m->c->system && c.uid != 0) {
        hv_err_set(e, HV_PRIV, "not_root", "the ledger commands are root's");
        return -1;
    }
    return 0;
}

static void h_ledger_drain(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvErr e = {0};
    if (ledger_admin_ok(g_m, req, &e) != 0) return respond_err(res, &e);
    hv_priv_ledger_drain();
    respond(res, 200, hv_strdup("{\"ok\":true,\"draining\":true}"));
}

static void h_ledger_probe(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvErr e = {0};
    SHArena *a = NULL;
    if (ledger_admin_ok(g_m, req, &e) != 0) return respond_err(res, &e);
    ShJsonValue *v = body_json(req, &a, &e);
    const ShJsonValue *sv = v ? sh_json_get(v, "slot") : NULL;
    int slot = sv && sh_json_type(sv) == SH_JSON_NUMBER ? (int)sh_json_as_int(sv, -1) : -1;
    if (a) sh_arena_free(a);
    if (e.code) return respond_err(res, &e);
    if (hv_priv_ledger_probe_now(slot) != 0) {
        hv_err_set(&e, HV_NOT_FOUND, "not_fenced", "slot %d is not waiting on evidence", slot);
        return respond_err(res, &e);
    }
    char b[64];
    snprintf(b, sizeof b, "{\"ok\":true,\"slot\":%d}", slot);
    respond(res, 200, hv_strdup(b));
}

static void h_stage(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvManager *m = g_m;
    HvErr e = {0};
    Caller c;
    SHArena *a = NULL;
    if (authorize(m, req, &c, &e) != 0) return respond_err(res, &e);
    ShJsonValue *v = body_json(req, &a, &e);
    const char *path = v ? field(v, "path", 1, &e) : NULL;
    const char *input = v && !e.code ? field(v, "input", 0, &e) : NULL;
    const char *as = v && !e.code ? field(v, "as", 0, &e) : NULL;
    if (!e.code && as && strcmp(as, "auto") && strcmp(as, "package") && strcmp(as, "source"))
        hv_err_set(&e, HV_USAGE, "bad_field", "as must be auto, package or source");
    if (e.code) {
        if (a) sh_arena_free(a);
        return respond_err(res, &e);
    }
    gc_stages(m);
    gc_builds(m);
    if (!e.code && hv_inflight_count(m->staging, c.uid) >= MAX_STAGING_PER_USER)
        hv_err_set(&e, HV_BUSY, "quota_staging", "you have %d reviews being staged; wait for them",
                   MAX_STAGING_PER_USER);
    if (e.code || quota_stage(m, c.uid, &e) != 0 || hv_inflight_add(m->staging, c.uid, 1) != 0) {
        if (!e.code) hv_err_set(&e, HV_BUSY, "busy", "the runner is busy; retry");
        if (a) sh_arena_free(a);
        return respond_err(res, &e);
    }
    StageJob *j = hv_xcalloc(1, sizeof *j);
    j->m = m;
    j->uid = c.uid;
    j->gid = c.gid;
    snprintf(j->path, sizeof j->path, "%s", path);
    if (input) snprintf(j->input, sizeof j->input, "%s", input);
    snprintf(j->as, sizeof j->as, "%s", as ? as : "auto");
    sh_arena_free(a);
    j->reply = reply_suspend(m->srv, req);
    if (!j->reply) {
        free(j);
        hv_inflight_add(m->staging, c.uid, -1);
        hv_err_set(&e, HV_FAILED, "suspend", "cannot suspend the request");
        return respond_err(res, &e);
    }
    if (submit(m, stage_work, stage_done, j) != 0) {
        hv_err_set(&j->err, HV_BUSY, "busy", "the runner is busy; retry");
        reply_err(j->reply, &j->err);
        hv_inflight_add(m->staging, c.uid, -1);
        free(j);
    }
}

static void h_stage_get(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvManager *m = g_m;
    HvErr e = {0};
    Caller c;
    if (authorize(m, req, &c, &e) != 0) return respond_err(res, &e);
    char id[40];
    param(req, "id", id, sizeof id);
    Stage *s = find_stage(m, id, c.uid);
    if (!s) {
        hv_err_set(&e, HV_NOT_FOUND, "stage_not_found", "no such stage");
        return respond_err(res, &e);
    }
    respond(res, 200, stage_json(m, s));
}

static void h_build(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvManager *m = g_m;
    HvErr e = {0};
    Caller c;
    SHArena *a = NULL;
    if (authorize(m, req, &c, &e) != 0) return respond_err(res, &e);
    ShJsonValue *v = body_json(req, &a, &e);
    const char *sid = v ? field(v, "stage_id", 1, &e) : NULL;
    const char *rd = v && !e.code ? field(v, "review_digest", 1, &e) : NULL;
    Stage *st = e.code ? NULL : find_stage(m, sid, c.uid);
    if (!e.code && !st) hv_err_set(&e, HV_NOT_FOUND, "stage_not_found", "no such stage");
    if (!e.code && st->is_package)
        hv_err_set(&e, HV_USAGE, "not_source", "stage %s is a package, not a source tree", sid);
    if (!e.code && strcmp(rd, st->review_digest))
        hv_err_set(&e, HV_REFUSED, "review_stale", "the build review changed; review it again");
    if (!e.code) {
        int all = vms_total(m), mine = building_count(m, c.uid);
        switch (hv_admit_build(all, mine, m->c->limits.max_runs, m->c->limits.max_builds_per_user)) {
        case HV_ADMIT_HOST_LIMIT:
            hv_err_set(&e, HV_BUSY, "quota_runs_total", "the host runs %d VMs (limit %d)", all,
                       m->c->limits.max_runs);
            break;
        case HV_ADMIT_USER_LIMIT:
            hv_err_set(&e, HV_BUSY, "quota_builds", "you have %d builds running (limit %d)", mine,
                       m->c->limits.max_builds_per_user);
            break;
        case HV_ADMIT_OK:
            break;
        }
    }
    /* The per-user count must be recorded, or the quota is not enforced. */
    if (!e.code && building_add(m, c.uid, 1) != 0)
        hv_err_set(&e, HV_BUSY, "busy", "too many users are building; retry");
    if (a) sh_arena_free(a);
    if (e.code) return respond_err(res, &e);
    BuildJob *b = hv_xcalloc(1, sizeof *b);
    b->m = m;
    b->st = st;
    st->pins++;
    b->uid = c.uid;
    b->slot = -1;
    b->hold.slot = -1;
    b->timer = -1;
    hv_random_id("b-", b->id, sizeof b->id);
    hv_state(m->c, b->dir, sizeof b->dir, "builds", b->id);
    hv_mkdirs(b->dir, 0711);
    chmod(b->dir, 0711);
    {
        char lp[700];
        snprintf(lp, sizeof lp, "%s/build.log", b->dir);
        b->sink = hv_logsink_new(m->ev, lp, (uint64_t)m->c->vm.max_log_mib << 20);
    }
    b->reply = reply_suspend(m->srv, req);
    if (!b->reply || submit(m, build_prep_work, build_prep_done, b) != 0) {
        hv_err_set(&e, HV_BUSY, "busy", "the runner is busy; retry");
        if (b->reply) reply_err(b->reply, &e); else respond_err(res, &e);
        building_add(m, c.uid, -1);
        st->pins--;
        hv_logsink_free(b->sink);
        rmtree_async(b->dir);
        free(b);
    }
}

static void h_build_sign(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvManager *m = g_m;
    HvErr e = {0};
    Caller c;
    SHArena *a = NULL;
    if (authorize(m, req, &c, &e) != 0) return respond_err(res, &e);
    char id[40];
    param(req, "id", id, sizeof id);
    Build *b = NULL;
    for (Build *x = m->builds; x; x = x->next)
        if (!strcmp(x->id, id) && (x->owner == c.uid || c.uid == 0)) b = x;
    if (!b) {
        hv_err_set(&e, HV_NOT_FOUND, "build_not_found", "no such build");
        return respond_err(res, &e);
    }
    ShJsonValue *v = body_json(req, &a, &e);
    const ShJsonValue *ps = v ? sh_json_get(v, "package_sig") : NULL;
    if (!e.code && (!ps || sh_json_type(ps) != SH_JSON_STRING || ps->u.string_val.len > (4u << 20)))
        hv_err_set(&e, HV_USAGE, "bad_field", "package_sig must be the signed package.sig text");
    if (e.code) {
        if (a) sh_arena_free(a);
        return respond_err(res, &e);
    }
    SignJob *j = hv_xcalloc(1, sizeof *j);
    j->m = m;
    j->b = b;
    b->pins++;
    j->uid = c.uid;
    j->sig_text = strndup(ps->u.string_val.str, ps->u.string_val.len);
    sh_arena_free(a);
    j->reply = reply_suspend(m->srv, req);
    if (!j->reply || submit(m, sign_work, sign_done, j) != 0) {
        hv_err_set(&e, HV_BUSY, "busy", "the runner is busy; retry");
        if (j->reply) reply_err(j->reply, &e); else respond_err(res, &e);
        b->pins--;
        free(j->sig_text);
        free(j);
    }
}

static void h_run_create(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvManager *m = g_m;
    HvErr e = {0};
    Caller c;
    SHArena *a = NULL;
    if (authorize(m, req, &c, &e) != 0) return respond_err(res, &e);
    ShJsonValue *v = body_json(req, &a, &e);
    const char *sid = v ? field(v, "stage_id", 1, &e) : NULL;
    const char *rd = v && !e.code ? field(v, "review_digest", 1, &e) : NULL;
    Stage *st = e.code ? NULL : find_stage(m, sid, c.uid);
    if (!e.code && !st) hv_err_set(&e, HV_NOT_FOUND, "stage_not_found", "no such stage");
    if (!e.code && !st->is_package) hv_err_set(&e, HV_USAGE, "not_package", "build the source first");
    if (!e.code && strcmp(rd, st->review_digest)) {
        hv_err_set(&e, HV_REFUSED, "review_stale",
                   "this is not the review that was approved; review again");
        /* rd is the caller's: echoed only when it is digest-shaped. */
        size_t rl = strlen(rd);
        int shaped = rl > 0 && rl < 80 && strspn(rd, "0123456789abcdefABCDEF:sh") == rl;
        char x[200];
        snprintf(x, sizeof x, "\"approved\":\"%s\",\"current\":\"%s\"", shaped ? rd : "",
                 st->review_digest);
        hv_err_extra(&e, x);
    }
    if (!e.code) quota_run(m, c.uid, &e);
    char approved[72] = "";
    if (!e.code) snprintf(approved, sizeof approved, "%s", rd);
    if (a) sh_arena_free(a);
    if (e.code) return respond_err(res, &e);
    Run *r = run_new(m, st, c.uid);
    LaunchJob *j = hv_xcalloc(1, sizeof *j);
    j->m = m;
    j->r = r;
    j->st = st;
    st->pins++;
    snprintf(j->approved, sizeof j->approved, "%s", approved);
    for (int i = 0; i < st->files.n; i++) {
        if (j->files.n == j->files.cap) {
            j->files.cap = j->files.cap ? j->files.cap * 2 : 32;
            j->files.f = hv_xrealloc(j->files.f, (size_t)j->files.cap, sizeof *j->files.f);
        }
        j->files.f[j->files.n] = st->files.f[i];
        j->files.f[j->files.n++].name = hv_strdup(st->files.f[i].name);
    }
    run_eventf(r, "launch", "\"artifact\":\"%s\",\"review\":\"%s\"", st->artifact, approved);
    r->launch_reply = reply_suspend(m->srv, req);
    r->launching = 1;
    if (!r->launch_reply || submit(m, launch_work, launch_done, j) != 0) {
        r->launching = 0;
        hv_err_set(&e, HV_BUSY, "busy", "the runner is busy; retry");
        st->pins--;
        hv_files_free(&j->files);
        free(j);
        fail_launch(m, r, &e);
    }
}

static void h_runs(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvManager *m = g_m;
    HvErr e = {0};
    Caller c;
    if (authorize(m, req, &c, &e) != 0) return respond_err(res, &e);
    HvJson j;
    hv_json_init(&j);
    sh_json_write_object_start(&j.w);
    sh_json_write_kv_bool(&j.w, "ok", true);
    sh_json_write_key(&j.w, "runs");
    sh_json_write_array_start(&j.w);
    for (Run *r = m->runs; r; r = r->next) {
        if (r->owner != c.uid && c.uid != 0) continue;
        sh_json_write_object_start(&j.w);
        sh_json_write_kv_string(&j.w, "run_id", r->id);
        sh_json_write_kv_string(&j.w, "status", r->status);
        sh_json_write_kv_string(&j.w, "reason", r->reason);
        if (r->url[0]) sh_json_write_kv_string(&j.w, "url", r->url);
        else sh_json_write_kv_null(&j.w, "url");
        hv_json_kv_fixed(&j.w, "created", r->created, 3);
        write_raw(&j.w, "signer", r->signer_json);
        sh_json_write_object_end(&j.w);
    }
    /* Runs ended under an earlier runner. */
    char dir[700];
    DIR *d = opendir(hv_state(m->c, dir, sizeof dir, "runs", NULL));
    struct dirent *de;
    while (d && (de = readdir(d))) {
        if (de->d_name[0] != 'r' || find_run(m, de->d_name, 0)) continue;
        HvErr x = {0};
        char *t = read_state(m, de->d_name, c.uid, &x);
        if (!t) continue;
        SHArena *a = NULL;
        ShJsonValue *v = hv_json_parse(t, strlen(t), &a);
        if (v) {
            sh_json_write_object_start(&j.w);
            const char *keys[] = {"run_id", "status", "reason", "url", "created", "signer", NULL};
            for (int i = 0; keys[i]; i++) {
                sh_json_write_key(&j.w, keys[i]);
                hv_json_write_value(&j.w, sh_json_get(v, keys[i]));
            }
            sh_json_write_object_end(&j.w);
            sh_arena_free(a);
        }
        free(t);
    }
    if (d) closedir(d);
    sh_json_write_array_end(&j.w);
    sh_json_write_object_end(&j.w);
    respond(res, 200, hv_json_take(&j));
}

static void h_run_get(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvManager *m = g_m;
    HvErr e = {0};
    Caller c;
    if (authorize(m, req, &c, &e) != 0) return respond_err(res, &e);
    char id[40];
    param(req, "id", id, sizeof id);
    Run *r = find_run(m, id, c.uid);
    if (r) return respond(res, 200, run_json(m, r));
    char *t = read_state(m, id, c.uid, &e);
    if (!t) return respond_err(res, &e);
    HvBuf b = {0};
    hv_buf_str(&b, "{\"ok\":true,\"run\":");
    hv_buf_str(&b, t);
    hv_buf_str(&b, "}");
    free(t);
    respond(res, 200, hv_buf_take(&b));
}

static void h_logs(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvManager *m = g_m;
    HvErr e = {0};
    Caller c;
    if (authorize(m, req, &c, &e) != 0) return respond_err(res, &e);
    char id[40];
    param(req, "id", id, sizeof id);
    Run *r = find_run(m, id, c.uid);
    char path[800];
    if (r) {
        snprintf(path, sizeof path, "%s", r->log);
    } else {
        char *t = read_state(m, id, c.uid, &e);
        if (!t) return respond_err(res, &e);
        free(t);
        hv_state(m->c, path, sizeof path, "runs", id);
        strncat(path, "/run.log", sizeof path - strlen(path) - 1);
    }
    long long off = query_int(req, "offset", 0);
    int wait = query_int(req, "wait", 0);
    int tail = query_int(req, "tail", 0);
    if (tail > 0) {
        char *t = log_tail_json(path, tail > 1000 ? 1000 : tail);
        struct stat st;
        uint64_t size = stat(path, &st) == 0 ? (uint64_t)st.st_size : 0;
        HvBuf b = {0};
        hv_buf_fmt(&b, "{\"ok\":true,\"lines\":%s,\"next_offset\":%llu,\"ended\":%s}", t,
                   (unsigned long long)size, (!r || r->finalized) ? "true" : "false");
        free(t);
        return respond(res, 200, hv_buf_take(&b));
    }
    if (off < 0) off = 0;
    struct stat st;
    uint64_t size = stat(path, &st) == 0 ? (uint64_t)st.st_size : 0;
    int ended = !r || r->finalized;
    if (!wait || (uint64_t)off < size || ended) {
        uint64_t next;
        return respond(res, 200, log_chunk_json(path, (uint64_t)off, ended, &next));
    }
    Reply *w = reply_suspend(m->srv, req);
    if (!w) {
        uint64_t next;
        return respond(res, 200, log_chunk_json(path, (uint64_t)off, ended, &next));
    }
    w->offset = (uint64_t)off;
    w->deadline_ms = hv_now_ms() + LOG_WAIT_MS;
    w->next = r->log_waiters;
    r->log_waiters = w;
    log_service(m);
}

static void h_grant(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvManager *m = g_m;
    HvErr e = {0};
    Caller c;
    SHArena *a = NULL;
    if (authorize(m, req, &c, &e) != 0) return respond_err(res, &e);
    char id[40];
    param(req, "id", id, sizeof id);
    Run *r = find_run(m, id, c.uid);
    if (!r) {
        hv_err_set(&e, HV_NOT_FOUND, "run_not_found", "no such run");
        return respond_err(res, &e);
    }
    ShJsonValue *v = body_json(req, &a, &e);
    const char *origin = v ? field(v, "origin", 1, &e) : NULL;
    int ttl = 0;
    const ShJsonValue *t = v ? sh_json_get(v, "ttl_s") : NULL;
    if (!e.code && t) {
        double d = sh_json_as_double(t, -1);
        if (sh_json_type(t) != SH_JSON_NUMBER || d != (double)(int)d || d <= 0)
            hv_err_set(&e, HV_USAGE, "bad_ttl", "ttl_s must be a positive integer");
        else ttl = (int)d;
    }
    if (!e.code && (strcmp(r->status, "ready") || !r->broker))
        hv_err_set(&e, HV_REFUSED, "run_not_ready", "run %s is %s", r->id, r->status);
    HvLocalPolicy lp;
    char host[254];
    int ttl_out = 0;
    if (!e.code && hv_policy_load(m->c, &lp, &e) == 0) {
        hv_check_grant(origin, r->manifest, &lp, ttl, host, &ttl_out, &e);
        hv_policy_free(&lp);
    }
    if (a) sh_arena_free(a);
    if (e.code) return respond_err(res, &e);
    char *g = NULL;
    if (hv_broker_allow(r->broker, host, ttl_out, c.uid, &g) != 0) {
        hv_err_set(&e, HV_FAILED, "grant_failed", "cannot record the grant");
        return respond_err(res, &e);
    }
    HvBuf b = {0};
    hv_buf_fmt(&b, "{\"ok\":true,\"run_id\":\"%s\",\"grant\":%s}", r->id, g);
    free(g);
    respond(res, 200, hv_buf_take(&b));
}

static void h_revoke(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvManager *m = g_m;
    HvErr e = {0};
    Caller c;
    SHArena *a = NULL;
    if (authorize(m, req, &c, &e) != 0) return respond_err(res, &e);
    char id[40];
    param(req, "id", id, sizeof id);
    Run *r = find_run(m, id, c.uid);
    if (!r) {
        hv_err_set(&e, HV_NOT_FOUND, "run_not_found", "no such run");
        return respond_err(res, &e);
    }
    ShJsonValue *v = body_json(req, &a, &e);
    const char *origin = v ? field(v, "origin", 1, &e) : NULL;
    char host[300] = "";
    if (!e.code) {
        const char *h = origin;
        if (!strncasecmp(h, "https://", 8)) h += 8;
        size_t l = strcspn(h, ":/");
        if (l >= sizeof host) l = sizeof host - 1;
        for (size_t i = 0; i < l; i++) host[i] = (char)tolower((unsigned char)h[i]);
        host[l] = 0;
    }
    if (a) sh_arena_free(a);
    if (e.code) return respond_err(res, &e);
    char *g = NULL;
    if (!r->broker || hv_broker_revoke(r->broker, host, c.uid, &g) != 0) {
        hv_err_set(&e, HV_NOT_FOUND, "grant_not_found", "no active grant for https://%s", host);
        return respond_err(res, &e);
    }
    HvBuf b = {0};
    hv_buf_fmt(&b, "{\"ok\":true,\"run_id\":\"%s\",\"grant\":%s}", r->id, g);
    free(g);
    respond(res, 200, hv_buf_take(&b));
}

static void on_stop_grace(void *ud)
{
    Run *r = ud;
    r->kill_timer = -1;
    teardown(g_m, r, "stopped");
}

static void h_stop(KlHttpRequest *req, KlHttpResponse *res, void *ud)
{
    (void)ud;
    HvManager *m = g_m;
    HvErr e = {0};
    Caller c;
    if (authorize(m, req, &c, &e) != 0) return respond_err(res, &e);
    char id[40];
    param(req, "id", id, sizeof id);
    Run *r = find_run(m, id, c.uid);
    if (!r) {
        char *t = read_state(m, id, c.uid, &e);
        if (!t) return respond_err(res, &e);
        HvBuf b = {0};
        hv_buf_str(&b, "{\"ok\":true,\"run\":");
        hv_buf_str(&b, t);
        hv_buf_str(&b, "}");
        free(t);
        return respond(res, 200, hv_buf_take(&b));
    }
    if (r->finalized) return respond(res, 200, run_json(m, r));
    Reply *w = reply_suspend(m->srv, req);
    if (w) {
        w->next = r->end_waiters;
        r->end_waiters = w;
    }
    if (strcmp(r->status, "stopping")) {
        snprintf(r->status, sizeof r->status, "stopping");
        snprintf(r->reason, sizeof r->reason, "stopped");
        run_eventf(r, "stop", "\"uid\":%d", (int)c.uid);
        /* Ingress and grants end now; the guest gets Ctrl-Alt-Del and the
         * grace period, then the VMM is killed. */
        if (r->ingress) hv_ingress_close(r->ingress);
        if (r->broker) hv_broker_close(r->broker);
        r->url[0] = 0;
        if (r->launching) {
            /* The launch job still owns the run: launch_done unwinds it. */
            r->stop_requested = 1;
        } else if (r->launch_reply) {
            /* Started but never ready: no graceful stop to wait for. */
            hv_err_set(&e, HV_REFUSED, "stopped", "the run was stopped during startup");
            fail_launch(m, r, &e);
        } else if (r->vm_started && !r->vm_gone) {
            request_stop_async(m, r->vm);
            if (r->kill_timer >= 0) kl_timer_cancel(m->ev, r->kill_timer);
            r->kill_timer = kl_timer_add(m->ev, (uint64_t)m->c->vm.stop_grace_s * 1000u,
                                         on_stop_grace, r);
        } else {
            teardown(m, r, "stopped");
        }
    }
    if (!w) respond(res, 202, run_json(m, r));
}

/* ── lifecycle ──────────────────────────────────────────────────────────── */

/* An ended run, with nothing still waiting on it, leaves memory and disk. */
static void run_free(Run *r)
{
    hv_broker_free(r->broker);
    hv_ingress_free(r->ingress);
    hv_logsink_free(r->sink);
    if (r->manifest_arena) sh_arena_free(r->manifest_arena);
    free(r->signer_json);
    free(r->provenance);
    free(r->effective);
    free(r->manifest_text);
    free(r->vm_record);
    rmtree_async(r->dir);
    free(r);
}

static void gc_runs(HvManager *m)
{
    double cutoff = hv_wall() - (double)m->c->limits.run_retention_hours * 3600.0;
    /* In memory: ended long enough ago, or beyond the per-user count. */
    for (Run **pp = &m->runs; *pp;) {
        Run *r = *pp;
        int drop = 0;
        /* Never while the child watch still points at the run (a VMM killed
         * but not yet reaped). */
        if (r->finalized && !r->launching && !r->log_waiters && !r->end_waiters &&
            !r->launch_reply && !r->probing && (!r->vm_started || r->vm_gone)) {
            if (r->ended_at > 0 && r->ended_at < cutoff) drop = 1;
            int newer = 0;
            for (Run *o = m->runs; o; o = o->next)
                if (o != r && o->owner == r->owner && o->finalized && o->ended_at > r->ended_at)
                    newer++;
            if (newer >= m->c->limits.max_ended_runs_per_user) drop = 1;
        }
        if (drop) {
            *pp = r->next;
            run_free(r);
        } else {
            pp = &r->next;
        }
    }
    /* On disk only (ended under an earlier runner): by age. */
    char dir[700], p[900];
    DIR *d = opendir(hv_state(m->c, dir, sizeof dir, "runs", NULL));
    struct dirent *de;
    while (d && (de = readdir(d))) {
        if (de->d_name[0] != 'r' || find_run(m, de->d_name, 0)) continue;
        snprintf(p, sizeof p, "%s/%s/state.json", dir, de->d_name);
        char *t = NULL;
        size_t n = 0;
        if (hv_read_file(p, 1u << 20, &t, &n) != 0) continue;
        SHArena *a = NULL;
        ShJsonValue *v = hv_json_parse(t, n, &a);
        double ended = v ? sh_json_as_double(sh_json_get(v, "ended_at"), 0) : 0;
        const char *st = v ? hv_json_str(v, "status") : NULL;
        if (st && !active(st) && ended > 0 && ended < cutoff) {
            snprintf(p, sizeof p, "%s/%s", dir, de->d_name);
            rmtree_async(p);
        }
        if (a) sh_arena_free(a);
        free(t);
    }
    if (d) closedir(d);
}

/* The slot ledger's re-probe schedule (proposal §8): due probes go to the
 * bounded worker pool; each result is applied back on the loop. */
static void ledger_probe_work(void *ud) { hv_priv_ledger_probe_run(ud); }
static void ledger_probe_done(void *ud)
{
    hv_priv_ledger_probe_done(ud, hv_now_ms());
    free(ud);
}

static void ledger_tick(void *ud)
{
    HvManager *m = ud;
    HvProbe due[8];
    int n = hv_priv_ledger_due(hv_now_ms(), due, 8);
    for (int i = 0; i < n; i++) {
        HvProbe *p = hv_xcalloc(1, sizeof *p);
        *p = due[i];
        if (submit(m, ledger_probe_work, ledger_probe_done, p) != 0) {
            p->ev = HV_EV_UNKNOWN;     /* the pool is full: unknown, retried with backoff */
            ledger_probe_done(p);
        }
    }
    m->ledger_timer = kl_timer_add(m->ev, 1000, ledger_tick, m);
}

static void gc_tick(void *ud)
{
    HvManager *m = ud;
    gc_stages(m);
    gc_builds(m);
    gc_runs(m);
    hv_jobs_gc();
    m->gc_timer = kl_timer_add(m->ev, 60000, gc_tick, m);
}

HvManager *hv_manager_new(HvConfig *c, const HvBackend *be, KlHttpServer *srv, KlThreadPool *pool)
{
    HvManager *m = hv_xcalloc(1, sizeof *m);
    m->c = c;
    m->be = be;
    hv_priv_init(c, be);
    m->srv = srv;
    m->ev = kl_http_server_event_ctx(srv);
    m->pool = pool;
    m->log_tick = -1;
    m->gc_timer = kl_timer_add(m->ev, 60000, gc_tick, m);
    m->ledger_timer = kl_timer_add(m->ev, 1000, ledger_tick, m);
    KlThreadPoolConfig tpc;
    memset(&tpc, 0, sizeof tpc);
    tpc.num_workers = 8;           /* each run holds at most 2 (broker.c) */
    tpc.queue_capacity = 256;
    m->dns_pool = kl_thread_pool_create(m->ev, &tpc);
    if (!m->dns_pool) m->dns_pool = pool;
    g_m = m;
    ensure_dirs(m);
    hv_jobs_init(m);
    return m;
}

/* Reap one recorded VM with the backend that started it, not the one
 * configured now; never with the process backend's reaper in system mode.
 * Returns 1 if a live VMM was killed. */
static int reap_record(HvManager *m, const ShJsonValue *meta, const char *what)
{
    (void)m;
    int r = hv_priv_reap(meta, NULL);
    if (r >= 0) return r;
    if (meta)
        hv_log("cannot reap a VM left by another backend; ending it only", "\"id\":\"%s\"", what);
    return 0;
}

int hv_manager_recover(HvManager *m, int *reaped)
{
    *reaped = 0;
    char dir[700], p[900];
    /* Builds first: their VMM records live in builds/<id>/vm-record.json, which the
     * purge below removes. */
    {
        DIR *bd = opendir(hv_state(m->c, dir, sizeof dir, "builds", NULL));
        struct dirent *de;
        while (bd && (de = readdir(bd))) {
            if (de->d_name[0] == '.') continue;
            snprintf(p, sizeof p, "%s/%s/vm-record.json", dir, de->d_name);
            char *t = NULL;
            size_t n = 0;
            if (hv_read_file(p, 1u << 16, &t, &n) != 0) continue;
            SHArena *a = NULL;
            ShJsonValue *v = hv_json_parse(t, n, &a);
            if (v && reap_record(m, v, de->d_name)) (*reaped)++;
            if (a) sh_arena_free(a);
            free(t);
        }
        if (bd) closedir(bd);
    }
    /* Jobs next: their VMMs are reaped and their out drives kept before the
     * purge (a dev VM's files are under vms/) and the sweep remove them. */
    hv_jobs_reap();
    const char *purge[] = {"stages", "builds", "work", "vms", "trash", NULL};
    for (int i = 0; purge[i]; i++) {
        DIR *d = opendir(hv_state(m->c, dir, sizeof dir, purge[i], NULL));
        struct dirent *de;
        while (d && (de = readdir(d))) {
            if (de->d_name[0] == '.') continue;
            snprintf(p, sizeof p, "%s/%s", dir, de->d_name);
            hv_rmtree(p);
        }
        if (d) closedir(d);
    }
    int aborted = 0;
    DIR *d = opendir(hv_state(m->c, dir, sizeof dir, "runs", NULL));
    struct dirent *de;
    while (d && (de = readdir(d))) {
        if (de->d_name[0] == '.') continue;
        snprintf(p, sizeof p, "%s/%s/state.json", dir, de->d_name);
        char *t = NULL;
        size_t n = 0;
        if (hv_read_file(p, 1u << 20, &t, &n) != 0) {
            /* No record: the run never got as far as starting its VMM (the
             * sweep below removes anything its backend made). */
            snprintf(p, sizeof p, "%s/%s", dir, de->d_name);
            hv_rmtree(p);
            continue;
        }
        SHArena *a = NULL;
        ShJsonValue *v = hv_json_parse(t, n, &a);
        const char *status = v ? hv_json_str(v, "status") : NULL;
        if (status && (!strcmp(status, "starting") || !strcmp(status, "ready") ||
                       !strcmp(status, "stopping"))) {
            if (reap_record(m, sh_json_get(v, "backend"), de->d_name)) (*reaped)++;
            const char *names[] = {"drives", "pkg-tree", "private", NULL};
            for (int i = 0; names[i]; i++) {
                char q[1000];
                snprintf(q, sizeof q, "%s/%s/%s", dir, de->d_name, names[i]);
                struct stat sb;
                if (lstat(q, &sb) == 0) {
                    if (S_ISDIR(sb.st_mode)) hv_rmtree(q);
                    else unlink(q);
                }
            }
            /* Rewrite the state: aborted, no URL, no grants (never persisted). */
            HvJson j;
            hv_json_init(&j);
            sh_json_write_object_start(&j.w);
            for (size_t i = 0; i < v->u.object_val.count; i++) {
                const char *k = v->u.object_val.members[i].key;
                if (!strcmp(k, "status") || !strcmp(k, "reason") || !strcmp(k, "url") ||
                    !strcmp(k, "grants") || !strcmp(k, "ended_at"))
                    continue;
                sh_json_write_key(&j.w, k);
                hv_json_write_value(&j.w, v->u.object_val.members[i].value);
            }
            sh_json_write_kv_string(&j.w, "status", "aborted");
            sh_json_write_kv_string(&j.w, "reason", "runner_restarted");
            sh_json_write_kv_null(&j.w, "url");
            sh_json_write_key(&j.w, "grants");
            sh_json_write_raw(&j.w, "[]", 2);
            hv_json_kv_fixed(&j.w, "ended_at", hv_wall(), 3);
            sh_json_write_object_end(&j.w);
            char *s = hv_json_take(&j);
            if (hv_write_file(p, s, strlen(s), 0600) != 0)
                hv_log("cannot rewrite a recovered run's state", "\"run\":\"%s\"", de->d_name);
            free(s);
            char lp[900];
            snprintf(lp, sizeof lp, "%s/%s/run.log", dir, de->d_name);
            int fd = open(lp, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0640);
            if (fd >= 0) {
                dprintf(fd, "hull-vm: {\"event\":\"aborted\",\"reason\":\"runner_restarted\","
                            "\"note\":\"grants are never persisted; none survive\"}\n");
                close(fd);
            }
            aborted++;
        }
        if (a) sh_arena_free(a);
        free(t);
    }
    if (d) closedir(d);
    /* Nothing is live yet: whatever the backend could have left (jails,
     * per-VM cgroups and any process still in them) goes, recorded or not. */
    *reaped += hv_priv_sweep();
    int jobs_ended = 0, failed = hv_jobs_recover(&jobs_ended);
    /* Last, with nothing live and every owner done with its slot: each
     * outstanding generation is settled on evidence (§7 step 4). */
    int fenced = hv_priv_ledger_reconcile();
    if (fenced) hv_log("slots stay fenced until their VMMs are proved gone", "\"slots\":%d", fenced);
    if (failed)
        hv_log("operations left pending by a previous runner failed; nothing they began remains",
               "\"operations\":%d", failed);
    if (jobs_ended)
        hv_log("jobs left by a previous runner were ended; none is launched again", "\"jobs\":%d",
               jobs_ended);
    return aborted;
}

void hv_manager_shutdown(HvManager *m)
{
    /* Every VMM is killed first, then all are waited for: a runner stopped
     * again during its shutdown (a second SIGTERM) must not leave VMs that
     * were still waiting their turn. (Under systemd the unit's cgroup ends
     * them anyway; a dev runner has no such net.) */
    for (Run *r = m->runs; r; r = r->next) {
        if (!r->finalized) {
            snprintf(r->status, sizeof r->status, "stopping");
            snprintf(r->reason, sizeof r->reason, "runner_shutdown");
            teardown(m, r, "runner_shutdown");
        }
    }
    uint64_t deadline = hv_now_ms() + 5000;
    for (Run *r = m->runs; r; r = r->next) {
        if (r->finalized) continue;
        if (r->vm_started && !r->vm_gone) {
            int st;
            while (waitpid(r->vm_pid, &st, WNOHANG) != r->vm_pid && hv_now_ms() < deadline)
                usleep(50000);
            r->vm_gone = 1;
        }
        finalize(m, r);
    }
    hv_jobs_shutdown();
    /* Builds: their VMMs end with the runner too (and their slots). */
    while (m->live_builds) {
        BuildJob *b = m->live_builds;
        m->live_builds = b->next_live;
        if (b->vm_started && !b->vm_exited) {
            hv_priv_kill(b->vm);
            int st;
            hv_reap_bounded(b->vm_pid, 0, &st, hv_now_ms() + 5000);
        }
        if (b->vm_started) hv_priv_remove(b->vm);
        b->vm_started = 0;
    }
}

int hv_api_register(KlHttpServer *s, HvManager *m)
{
    (void)m;
    void *max = (void *)(size_t)BODY_MAX;
    KlHttpBodyReaderFactory buf = kl_http_body_reader_buffer;
    int rc = 0;
    rc |= kl_http_server_route(s, "GET", "/v1/health", h_health, NULL, NULL);
    rc |= kl_http_server_route(s, "POST", "/v1/ledger/drain", h_ledger_drain, max, buf);
    rc |= kl_http_server_route(s, "POST", "/v1/ledger/probe", h_ledger_probe, max, buf);
    rc |= kl_http_server_route(s, "POST", "/v1/stage", h_stage, max, buf);
    rc |= kl_http_server_route(s, "GET", "/v1/stages/:id", h_stage_get, NULL, NULL);
    rc |= kl_http_server_route(s, "POST", "/v1/builds", h_build, max, buf);
    rc |= kl_http_server_route(s, "POST", "/v1/builds/:id/sign", h_build_sign, max, buf);
    rc |= kl_http_server_route(s, "POST", "/v1/runs", h_run_create, max, buf);
    rc |= kl_http_server_route(s, "GET", "/v1/runs", h_runs, NULL, NULL);
    rc |= kl_http_server_route(s, "GET", "/v1/runs/:id", h_run_get, NULL, NULL);
    rc |= kl_http_server_route(s, "GET", "/v1/runs/:id/logs", h_logs, NULL, NULL);
    rc |= kl_http_server_route(s, "POST", "/v1/runs/:id/grants", h_grant, max, buf);
    rc |= kl_http_server_route(s, "POST", "/v1/runs/:id/revoke", h_revoke, max, buf);
    rc |= kl_http_server_route(s, "POST", "/v1/runs/:id/stop", h_stop, max, buf);
    rc |= hv_jobs_register(s);
    return rc ? -1 : 0;
}
