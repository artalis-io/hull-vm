/*
 * parse_worker.c - untrusted JSON is parsed here, never in the root process.
 *
 *   hull-vm-runner parse-worker sig|result EMPTY_DIR      (internal)
 *
 * The document (a package's package.sig, or a build guest's result.json) is
 * on stdin: the runner opens the file (O_NOFOLLOW, regular, bounded) and
 * passes the descriptor, so this process needs no filesystem access. It runs
 * as an unprivileged uid (the helper uid for packages, the build's own slot
 * uid for guest output), applies libhull's phase-1 sandbox (no exec, no fork)
 * and seals around an empty directory before it parses anything.
 *
 * It writes one JSON object of a fixed shape on stdout, produced by our own
 * writer and bounded, which is all the runner parses:
 *
 *   sig:    {"valid":true, "public_key":S|null, "signature":S|null,
 *            "binary_hash":S|null, "release_layer":B, "manifest":O|null,
 *            "files":{name:S}, "generated":{name:{"source":S}|{}},
 *            "document":O}
 *   result: {"valid":true, "status":S|null, "step":S|null, "document":O}
 *   either: {"valid":false, "why":S}
 *
 *   hull-vm-runner parse-worker ledger-record|ledger-marker EMPTY_DIR REQUEST SLOT
 *   writes a fixed-size binary answer instead (ledger_main below).
 *
 * Scalars are passed through raw (strings up to 256 bytes, else null): every
 * trust decision on them stays in the runner (verify.c), as AGENTS.md
 * requires. File names must be at most 1024 bytes with no NUL, or the
 * document is invalid.
 *
 * Exit status: 0 with a summary on stdout; anything else is a failure.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <errno.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <hull/embed.h>

#include "ledger.h"
#include "ledger_parse.h"

#define PW_MAX_IN (4u << 20)
#define PW_MAX_SCALAR 256
#define PW_MAX_NAME 1024
#define PW_MAX_NODES 500000

static long count_nodes(const ShJsonValue *v, long budget)
{
    if (!v || budget <= 0) return budget;
    budget--;
    if (sh_json_type(v) == SH_JSON_ARRAY)
        for (size_t i = 0; i < v->u.array_val.count && budget > 0; i++)
            budget = count_nodes(v->u.array_val.items[i], budget);
    else if (sh_json_type(v) == SH_JSON_OBJECT)
        for (size_t i = 0; i < v->u.object_val.count && budget > 0; i++)
            budget = count_nodes(v->u.object_val.members[i].value, budget);
    return budget;
}

static int plain(const char *s, size_t len, size_t max)
{
    return s && len <= max && strlen(s) == len;   /* no embedded NUL */
}

static void kv_scalar(ShJsonWriter *w, const char *k, const ShJsonValue *v)
{
    if (v && sh_json_type(v) == SH_JSON_STRING &&
        plain(v->u.string_val.str, v->u.string_val.len, PW_MAX_SCALAR))
        sh_json_write_kv_string(w, k, v->u.string_val.str);
    else
        sh_json_write_kv_null(w, k);
}

static int emit(const char *s)
{
    size_t n = strlen(s), off = 0;
    while (off < n) {
        ssize_t r = write(1, s + off, n - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            return 3;
        }
        off += (size_t)r;
    }
    return 0;
}

static int invalid(const char *why)
{
    HvJson j;
    hv_json_init(&j);
    sh_json_write_object_start(&j.w);
    sh_json_write_kv_bool(&j.w, "valid", false);
    sh_json_write_kv_string(&j.w, "why", why);
    sh_json_write_object_end(&j.w);
    char *t = hv_json_take(&j);
    int rc = t ? emit(t) : 3;
    free(t);
    return rc;
}

static int names_ok(const ShJsonValue *o)
{
    if (!o) return 1;
    if (sh_json_type(o) != SH_JSON_OBJECT) return 0;
    for (size_t i = 0; i < o->u.object_val.count; i++) {
        const ShJsonMember *mb = &o->u.object_val.members[i];
        if (!plain(mb->key, mb->key_len, PW_MAX_NAME) || !mb->key_len) return 0;
    }
    return 1;
}

static void summary_sig(ShJsonWriter *w, const ShJsonValue *doc)
{
    kv_scalar(w, "public_key", sh_json_get(doc, "public_key"));
    kv_scalar(w, "signature", sh_json_get(doc, "signature"));
    kv_scalar(w, "binary_hash", sh_json_get(doc, "binary_hash"));
    /* The release (gethull.dev) platform layer: present with a non-empty
     * manifest and signature. Its signature is checked by `hull verify`. */
    const ShJsonValue *plat = sh_json_get(doc, "platform");
    const ShJsonValue *gh = plat && sh_json_type(plat) == SH_JSON_OBJECT ? sh_json_get(plat, "gethull") : NULL;
    const char *gm = gh ? hv_json_str(gh, "manifest") : NULL, *gs = gh ? hv_json_str(gh, "signature") : NULL;
    sh_json_write_kv_bool(w, "release_layer", gm && gm[0] && gs && gs[0]);
    const ShJsonValue *m = sh_json_get(doc, "manifest");
    sh_json_write_key(w, "manifest");
    if (m && sh_json_type(m) == SH_JSON_OBJECT) hv_json_write_value(w, m);
    else sh_json_write_null(w);
    const ShJsonValue *files = sh_json_get(doc, "files");
    sh_json_write_key(w, "files");
    sh_json_write_object_start(w);
    for (size_t i = 0; files && sh_json_type(files) == SH_JSON_OBJECT && i < files->u.object_val.count; i++) {
        const ShJsonMember *mb = &files->u.object_val.members[i];
        kv_scalar(w, mb->key, mb->value);
    }
    sh_json_write_object_end(w);
    const ShJsonValue *gen = sh_json_get(doc, "generated");
    sh_json_write_key(w, "generated");
    sh_json_write_object_start(w);
    for (size_t i = 0; gen && sh_json_type(gen) == SH_JSON_OBJECT && i < gen->u.object_val.count; i++) {
        const ShJsonMember *mb = &gen->u.object_val.members[i];
        sh_json_write_key(w, mb->key);
        sh_json_write_object_start(w);
        if (mb->value && sh_json_type(mb->value) == SH_JSON_OBJECT)
            kv_scalar(w, "source", sh_json_get(mb->value, "source"));
        sh_json_write_object_end(w);
    }
    sh_json_write_object_end(w);
}

/* parse-worker ledger-record|ledger-marker EMPTY_DIR REQUEST SLOT: one
 * ledger file (at most 4096 bytes) on stdin; on stdout, the fixed-size
 * binary answer (HvLedgerAnswer or HvLedgerMarkerAnswer) and nothing else.
 * Exit 5: not a valid ledger document (root counts the file unreadable).
 * Root accepts the answer only through hv_ledger_accept. */
static int ledger_main(int argc, char **argv)
{
    int marker = !strcmp(argv[2], "ledger-marker");
    char *end = NULL;
    if (argc != 6) return 2;
    unsigned long long request = strtoull(argv[4], &end, 10);
    if (!*argv[4] || *end) return 2;
    long slot = strtol(argv[5], &end, 10);
    if (!*argv[5] || *end || slot < -1 || slot >= HV_LEDGER_SLOTS_MAX) return 2;
    char in[HV_LEDGER_BYTES_MAX + 2];
    size_t len = 0;
    for (;;) {
        ssize_t r = read(0, in + len, sizeof in - 1 - len);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) return 3;
        if (r == 0) break;
        len += (size_t)r;
        if (len > HV_LEDGER_BYTES_MAX) return 5;
    }
    char digest[65];
    if (hv_sha256_buf(in, len, digest) != 0) return 3;
    {
        struct passwd pwb, *pw = NULL;
        char pwbuf[4096];
        (void)getpwuid_r(getuid(), &pwb, pwbuf, sizeof pwbuf, &pw);
    }
    HlEmbed *e = hl_embed_new(argv[3]);
    if (!e || hl_embed_sandbox_phase1(e) != 0 || hl_embed_seal(e, NULL) != 0) return 4;
    SHArena *a = NULL;
    ShJsonValue *doc = len ? hv_json_parse(in, len, &a) : NULL;
    if (!doc) return 5;
    char why[128];
    if (marker) {
        HvLedgerMarkerAnswer ans;
        memset(&ans, 0, sizeof ans);
        ans.request = request;
        memcpy(ans.digest, digest, sizeof ans.digest);
        if (hv_ledger_parse_marker(doc, &ans.m, why, sizeof why) != 0) return 5;
        return write(1, &ans, sizeof ans) == (ssize_t)sizeof ans ? 0 : 3;
    }
    HvLedgerAnswer ans;
    memset(&ans, 0, sizeof ans);
    ans.request = request;
    ans.slot = (int)slot;
    memcpy(ans.digest, digest, sizeof ans.digest);
    if (hv_ledger_parse_rec(doc, &ans.rec, why, sizeof why) != 0) return 5;
    return write(1, &ans, sizeof ans) == (ssize_t)sizeof ans ? 0 : 3;
}

/* parse-worker ledger-records EMPTY_DIR REQUEST_BASE COUNT: COUNT ledger
 * records on stdin, each framed as uint32 slot, uint32 length (host order),
 * then the bytes (at most 4096); on stdout, COUNT fixed-size HvLedgerAnswer,
 * in order, item i bound to request REQUEST_BASE + i. An item that is not a
 * valid record gets an all-zero answer (request 0), which root's binding
 * refuses: that slot alone is unreadable. Exit 2-4: the batch itself failed
 * (malformed framing, I/O, sandbox); root then counts every slot unreadable.
 * One worker for a startup's records instead of one per record (§3.3: the
 * same binding and canonical round trip per item). */
static int ledger_batch_main(int argc, char **argv)
{
    char *end = NULL;
    if (argc != 6) return 2;
    unsigned long long base = strtoull(argv[4], &end, 10);
    if (!*argv[4] || *end || base == 0) return 2;
    long count = strtol(argv[5], &end, 10);
    if (!*argv[5] || *end || count < 1 || count > HV_LEDGER_SLOTS_MAX) return 2;
    size_t cap = (size_t)count * (8 + HV_LEDGER_BYTES_MAX), len = 0;
    char *in = malloc(cap + 1);
    HvLedgerAnswer *ans = calloc((size_t)count, sizeof *ans);
    if (!in || !ans) return 3;
    for (;;) {
        ssize_t r = read(0, in + len, cap + 1 - len);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) return 3;
        if (r == 0) break;
        len += (size_t)r;
        if (len > cap) return 2;
    }
    {
        struct passwd pwb, *pw = NULL;
        char pwbuf[4096];
        (void)getpwuid_r(getuid(), &pwb, pwbuf, sizeof pwbuf, &pw);
    }
    HlEmbed *e = hl_embed_new(argv[3]);
    if (!e || hl_embed_sandbox_phase1(e) != 0 || hl_embed_seal(e, NULL) != 0) return 4;
    size_t off = 0;
    for (long i = 0; i < count; i++) {
        uint32_t slot, n;
        if (len - off < 8) return 2;
        memcpy(&slot, in + off, 4);
        memcpy(&n, in + off + 4, 4);
        off += 8;
        if (slot >= HV_LEDGER_SLOTS_MAX || n > HV_LEDGER_BYTES_MAX || len - off < n) return 2;
        const char *b = in + off;
        off += n;
        char digest[65];
        SHArena *a = NULL;
        ShJsonValue *doc = n ? hv_json_parse(b, n, &a) : NULL;
        HvLedgerAnswer x;
        memset(&x, 0, sizeof x);
        char why[128];
        if (doc && hv_sha256_buf(b, n, digest) == 0 && hv_ledger_parse_rec(doc, &x.rec, why, sizeof why) == 0) {
            x.request = base + (uint64_t)i;
            x.slot = (int)slot;
            memcpy(x.digest, digest, sizeof x.digest);
            ans[i] = x;
        }
        if (a) sh_arena_free(a);
    }
    if (off != len) return 2;
    size_t want = (size_t)count * sizeof *ans, done = 0;
    while (done < want) {
        ssize_t w = write(1, (char *)ans + done, want - done);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return 3;
        done += (size_t)w;
    }
    return 0;
}

int hv_parse_worker_main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_DFL);
    if (argc >= 3 && !strcmp(argv[2], "ledger-records")) return ledger_batch_main(argc, argv);
    if (argc >= 3 && (!strcmp(argv[2], "ledger-record") || !strcmp(argv[2], "ledger-marker")))
        return ledger_main(argc, argv);
    if (argc != 4 || (strcmp(argv[2], "sig") && strcmp(argv[2], "result"))) {
        fprintf(stderr, "usage: parse-worker sig|result EMPTY_DIR\n");
        return 2;
    }
    int is_sig = !strcmp(argv[2], "sig");
    /* Read the document first (the descriptor is already open), then seal:
     * nothing below this point can open a file, exec or fork. */
    HvBuf in = {0};
    char tmp[65536];
    for (;;) {
        ssize_t r = read(0, tmp, sizeof tmp);
        if (r < 0) {
            if (errno == EINTR) continue;
            return 3;
        }
        if (r == 0) break;
        if (in.len + (size_t)r > PW_MAX_IN) return invalid("too large");
        if (hv_buf_add(&in, tmp, (size_t)r) != 0) return 3;
    }
    /* Any user lookup must happen before the pledge: for a uid without a
     * passwd entry, glibc may load further NSS modules (an executable mmap,
     * which phase 1 forbids). Do it now, so they are already loaded. */
    {
        struct passwd pwb, *pw = NULL;
        char pwbuf[4096];
        (void)getpwuid_r(getuid(), &pwb, pwbuf, sizeof pwbuf, &pw);
    }
    HlEmbed *e = hl_embed_new(argv[3]);
    if (!e || hl_embed_sandbox_phase1(e) != 0 || hl_embed_seal(e, NULL) != 0) {
        fprintf(stderr, "parse-worker: cannot seal\n");
        return 4;
    }
    SHArena *a = NULL;
    ShJsonValue *doc = in.len ? hv_json_parse(in.p, in.len, &a) : NULL;
    if (!doc || sh_json_type(doc) != SH_JSON_OBJECT) return invalid("not a JSON object");
    if (count_nodes(doc, PW_MAX_NODES) <= 0) return invalid("too many values");
    if (is_sig && (!names_ok(sh_json_get(doc, "files")) || !names_ok(sh_json_get(doc, "generated"))))
        return invalid("a file name is empty, too long, or contains NUL");
    HvJson j;
    hv_json_init(&j);
    sh_json_write_object_start(&j.w);
    sh_json_write_kv_bool(&j.w, "valid", true);
    if (is_sig) {
        summary_sig(&j.w, doc);
    } else {
        kv_scalar(&j.w, "status", sh_json_get(doc, "status"));
        kv_scalar(&j.w, "step", sh_json_get(doc, "step"));
    }
    sh_json_write_key(&j.w, "document");
    hv_json_write_value(&j.w, doc);
    sh_json_write_object_end(&j.w);
    char *t = hv_json_take(&j);
    int rc = t ? emit(t) : 3;
    free(t);
    return rc;
}
