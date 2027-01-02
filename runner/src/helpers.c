/*
 * helpers.c - running the fixed helpers as the helper uid or a VM's uid: the
 * parse worker over a package's or build guest's JSON, and Hull's verifier.
 *
 * Privileged in system mode (each drops to another uid), so it is reached only
 * through priv.c. Root opens and spawns here; it never parses what the helpers
 * read (docs/security.md).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

int hv_parse_untrusted(const HvConfig *c, const char *kind, const char *path, uid_t uid,
                       gid_t gid, int drop, SHArena **arena, ShJsonValue **out, HvErr *e)
{
    *arena = NULL;
    *out = NULL;
    /* Root opens (never parses): a regular file, not followed, bounded. */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > (off_t)(4u << 20)) {
        if (fd >= 0) close(fd);
        hv_err_set(e, HV_FAILED, "parse_input", "not a readable file of at most 4 MiB");
        return -1;
    }
    char empty[700];
    hv_state(c, empty, sizeof empty, "empty", NULL);
    /* 0755 explicitly: the unit's UMask (0077) would leave it 0700, and the
     * worker (another uid) must enter it to seal. */
    if (hv_mkdirs(empty, 0755) != 0 || chmod(empty, 0755) != 0) {
        close(fd);
        hv_err_set(e, HV_FAILED, "parse_worker", "cannot create %s", empty);
        return -1;
    }
    /* The summary goes to its own unlinked file (stderr carries libhull's log
     * lines): read back bounded once the worker has exited. */
    char tp[760];
    snprintf(tp, sizeof tp, "%s/.summary-XXXXXX", empty);
    int sfd = mkstemp(tp);
    if (sfd < 0) {
        close(fd);
        hv_err_set(e, HV_FAILED, "parse_worker", "cannot create a summary file");
        return -1;
    }
    unlink(tp);
    hv_set_cloexec(sfd);
    const char *argv[] = {c->exe, "parse-worker", kind, empty, NULL};
    /* HOME set: nothing in the worker needs to look its user up. */
    const char *envp[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", "HOME=/nonexistent", NULL};
    HvSpawn s = {.argv = argv, .envp = envp, .cwd = "/", .uid = uid, .gid = gid, .drop = drop, .timeout_s = 60,
                 .out_max = 4096, .stdout_fd = sfd, .stdin_fd = fd};
    int status = 0;
    char *log = NULL;
    size_t ln = 0;
    int rc = hv_run(&s, &status, &log, &ln);
    close(fd);
    if (rc != 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        close(sfd);
        /* The tail of its stderr (libhull's and libc's messages), escaped. */
        HvJson j;
        hv_json_init(&j);
        sh_json_write_object_start(&j.w);
        sh_json_write_kv_string(&j.w, "msg", "parse worker failed");
        sh_json_write_kv_string(&j.w, "kind", kind);
        sh_json_write_kv_int(&j.w, "status", status);
        sh_json_write_kv_string(&j.w, "stderr_tail", log ? (ln > 300 ? log + ln - 300 : log) : "");
        sh_json_write_object_end(&j.w);
        char *t = hv_json_take(&j);
        if (t) fprintf(stderr, "hull-vm-runner: %s\n", t);
        free(t);
        free(log);
        hv_err_set(e, HV_FAILED, "parse_worker", "the parse worker failed (status %d)", status);
        return -1;
    }
    free(log);
    HvBuf b = {0};
    char tmp[65536];
    ssize_t r;
    int over = 0;
    if (lseek(sfd, 0, SEEK_SET) != 0) over = 1;
    while (!over && (r = read(sfd, tmp, sizeof tmp)) > 0)
        if (b.len + (size_t)r > (16u << 20) || hv_buf_add(&b, tmp, (size_t)r) != 0) over = 1;
    close(sfd);
    if (over) {
        hv_buf_free(&b);
        hv_err_set(e, HV_FAILED, "parse_worker", "the parse worker's summary is too large");
        return -1;
    }
    *out = b.len ? hv_json_parse(b.p, b.len, arena) : NULL;   /* our worker's bounded summary */
    hv_buf_free(&b);
    if (!*out || sh_json_type(*out) != SH_JSON_OBJECT) {
        hv_err_set(e, HV_FAILED, "parse_worker", "the parse worker returned no summary");
        return -1;
    }
    return 0;
}

/* A ledger file's bytes, already read and checked by root through their
 * descriptor (ledger_io.c), parsed by the sealed worker as the helper uid
 * (docs/proposals/2026-12-30-slot-ledger.md §3.3). The worker reads them
 * from an unlinked copy root wrote, and its answer must be exactly
 * `answer_size` bytes. The caller then accepts it only through
 * hv_ledger_accept / hv_ledger_marker_accept: nothing here trusts it.
 * 0 with the answer; -1 if the worker failed, timed out, refused the
 * document (exit 5) or answered with any other length. */
static int ledger_run(const HvConfig *c, const char *kind, const char *arg4, const char *arg5, const char *bytes,
                      size_t len, void *answer, size_t answer_size, int timeout_s, HvErr *e)
{
    char empty[700];
    hv_state(c, empty, sizeof empty, "empty", NULL);
    if (hv_mkdirs(empty, 0755) != 0 || chmod(empty, 0755) != 0) {
        hv_err_set(e, HV_FAILED, "parse_worker", "cannot create %s", empty);
        return -1;
    }
    char ip[760], op[760];
    snprintf(ip, sizeof ip, "%s/.ledger-in-XXXXXX", empty);
    snprintf(op, sizeof op, "%s/.ledger-out-XXXXXX", empty);
    int in = mkstemp(ip);
    if (in < 0) {
        hv_err_set(e, HV_FAILED, "parse_worker", "cannot create the worker's input");
        return -1;
    }
    unlink(ip);
    hv_set_cloexec(in);
    int out = mkstemp(op);
    if (out < 0) {
        close(in);
        hv_err_set(e, HV_FAILED, "parse_worker", "cannot create the worker's output");
        return -1;
    }
    unlink(op);
    hv_set_cloexec(out);
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(in, bytes + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) break;
        off += (size_t)w;
    }
    if (off != len || lseek(in, 0, SEEK_SET) != 0) {
        close(in);
        close(out);
        hv_err_set(e, HV_FAILED, "parse_worker", "cannot prepare the worker's input");
        return -1;
    }
    const char *argv[] = {c->exe, "parse-worker", kind, empty, arg4, arg5, NULL};
    const char *envp[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", "HOME=/nonexistent", NULL};
    HvSpawn s = {.argv = argv, .envp = envp, .cwd = "/", .uid = c->helper_uid, .gid = c->helper_gid,
                 .drop = hv_drop_for(c->helper_uid), .timeout_s = timeout_s, .out_max = 4096, .stdout_fd = out,
                 .stdin_fd = in};
    int status = 0;
    char *log = NULL;
    size_t ln = 0;
    int rc = hv_run(&s, &status, &log, &ln);
    free(log);
    close(in);
    if (rc != 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        close(out);
        hv_err_set(e, HV_FAILED, "ledger_unreadable", "the parse worker refused or failed (status %d)", status);
        return -1;
    }
    struct stat st;
    ssize_t r = -1;
    if (fstat(out, &st) == 0 && st.st_size == (off_t)answer_size && lseek(out, 0, SEEK_SET) == 0)
        for (r = 0; (size_t)r < answer_size;) {
            ssize_t k = read(out, (char *)answer + r, answer_size - (size_t)r);
            if (k < 0 && errno == EINTR) continue;
            if (k <= 0) break;
            r += k;
        }
    close(out);
    if (r != (ssize_t)answer_size) {
        hv_err_set(e, HV_FAILED, "ledger_unreadable", "the parse worker's answer is not one answer");
        return -1;
    }
    return 0;
}

int hv_ledger_worker(const HvConfig *c, int marker, const char *bytes, size_t len, uint64_t request,
                     int slot, void *answer, size_t answer_size, HvErr *e)
{
    char rq[24], sl[16];
    snprintf(rq, sizeof rq, "%llu", (unsigned long long)request);
    snprintf(sl, sizeof sl, "%d", slot);
    return ledger_run(c, marker ? "ledger-marker" : "ledger-record", rq, sl, bytes, len, answer, answer_size, 10, e);
}

/* n slot records in one worker (parse-worker ledger-records): framed as
 * uint32 slot, uint32 length, bytes; n answers back, item i bound to
 * request_base + i. Each is still accepted only through hv_ledger_accept.
 * 0 with every answer (an item the worker refused has an all-zero answer);
 * -1 if the batch failed as a whole. */
int hv_ledger_worker_batch(const HvConfig *c, int n, const int *slots, const char *const *bytes,
                           const size_t *lens, uint64_t request_base, HvLedgerAnswer *answers, HvErr *e)
{
    if (n < 1 || n > HV_LEDGER_SLOTS_MAX || request_base == 0) {
        hv_err_set(e, HV_FAILED, "ledger_unreadable", "a ledger batch out of range");
        return -1;
    }
    size_t total = 0;
    for (int i = 0; i < n; i++) {
        if (slots[i] < 0 || slots[i] >= HV_LEDGER_SLOTS_MAX || lens[i] > HV_LEDGER_BYTES_MAX) {
            hv_err_set(e, HV_FAILED, "ledger_unreadable", "a ledger batch item out of range");
            return -1;
        }
        total += 8 + lens[i];
    }
    char *in = malloc(total ? total : 1);
    if (!in) {
        hv_err_set(e, HV_FAILED, "ledger_unreadable", "out of memory");
        return -1;
    }
    size_t off = 0;
    for (int i = 0; i < n; i++) {
        uint32_t s = (uint32_t)slots[i], k = (uint32_t)lens[i];
        memcpy(in + off, &s, 4);
        memcpy(in + off + 4, &k, 4);
        memcpy(in + off + 8, bytes[i], lens[i]);
        off += 8 + lens[i];
    }
    char rq[24], cn[16];
    snprintf(rq, sizeof rq, "%llu", (unsigned long long)request_base);
    snprintf(cn, sizeof cn, "%d", n);
    int rc = ledger_run(c, "ledger-records", rq, cn, in, total, answers, (size_t)n * sizeof *answers, 60, e);
    free(in);
    return rc;
}

/* `hull verify --binary APP [--developer-key KEYFILE] PKG` as the helper uid,
 * in a private temp directory the helper owns (its HOME and cache). The key
 * file holds key_hex, the trusted signer's key, if any. Its output (16 KiB)
 * and exit status come back for the caller to judge. 0 if it ran. */
int hv_hull_verify_run(const HvConfig *c, const char *pkg, const char *app, const char *key_hex,
                       int *status, char **out, size_t *outn, HvErr *e)
{
    *status = 0;
    *out = NULL;
    *outn = 0;
    char tmp[600];
    snprintf(tmp, sizeof tmp, "%s/work/verify-XXXXXX", c->state_dir);
    if (!mkdtemp(tmp)) {
        hv_err_set(e, HV_FAILED, "tmp", "cannot create %s: %s", tmp, strerror(errno));
        return -1;
    }
    char home[700], keyf[700], cache[700];
    snprintf(home, sizeof home, "%s/home", tmp);
    snprintf(keyf, sizeof keyf, "%s/developer.pub", tmp);
    snprintf(cache, sizeof cache, "%s/home/cache", tmp);
    mkdir(home, 0700);
    if (key_hex) {
        char line[70];
        snprintf(line, sizeof line, "%s\n", key_hex);
        if (hv_write_file(keyf, line, strlen(line), 0400) != 0) {
            hv_rmtree(tmp);
            hv_err_set(e, HV_FAILED, "verify_tmp", "cannot write the signer key for the verifier");
            return -1;
        }
    }
    if (c->system) {
        /* Entries first, the directory last, never following links: until
         * tmp changes owner, the helper uid cannot replace what is inside. */
        if ((key_hex && lchown(keyf, c->helper_uid, c->helper_gid) != 0) ||
            lchown(home, c->helper_uid, c->helper_gid) != 0 ||
            lchown(tmp, c->helper_uid, c->helper_gid) != 0) {
            hv_rmtree(tmp);
            hv_err_set(e, HV_FAILED, "verify_tmp", "cannot prepare the verifier's directory");
            return -1;
        }
    }
    const char *argv[10];
    int k = 0;
    argv[k++] = c->hull;
    argv[k++] = "verify";
    argv[k++] = "--binary";
    argv[k++] = app;
    if (key_hex) {
        argv[k++] = "--developer-key";
        argv[k++] = keyf;
    }
    argv[k++] = pkg;
    argv[k] = NULL;
    char eh[720], ec[720];
    snprintf(eh, sizeof eh, "HOME=%s", home);
    snprintf(ec, sizeof ec, "HULL_CACHE_DIR=%s", cache);
    const char *envp[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", eh, ec, NULL};
    HvSpawn s = {.argv = argv, .envp = envp, .cwd = tmp, .uid = c->helper_uid,
                 .gid = c->helper_gid, .drop = c->system && geteuid() == 0, .timeout_s = 120,
                 .out_max = 16384, .stdout_fd = -1};
    int ran = hv_run(&s, status, out, outn);
    hv_rmtree(tmp);
    if (ran != 0) {
        free(*out);
        *out = NULL;
        *outn = 0;
        hv_err_set(e, HV_DEPENDENCY, "hull_unavailable", "cannot run the verifier %s", c->hull);
        return -1;
    }
    return 0;
}
