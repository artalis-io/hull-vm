/*
 * util.c - errors, buffers, logging, hashing, filesystem and process helpers.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/resource.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/syscall.h>
#endif

#include <mbedtls/sha256.h>
#if defined(__APPLE__)
#include <sys/random.h>
#endif

/* ── errors ─────────────────────────────────────────────────────────────── */

static const char *const CODE_NAMES[] = {
    "ok", "failed", "usage", "exists", "not_found", "refused", "dependency",
    "timeout", "busy", "locked", "verify", "priv", "unhealthy", "unmanaged"};
static const int CODE_HTTP[] = {200, 500, 400, 409, 404, 403, 503, 504, 429, 423, 422, 403, 502, 403};

const char *hv_code_name(HvCode c) { return (unsigned)c < 14 ? CODE_NAMES[c] : "failed"; }
int hv_code_http(HvCode c) { return (unsigned)c < 14 ? CODE_HTTP[c] : 500; }

void hv_err_set(HvErr *e, HvCode code, const char *reason, const char *fmt, ...)
{
    if (!e) return;
    e->code = code;
    snprintf(e->reason, sizeof e->reason, "%s", reason);
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(e->detail, sizeof e->detail, fmt, ap);
    va_end(ap);
}

void hv_err_extra(HvErr *e, const char *members)
{
    if (!e || !members) return;
    if (!e->extra_json) {
        e->extra_json = hv_strdup(members);
        return;
    }
    size_t a = strlen(e->extra_json), b = strlen(members);
    char *n = realloc(e->extra_json, a + b + 2);
    if (!n) return;
    n[a] = ',';
    memcpy(n + a + 1, members, b + 1);
    e->extra_json = n;
}

void hv_err_clear(HvErr *e)
{
    if (!e) return;
    free(e->extra_json);
    memset(e, 0, sizeof *e);
}

/* ── buffers ────────────────────────────────────────────────────────────── */

int hv_buf_add(HvBuf *b, const void *d, size_t n)
{
    if (n > SIZE_MAX / 2 - b->len - 1) return -1;
    if (b->len + n + 1 > b->cap) {
        size_t nc = b->cap ? b->cap : 256;
        while (nc < b->len + n + 1) nc *= 2;
        char *p = realloc(b->p, nc);
        if (!p) return -1;
        b->p = p;
        b->cap = nc;
    }
    memcpy(b->p + b->len, d, n);
    b->len += n;
    b->p[b->len] = 0;
    return 0;
}

int hv_buf_str(HvBuf *b, const char *s) { return hv_buf_add(b, s, strlen(s)); }

int hv_buf_fmt(HvBuf *b, const char *fmt, ...)
{
    char tmp[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n < 0) return -1;
    if ((size_t)n < sizeof tmp) return hv_buf_add(b, tmp, (size_t)n);
    char *big = malloc((size_t)n + 1);
    if (!big) return -1;
    va_start(ap, fmt);
    vsnprintf(big, (size_t)n + 1, fmt, ap);
    va_end(ap);
    int r = hv_buf_add(b, big, (size_t)n);
    free(big);
    return r;
}

void hv_buf_free(HvBuf *b)
{
    free(b->p);
    memset(b, 0, sizeof *b);
}

char *hv_buf_take(HvBuf *b)
{
    char *p = b->p ? b->p : hv_strdup("");
    memset(b, 0, sizeof *b);
    return p;
}

static void oom_abort(void)
{
    /* No allocation here: hv_log would need memory. */
    static const char msg[] = "{\"msg\":\"out of memory; aborting (systemd restarts the runner)\"}\n";
    ssize_t w = write(2, msg, sizeof msg - 1);
    (void)w;
    abort();
}

void *hv_xcalloc(size_t n, size_t size)
{
    void *p = calloc(n ? n : 1, size ? size : 1);
    if (!p) oom_abort();
    return p;
}

void *hv_xrealloc(void *p, size_t n, size_t size)
{
    if (size && n > SIZE_MAX / size) oom_abort();
    size_t bytes = n * size;
    void *q = realloc(p, bytes > 0 ? bytes : 1);
    if (!q) oom_abort();
    return q;
}

char *hv_strdup(const char *s)
{
    if (!s) return NULL;
    size_t n = strlen(s);
    char *p = malloc(n + 1);
    if (p) memcpy(p, s, n + 1);
    return p;
}

/* ── logging: one JSON object per line on stderr (the journal) ──────────── */

void hv_log(const char *msg, const char *fmt_kv, ...)
{
    HvJson j;
    hv_json_init(&j);
    sh_json_write_object_start(&j.w);
    sh_json_write_kv_string(&j.w, "msg", msg);
    char at[32];
    snprintf(at, sizeof at, "%.3f", hv_wall());
    sh_json_write_key(&j.w, "at");
    sh_json_write_raw(&j.w, at, strlen(at));
    if (fmt_kv) {
        char kv[2048];
        va_list ap;
        va_start(ap, fmt_kv);
        vsnprintf(kv, sizeof kv, fmt_kv, ap);
        va_end(ap);
        hv_json_splice(&j.w, kv, strlen(kv));
    }
    sh_json_write_object_end(&j.w);
    char *s = hv_json_take(&j);
    fprintf(stderr, "hull-vm-runner: %s\n", s);
    fflush(stderr);
    free(s);
}

/* ── hashing / ids ──────────────────────────────────────────────────────── */

int hv_hex(const uint8_t *in, size_t n, char *out)
{
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = H[in[i] >> 4];
        out[2 * i + 1] = H[in[i] & 15];
    }
    out[2 * n] = 0;
    return 0;
}

void hv_random_id(const char *prefix, char *out, size_t n)
{
    uint8_t r[6];
    if (getentropy(r, sizeof r) != 0) {
        uint64_t t = hv_now_ms() ^ (uint64_t)getpid();
        memcpy(r, &t, sizeof r);
    }
    char hex[13];
    hv_hex(r, sizeof r, hex);
    snprintf(out, n, "%s%s", prefix, hex);
}

int hv_sha256_buf(const void *d, size_t n, char out_hex[65])
{
    uint8_t h[32];
    if (mbedtls_sha256((const unsigned char *)d, n, h, 0) != 0) return -1;
    hv_hex(h, 32, out_hex);
    return 0;
}

int hv_sha256_file(const char *path, char out_hex[65], uint64_t *size_out)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    int rc = hv_sha256_fd(fd, out_hex, size_out);
    close(fd);
    return rc;
}

/* From fd's current offset to its end; fd stays open. */
int hv_sha256_fd(int fd, char out_hex[65], uint64_t *size_out)
{
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    static __thread unsigned char buf[1 << 16];
    uint64_t total = 0;
    int rc = 0;
    for (;;) {
        ssize_t r = read(fd, buf, sizeof buf);
        if (r < 0) {
            if (errno == EINTR) continue;
            rc = -1;
            break;
        }
        if (r == 0) break;
        mbedtls_sha256_update(&ctx, buf, (size_t)r);
        total += (uint64_t)r;
    }
    uint8_t h[32];
    mbedtls_sha256_finish(&ctx, h);
    mbedtls_sha256_free(&ctx);
    if (rc) return -1;
    hv_hex(h, 32, out_hex);
    if (size_out) *size_out = total;
    return 0;
}

/* ── time ───────────────────────────────────────────────────────────────── */

uint64_t hv_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

double hv_wall(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (double)tv.tv_sec + (double)tv.tv_usec / 1e6;
}

/* ── filesystem ─────────────────────────────────────────────────────────── */

int hv_path_join(char *out, size_t n, const char *a, const char *b)
{
    int r = snprintf(out, n, "%s/%s", a, b);
    return (r < 0 || (size_t)r >= n) ? -1 : 0;
}

int hv_is_abs_clean(const char *p)
{
    if (!p || p[0] != '/' || strlen(p) >= 4096) return 0;
    const char *s = p;
    while (*s) {
        while (*s == '/') s++;
        const char *e = strchr(s, '/');
        size_t len = e ? (size_t)(e - s) : strlen(s);
        if ((len == 1 && s[0] == '.') || (len == 2 && s[0] == '.' && s[1] == '.')) return 0;
        s += len;
    }
    return 1;
}

int hv_safe_relname(const char *name)
{
    if (!name || !*name || name[0] == '/' || strlen(name) > 1024) return 0;
    int depth = 0;
    const char *s = name;
    for (;;) {
        const char *e = strchr(s, '/');
        size_t len = e ? (size_t)(e - s) : strlen(s);
        if (len == 0 || (len == 1 && s[0] == '.') || (len == 2 && s[0] == '.' && s[1] == '.'))
            return 0;
        for (size_t i = 0; i < len; i++)
            if ((unsigned char)s[i] < 0x20 || s[i] == '\\') return 0;
        if (++depth > 32) return 0;
        if (!e) break;
        s = e + 1;
    }
    return 1;
}

int hv_mkdirs(const char *path, mode_t mode)
{
    char tmp[4096];
    if (snprintf(tmp, sizeof tmp, "%s", path) >= (int)sizeof tmp) return -1;
    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/') continue;
        *p = 0;
        if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
        *p = '/';
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
    return 0;
}

/* Depth is bounded: one directory fd is held per level. The trees removed
 * here are the runner's own or staged ones (the stage worker refuses deeper
 * than 32); anything deeper is left and reported. */
#define RMTREE_MAX_DEPTH 256
static int rmtree_at(int dfd, const char *name, int depth)
{
    struct stat st;
    if (depth > RMTREE_MAX_DEPTH) return -1;
    if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) return errno == ENOENT ? 0 : -1;
    if (!S_ISDIR(st.st_mode)) return unlinkat(dfd, name, 0);
    /* Open, then chmod the fd: a name swapped for a link meanwhile is never
     * followed (trees removed here may be writable by less-privileged uids). */
    int fd = openat(dfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    if (fchmod(fd, 0700) != 0 && errno != EPERM) {
        close(fd);
        return -1;
    }
    DIR *d = fdopendir(fd);
    if (!d) {
        close(fd);
        return -1;
    }
    struct dirent *de;
    int rc = 0;
    while ((de = readdir(d))) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if (rmtree_at(fd, de->d_name, depth + 1) != 0) rc = -1;
    }
    closedir(d);
    if (unlinkat(dfd, name, AT_REMOVEDIR) != 0) rc = -1;
    return rc;
}

/* In a forked child: close every fd above 2, however many the parent had.
 * Async-signal-safe. */
void hv_gate_child(const HvVm *vm)
{
    if (!vm->gated) return;
    /* Async-signal-safe only: close, read, _exit. */
    close(vm->gate_w);
    char b;
    ssize_t r = read(vm->gate_r, &b, 1);
    if (r == 0) _exit(120);
    if (r < 0) _exit(122);
    if (b != 'g') _exit(121);
    close(vm->gate_r);
}

void hv_close_from3(void)
{
#if defined(__linux__) && defined(SYS_close_range)
    if (syscall(SYS_close_range, 3u, ~0u, 0u) == 0) return;
#endif
    long max = sysconf(_SC_OPEN_MAX);
    if (max < 0 || max > 1048576) max = 1048576;
    for (long fd = 3; fd < max; fd++) close((int)fd);
}

int hv_rmtree(const char *path)
{
    if (!path || !hv_is_abs_clean(path) || strlen(path) < 5) return -1;  /* never "/" */
    return rmtree_at(AT_FDCWD, path, 0);
}

int hv_read_file(const char *path, size_t max, char **out, size_t *len)
{
    /* Nonblocking open and a type check: a FIFO or device planted in a tree a
     * lower uid wrote must not block or redirect the read. */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    HvBuf b = {0};
    char tmp[8192];
    for (;;) {
        ssize_t r = read(fd, tmp, sizeof tmp);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) {
            close(fd);
            if (!b.p) hv_buf_add(&b, "", 0);
            *len = b.len;
            *out = hv_buf_take(&b);
            return 0;
        }
        if (b.len + (size_t)r > max) break;
        if (hv_buf_add(&b, tmp, (size_t)r) != 0) break;
    }
    close(fd);
    hv_buf_free(&b);
    return -1;
}

int hv_write_file(const char *path, const void *d, size_t n, mode_t mode)
{
    char tmp[4200];
    if (snprintf(tmp, sizeof tmp, "%s.tmp.%d", path, (int)getpid()) >= (int)sizeof tmp) return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    const char *p = d;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            unlink(tmp);
            return -1;
        }
        off += (size_t)w;
    }
    if (fchmod(fd, mode) != 0 || close(fd) != 0 || rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

/* A journal step: the file's bytes and its name both reach the disk before
 * the caller acts on it. */
int hv_write_file_sync(const char *path, const void *d, size_t n, mode_t mode)
{
    if (hv_write_file(path, d, n, mode) != 0) return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    int rc = fsync(fd);
    close(fd);
    if (rc != 0) return -1;
    char dir[4200];
    if (snprintf(dir, sizeof dir, "%s", path) >= (int)sizeof dir) return -1;
    char *sl = strrchr(dir, '/');
    if (!sl) return -1;
    if (sl == dir) sl[1] = 0;
    else *sl = 0;
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return -1;
    rc = fsync(dfd);
    close(dfd);
    return rc;
}

int hv_move_file(const char *src, const char *dst)
{
    if (rename(src, dst) == 0) return 0;
    if (errno != EXDEV) return -1;
    int in = open(src, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (in < 0) return -1;
    int out = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (out < 0) {
        close(in);
        return -1;
    }
    static __thread char buf[1 << 16];
    ssize_t r;
    int rc = 0;
    while ((r = read(in, buf, sizeof buf)) != 0) {
        if (r < 0) {
            if (errno == EINTR) continue;
            rc = -1;
            break;
        }
        for (ssize_t off = 0; off < r;) {
            ssize_t w = write(out, buf + off, (size_t)(r - off));
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) { rc = -1; break; }
            off += w;
        }
        if (rc) break;
    }
    close(in);
    if (close(out) != 0) rc = -1;
    if (rc == 0) unlink(src);
    else unlink(dst);
    return rc;
}

int hv_set_nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL);
    return fl < 0 ? -1 : fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

int hv_set_cloexec(int fd)
{
    int fl = fcntl(fd, F_GETFD);
    return fl < 0 ? -1 : fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
}

/* One entry on the way to a trusted file. Owned by root or `owner`; a
 * directory or the file itself must also not be writable by group or others
 * (a sticky bit does not help: whoever owns an entry there could still
 * replace it). A link's own mode means nothing; where it points is checked
 * separately, after resolving. */
static int trusted_entry(const char *path, const char *entry, const struct stat *st, uid_t owner,
                         int final, HvErr *e)
{
    if (st->st_uid != 0 && st->st_uid != owner) {
        hv_err_set(e, HV_REFUSED, "insecure_path", "%s: %s is owned by uid %d (must be root's)", path,
                   entry, (int)st->st_uid);
        return -1;
    }
    if (S_ISLNK(st->st_mode)) return 0;
    if (!final && !S_ISDIR(st->st_mode)) {
        hv_err_set(e, HV_REFUSED, "insecure_path", "%s: %s is not a directory", path, entry);
        return -1;
    }
    if (final && !S_ISREG(st->st_mode)) {
        hv_err_set(e, HV_REFUSED, "insecure_path", "%s is not a regular file", path);
        return -1;
    }
    if (st->st_mode & (S_IWGRP | S_IWOTH)) {
        hv_err_set(e, HV_REFUSED, "insecure_path", "%s: %s is writable by group or others (mode %04o)",
                   path, entry, (unsigned)(st->st_mode & 07777));
        return -1;
    }
    return 0;
}

/* "/" and every prefix of the absolute path p ("/a", "/a/b", ...): each a
 * directory (or a link to one), then p itself when `final`. */
static int trusted_chain(const char *what, const char *p, uid_t owner, int final, HvErr *e)
{
    char buf[PATH_MAX];
    size_t n = strlen(p);
    if (p[0] != '/' || n >= sizeof buf) {
        hv_err_set(e, HV_REFUSED, "insecure_path", "%s: not an absolute path", what);
        return -1;
    }
    struct stat st;
    if (lstat("/", &st) != 0 || trusted_entry(what, "/", &st, owner, 0, e) != 0) return -1;
    for (size_t i = 1; i <= n; i++) {
        if (i < n && p[i] != '/') continue;      /* a component ends at i */
        if (i == n && !final) break;
        if (p[i - 1] == '/') continue;            /* "//", or a trailing "/" */
        memcpy(buf, p, i);
        buf[i] = 0;
        if (lstat(buf, &st) != 0) {
            hv_err_set(e, HV_DEPENDENCY, "missing_file", "%s: %s: %s", what, buf, strerror(errno));
            return -1;
        }
        if (trusted_entry(what, buf, &st, owner, i == n, e) != 0) return -1;
    }
    return 0;
}

int hv_check_trusted_path(const char *path, uid_t owner, HvErr *e)
{
    if (!path || path[0] != '/') {
        hv_err_set(e, HV_REFUSED, "insecure_path", "%s: not an absolute path", path ? path : "(null)");
        return -1;
    }
    /* The path as configured: every directory it passes through, and the
     * last entry (a link there is checked for its owner: whoever could
     * replace it could redirect it). */
    if (trusted_chain(path, path, owner, 1, e) != 0) return -1;
    /* Where it resolves to: every directory again, and the file. */
    char real[PATH_MAX];
    if (!realpath(path, real)) {
        hv_err_set(e, HV_DEPENDENCY, "missing_file", "%s: %s", path, strerror(errno));
        return -1;
    }
    return trusted_chain(path, real, owner, 1, e);
}

/* The directory itself: not a link, a directory, root's (or owner's), not
 * writable by group or others. */
static int trusted_dir_entry(const char *what, const char *p, uid_t owner, HvErr *e)
{
    struct stat st;
    if (lstat(p, &st) != 0) {
        hv_err_set(e, HV_DEPENDENCY, "missing_file", "%s: %s: %s", what, p, strerror(errno));
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        hv_err_set(e, HV_REFUSED, "insecure_path", "%s: %s is not a directory", what, p);
        return -1;
    }
    return trusted_entry(what, p, &st, owner, 0, e);
}

int hv_check_trusted_dir(const char *path, uid_t owner, HvErr *e)
{
    if (!path || path[0] != '/') {
        hv_err_set(e, HV_REFUSED, "insecure_path", "%s: not an absolute path", path ? path : "(null)");
        return -1;
    }
    /* As configured (a link as the last entry is refused: the ledger's
     * directory is named, not redirected), then as resolved. */
    if (trusted_chain(path, path, owner, 0, e) != 0 || trusted_dir_entry(path, path, owner, e) != 0) return -1;
    char real[PATH_MAX];
    if (!realpath(path, real)) {
        hv_err_set(e, HV_DEPENDENCY, "missing_file", "%s: %s", path, strerror(errno));
        return -1;
    }
    return trusted_chain(path, real, owner, 0, e) != 0 ? -1 : trusted_dir_entry(path, real, owner, e);
}

int hv_drop_for(uid_t uid) { return geteuid() == 0 && uid != 0; }

/* A host-controlled file (config, trust, policy) must not be writable by
 * anyone but root (system mode) or the runner's own user (dev mode). In
 * system mode, neither may any directory on the way to it. */
int hv_check_host_file(const char *path, int system, HvErr *e)
{
    struct stat st;
    if (lstat(path, &st) != 0) {
        hv_err_set(e, HV_DEPENDENCY, "missing_file", "%s: %s", path, strerror(errno));
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        hv_err_set(e, HV_REFUSED, "insecure_file", "%s is not a regular file", path);
        return -1;
    }
    if (st.st_mode & 022) {
        hv_err_set(e, HV_REFUSED, "insecure_file", "%s is group- or world-writable", path);
        return -1;
    }
    uid_t want = system ? 0 : getuid();
    if (st.st_uid != 0 && st.st_uid != want) {
        hv_err_set(e, HV_REFUSED, "insecure_file", "%s is owned by uid %d", path, (int)st.st_uid);
        return -1;
    }
    return system ? hv_check_trusted_path(path, 0, e) : 0;
}

/* ── JSON ───────────────────────────────────────────────────────────────── */

void hv_json_init(HvJson *j)
{
    sh_json_buf_init(&j->jb);
    sh_json_writer_init(&j->w, sh_json_buf_write, &j->jb);
}

char *hv_json_take(HvJson *j)
{
    char *p = j->jb.buf ? j->jb.buf : hv_strdup("");
    memset(&j->jb, 0, sizeof j->jb);
    return p;
}

void hv_json_free(HvJson *j) { sh_json_buf_free(&j->jb); }

ShJsonValue *hv_json_parse(const char *s, size_t n, SHArena **arena_out)
{
    *arena_out = NULL;
    if (n > (64u << 20)) return NULL;
    SHArena *a = sh_arena_create(n * 16 + 65536);
    if (!a) return NULL;
    ShJsonValue *v = NULL;
    if (sh_json_parse(s, n, a, &v) != SH_JSON_OK || !v) {
        sh_arena_free(a);
        return NULL;
    }
    *arena_out = a;
    return v;
}

const char *hv_json_str(const ShJsonValue *obj, const char *key)
{
    if (!obj || sh_json_type(obj) != SH_JSON_OBJECT) return NULL;
    const ShJsonValue *v = sh_json_get(obj, key);
    if (!v || sh_json_type(v) != SH_JSON_STRING) return NULL;
    return sh_json_as_string(v, NULL);
}

int hv_json_splice(ShJsonWriter *w, const char *s, size_t n)
{
    if (!w || w->error) return -1;
    if (!s || n == 0) return 0;
    if (w->needs_comma && w->write_fn(w->ctx, ",", 1) != 0) {
        w->error = 1;
        return -1;
    }
    if (w->write_fn(w->ctx, s, n) != 0) {
        w->error = 1;
        return -1;
    }
    w->needs_comma = 1;
    return 0;
}

int hv_json_kv_fixed(ShJsonWriter *w, const char *key, double v, int decimals)
{
    char t[48];
    snprintf(t, sizeof t, "%.*f", decimals, v);
    if (sh_json_write_key(w, key) != 0) return -1;
    return sh_json_write_raw(w, t, strlen(t));
}

int hv_json_write_value(ShJsonWriter *w, const ShJsonValue *v)
{
    if (!v) return sh_json_write_null(w);
    switch (sh_json_type(v)) {
    case SH_JSON_NULL: return sh_json_write_null(w);
    case SH_JSON_BOOL: return sh_json_write_bool(w, v->u.bool_val);
    case SH_JSON_NUMBER: {
        double d = v->u.num_val;
        if (d == (double)(int64_t)d && d > -9e15 && d < 9e15)
            return sh_json_write_int(w, (int64_t)d);
        /* sh_json_write_double keeps 5 significant digits (a run's created
         * time 1797401235.723 became 1.7974e+09): the shortest form that
         * reads back as the same double. */
        if (!isfinite(d)) return sh_json_write_null(w);
        for (int p = 15; p < 17; p++) {
            char t[40];
            snprintf(t, sizeof t, "%.*g", p, d);
            if (strtod(t, NULL) == d) return sh_json_write_double_fmt(w, d, p);
        }
        return sh_json_write_double_fmt(w, d, 17);
    }
    case SH_JSON_STRING: return sh_json_write_string_n(w, v->u.string_val.str, v->u.string_val.len);
    case SH_JSON_ARRAY:
        sh_json_write_array_start(w);
        for (size_t i = 0; i < v->u.array_val.count; i++)
            hv_json_write_value(w, v->u.array_val.items[i]);
        return sh_json_write_array_end(w);
    case SH_JSON_OBJECT:
        sh_json_write_object_start(w);
        for (size_t i = 0; i < v->u.object_val.count; i++) {
            sh_json_write_key(w, v->u.object_val.members[i].key);
            hv_json_write_value(w, v->u.object_val.members[i].value);
        }
        return sh_json_write_object_end(w);
    }
    return -1;
}

static int key_cmp(const void *a, const void *b)
{
    const ShJsonMember *x = *(const ShJsonMember *const *)a, *y = *(const ShJsonMember *const *)b;
    size_t n = x->key_len < y->key_len ? x->key_len : y->key_len;
    int c = memcmp(x->key, y->key, n);
    return c ? c : (x->key_len > y->key_len) - (x->key_len < y->key_len);
}

int hv_json_write_canonical(ShJsonWriter *w, const ShJsonValue *v)
{
    if (!v) return sh_json_write_null(w);
    if (sh_json_type(v) == SH_JSON_ARRAY) {
        sh_json_write_array_start(w);
        for (size_t i = 0; i < v->u.array_val.count; i++)
            if (hv_json_write_canonical(w, v->u.array_val.items[i]) != 0) return -1;
        return sh_json_write_array_end(w);
    }
    if (sh_json_type(v) != SH_JSON_OBJECT) return hv_json_write_value(w, v);
    size_t n = v->u.object_val.count;
    const ShJsonMember **m = n ? malloc(n * sizeof *m) : NULL;
    if (n && !m) return -1;
    for (size_t i = 0; i < n; i++) m[i] = &v->u.object_val.members[i];
    if (n > 1) qsort(m, n, sizeof *m, key_cmp);
    int rc = 0;
    for (size_t i = 1; i < n; i++)
        if (key_cmp(&m[i - 1], &m[i]) == 0) rc = -1;
    if (rc == 0) {
        sh_json_write_object_start(w);
        for (size_t i = 0; i < n && rc == 0; i++) {
            if (memchr(m[i]->key, 0, m[i]->key_len)) rc = -1;   /* not representable */
            else sh_json_write_key(w, m[i]->key);
            if (rc == 0) rc = hv_json_write_canonical(w, m[i]->value);
        }
        if (rc == 0) rc = sh_json_write_object_end(w);
    }
    free(m);
    return rc;
}

/* ── subprocess ─────────────────────────────────────────────────────────── */

uint64_t hv_proc_starttime(pid_t pid)
{
#ifdef __APPLE__
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, (int)pid};
    struct kinfo_proc kp;
    size_t len = sizeof kp;
    if (pid <= 0 || sysctl(mib, 4, &kp, &len, NULL, 0) != 0 || len == 0) return 0;
    return (uint64_t)kp.kp_proc.p_starttime.tv_sec * 1000000u +
           (uint64_t)kp.kp_proc.p_starttime.tv_usec;
#else
    char p[64], buf[1024];
    snprintf(p, sizeof p, "/proc/%d/stat", (int)pid);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    char *rp = strrchr(buf, ')');
    if (!rp) return 0;
    /* fields after comm: state(3) ... starttime(22) -> the 20th after ")" */
    char *s = rp + 2;
    for (int i = 0; i < 19 && s; i++) {
        s = strchr(s, ' ');
        if (s) s++;
    }
    return s ? strtoull(s, NULL, 10) : 0;
#endif
}


/* ── account lookups on any thread ──────────────────────────────────────── */

/* One _r lookup into o's own buffer, grown on ERANGE. by: 0 uid, 1 user name,
 * 2 group name. */
static int lookup(int by, uid_t uid, const char *name, void *rec, char **bufp, size_t *capp)
{
    size_t cap = *capp ? *capp : 1024;
    *bufp = NULL;
    for (;;) {
        char *b = malloc(cap);
        if (!b) {
            errno = ENOMEM;
            return -1;
        }
        void *res = NULL;
        int rc;
        if (by == 0) rc = getpwuid_r(uid, rec, b, cap, (struct passwd **)&res);
        else if (by == 1) rc = getpwnam_r(name, rec, b, cap, (struct passwd **)&res);
        else rc = getgrnam_r(name, rec, b, cap, (struct group **)&res);
        if (rc == 0 && res) {
            *bufp = b;
            *capp = cap;
            return 0;
        }
        free(b);
        /* No entry: rc 0 with no result (POSIX), or one of the codes some
         * libcs return for "not found". */
        if (rc == 0 || rc == ENOENT || rc == ESRCH || rc == EBADF || rc == EPERM) return 1;
        if (rc != ERANGE || cap >= HV_LOOKUP_MAX) {
            errno = rc;
            return -1;
        }
        cap *= 2;
    }
}

int hv_getpwuid(uid_t uid, HvPw *o) { return lookup(0, uid, NULL, &o->pw, &o->buf, &o->cap); }
int hv_getpwnam(const char *name, HvPw *o) { return lookup(1, 0, name, &o->pw, &o->buf, &o->cap); }
int hv_getgrnam(const char *name, HvGr *o) { return lookup(2, 0, name, &o->gr, &o->buf, &o->cap); }
void hv_pw_free(HvPw *o)
{
    free(o->buf);
    o->buf = NULL;
}
void hv_gr_free(HvGr *o)
{
    free(o->buf);
    o->buf = NULL;
}

int hv_reap_bounded(pid_t pid, int group, int *status, uint64_t deadline_ms)
{
    for (;;) {
        pid_t w = waitpid(pid, status, WNOHANG);
        if (w == pid) return 0;
        if (w < 0 && errno != EINTR) return -1;
        if (hv_now_ms() >= deadline_ms) break;
        usleep(10000);
    }
    if (group) kill(-pid, SIGKILL);
    kill(pid, SIGKILL);              /* also ends a stopped process */
    while (waitpid(pid, status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return 1;
}

int hv_run(const HvSpawn *s, int *status_out, char **out, size_t *out_len)
{
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    hv_set_cloexec(pfd[0]);
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        /* Child: async-signal-safe calls only until exec. */
        setsid();
        if (s->stdin_fd > 0) {
            dup2(s->stdin_fd, 0);
        } else {
            int null = open("/dev/null", O_RDONLY);
            if (null >= 0) dup2(null, 0);
        }
        dup2(s->stdout_fd >= 0 ? s->stdout_fd : pfd[1], 1);
        dup2(pfd[1], 2);
        if (s->cwd && chdir(s->cwd) != 0) _exit(126);
        if (s->drop) {
            if (setgroups(0, NULL) != 0 || setgid(s->gid) != 0 || setuid(s->uid) != 0) _exit(126);
        }
        hv_close_from3();
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, NULL);
        if (s->fsize_max) {
            struct rlimit fl = {(rlim_t)s->fsize_max, (rlim_t)s->fsize_max};
            if (setrlimit(RLIMIT_FSIZE, &fl) != 0) _exit(126);
            signal(SIGXFSZ, SIG_DFL);
        }
        static const char *const empty_env[] = {"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", NULL};
        execve(s->argv[0], (char *const *)s->argv, (char *const *)(s->envp ? s->envp : empty_env));
        _exit(127);
    }
    close(pfd[1]);
    HvBuf b = {0};
    uint64_t deadline = s->deadline_ms > 0 ? s->deadline_ms
                                           : hv_now_ms() + (uint64_t)(s->timeout_s > 0 ? s->timeout_s : 60) * 1000u;
    int timed_out = 0;
    char tmp[8192];
    for (;;) {
        int64_t left = (int64_t)(deadline - hv_now_ms());
        if (left <= 0) {
            timed_out = 1;
            kill(-pid, SIGKILL);
            kill(pid, SIGKILL);
            break;
        }
        struct pollfd p = {pfd[0], POLLIN, 0};
        int pr = poll(&p, 1, (int)(left > 1000 ? 1000 : left));
        if (pr < 0 && errno != EINTR) break;
        if (pr <= 0) continue;
        ssize_t r = read(pfd[0], tmp, sizeof tmp);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        if (b.len < s->out_max) {
            size_t take = (size_t)r;
            if (b.len + take > s->out_max) take = s->out_max - b.len;
            hv_buf_add(&b, tmp, take);
        }
    }
    close(pfd[0]);
    int status = 0;
    /* Output closed: the child gets what is left of its deadline to exit. */
    if (hv_reap_bounded(pid, 1, &status, timed_out ? 0 : deadline) != 0) timed_out = 1;
    if (timed_out) status = -1;
    if (status_out) *status_out = status;
    if (out) {
        if (!b.p) hv_buf_add(&b, "", 0);
        *out_len = b.len;
        *out = hv_buf_take(&b);
    } else {
        hv_buf_free(&b);
    }
    return 0;
}

/* Standard base64 (RFC 4648, padded) of n bytes: a malloc'd string. */
char *hv_base64(const unsigned char *d, size_t n)
{
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t m = (n + 2) / 3 * 4;
    char *o = hv_xcalloc(1, m + 1), *p = o;
    size_t i = 0;
    for (; i + 3 <= n; i += 3) {
        uint32_t v = (uint32_t)d[i] << 16 | (uint32_t)d[i + 1] << 8 | d[i + 2];
        *p++ = T[v >> 18 & 63];
        *p++ = T[v >> 12 & 63];
        *p++ = T[v >> 6 & 63];
        *p++ = T[v & 63];
    }
    if (i < n) {
        uint32_t v = (uint32_t)d[i] << 16 | (i + 1 < n ? (uint32_t)d[i + 1] << 8 : 0);
        *p++ = T[v >> 18 & 63];
        *p++ = T[v >> 12 & 63];
        *p++ = i + 1 < n ? T[v >> 6 & 63] : '=';
        *p++ = '=';
    }
    *p = 0;
    return o;
}
