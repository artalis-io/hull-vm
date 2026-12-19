/*
 * stage.c - staging a caller's tree or file into runner-owned storage.
 *
 * The runner never opens a caller path with its own authority. It re-executes
 * itself as
 *
 *     hull-vm-runner stage-worker dir|file  < PATH NUL [SKIP NUL]...
 *
 * under the caller's uid and groups (system mode). The caller's absolute path
 * and the names to skip arrive on stdin, never in argv, so whoever spawns the
 * worker passes the path through without reading it. The worker:
 *
 *   1. applies libhull's phase-1 sandbox (no exec, no fork);
 *   2. opens the target one component at a time with O_NOFOLLOW (a symbolic
 *      link anywhere in the path is refused, not followed);
 *   3. seals with libhull: the kernel sandbox now admits reads below that
 *      directory only (for a file: that one file);
 *   4. walks by directory fd, O_NOFOLLOW, and writes frames on stdout.
 *
 * A symbolic link, device, FIFO or socket inside the tree is an error naming
 * the entry: never skipped, because a package with a link would stage
 * differently from how it reads.
 *
 * Frames (little-endian):
 *   'D' u16 len name                         a directory
 *   'F' u16 len name u8 exec u64 size bytes  a regular file
 *   'E'                                      end
 *   'X' u8 code u16 len message              refusal (code: HvCode)
 *
 * The supervisor validates every name and size again, creates files with
 * O_EXCL | O_NOFOLLOW inside a fresh directory, and hashes while writing.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <hull/embed.h>
#include <mbedtls/sha256.h>

#define MAX_FILES 8192
#define MAX_BYTES (1ull << 30)
#define MAX_DEPTH 32

/* ── file sets ──────────────────────────────────────────────────────────── */

void hv_files_free(HvFileSet *s)
{
    for (int i = 0; i < s->n; i++) free(s->f[i].name);
    free(s->f);
    memset(s, 0, sizeof *s);
}

static HvFile *files_add(HvFileSet *s, const char *name)
{
    if (s->n == s->cap) {
        int nc = s->cap ? s->cap * 2 : 32;
        HvFile *nf = realloc(s->f, (size_t)nc * sizeof *nf);
        if (!nf) return NULL;
        s->f = nf;
        s->cap = nc;
    }
    HvFile *f = &s->f[s->n++];
    memset(f, 0, sizeof *f);
    f->name = hv_strdup(name);
    return f;
}

int hv_files_find(const HvFileSet *s, const char *name)
{
    for (int i = 0; i < s->n; i++)
        if (!strcmp(s->f[i].name, name)) return i;
    return -1;
}

static int cmp_file(const void *a, const void *b)
{
    return strcmp(((const HvFile *)a)->name, ((const HvFile *)b)->name);
}

void hv_files_sort(HvFileSet *s) { if (s->n) qsort(s->f, (size_t)s->n, sizeof *s->f, cmp_file); }

int hv_files_digest(const HvFileSet *s, char out[72])
{
    HvFileSet c = *s;
    HvFile *copy = malloc((size_t)(s->n ? s->n : 1) * sizeof *copy);
    if (!copy) return -1;
    memcpy(copy, s->f, (size_t)s->n * sizeof *copy);
    c.f = copy;
    hv_files_sort(&c);
    HvJson j;
    hv_json_init(&j);
    sh_json_write_object_start(&j.w);
    sh_json_write_key(&j.w, "files");
    sh_json_write_object_start(&j.w);
    for (int i = 0; i < c.n; i++) {
        sh_json_write_key(&j.w, c.f[i].name);
        sh_json_write_object_start(&j.w);
        sh_json_write_kv_bool(&j.w, "exec", c.f[i].exec);
        sh_json_write_kv_string(&j.w, "sha256", c.f[i].sha256);
        sh_json_write_kv_int(&j.w, "size", c.f[i].size);
        sh_json_write_object_end(&j.w);
    }
    sh_json_write_object_end(&j.w);
    sh_json_write_object_end(&j.w);
    free(copy);
    char *t = hv_json_take(&j);
    char hex[65];
    int rc = hv_sha256_buf(t, strlen(t), hex);
    free(t);
    snprintf(out, 72, "sha256:%s", hex);
    return rc;
}

/* ── worker (runs as the caller, sealed) ────────────────────────────────── */

static void w_all(const void *d, size_t n)
{
    const char *p = d;
    while (n) {
        ssize_t w = write(1, p, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) _exit(1);
        p += w;
        n -= (size_t)w;
    }
}

static void w_u16(uint16_t v) { uint8_t b[2] = {(uint8_t)v, (uint8_t)(v >> 8)}; w_all(b, 2); }
static void w_u64(uint64_t v)
{
    uint8_t b[8];
    for (int i = 0; i < 8; i++) b[i] = (uint8_t)(v >> (8 * i));
    w_all(b, 8);
}

static void w_refuse(HvCode code, const char *fmt, ...)
    __attribute__((format(printf, 2, 3), noreturn));
static void w_refuse(HvCode code, const char *fmt, ...)
{
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    if (n >= (int)sizeof msg) n = (int)sizeof msg - 1;
    uint8_t c = (uint8_t)code;
    w_all("X", 1);
    w_all(&c, 1);
    w_u16((uint16_t)n);
    w_all(msg, (size_t)n);
    _exit(0);
}

static int open_nofollow(const char *path, int *last_is_dir)
{
    int fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) w_refuse(HV_FAILED, "cannot open /");
    char tmp[4096];
    snprintf(tmp, sizeof tmp, "%s", path);
    char *save = NULL, *tok = strtok_r(tmp + 1, "/", &save);
    char sofar[4096] = "";
    while (tok) {
        size_t l = strlen(sofar);
        snprintf(sofar + l, sizeof sofar - l, "/%s", tok);
        char *next = strtok_r(NULL, "/", &save);
        int last = next == NULL;
#ifdef O_PATH
        /* Intermediate directories need search permission only (a 0711
         * directory on the way); O_PATH | O_NOFOLLOW yields the link itself
         * for a symbolic link, refused just below. */
        int flags = last ? (O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
                         : (O_PATH | O_NOFOLLOW | O_CLOEXEC);
#elif defined(O_SEARCH)
        /* The same with O_SEARCH (macOS): search permission only. It implies
         * O_DIRECTORY, so a link or a non-directory fails with ENOTDIR,
         * told apart just below. */
        int flags = last ? (O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
                         : (O_SEARCH | O_NOFOLLOW | O_CLOEXEC);
#else
        int flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
#endif
        int nfd = openat(fd, tok, flags);
        if (nfd < 0) {
            struct stat ls;
            if (errno == ENOTDIR && !last && fstatat(fd, tok, &ls, AT_SYMLINK_NOFOLLOW) == 0)
                errno = S_ISLNK(ls.st_mode) ? ELOOP : ENOTDIR;
            if (errno == ENOTDIR) w_refuse(HV_NOT_FOUND, "not a directory: %s", sofar);
            if (errno == ELOOP) w_refuse(HV_REFUSED, "symbolic link in path: %s", sofar);
            if (errno == ENOENT) w_refuse(HV_NOT_FOUND, "not found: %s", sofar);
            if (errno == EACCES) w_refuse(HV_NOT_FOUND, "permission denied: %s", sofar);
            w_refuse(HV_FAILED, "%s: %s", sofar, strerror(errno));
        }
        struct stat ls;
        if (fstat(nfd, &ls) != 0) w_refuse(HV_FAILED, "stat %s", sofar);
        if (S_ISLNK(ls.st_mode)) w_refuse(HV_REFUSED, "symbolic link in path: %s", sofar);
        if (!last && !S_ISDIR(ls.st_mode)) w_refuse(HV_NOT_FOUND, "not a directory: %s", sofar);
        close(fd);
        fd = nfd;
        tok = next;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) w_refuse(HV_FAILED, "stat %s", path);
    *last_is_dir = S_ISDIR(st.st_mode);
    if (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode))
        w_refuse(HV_REFUSED, "not a regular file or directory: %s", path);
    return fd;
}

typedef struct { unsigned files; uint64_t bytes; char **skip; int nskip; } Walk;

static void emit_file(Walk *wk, const char *name, int fd, const struct stat *st)
{
    if (++wk->files > MAX_FILES) w_refuse(HV_REFUSED, "more than %d entries", MAX_FILES);
    wk->bytes += (uint64_t)st->st_size;
    if (wk->bytes > MAX_BYTES) w_refuse(HV_REFUSED, "more than %llu bytes",
                                        (unsigned long long)MAX_BYTES);
    size_t nl = strlen(name);
    if (nl > 1024) w_refuse(HV_REFUSED, "path too long: %.80s...", name);
    w_all("F", 1);
    w_u16((uint16_t)nl);
    w_all(name, nl);
    uint8_t ex = (st->st_mode & 0100) ? 1 : 0;
    w_all(&ex, 1);
    w_u64((uint64_t)st->st_size);
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    uint64_t left = (uint64_t)st->st_size;
    char buf[65536];
    while (left) {
        ssize_t r = read(fd, buf, left < sizeof buf ? (size_t)left : sizeof buf);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) w_refuse(HV_FAILED, "%s changed size while staging", name);
        w_all(buf, (size_t)r);
        left -= (uint64_t)r;
    }
}

static int name_cmp(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static void walk(Walk *wk, int dfd, const char *prefix, int depth)
{
    if (depth > MAX_DEPTH) w_refuse(HV_REFUSED, "tree deeper than %d", MAX_DEPTH);
    int dup_fd = dup(dfd);
    DIR *d = dup_fd >= 0 ? fdopendir(dup_fd) : NULL;
    if (!d) w_refuse(HV_FAILED, "cannot list %s", prefix[0] ? prefix : ".");
    char **names = NULL;
    size_t n = 0, cap = 0;
    struct dirent *de;
    while ((de = readdir(d))) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 64;
            names = realloc(names, cap * sizeof *names);
            if (!names) w_refuse(HV_FAILED, "out of memory");
        }
        names[n++] = hv_strdup(de->d_name);
    }
    closedir(d);
    if (n) qsort(names, n, sizeof *names, name_cmp);
    for (size_t i = 0; i < n; i++) {
        int skipped = 0;
        for (int k = 0; depth == 0 && k < wk->nskip; k++)
            if (!strcmp(names[i], wk->skip[k])) skipped = 1;
        if (skipped) continue;
        char rel[2048];
        snprintf(rel, sizeof rel, "%s%s", prefix, names[i]);
        int fd = openat(dfd, names[i], O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) {
            if (errno == ELOOP) w_refuse(HV_REFUSED, "symbolic link: %s", rel);
            w_refuse(HV_FAILED, "%s: %s", rel, strerror(errno));
        }
        struct stat st;
        if (fstat(fd, &st) != 0) w_refuse(HV_FAILED, "stat %s", rel);
        if (S_ISDIR(st.st_mode)) {
            if (++wk->files > MAX_FILES) w_refuse(HV_REFUSED, "more than %d entries", MAX_FILES);
            size_t rl = strlen(rel);
            w_all("D", 1);
            w_u16((uint16_t)rl);
            w_all(rel, rl);
            char sub[2050];
            snprintf(sub, sizeof sub, "%s/", rel);
            walk(wk, fd, sub, depth + 1);
        } else if (S_ISREG(st.st_mode)) {
            emit_file(wk, rel, fd, &st);
        } else if (S_ISLNK(st.st_mode)) {
            w_refuse(HV_REFUSED, "symbolic link: %s", rel);
        } else {
            w_refuse(HV_REFUSED, "not a regular file or directory: %s", rel);
        }
        close(fd);
        free(names[i]);
    }
    free(names);
}

/* The request on stdin: PATH NUL [SKIP NUL]..., at most STAGE_REQ_MAX bytes.
 * The path is the caller's, so it never travels in argv: whoever spawns the
 * worker passes it through without reading it. */
#define STAGE_REQ_MAX 8192

int hv_stage_worker_main(int argc, char **argv)
{
    /* argv: <exe> stage-worker dir|file; stdin: the request */
    signal(SIGPIPE, SIG_DFL);
    if (argc != 3 || (strcmp(argv[2], "dir") && strcmp(argv[2], "file")))
        w_refuse(HV_USAGE, "usage: stage-worker dir|file < PATH NUL [SKIP NUL]...");
    int is_file = !strcmp(argv[2], "file");
    static char req[STAGE_REQ_MAX + 1];
    size_t rn = 0;
    for (;;) {
        ssize_t r = read(0, req + rn, sizeof req - 1 - rn);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) w_refuse(HV_FAILED, "cannot read the request");
        if (r == 0) break;
        rn += (size_t)r;
        if (rn >= sizeof req - 1) w_refuse(HV_USAGE, "the request is too long");
    }
    if (rn == 0 || req[rn - 1] != 0) w_refuse(HV_USAGE, "the request is not NUL-terminated");
    const char *path = req;
    if (!hv_is_abs_clean(path)) w_refuse(HV_USAGE, "paths must be absolute and clean: %s", path);
    Walk wk = {0};
    char *skip[16];
    for (size_t off = strlen(path) + 1; off < rn && wk.nskip < 16; off += strlen(req + off) + 1)
        skip[wk.nskip++] = req + off;
    wk.skip = skip;

    /* The sandbox root: the directory itself, or a file's parent directory
     * with only that file admitted. */
    char root[4096], base[1024] = ".";
    snprintf(root, sizeof root, "%s", path);
    if (is_file) {
        char *slash = strrchr(root, '/');
        if (!slash || !slash[1]) w_refuse(HV_USAGE, "not a file path: %s", path);
        snprintf(base, sizeof base, "%s", slash + 1);
        if (slash == root) root[1] = 0; else *slash = 0;
    }
    HlEmbed *e = hl_embed_new(root);
    if (!e) w_refuse(HV_FAILED, "libhull: cannot create a sandbox for %s", root);
    if (hl_embed_sandbox_phase1(e) != 0) w_refuse(HV_FAILED, "libhull: phase-1 sandbox failed");
    int is_dir = 0;
    int fd = open_nofollow(path, &is_dir);
    if (is_file && is_dir) w_refuse(HV_REFUSED, "not a regular file: %s", path);
    if (!is_file && !is_dir) w_refuse(HV_REFUSED, "not a directory: %s", path);
    if (hl_embed_allow_read(e, base) != 0)
        w_refuse(HV_FAILED, "libhull: cannot admit %s", base);
    if (hl_embed_seal(e, NULL) != 0)
        w_refuse(HV_REFUSED, "libhull refused to seal a sandbox around %s (a home directory, "
                 "a drive root, or above them?)", root);
    if (is_file) {
        struct stat st;
        if (fstat(fd, &st) != 0) w_refuse(HV_FAILED, "stat %s", path);
        emit_file(&wk, base, fd, &st);
    } else {
        walk(&wk, fd, "", 0);
    }
    w_all("E", 1);
    return 0;
}

/* ── supervisor side ────────────────────────────────────────────────────── */

/* The worker runs as the caller, who can stop it (SIGSTOP, a FUSE file): a
 * read that makes no progress for STAGE_IDLE_MS fails, and the worker is
 * killed, so a pool thread is never held forever. */
#define STAGE_IDLE_MS 30000
static __thread int r_timed_out;

static int r_all(int fd, void *d, size_t n)
{
    char *p = d;
    while (n) {
        struct pollfd pf = {.fd = fd, .events = POLLIN};
        int pr = poll(&pf, 1, STAGE_IDLE_MS);
        if (pr < 0 && errno == EINTR) continue;
        if (pr == 0) {
            r_timed_out = 1;
            return -1;
        }
        if (pr < 0) return -1;
        ssize_t r = read(fd, p, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

static int r_u16(int fd, uint16_t *v)
{
    uint8_t b[2];
    if (r_all(fd, b, 2)) return -1;
    *v = (uint16_t)(b[0] | (b[1] << 8));
    return 0;
}

static int r_u64(int fd, uint64_t *v)
{
    uint8_t b[8];
    if (r_all(fd, b, 8)) return -1;
    *v = 0;
    for (int i = 7; i >= 0; i--) *v = (*v << 8) | b[i];
    return 0;
}

static int spawn_worker(const HvConfig *c, const char *src, int is_file, uid_t uid, gid_t gid,
                        int drop, const char *const *skip, pid_t *pid_out)
{
    /* The request (path, then the names to skip) goes on the worker's stdin.
     * It fits a pipe's buffer, so it is written before the fork. */
    char req[STAGE_REQ_MAX];
    size_t rn = 0;
    size_t sl = strlen(src) + 1;
    if (sl > sizeof req) return -1;
    memcpy(req, src, sl);
    rn = sl;
    for (int i = 0; skip && skip[i] && i < 16; i++) {
        size_t kl = strlen(skip[i]) + 1;
        if (rn + kl > sizeof req) return -1;
        memcpy(req + rn, skip[i], kl);
        rn += kl;
    }
    int q[2];
    if (pipe(q) != 0) return -1;
    if (write(q[1], req, rn) != (ssize_t)rn) {
        close(q[0]);
        close(q[1]);
        return -1;
    }
    close(q[1]);
    hv_set_cloexec(q[0]);
    int p[2];
    if (pipe(p) != 0) {
        close(q[0]);
        return -1;
    }
    hv_set_cloexec(p[0]);
    const char *argv[] = {c->exe, "stage-worker", is_file ? "file" : "dir", NULL};
    /* HOME: libhull refuses to seal around the caller's home or above it. */
    char home[600] = "HOME=/nonexistent";
    gid_t groups[64];
    int ngroups = 64;
    /* Reentrant: this runs on pool threads, concurrently with other lookups. */
    struct passwd pwb, *pw = NULL;
    char pwbuf[16384];
    if (getpwuid_r(uid, &pwb, pwbuf, sizeof pwbuf, &pw) != 0) pw = NULL;
    if (pw) {
        snprintf(home, sizeof home, "HOME=%s", pw->pw_dir);
#if defined(__APPLE__)
        if (getgrouplist(pw->pw_name, (int)gid, (int *)groups, &ngroups) != 0) ngroups = 0;
#else
        if (getgrouplist(pw->pw_name, gid, groups, &ngroups) < 0) ngroups = 0;
#endif
    } else {
        ngroups = 0;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(p[0]);
        close(p[1]);
        close(q[0]);
        return -1;
    }
    if (pid == 0) {
        dup2(q[0], 0);
        dup2(p[1], 1);
        int null = open("/dev/null", O_RDWR);
        if (null >= 0) dup2(null, 2);
        hv_close_from3();
        if (drop) {
            if (setgroups(ngroups > 0 ? ngroups : 0, ngroups > 0 ? groups : NULL) != 0 ||
                setgid(gid) != 0 || setuid(uid) != 0)
                _exit(126);
        }
        const char *envp[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", home, NULL};
        execve(c->exe, (char *const *)argv, (char *const *)envp);
        _exit(127);
    }
    close(p[1]);
    close(q[0]);
    *pid_out = pid;
    return p[0];
}

/* Read the stage worker's frames from fd into the directory dfd. Every frame
 * is untrusted (the worker runs as the caller); names, sizes and counts are
 * checked here again. 0 once the end frame arrives; -1 with e set. */
int hv_stage_read_frames(int fd, int dfd, HvFileSet *out, HvErr *e)
{
    return hv_stage_read_frames_capped(fd, dfd, NULL, out, e);
}

static unsigned path_depth(const char *name)
{
    unsigned d = 1;
    for (const char *p = name; *p; p++) d += *p == '/';
    return d;
}

int hv_stage_read_frames_capped(int fd, int dfd, const HvStageCaps *caps, HvFileSet *out, HvErr *e)
{
    uint64_t max_bytes = caps && caps->max_bytes && caps->max_bytes < MAX_BYTES ? caps->max_bytes : MAX_BYTES;
    unsigned max_files = caps && caps->max_files && caps->max_files < MAX_FILES ? caps->max_files : MAX_FILES;
    unsigned max_depth = caps && caps->max_depth && caps->max_depth < MAX_DEPTH ? caps->max_depth : MAX_DEPTH;
    uint64_t total = 0;
    unsigned entries = 0;
    int ended = 0;
    r_timed_out = 0;
    char name[1100];
    static __thread char buf[65536];
    for (;;) {
        char t;
        if (r_all(fd, &t, 1)) break;
        if (t == 'E') {
            ended = 1;
            break;
        }
        if (t == 'X') {
            uint8_t code;
            uint16_t n;
            if (r_all(fd, &code, 1) || r_u16(fd, &n) || n >= sizeof e->detail) break;
            char msg[1024];
            if (r_all(fd, msg, n)) break;
            msg[n] = 0;
            hv_err_set(e, (code == 0 || code > 13) ? HV_FAILED : (HvCode)code, "stage_refused", "%s",
                       msg);
            return -1;
        }
        if (t != 'D' && t != 'F') break;
        uint16_t nl;
        if (r_u16(fd, &nl) || nl == 0 || nl > 1024 || r_all(fd, name, nl)) break;
        name[nl] = 0;
        if (memchr(name, 0, nl) || !hv_safe_relname(name)) {
            hv_err_set(e, HV_REFUSED, "bad_entry", "unsafe entry name");
            return -1;
        }
        if (++entries > max_files) {
            hv_err_set(e, HV_REFUSED, "too_large", "more than %u entries", max_files);
            return -1;
        }
        if (path_depth(name) > max_depth) {
            hv_err_set(e, HV_REFUSED, "too_large", "a path deeper than %u", max_depth);
            return -1;
        }
        if (t == 'D') {
            if (mkdirat(dfd, name, 0700) != 0 && errno != EEXIST) {
                hv_err_set(e, HV_FAILED, "stage_write", "mkdir %s: %s", name, strerror(errno));
                return -1;
            }
            continue;
        }
        uint8_t ex;
        uint64_t size;
        if (r_all(fd, &ex, 1) || r_u64(fd, &size)) break;
        if (size > max_bytes - total) {
            hv_err_set(e, HV_REFUSED, "too_large", "more than %llu bytes",
                       (unsigned long long)max_bytes);
            return -1;
        }
        total += size;
        int of = openat(dfd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (of < 0) {
            hv_err_set(e, HV_FAILED, "stage_write", "create %s: %s", name, strerror(errno));
            return -1;
        }
        mbedtls_sha256_context h;
        mbedtls_sha256_init(&h);
        mbedtls_sha256_starts(&h, 0);
        uint64_t left = size;
        int bad = 0;
        while (left) {
            size_t want = left < sizeof buf ? (size_t)left : sizeof buf;
            if (r_all(fd, buf, want)) { bad = 1; break; }
            mbedtls_sha256_update(&h, (unsigned char *)buf, want);
            for (size_t off = 0; off < want;) {
                ssize_t w = write(of, buf + off, want - off);
                if (w < 0 && errno == EINTR) continue;
                if (w <= 0) { bad = 2; break; }
                off += (size_t)w;
            }
            if (bad) break;
            left -= want;
        }
        close(of);
        uint8_t dg[32];
        mbedtls_sha256_finish(&h, dg);
        mbedtls_sha256_free(&h);
        if (bad) {
            if (bad == 2) hv_err_set(e, HV_FAILED, "stage_write", "write %s failed", name);
            else hv_err_set(e, HV_FAILED, "stage_stream", "staging stream ended early");
            return -1;
        }
        HvFile *f = files_add(out, name);
        if (!f) {
            hv_err_set(e, HV_FAILED, "oom", "out of memory");
            return -1;
        }
        hv_hex(dg, 32, f->sha256);
        f->size = (int64_t)size;
        f->exec = ex ? 1 : 0;
    }
    if (!ended) {
        if (r_timed_out)
            hv_err_set(e, HV_TIMEOUT, "stage_timeout",
                       "the staging worker made no progress for %d s", STAGE_IDLE_MS / 1000);
        else
            hv_err_set(e, HV_FAILED, "stage_stream", "the staging worker ended without a result");
        return -1;
    }
    return 0;
}

int hv_copy_in(const HvConfig *c, const char *src, int is_file, const char *dest_dir,
               uid_t uid, gid_t gid, int drop, const char *const *skip, HvFileSet *out,
               HvErr *e)
{
    return hv_copy_in_capped(c, src, is_file, dest_dir, uid, gid, drop, skip, NULL, out, e);
}

int hv_copy_in_capped(const HvConfig *c, const char *src, int is_file, const char *dest_dir,
                      uid_t uid, gid_t gid, int drop, const char *const *skip,
                      const HvStageCaps *caps, HvFileSet *out, HvErr *e)
{
    memset(out, 0, sizeof *out);
    if (!hv_is_abs_clean(src)) {
        hv_err_set(e, HV_USAGE, "path_not_absolute", "paths must be absolute: %s", src);
        return -1;
    }
    if (hv_mkdirs(dest_dir, 0700) != 0) {
        hv_err_set(e, HV_FAILED, "stage_dir", "cannot create %s", dest_dir);
        return -1;
    }
    int dfd = open(dest_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        hv_err_set(e, HV_FAILED, "stage_dir", "cannot open %s", dest_dir);
        return -1;
    }
    pid_t pid;
    int fd = spawn_worker(c, src, is_file, uid, gid, drop, skip, &pid);
    if (fd < 0) {
        close(dfd);
        hv_err_set(e, HV_FAILED, "spawn_failed", "cannot start the staging worker");
        return -1;
    }
    int rc = hv_stage_read_frames_capped(fd, dfd, caps, out, e) == 0 ? 0 : -1;
    close(fd);
    close(dfd);
    int st = 0;
    /* The worker runs as the caller, who could stop it after its last frame:
     * it gets 10 s to exit, then it is killed (and the copy fails). */
    int killed = hv_reap_bounded(pid, 0, &st, rc != 0 ? 0 : hv_now_ms() + 10000);
    if (rc == 0 && killed != 0) {
        hv_err_set(e, HV_FAILED, "stage_worker", "the staging worker did not exit");
        rc = -1;
    }
    if (rc == 0 && !(WIFEXITED(st) && WEXITSTATUS(st) == 0)) {
        hv_err_set(e, HV_FAILED, "stage_worker", "the staging worker failed (status %d)", st);
        rc = -1;
    }
    if (rc != 0) hv_files_free(out);
    else hv_files_sort(out);
    return rc;
}

/* Make a staged tree read-only (and readable by `group` when given). */
int hv_seal_tree(const char *root, HvFileSet *fs, gid_t group, int private_, HvErr *e)
{
    char p[4096];
    for (int i = 0; i < fs->n; i++) {
        if (hv_path_join(p, sizeof p, root, fs->f[i].name)) goto fail;
        mode_t m = private_ ? (fs->f[i].exec ? 0500 : 0400) : (fs->f[i].exec ? 0550 : 0440);
        if (group != (gid_t)-1 && lchown(p, 0, group) != 0) goto fail;
        if (chmod(p, m) != 0) goto fail;
    }
    /* Directories: walk depth-first by listing the set's parents. */
    for (int i = -1; i < fs->n; i++) {
        char d[4096];
        if (i < 0) snprintf(d, sizeof d, "%s", root);
        else {
            if (hv_path_join(d, sizeof d, root, fs->f[i].name)) goto fail;
            char *s = strrchr(d, '/');
            if (!s) continue;
            *s = 0;
        }
        while (strlen(d) >= strlen(root)) {
            if (group != (gid_t)-1 && lchown(d, 0, group) != 0) goto fail;
            if (chmod(d, private_ ? 0700 : 0750) != 0) goto fail;
            if (!strcmp(d, root)) break;
            char *s = strrchr(d, '/');
            if (!s) break;
            *s = 0;
        }
    }
    return 0;
fail:
    hv_err_set(e, HV_FAILED, "seal_failed", "cannot seal %s", p);
    return -1;
}

/* Re-hash a staged (or image) tree and require it to be exactly `want`. */
static int rehash_walk(int dfd, const char *prefix, HvFileSet *got, int depth, HvErr *e)
{
    if (depth > MAX_DEPTH) {
        hv_err_set(e, HV_VERIFY, "artifact_changed", "tree too deep");
        return -1;
    }
    int dd = dup(dfd);
    DIR *d = dd >= 0 ? fdopendir(dd) : NULL;
    if (!d) {
        hv_err_set(e, HV_FAILED, "rehash", "cannot list %s", prefix);
        return -1;
    }
    struct dirent *de;
    int rc = 0;
    while (rc == 0 && (de = readdir(d))) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char rel[2048];
        snprintf(rel, sizeof rel, "%s%s", prefix, de->d_name);
        struct stat st;
        if (fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) { rc = -1; break; }
        if (S_ISDIR(st.st_mode)) {
            int sub = openat(dfd, de->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (sub < 0) { rc = -1; break; }
            char np[2050];
            snprintf(np, sizeof np, "%s/", rel);
            rc = rehash_walk(sub, np, got, depth + 1, e);
            close(sub);
        } else if (S_ISREG(st.st_mode)) {
            int f = openat(dfd, de->d_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (f < 0) { rc = -1; break; }
            mbedtls_sha256_context h;
            mbedtls_sha256_init(&h);
            mbedtls_sha256_starts(&h, 0);
            char buf[65536];
            ssize_t r;
            int64_t size = 0;
            while ((r = read(f, buf, sizeof buf)) > 0) {
                mbedtls_sha256_update(&h, (unsigned char *)buf, (size_t)r);
                size += r;
            }
            close(f);
            uint8_t dg[32];
            mbedtls_sha256_finish(&h, dg);
            mbedtls_sha256_free(&h);
            HvFile *nf = files_add(got, rel);
            if (!nf) { rc = -1; break; }
            hv_hex(dg, 32, nf->sha256);
            nf->size = size;
            nf->exec = (st.st_mode & 0100) ? 1 : 0;
        } else {
            hv_err_set(e, HV_VERIFY, "artifact_changed", "not a regular file: %s", rel);
            rc = -1;
        }
    }
    closedir(d);
    if (rc != 0 && !e->code) hv_err_set(e, HV_FAILED, "rehash", "cannot read %s", prefix);
    return rc;
}

int hv_rehash(const char *root, const HvFileSet *want, char digest_out[72], HvErr *e)
{
    int dfd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        hv_err_set(e, HV_VERIFY, "artifact_changed", "the staged artifact is gone");
        return -1;
    }
    HvFileSet got = {0};
    int rc = rehash_walk(dfd, "", &got, 0, e);
    close(dfd);
    if (rc == 0) {
        hv_files_sort(&got);
        HvBuf diff = {0};
        int nd = 0;
        for (int i = 0; i < got.n; i++) {
            int j = hv_files_find(want, got.f[i].name);
            if (j < 0 || strcmp(want->f[j].sha256, got.f[i].sha256) ||
                want->f[j].size != got.f[i].size || want->f[j].exec != got.f[i].exec) {
                if (nd++ < 10) hv_buf_fmt(&diff, "%s%s", nd > 1 ? ", " : "", got.f[i].name);
            }
        }
        for (int j = 0; j < want->n; j++)
            if (hv_files_find(&got, want->f[j].name) < 0 && nd++ < 10)
                hv_buf_fmt(&diff, "%s%s (missing)", nd > 1 ? ", " : "", want->f[j].name);
        if (nd) {
            hv_err_set(e, HV_VERIFY, "artifact_changed",
                       "the staged artifact changed after review: %s", diff.p ? diff.p : "");
            rc = -1;
        } else {
            rc = hv_files_digest(&got, digest_out);
        }
        hv_buf_free(&diff);
    }
    hv_files_free(&got);
    return rc;
}
