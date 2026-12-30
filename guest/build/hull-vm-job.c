/*
 * hull-vm-job - the steps of a disposable job guest (hull-vm-jobs/1,
 * docs/jobs.md).
 *
 * One job is one VM booted from the signed build image. The runner gives it:
 *   SRC   the job's input, read-only (the immutable staged tree);
 *   OUT   its own writable drive, sized by the job's disk_mib;
 *   the command line: hullvm.job=test|build and hullvm.env.<KEY>=<value>
 *   for the keys the profile allows (LANG, LC_ALL, TZ).
 *
 * The steps:
 *   1. copy SRC into OUT/work, the job's private copy (two jobs on one input
 *      never share anything writable);
 *   2. run `hull <test|build> .` in OUT/work with a fixed environment: no
 *      shell, no host environment, stdin empty, and stdout and stderr on two
 *      guest-initiated streams to the host (ports HVJ_STDOUT_PORT and
 *      HVJ_STDERR_PORT), raw bytes with no framing: the runner spools and caps
 *      them, and never parses them;
 *   3. write OUT/result.json atomically as the last act, so a complete one
 *      means the job finished (the runner's crash recovery relies on that).
 *
 * result.json is the guest's own report and as untrusted as any guest
 * output: the runner parses it in its parse worker, never as root.
 *   {"status":"exited","exit_code":N}
 *   {"status":"signalled","signal":N}
 *   {"status":"failed","step":"<what could not be set up>"}
 *   {"status":"failed","step":"streams","stream":"stdout"|"stderr"|"both",
 *    "errno_stdout":N,"errno_stderr":N,"connect_ms_stdout":N,"connect_ms_stderr":N}
 *     (each stream's connect: errno 0 if it connected, and how long it took)
 *
 * Like hull-vm-build.c, it is C compiled into the guest init (the image has
 * no shell) and built standalone for the runner's test-only process backend
 * (cc -DHV_JOB_MAIN, which reads the command line from HV_JOB_ARGS and
 * connects the two streams to the Unix sockets HV_JOB_STREAMS/v.sock_<port>),
 * so both run the same code. Runs as the guest's unprivileged uid.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef HV_JOB_C
#define HV_JOB_C

#include "hull-vm-build.c"

#include <signal.h>
#include <time.h>

#define HVJ_VALUE_MAX 32
#define HVJ_STDOUT_PORT 1101               /* guest contract: docs/architecture.md */
#define HVJ_STDERR_PORT 1102

/* hvj_parse's copy of the command line: 4096 bytes in every build. Only the
 * bounded proofs (formal/hvj-parse) may make it smaller, because CBMC cannot
 * hold a 4096-byte copy. They define HVJ_VERIFY and build unoptimized and
 * unfortified. Any other build that changes it fails here. */
#ifndef HVJ_LINE_MAX
#define HVJ_LINE_MAX 4096
#endif
#if HVJ_LINE_MAX != 4096 && \
    (!defined(HVJ_VERIFY) || defined(__OPTIMIZE__) || (defined(_FORTIFY_SOURCE) && _FORTIFY_SOURCE > 0))
#error "HVJ_LINE_MAX is 4096 except in the formal proofs' build (HVJ_VERIFY)"
#endif

typedef struct {
    const char *sub;                       /* "test" | "build" */
    char env[3][HVJ_VALUE_MAX + 1];        /* LANG, LC_ALL, TZ; "" if unset */
} HvJobSpec;

static const char *const HVJ_KEYS[3] = {"LANG", "LC_ALL", "TZ"};

/* The runner validates these too; the guest checks again and refuses rather
 * than guesses. */
static int hvj_value_ok(const char *v)
{
    size_t n = strlen(v);
    if (n == 0 || n > HVJ_VALUE_MAX) return 0;
    for (size_t i = 0; i < n; i++) {
        char c = v[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
              c == '_' || c == '-' || c == '+' || c == '/' || c == '@' || c == ':'))
            return 0;
    }
    return 1;
}

/* An snprintf result that is the whole output: neither an error (< 0) nor
 * truncated (>= size). */
static int hvj_fits(int r, size_t size)
{
    return r >= 0 && (size_t)r < size;
}

/* The hullvm.job settings in a command line (copied; the original is not
 * modified). 0 on a complete, valid spec; -1 otherwise, with *s cleared: a
 * line too long to copy, a second hullvm.job, a repeated or unknown
 * hullvm.env key, or a bad value is refused, never resolved. */
static int hvj_parse(const char *cmdline, HvJobSpec *s)
{
    memset(s, 0, sizeof *s);
    char line[HVJ_LINE_MAX];
    if (!cmdline || !hvj_fits(snprintf(line, sizeof line, "%s", cmdline), sizeof line)) return -1;
    char *save = NULL;
    for (char *tok = strtok_r(line, " \n", &save); tok; tok = strtok_r(NULL, " \n", &save)) {
        if (!strncmp(tok, "hullvm.job=", 11)) {
            const char *v = tok + 11;
            if (s->sub) goto bad;                      /* one program, never the last one wins */
            if (!strcmp(v, "test")) s->sub = "test";
            else if (!strcmp(v, "build")) s->sub = "build";
            else goto bad;
        } else if (!strncmp(tok, "hullvm.env.", 11)) {
            char *k = tok + 11, *v = strchr(k, '=');
            if (!v) goto bad;
            *v++ = 0;
            int i = 0;
            while (i < 3 && strcmp(k, HVJ_KEYS[i])) i++;
            if (i == 3 || s->env[i][0] || !hvj_value_ok(v)) goto bad;
            if (!hvj_fits(snprintf(s->env[i], sizeof s->env[i], "%s", v), sizeof s->env[i])) goto bad;
        }
    }
    if (s->sub) return 0;
bad:
    memset(s, 0, sizeof *s);
    return -1;
}

/* Reads fd to its end into buf (size bytes) and terminates it: the guest
 * init's read of /proc/cmdline (here so that the unit tests reach it). The
 * whole input or nothing. Only read() returning 0 is the end: a short read
 * is not. EINTR is retried. An input of exactly size - 1 bytes fits; one
 * byte more is refused. Returns the length, or -1 with buf "" and errno
 * E2BIG (too long), EINVAL (no room) or the failed read's. */
static ssize_t hvj_read_all(int fd, char *buf, size_t size)
{
    if (!buf || size == 0) {
        errno = EINVAL;
        return -1;
    }
    size_t n = 0;
    for (;;) {
        char probe;                                    /* full: is there more? */
        int full = n == size - 1;
        ssize_t r = read(fd, full ? &probe : buf + n, full ? 1 : size - 1 - n);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) {
            buf[n] = 0;
            return (ssize_t)n;
        }
        if (full) {
            errno = E2BIG;
            break;
        }
        n += (size_t)r;
    }
    buf[0] = 0;
    return -1;
}

/* result.json, written to a temporary name, synced, then renamed: either the
 * whole report is there or none is. */
static void hvj_result(const char *out, const char *json)
{
    char tmp[HVB_PATH], fin[HVB_PATH];
    if (snprintf(tmp, sizeof tmp, "%s/.result.json.tmp", out) >= (int)sizeof tmp ||
        snprintf(fin, sizeof fin, "%s/result.json", out) >= (int)sizeof fin)
        return;
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return;
    size_t n = strlen(json);
    int ok = write(fd, json, n) == (ssize_t)n && fsync(fd) == 0;
    if (close(fd) != 0) ok = 0;
    if (!ok || rename(tmp, fin) != 0) {
        unlink(tmp);
        return;
    }
    int dfd = open(out, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
}

static int hvj_failed(const char *out, const char *step)
{
    char j[128];
    snprintf(j, sizeof j, "{\"status\":\"failed\",\"step\":\"%s\"}\n", step);
    printf("hull-vm-job: failed (%s)\n", step);
    fflush(stdout);
    hvj_result(out, j);
    return 1;
}

/* One guest-initiated stream as its connect left it: the descriptor (-1 if it
 * did not connect), the errno of the failure (0 if it connected) and how long
 * the connect took. Each stream is connected once, with no retry. */
typedef struct {
    int fd;
    int err;
    long ms;
} HvjStream;

/* Connects one stream with dial(port), timing it. */
static HvjStream hvj_open(int (*dial)(int), int port)
{
    struct timespec t0, t1;
    HvjStream s;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    errno = 0;
    s.fd = dial(port);
    s.err = s.fd < 0 ? (errno ? errno : EIO) : 0;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    s.ms = (long)(t1.tv_sec - t0.tv_sec) * 1000 + (long)(t1.tv_nsec - t0.tv_nsec) / 1000000;
    return s;
}

/* step "streams", saying which stream did not connect, why and after how long
 * (on the console too: the result is read only after the VM exits). */
static int hvj_failed_streams(const char *out, const HvjStream *o, const HvjStream *e)
{
    const HvjStream *s[2] = {o, e};
    static const char *const name[2] = {"stdout", "stderr"};
    static const int port[2] = {HVJ_STDOUT_PORT, HVJ_STDERR_PORT};
    for (int k = 0; k < 2; k++)
        if (s[k]->fd < 0)
            printf("hull-vm-job: stream %s (port %d) did not connect after %ld ms: %s (errno %d)\n", name[k],
                   port[k], s[k]->ms, strerror(s[k]->err), s[k]->err);
    char j[320];
    snprintf(j, sizeof j,
             "{\"status\":\"failed\",\"step\":\"streams\",\"stream\":\"%s\",\"errno_stdout\":%d,"
             "\"errno_stderr\":%d,\"connect_ms_stdout\":%ld,\"connect_ms_stderr\":%ld}\n",
             o->fd < 0 && e->fd < 0 ? "both" : o->fd < 0 ? "stdout" : "stderr", o->err, e->err, o->ms, e->ms);
    printf("hull-vm-job: failed (streams)\n");
    fflush(stdout);
    hvj_result(out, j);
    return 1;
}

/* Runs the job with its stdout on out_fd and its stderr on err_fd (the two
 * streams; the caller has connected them, or -1 if it could not). Both are
 * closed here once the program has them, so the host sees EOF when the
 * program and everything it started are gone. */
static int hv_job_steps(const char *cmdline, HvjStream so, HvjStream se)
{
    int out_fd = so.fd, err_fd = se.fd;
    const char *src = getenv("SRC"), *out = getenv("OUT"), *hull = getenv("HULL"), *home = getenv("HOME");
    if (!src || !out || !hull || !home) {
        printf("hull-vm-job: SRC, OUT, HULL and HOME must be set\n");
        return 2;
    }
    HvJobSpec s;
    if (hvj_parse(cmdline, &s) != 0) return hvj_failed(out, "spec");
    if (out_fd < 0 || err_fd < 0) return hvj_failed_streams(out, &so, &se);
    char work[HVB_PATH];
    if (snprintf(work, sizeof work, "%s/work", out) >= (int)sizeof work) return hvj_failed(out, "workspace");
    umask(022);
    if (hvb_mkdirs(home, 0700) != 0) return hvj_failed(out, "workspace");
    if (hvb_copy_tree(src, work, "lost+found", 0) != 0) return hvj_failed(out, "copy");
    printf("hull-vm-job: hull %s .\n", s.sub);
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) return hvj_failed(out, "fork");
    if (pid == 0) {
        int nul = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (nul < 0 || dup2(nul, 0) < 0 || dup2(out_fd, 1) < 0 || dup2(err_fd, 2) < 0) _exit(126);
        if (chdir(work) != 0) _exit(126);
        char pathv[] = "PATH=/usr/local/bin:/usr/bin:/bin";
        char homev[HVB_PATH + 8], ev[3][HVJ_VALUE_MAX + 16];
        char *envp[6];
        int n = 0;
        envp[n++] = pathv;
        if (snprintf(homev, sizeof homev, "HOME=%s", home) >= (int)sizeof homev) _exit(126);
        envp[n++] = homev;
        for (int i = 0; i < 3; i++) {
            if (!s.env[i][0]) continue;
            snprintf(ev[i], sizeof ev[i], "%s=%s", HVJ_KEYS[i], s.env[i]);
            envp[n++] = ev[i];
        }
        envp[n] = NULL;
        char *const argv[] = {(char *)hull, (char *)s.sub, ".", NULL};
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, NULL);
        signal(SIGPIPE, SIG_DFL);
        execve(hull, argv, envp);
        fprintf(stderr, "hull-vm-job: exec %s: %s\n", hull, strerror(errno));
        _exit(127);
    }
    close(out_fd);
    close(err_fd);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return hvj_failed(out, "wait");
    }
    char j[128];
    if (WIFEXITED(status))
        snprintf(j, sizeof j, "{\"status\":\"exited\",\"exit_code\":%d}\n", WEXITSTATUS(status));
    else if (WIFSIGNALED(status))
        snprintf(j, sizeof j, "{\"status\":\"signalled\",\"signal\":%d}\n", WTERMSIG(status));
    else
        return hvj_failed(out, "wait");
    printf("hull-vm-job: %s", j);
    fflush(stdout);
    hvj_result(out, j);
    return 0;
}

#ifdef HV_JOB_MAIN
#include <sys/socket.h>
#include <sys/un.h>

/* The process backend's stand-in for a guest-initiated vsock stream. */
static int hvj_connect(const char *dir, unsigned port)
{
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    if (!dir || snprintf(a.sun_path, sizeof a.sun_path, "%s/v.sock_%u", dir, port) >= (int)sizeof a.sun_path)
        return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        int err = errno;
        close(fd);
        errno = err;
        return -1;
    }
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
}

static const char *g_streams_dir;
static int hvj_dial(int port)
{
    return hvj_connect(g_streams_dir, (unsigned)port);
}

int main(void)
{
    (void)hv_build_steps;              /* compiled in with the shared helpers */
    (void)hvj_read_all;                /* the init's; here the line is HV_JOB_ARGS */
    g_streams_dir = getenv("HV_JOB_STREAMS");
    HvjStream o = hvj_open(hvj_dial, HVJ_STDOUT_PORT), e = hvj_open(hvj_dial, HVJ_STDERR_PORT);
    return hv_job_steps(getenv("HV_JOB_ARGS"), o, e);
}
#endif

#endif /* HV_JOB_C */
