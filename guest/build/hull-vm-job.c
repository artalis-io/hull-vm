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
 *      shell, no host environment, no inherited descriptor beyond the console;
 *   3. write OUT/result.json atomically as the last act, so a complete one
 *      means the job finished (the runner's crash recovery relies on that).
 *
 * result.json is the guest's own report and as untrusted as any guest
 * output: the runner parses it in its parse worker, never as root.
 *   {"status":"exited","exit_code":N}
 *   {"status":"signalled","signal":N}
 *   {"status":"failed","step":"<what could not be set up>"}
 *
 * Like hull-vm-build.c, it is C compiled into the guest init (the image has
 * no shell) and built standalone for the runner's test-only process backend
 * (cc -DHV_JOB_MAIN, which reads the command line from HV_JOB_ARGS), so both
 * run the same code. Runs as the guest's unprivileged uid.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef HV_JOB_C
#define HV_JOB_C

#include "hull-vm-build.c"

#include <signal.h>

#define HVJ_VALUE_MAX 32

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

/* The hullvm.job settings in a command line (copied; the original is not
 * modified). 0 on a complete, valid spec; -1 otherwise. */
static int hvj_parse(const char *cmdline, HvJobSpec *s)
{
    memset(s, 0, sizeof *s);
    char line[4096];
    if (!cmdline || snprintf(line, sizeof line, "%s", cmdline) >= (int)sizeof line) return -1;
    char *save = NULL;
    for (char *tok = strtok_r(line, " \n", &save); tok; tok = strtok_r(NULL, " \n", &save)) {
        if (!strncmp(tok, "hullvm.job=", 11)) {
            const char *v = tok + 11;
            if (!strcmp(v, "test")) s->sub = "test";
            else if (!strcmp(v, "build")) s->sub = "build";
            else return -1;
        } else if (!strncmp(tok, "hullvm.env.", 11)) {
            char *k = tok + 11, *v = strchr(k, '=');
            if (!v) return -1;
            *v++ = 0;
            int i = 0;
            while (i < 3 && strcmp(k, HVJ_KEYS[i])) i++;
            if (i == 3 || s->env[i][0] || !hvj_value_ok(v)) return -1;
            snprintf(s->env[i], sizeof s->env[i], "%s", v);
        }
    }
    return s->sub ? 0 : -1;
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

static int hv_job_steps(const char *cmdline)
{
    const char *src = getenv("SRC"), *out = getenv("OUT"), *hull = getenv("HULL"), *home = getenv("HOME");
    if (!src || !out || !hull || !home) {
        printf("hull-vm-job: SRC, OUT, HULL and HOME must be set\n");
        return 2;
    }
    HvJobSpec s;
    if (hvj_parse(cmdline, &s) != 0) return hvj_failed(out, "spec");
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
int main(void)
{
    (void)hv_build_steps;              /* compiled in with the shared helpers */
    return hv_job_steps(getenv("HV_JOB_ARGS"));
}
#endif

#endif /* HV_JOB_C */
