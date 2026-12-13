/*
 * hull-vm-build - the build steps of the disposable build guest.
 *
 * Hull's normal packaging workflow on a copy of the staged source:
 *   hull keygen ephemeral                   (a key that never leaves the guest)
 *   hull sign-platform --dir keys/ keys/ephemeral
 *   hull build --sign keys/ephemeral.key --platform-sig keys/platform.sig
 *
 * `hull build` executes app code (manifest extraction), which is why it runs
 * in the build guest: no network device, no host directory, no grants,
 * discarded afterwards. The guest image has no shell and no userland: these
 * steps are C, compiled into the guest init (hull-vm-init.c includes this
 * file), and built standalone for the runner's test-only process backend
 * (cc -DHV_BUILD_MAIN), so both run the same code.
 *
 * The ephemeral signature only lets the host check that the package.sig the
 * build wrote describes the staged sources and the built binary, and lets the
 * host-side signer prove its canonical encoding matches Hull's. The package is
 * then re-signed on the host with the configured local developer identity; the
 * ephemeral key is discarded with the guest.
 *
 * Inputs (environment): SRC (read-only source), OUT (writable), HULL, HOME.
 * Outputs: $OUT/pkg/ (app, package.sig, sources), $OUT/result.json.
 * Runs as the unprivileged build uid; it never needs more.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef HV_BUILD_C
#define HV_BUILD_C

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define HVB_PATH 4096
#define HVB_MAX_DEPTH 64

__attribute__((format(printf, 1, 2))) static void hvb_say(const char *fmt, ...)
{
    char line[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    printf("hull-vm-build: %s\n", line);
    fflush(stdout);
}

static int hvb_result(const char *out, const char *status, const char *step)
{
    char p[HVB_PATH];
    FILE *f = snprintf(p, sizeof p, "%s/result.json", out) < (int)sizeof p ? fopen(p, "w") : NULL;
    if (f) {
        fprintf(f, "{\"status\":\"%s\",\"step\":\"%s\"}\n", status, step);
        fclose(f);
    }
    hvb_say("%s (%s)", status, step);
    return strcmp(status, "ok") ? 1 : 0;
}

static int hvb_mkdirs(const char *path, mode_t mode)
{
    char p[HVB_PATH];
    if (snprintf(p, sizeof p, "%s", path) >= (int)sizeof p) return -1;
    for (char *s = p + 1; *s; s++) {
        if (*s != '/') continue;
        *s = 0;
        if (mkdir(p, mode) != 0 && errno != EEXIST) return -1;
        *s = '/';
    }
    return (mkdir(p, mode) != 0 && errno != EEXIST) ? -1 : 0;
}

static int hvb_copy_file(const char *from, const char *to, mode_t mode)
{
    int in = open(from, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (in < 0) return -1;
    int outfd = open(to, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (outfd < 0) {
        close(in);
        return -1;
    }
    char buf[65536];
    ssize_t n;
    int rc = 0;
    while ((n = read(in, buf, sizeof buf)) > 0) {
        for (ssize_t off = 0; off < n;) {
            ssize_t w = write(outfd, buf + off, (size_t)(n - off));
            if (w < 0) {
                if (errno == EINTR) continue;
                rc = -1;
                break;
            }
            off += w;
        }
        if (rc) break;
    }
    if (n < 0) rc = -1;
    if (fchmod(outfd, mode) != 0) rc = -1;
    close(in);
    if (close(outfd) != 0) rc = -1;
    return rc;
}

/* Copy a tree of directories and regular files; anything else is refused.
 * `skip` (top level only) is a name to leave out (lost+found of an image). */
static int hvb_copy_tree(const char *from, const char *to, const char *skip, int depth)
{
    if (depth > HVB_MAX_DEPTH) return -1;
    if (hvb_mkdirs(to, 0700) != 0) return -1;
    DIR *d = opendir(from);
    if (!d) return -1;
    struct dirent *de;
    int rc = 0;
    while (rc == 0 && (de = readdir(d))) {
        const char *n = de->d_name;
        if (!strcmp(n, ".") || !strcmp(n, "..") || (skip && !strcmp(n, skip))) continue;
        char a[HVB_PATH], b[HVB_PATH];
        if (snprintf(a, sizeof a, "%s/%s", from, n) >= (int)sizeof a ||
            snprintf(b, sizeof b, "%s/%s", to, n) >= (int)sizeof b) {
            rc = -1;
            break;
        }
        struct stat st;
        if (lstat(a, &st) != 0) {
            rc = -1;
        } else if (S_ISDIR(st.st_mode)) {
            rc = hvb_copy_tree(a, b, NULL, depth + 1);
            if (rc == 0 && chmod(b, (st.st_mode & 0777) | 0700) != 0) rc = -1;
        } else if (S_ISREG(st.st_mode)) {
            rc = hvb_copy_file(a, b, (st.st_mode & 0777) | 0600);
        } else {
            hvb_say("not a regular file or directory: %s", n);
            rc = -1;
        }
    }
    closedir(d);
    return rc;
}

static void hvb_remove_tree(const char *path, int depth)
{
    if (depth > HVB_MAX_DEPTH) return;
    DIR *d = opendir(path);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d))) {
            if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
            char p[HVB_PATH];
            if (snprintf(p, sizeof p, "%s/%s", path, de->d_name) >= (int)sizeof p) continue;
            struct stat st;
            if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode)) hvb_remove_tree(p, depth + 1);
            else unlink(p);
        }
        closedir(d);
    }
    rmdir(path);
}

/* Run argv in `cwd`. stdout goes to the log, or (quiet) to /dev/null, or
 * (capture) into buf. stderr always goes to the log. Returns the exit status
 * (0 on success), or -1 when it could not run. */
static int hvb_run(const char *cwd, char *const argv[], int quiet, char *buf, size_t bufn)
{
    int pfd[2] = {-1, -1};
    if (buf && pipe(pfd) != 0) return -1;
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        if (buf) {
            close(pfd[0]);
            close(pfd[1]);
        }
        return -1;
    }
    if (pid == 0) {
        if (cwd && chdir(cwd) != 0) _exit(126);
        if (buf) {
            dup2(pfd[1], 1);
            close(pfd[0]);
            close(pfd[1]);
        } else if (quiet) {
            int nul = open("/dev/null", O_WRONLY);
            if (nul >= 0) dup2(nul, 1);
        }
        execv(argv[0], argv);
        fprintf(stderr, "hull-vm-build: exec %s: %s\n", argv[0], strerror(errno));
        _exit(127);
    }
    if (buf) {
        close(pfd[1]);
        size_t got = 0;
        ssize_t n;
        while ((n = read(pfd[0], buf + got, bufn - 1 - got)) > 0) {
            got += (size_t)n;
            if (got >= bufn - 1) break;
        }
        buf[got] = 0;
        char drain[512];
        while (read(pfd[0], drain, sizeof drain) > 0) {}
        close(pfd[0]);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : 1;
}

static int hv_build_steps(void)
{
    const char *src = getenv("SRC"), *out = getenv("OUT"), *hull = getenv("HULL"),
               *home = getenv("HOME"), *tmp = getenv("TMPDIR");
    if (!src || !out || !hull || !home) {
        hvb_say("SRC, OUT, HULL and HOME must be set");
        return 2;
    }
    char w[HVB_PATH], keys[HVB_PATH], app[HVB_PATH], key[HVB_PATH], eph[HVB_PATH],
        psig[HVB_PATH], bin[HVB_PATH], opkg[HVB_PATH];
#define HVB_FMT(buf, ...) (snprintf(buf, sizeof buf, __VA_ARGS__) >= (int)sizeof buf)
    if (HVB_FMT(w, "%s/hull-vm-build.%d", tmp && *tmp ? tmp : "/tmp", (int)getpid()) ||
        HVB_FMT(keys, "%s/keys", w) || HVB_FMT(app, "%s/app", w) ||
        HVB_FMT(key, "%s/ephemeral.key", keys) || HVB_FMT(eph, "%s/ephemeral", keys) ||
        HVB_FMT(psig, "%s/platform.sig", keys) || HVB_FMT(bin, "%s/app", app) ||
        HVB_FMT(opkg, "%s/pkg", out)) {
        hvb_say("path too long");
        return 2;
    }
    umask(022);

    if (hvb_mkdirs(keys, 0700) != 0 || hvb_mkdirs(home, 0700) != 0) return hvb_result(out, "failed", "workspace");
    if (hvb_copy_tree(src, app, "lost+found", 0) != 0) return hvb_result(out, "failed", "copy");

    char ver[256] = "";
    char *const a_ver[] = {(char *)hull, "version", NULL};
    if (hvb_run(NULL, a_ver, 0, ver, sizeof ver) == 0) {
        ver[strcspn(ver, "\n")] = 0;
        hvb_say("%s", ver);
    }
    char *const a_key[] = {(char *)hull, "keygen", "ephemeral", NULL};
    if (hvb_run(keys, a_key, 1, NULL, 0) != 0) return hvb_result(out, "failed", "keygen");
    char kdir[HVB_PATH];
    if (HVB_FMT(kdir, "%s/", keys)) return hvb_result(out, "failed", "workspace");
    char *const a_plat[] = {(char *)hull, "sign-platform", "--dir", kdir, eph, NULL};
    if (hvb_run(NULL, a_plat, 0, NULL, 0) != 0) return hvb_result(out, "failed", "sign-platform");
    char *const a_build[] = {(char *)hull, "build", "--verbose", "--sign", key, "--platform-sig",
                             psig, "-o", bin, app, NULL};
    if (hvb_run(w, a_build, 0, NULL, 0) != 0) {
        struct utsname u;
        char lsm[256] = "";
        int fd = open("/sys/kernel/security/lsm", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t n = read(fd, lsm, sizeof lsm - 1);
            lsm[n > 0 ? n : 0] = 0;
            close(fd);
        }
        hvb_say("kernel %s; landlock: %s", uname(&u) == 0 ? u.release : "?", lsm);
        return hvb_result(out, "failed", "build");
    }
    if (hvb_copy_tree(app, opkg, NULL, 0) != 0 || chmod(opkg, 0755) != 0)
        return hvb_result(out, "failed", "copy-out");
    hvb_remove_tree(keys, 0);
    return hvb_result(out, "ok", "done");
}

#ifdef HV_BUILD_MAIN
int main(void)
{
    return hv_build_steps();
}
#endif

#endif /* HV_BUILD_C */
