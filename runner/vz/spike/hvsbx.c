/*
 * hvsbx.c - SPIKE (Milestone 3, step 0): the exec wrapper of the proposed
 * "sandbox" confinement provider, for a ROOT dev runner whose vm.vz.binary is
 * this wrapper. Not production code: see
 * docs/proposals/2026-12-15-macos-confinement.md.
 *
 * Called as the helper is (argv[1] = <run root>/vz.json, cwd = run root), as
 * root. It fails closed: any step that does not succeed ends it with status
 * 125, before the helper is executed.
 *   1. The run root must be under SPIKE_TOP; its ancestors below SPIKE_TOP get
 *      o+x (traverse only), as the provider's own base directory would have.
 *   2. Picks the lowest uid in [UID_BASE, UID_BASE + UID_COUNT) with no account
 *      (getpwuid NULL, getgrgid NULL) and no process. gid = uid. ACCOUNTS=1
 *      builds pick instead from a pool of hidden _hvspike* role accounts in
 *      that range (shell /usr/bin/false), refusing any other account there.
 *   3. Hands the run's files to that uid (lchown): the run root (0700),
 *      vz.json, the drives, and the runner's v.sock_* listeners. The images
 *      (vmlinux, rootfs.ext4: links to the shared set) stay root's.
 *   4. setgroups(0), setgid, setuid; checks that root cannot be regained.
 *   5. SANDBOX=1 builds: applies PROFILE (root-owned, not group or other
 *      writable) with RUN_ROOT and HELPER, and checks it took effect.
 *   6. RLIMIT_NOFILE and RLIMIT_NPROC.
 *   7. execs HELPER with argv[1], and only PATH in the environment.
 * Each step is logged to SPIKE_TOP/hvsbx.log.
 *
 * Build: cc -DSANDBOX=0|1 -DHELPER='"..."' -DPROFILE='"..."' -DSPIKE_TOP='"..."'
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <libgen.h>
#include <libproc.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef SANDBOX
#error "build with -DSANDBOX=0 or -DSANDBOX=1"
#endif
#ifndef UID_BASE
#define UID_BASE 7100
#endif
#ifndef UID_COUNT
#define UID_COUNT 16
#endif
#ifndef ACCOUNTS
#define ACCOUNTS 0                /* 1: a pool of hidden role accounts, not accountless uids */
#endif
#define ACCOUNT_PREFIX "_hvspike"
#ifndef NOFILE
#define NOFILE 256
#endif
#ifndef NPROC
#define NPROC 1
#endif

int sandbox_init_with_parameters(const char *profile, uint64_t flags, const char *const parameters[],
                                 char **errorbuf);
void sandbox_free_error(char *errorbuf);
int sandbox_check(pid_t pid, const char *operation, int type, ...);

static FILE *lg;

static void logf_(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void logf_(const char *fmt, ...)
{
    va_list ap;
    char line[1200];
    va_start(ap, fmt);
    vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    fprintf(stderr, "hvsbx: %s\n", line);
    if (lg) {
        fprintf(lg, "%ld pid=%d %s\n", (long)time(NULL), (int)getpid(), line);
        fflush(lg);
    }
}

static void die(const char *fmt, ...) __attribute__((format(printf, 1, 2), noreturn));
static void die(const char *fmt, ...)
{
    va_list ap;
    char line[1100];
    va_start(ap, fmt);
    vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    logf_("REFUSED: %s", line);
    _exit(125);
}

/* Is uid in use by a spike helper or probe? Only those count: a role
 * account's launchd user domain leaves per-user agents (distnoted, lsd,
 * trustd, secd, ...) running as it after the helper exits, so "any process"
 * is not a free test. (In production the runner's slot table decides, and
 * teardown ends the user domain.) */
static int uid_has_process(uid_t uid)
{
    int n = proc_listpids(PROC_UID_ONLY, uid, NULL, 0);
    if (n < 0) return -1;
    if (n == 0) return 0;
    pid_t *pids = calloc((size_t)n, 1);
    if (!pids) return -1;
    n = proc_listpids(PROC_UID_ONLY, uid, pids, n);
    int busy = 0, other = 0;
    char path[PROC_PIDPATHINFO_MAXSIZE];
    for (int i = 0; i < n / (int)sizeof(pid_t); i++) {
        if (pids[i] <= 0) continue;
        if (proc_pidpath(pids[i], path, sizeof path) <= 0) continue;
        if (!strcmp(path, SPIKE_TOP "/sbin/hull-vm-vz") || !strcmp(path, SPIKE_TOP "/sbin/probe")) busy = 1;
        else other++;
    }
    free(pids);
    if (other && !busy) logf_("uid %u: %d other process(es) still running as it (launchd user agents)", uid, other);
    return busy;
}

static void own(const char *path, uid_t uid, gid_t gid, int required)
{
    struct stat st;
    if (lstat(path, &st) != 0) {
        if (required || errno != ENOENT) die("lstat %s: %s", path, strerror(errno));
        return;
    }
    if (S_ISLNK(st.st_mode)) die("%s is a symlink", path);
    if (S_ISREG(st.st_mode) && st.st_nlink != 1) die("%s has %d links", path, (int)st.st_nlink);
    if (lchown(path, uid, gid) != 0) die("lchown %s: %s", path, strerror(errno));
}

int main(int argc, char **argv)
{
    lg = fopen(SPIKE_TOP "/hvsbx.log", "a");
    if (argc != 2) die("usage: hvsbx <run root>/vz.json");
    if (geteuid() != 0 || getuid() != 0) die("must be started as root (uid %d, euid %d)", (int)getuid(), (int)geteuid());

    /* 1. The run root, under SPIKE_TOP. */
    char cfg[1024], rootbuf[1024], root[1024];
    if (!realpath(argv[1], cfg)) die("realpath %s: %s", argv[1], strerror(errno));
    snprintf(rootbuf, sizeof rootbuf, "%s", cfg);
    snprintf(root, sizeof root, "%s", dirname(rootbuf));
    size_t tl = strlen(SPIKE_TOP);
    if (strncmp(root, SPIKE_TOP "/", tl + 1) != 0) die("run root %s is not under %s", root, SPIKE_TOP);
    if (strcmp(cfg + strlen(root), "/vz.json") != 0) die("argv[1] is not <root>/vz.json");
    char a[1024];                              /* ancestors of root, below SPIKE_TOP */
    snprintf(a, sizeof a, "%s", root);
    for (char *s = strrchr(a, '/'); s && s > a; s = strrchr(a, '/')) {
        *s = 0;
        if (strlen(a) <= tl) break;
        struct stat st;
        if (lstat(a, &st) != 0 || !S_ISDIR(st.st_mode)) die("ancestor %s: not a directory", a);
        if (!(st.st_mode & S_IXOTH)) {
            if (chmod(a, (st.st_mode & 07777) | S_IXOTH) != 0) die("chmod o+x %s: %s", a, strerror(errno));
            logf_("ancestor %s: o+x added (traverse only)", a);
        }
    }

    /* 2. An accountless uid with no process. */
    uid_t uid = (uid_t)-1;
    for (uid_t u = UID_BASE; u < UID_BASE + UID_COUNT; u++) {
#if ACCOUNTS
        /* Pool accounts only: Virtualization.framework's XPC service needs a
         * user record (launchd: getpwuid). Uids in the range without one are
         * not part of the pool; any other account there is refused. */
        struct passwd *pw = getpwuid(u);
        if (!pw) continue;
        if (strncmp(pw->pw_name, ACCOUNT_PREFIX, strlen(ACCOUNT_PREFIX)) != 0 ||
            strcmp(pw->pw_shell, "/usr/bin/false") != 0)
            die("uid %u is %s (shell %s): not a %s* pool account", u, pw->pw_name, pw->pw_shell, ACCOUNT_PREFIX);
#else
        if (getpwuid(u) || getgrgid((gid_t)u)) die("uid/gid %u has an account: the range must be unused", u);
#endif
        int busy = uid_has_process(u);
        if (busy < 0) die("cannot list processes of uid %u", u);
        if (!busy) { uid = u; break; }
    }
    if (uid == (uid_t)-1) die("no free uid in [%d, %d)", UID_BASE, UID_BASE + UID_COUNT);
    gid_t gid = (gid_t)uid;
#if ACCOUNTS
    logf_("run root %s: uid %u (%s) gid %u", root, uid, getpwuid(uid)->pw_name, gid);
#else
    logf_("run root %s: uid %u gid %u (no account)", root, uid, gid);
#endif

    /* 3. Hand the run's files to it. */
    own(root, uid, gid, 1);
    if (chmod(root, 0700) != 0) die("chmod %s: %s", root, strerror(errno));
    own(cfg, uid, gid, 1);
    char p[1200];
    DIR *d = opendir(root);                    /* the run's drives: every *.ext4 but the image */
    if (!d) die("opendir %s: %s", root, strerror(errno));
    for (struct dirent *de; (de = readdir(d));) {
        size_t n = strlen(de->d_name);
        if (n < 6 || strcmp(de->d_name + n - 5, ".ext4") || !strcmp(de->d_name, "rootfs.ext4")) continue;
        snprintf(p, sizeof p, "%s/%s", root, de->d_name);
        own(p, uid, gid, 1);
        logf_("drive %s handed over", de->d_name);
    }
    closedir(d);
    snprintf(p, sizeof p, "%s/v.sock_1080", root);
    own(p, uid, gid, 0);
    for (const char *img = "vmlinux"; img; img = strcmp(img, "vmlinux") ? NULL : "rootfs.ext4") {
        struct stat st;
        snprintf(p, sizeof p, "%s/%s", root, img);
        if (lstat(p, &st) != 0 || !S_ISREG(st.st_mode)) die("%s: missing or not a file", p);
        if (!(st.st_mode & S_IROTH) || (st.st_mode & (S_IWGRP | S_IWOTH)))
            die("%s: must be world-readable and not group/other-writable (mode %o)", p, st.st_mode & 07777);
    }

    /* 4. Drop. */
    if (setgroups(0, NULL) != 0) die("setgroups: %s", strerror(errno));
    if (setgid(gid) != 0) die("setgid: %s", strerror(errno));
    if (setuid(uid) != 0) die("setuid: %s", strerror(errno));
    if (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid) die("ids did not change");
    if (setuid(0) == 0 || seteuid(0) == 0) die("root could be regained");
    logf_("dropped to %u:%u", uid, gid);

    /* 5. The sandbox. */
#if SANDBOX
    int pf = open(PROFILE, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    struct stat pst;
    if (pf < 0 || fstat(pf, &pst) != 0) die("profile %s: %s", PROFILE, strerror(errno));
    if (pst.st_uid != 0 || (pst.st_mode & (S_IWGRP | S_IWOTH)) || pst.st_size > 65536)
        die("profile %s must be root-owned, not group/other-writable, < 64 KiB", PROFILE);
    char *prof = calloc(1, (size_t)pst.st_size + 1);
    if (!prof || read(pf, prof, (size_t)pst.st_size) != pst.st_size) die("cannot read the profile");
    close(pf);
    const char *params[] = {"RUN_ROOT", root, "HELPER", HELPER, NULL};
    char *err = NULL;
    if (sandbox_init_with_parameters(prof, 0, params, &err) != 0) {
        logf_("sandbox_init: %s", err ? err : "(no detail)");
        die("the sandbox profile could not be applied");
    }
    if (sandbox_check(getpid(), NULL, 0) <= 0) die("the sandbox is not in effect");
    logf_("sandbox applied (%s)", PROFILE);
#else
    logf_("no sandbox (uid-only build)");
#endif

    /* 6. Limits. */
    struct rlimit nf = {NOFILE, NOFILE}, np = {NPROC, NPROC};
    if (setrlimit(RLIMIT_NOFILE, &nf) != 0) die("RLIMIT_NOFILE: %s", strerror(errno));
    if (setrlimit(RLIMIT_NPROC, &np) != 0) die("RLIMIT_NPROC: %s", strerror(errno));

    /* 7. Exec. */
    logf_("exec %s %s", HELPER, cfg);
    if (lg) fclose(lg);
    lg = NULL;
    const char *av[] = {HELPER, cfg, NULL};
    const char *ev[] = {"PATH=/usr/bin:/bin", NULL};
    execve(HELPER, (char *const *)av, (char *const *)ev);
    lg = fopen(SPIKE_TOP "/hvsbx.log", "a");
    die("execve %s: %s", HELPER, strerror(errno));
}
