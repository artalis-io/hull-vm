/*
 * hull-vm-sandbox - the exec wrapper of the "sandbox" confinement provider
 * (runner/src/confine.c) on macOS: it starts one VM's hull-vm-vz helper as
 * the VM's pool account, under a deny-by-default sandbox profile.
 *
 *   hull-vm-sandbox [--no-root] --uid U --gid G --root ROOT -- HELPER [ARGS...]
 *
 * Run by the root runner, never setuid. It fails closed: any step that does
 * not succeed ends it with status 125 before HELPER is executed.
 *
 * --no-root (the slot ledger's option A, docs/proposals/2026-12-30-slot-
 * ledger.md §12): the runner's gated child has already dropped to U:G with
 * no supplementary groups. Step 1 then requires exactly that identity
 * instead of root, and step 2 only checks it; every other check is the
 * same.
 *   1. Started as root. U is a pool account (_hullvm*, shell /usr/bin/false,
 *      primary gid U = G), not 0. ROOT is an absolute directory (not a
 *      symlink) owned by U:G with mode 0700. HELPER is a canonical absolute
 *      path (no links) to a root-owned regular file, and it and every
 *      directory on the way to it are root's and not group- or
 *      world-writable (the runner checks this at start-up too; this is the
 *      backstop).
 *   2. setgroups(0), setgid(G), setuid(U); root cannot be regained.
 *   3. The profile below, with RUN_ROOT = ROOT and HELPER = HELPER; checked
 *      in effect.
 *   4. RLIMIT_NPROC 1 (the helper is one process), RLIMIT_NOFILE 256,
 *      RLIMIT_CORE 0.
 *   5. exec HELPER with ARGS, the environment reduced to PATH.
 *
 * The profile allows only what Virtualization.framework was found to need
 * (Milestone 3 spike, runner/vz/spike/RESULTS.md on branch
 * spike-macos-sandbox): its VM service and the disk-image service, system
 * libraries, nine named sysctls, /dev/null, the VM's own root, and the vsock
 * relay sockets in it (the helper's own, and the runner's for ports 1080, 1101
 * and 1102). No network, IOKit, fork, exec or other daemons.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

int sandbox_init_with_parameters(const char *profile, uint64_t flags, const char *const parameters[],
                                 char **errorbuf);
void sandbox_free_error(char *errorbuf);
int sandbox_check(pid_t pid, const char *operation, int type, ...);

static const char PROFILE[] =
    "(version 1)\n"
    "(deny default)\n"
    "(import \"dyld-support.sb\")\n"
    "(allow syscall*)\n"
    "(allow mach-bootstrap)\n"
    /* exec the helper itself, and nothing else; the system libraries it loads */
    "(allow process-exec (literal (param \"HELPER\")))\n"
    "(allow file-read* file-map-executable (literal (param \"HELPER\")))\n"
    "(allow file-read* file-map-executable (subpath \"/System/Library\") (subpath \"/usr/lib\"))\n"
    "(allow file-read-metadata (path-ancestors (param \"HELPER\")) (path-ancestors (param \"RUN_ROOT\")))\n"
    /* Virtualization.framework: its VM service, and the disk-image service
     * behind VZDiskImageStorageDeviceAttachment */
    "(allow mach-lookup (xpc-service-name-prefix \"com.apple.Virtualization\")\n"
    "                   (xpc-service-name \"com.apple.diskimagescontroller\"))\n"
    /* the sysctls Virtualization.framework reads to configure, start and stop
     * a VM (found by denying the rest; C audit L2), and no others: not
     * kern.proc, the host's process list */
    "(allow sysctl-read (sysctl-name \"hw.memsize\" \"hw.ephemeral_storage\"\n"
    "                    \"kern.hv_support\" \"kern.bootargs\" \"kern.osproductversion\"\n"
    "                    \"kern.osvariant_status\" \"kern.iossupportversion\"\n"
    "                    \"kern.maxfilesperproc\" \"security.mac.lockdown_mode_state\"))\n"
    "(allow file-read* file-write-data (literal \"/dev/null\"))\n"
    "(allow file-read-metadata (literal \"/etc\") (literal \"/var\") (literal \"/tmp\"))\n"
    "(allow file-read* (subpath \"/usr/share/icu\"))\n"
    /* the VM's own root: config, drives, the vsock relay sockets */
    "(allow file-read* file-write* (subpath (param \"RUN_ROOT\")))\n"
    "(allow network-bind network-inbound\n"
    "       (local unix-socket (path-literal (string-append (param \"RUN_ROOT\") \"/v.sock\"))))\n"
    /* the runner's listeners for the guest-initiated ports (hv.h): egress
     * (HV_PORT_EGRESS) for a run, a job's stdout and stderr
     * (HV_PORT_JOB_STDOUT, HV_PORT_JOB_STDERR). The helper relays only the
     * ports its config lists, and the runner listens only on its VM's. */
    "(allow network-outbound\n"
    "       (remote unix-socket (path-literal (string-append (param \"RUN_ROOT\") \"/v.sock_1080\")))\n"
    "       (remote unix-socket (path-literal (string-append (param \"RUN_ROOT\") \"/v.sock_1101\")))\n"
    "       (remote unix-socket (path-literal (string-append (param \"RUN_ROOT\") \"/v.sock_1102\"))))\n";

#define POOL_PREFIX "_hullvm"

static void die(const char *fmt, ...) __attribute__((format(printf, 1, 2), noreturn));
static void die(const char *fmt, ...)
{
    va_list ap;
    fputs("hull-vm-sandbox: refused: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    _exit(125);
}

/* HELPER: canonical, and it and every directory on the way to it root's,
 * not writable by group or others. Returns NULL, or what is wrong. */
static const char *helper_unsafe(const char *helper)
{
    static char why[PATH_MAX + 96];
    char real[PATH_MAX], buf[PATH_MAX];
    if (helper[0] != '/' || !realpath(helper, real) || strcmp(real, helper))
        return "must be a canonical absolute path (no links)";
    size_t n = strlen(helper);
    struct stat st;
    for (size_t i = 0; i <= n; i++) {
        if (i < n && helper[i] != '/') continue;
        if (i == 0) memcpy(buf, "/", 2);
        else {
            memcpy(buf, helper, i);
            buf[i] = 0;
        }
        if (lstat(buf, &st) != 0 || st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)) ||
            (i < n ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode))) {
            snprintf(why, sizeof why, "%s is not %s owned by root and not group- or world-writable",
                     buf, i < n ? "a directory" : "a regular file");
            return why;
        }
    }
    return NULL;
}

static unsigned long num(const char *s, const char *what)
{
    char *end;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (errno || !*s || *end || v == 0 || v > INT_MAX) die("bad %s: %s", what, s);
    return v;
}

int main(int argc, char **argv)
{
    uid_t uid = 0;
    gid_t gid = 0;
    const char *root = NULL;
    int no_root = 0, i = 1;
    if (i < argc && !strcmp(argv[i], "--no-root")) {
        no_root = 1;
        i++;
    }
    for (; i + 1 < argc && strcmp(argv[i], "--"); i += 2) {
        if (!strcmp(argv[i], "--uid")) uid = (uid_t)num(argv[i + 1], "uid");
        else if (!strcmp(argv[i], "--gid")) gid = (gid_t)num(argv[i + 1], "gid");
        else if (!strcmp(argv[i], "--root")) root = argv[i + 1];
        else die("unknown option %s", argv[i]);
    }
    if (i >= argc || strcmp(argv[i], "--") || i + 1 >= argc || !uid || !gid || !root)
        die("usage: hull-vm-sandbox [--no-root] --uid U --gid G --root ROOT -- HELPER [ARGS...]");
    const char *helper = argv[i + 1];
    char **hargv = argv + i + 1;

    /* 1. Who and what. */
    if (no_root) {
        gid_t groups[2];
        int ng = getgroups(2, groups);
        if (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid)
            die("--no-root: must already run as %u:%u (uid %d)", (unsigned)uid, (unsigned)gid, (int)getuid());
        if (ng < 0 || ng > 1 || (ng == 1 && groups[0] != gid)) die("--no-root: supplementary groups remain");
    } else if (getuid() != 0 || geteuid() != 0) {
        die("must be started by root (uid %d)", (int)getuid());
    }
    struct passwd *pw = getpwuid(uid);
    if (!pw || strncmp(pw->pw_name, POOL_PREFIX, strlen(POOL_PREFIX)) || strcmp(pw->pw_shell, "/usr/bin/false") ||
        pw->pw_gid != gid || (gid_t)uid != gid)
        die("uid %u is not a " POOL_PREFIX "* pool account with gid %u", (unsigned)uid, (unsigned)gid);
    struct stat st;
    if (root[0] != '/' || strstr(root, "/..") || lstat(root, &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != uid || st.st_gid != gid || (st.st_mode & 07777) != 0700)
        die("%s must be a directory owned by %u:%u, mode 0700", root, (unsigned)uid, (unsigned)gid);
    const char *why = helper_unsafe(helper);
    if (why) die("helper %s: %s", helper, why);

    /* 2. Drop (done already with --no-root: only checked). */
    if (!no_root) {
        if (setgroups(0, NULL) != 0) die("setgroups: %s", strerror(errno));
        if (setgid(gid) != 0) die("setgid: %s", strerror(errno));
        if (setuid(uid) != 0) die("setuid: %s", strerror(errno));
    }
    if (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid) die("ids did not change");
    if (setuid(0) == 0 || seteuid(0) == 0) die("root could be regained");

    /* 3. The sandbox. */
    const char *params[] = {"RUN_ROOT", root, "HELPER", helper, NULL};
    char *err = NULL;
    if (sandbox_init_with_parameters(PROFILE, 0, params, &err) != 0)
        die("the sandbox profile could not be applied: %s", err ? err : "(no detail)");
    if (sandbox_check(getpid(), NULL, 0) <= 0) die("the sandbox is not in effect");

    /* 4. Limits. */
    struct rlimit np = {1, 1}, nf = {256, 256}, core = {0, 0};
    if (setrlimit(RLIMIT_NPROC, &np) != 0 || setrlimit(RLIMIT_NOFILE, &nf) != 0 ||
        setrlimit(RLIMIT_CORE, &core) != 0)
        die("setrlimit: %s", strerror(errno));

    /* 5. Exec. */
    char *envp[] = {"PATH=/usr/bin:/bin", NULL};
    execve(helper, hargv, envp);
    die("exec %s: %s", helper, strerror(errno));
}
