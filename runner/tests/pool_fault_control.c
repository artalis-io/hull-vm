/*
 * pool_fault_control.c - TEST ONLY. Linked only into hull-vm-runner-hooked
 * (runner/Makefile), never into hull-vm-runner: tests/check_fault_hooks.sh
 * refuses a runner that has the hooks, and `make test` checks that it does
 * refuse this one.
 *
 * The macOS system-mode qualification (proposal §12.4, window 2) needs the
 * teardown and enumeration faults that real launchd does not produce on
 * demand. This installs pool_reclaim.c's hooks (HV_FAULT_HOOKS) at load and
 * scripts them from a control file that the qualification writes as root:
 *
 *   HV_FAULT_POOL_FILE  (below), root-owned, a regular file, not writable by
 *                       group or others, read without following links.
 *                       Absent, or failing any check: every call is real.
 *
 * One rule per line, "#" comments:
 *   launchctl UID R[,R...]   each `launchctl bootout user/UID` run takes the
 *                            next result: tearing (exit 124, the exact
 *                            message), exit5 (exit 5, "Input/output error"),
 *                            timeout (the wrapper's timeout) or real (run it);
 *                            past the list, real.
 *   snapshot UID S[,S...]    each enumeration of UID takes the next: a count
 *                            (>= 1: a process remains), incomplete, or real;
 *                            past the list, real. No step can fake success: a
 *                            teardown result or an empty enumeration comes
 *                            only from the real call.
 * The position in each list restarts whenever the file changes (inode,
 * size or modification time). Every substituted result is logged by
 * pool_reclaim.c as "pool teardown (fault hook)".
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef HV_FAULT_HOOKS
#error "pool_fault_control.c is test-only: build it with -DHV_FAULT_HOOKS"
#endif

#ifdef __APPLE__
#define HV_FAULT_POOL_FILE "/private/var/lib/hull-vm/fault-pool"
#else
#define HV_FAULT_POOL_FILE "/var/lib/hull-vm/fault-pool"
#endif

extern int (*hv_pool_fault_launchctl)(uint32_t uid, int attempt, int budget_ms, int *status, int *timed_out,
                                      const char **out);
extern int (*hv_pool_fault_snapshot)(uid_t u);

#define MAX_RULES 16
#define MAX_STEPS 32
enum { K_LAUNCHCTL, K_SNAPSHOT };
typedef struct {
    int kind;
    uint32_t uid;
    int n, next;
    int v[MAX_STEPS];           /* launchctl: 0 real, 1 tearing, 2 exit5, 3 timeout; snapshot: >= 0, -1, -2 real */
} Rule;

static pthread_mutex_t FL = PTHREAD_MUTEX_INITIALIZER;
static Rule rules[MAX_RULES];
static int nrules;
static struct stat seen;        /* the file the rules came from */
static int have_seen;

static int parse_step(int kind, const char *t, int *v)
{
    if (!strcmp(t, "real")) return *v = kind == K_LAUNCHCTL ? 0 : -2, 0;
    if (kind == K_LAUNCHCTL) {
        if (!strcmp(t, "tearing")) return *v = 1, 0;
        if (!strcmp(t, "exit5")) return *v = 2, 0;
        if (!strcmp(t, "timeout")) return *v = 3, 0;
        return -1;
    }
    if (!strcmp(t, "incomplete")) return *v = -1, 0;
    /* A count of at least 1 only: every hook makes the evidence worse, never
     * better (0 would fake an empty enumeration). */
    char *end = NULL;
    long n = strtol(t, &end, 10);
    if (!*t || *end || n < 1 || n > 1000) return -1;
    return *v = (int)n, 0;
}

/* Re-read the control file if it changed. Under FL. */
static void reload(void)
{
    int fd = open(HV_FAULT_POOL_FILE, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & 022) ||
        st.st_size > 8192) {
        if (fd >= 0) close(fd);
        nrules = 0;
        have_seen = 0;
        return;
    }
    if (have_seen && st.st_ino == seen.st_ino && st.st_size == seen.st_size &&
#ifdef __APPLE__
        st.st_mtimespec.tv_sec == seen.st_mtimespec.tv_sec && st.st_mtimespec.tv_nsec == seen.st_mtimespec.tv_nsec
#else
        st.st_mtim.tv_sec == seen.st_mtim.tv_sec && st.st_mtim.tv_nsec == seen.st_mtim.tv_nsec
#endif
    ) {
        close(fd);
        return;
    }
    char buf[8193];
    ssize_t r = read(fd, buf, sizeof buf - 1);
    close(fd);
    nrules = 0;
    seen = st;
    have_seen = 1;
    if (r <= 0) return;
    buf[r] = 0;
    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line && nrules < MAX_RULES; line = strtok_r(NULL, "\n", &save)) {
        if (line[0] == '#' || !line[0]) continue;
        char kind[16], list[1024];
        unsigned long uid;
        if (sscanf(line, "%15s %lu %1023s", kind, &uid, list) != 3 || uid == 0 || uid > 0x7fffffffUL) continue;
        Rule x = {.kind = !strcmp(kind, "launchctl") ? K_LAUNCHCTL : !strcmp(kind, "snapshot") ? K_SNAPSHOT : -1,
                  .uid = (uint32_t)uid};
        if (x.kind < 0) continue;
        int ok = 1;
        char *s2 = NULL;
        for (char *t = strtok_r(list, ",", &s2); t && ok; t = strtok_r(NULL, ",", &s2)) {
            if (x.n >= MAX_STEPS || parse_step(x.kind, t, &x.v[x.n]) != 0) ok = 0;
            else x.n++;
        }
        if (ok && x.n > 0) rules[nrules++] = x;
    }
}

static int next_step(int kind, uint32_t uid, int *v)
{
    int hit = 0;
    pthread_mutex_lock(&FL);
    reload();
    for (int i = 0; i < nrules; i++)
        if (rules[i].kind == kind && rules[i].uid == uid && rules[i].next < rules[i].n) {
            *v = rules[i].v[rules[i].next++];
            hit = 1;
            break;
        }
    pthread_mutex_unlock(&FL);
    return hit;
}

static int f_launchctl(uint32_t uid, int attempt, int budget_ms, int *status, int *timed_out, const char **out)
{
    (void)attempt;
    (void)budget_ms;
    int v;
    if (!next_step(K_LAUNCHCTL, uid, &v) || v == 0) return 0;
    *timed_out = 0;
    if (v == 1) {
        *status = 124 << 8;
        *out = HV_BOOTOUT_TEARING_DOWN_OUT;
    } else if (v == 2) {
        *status = 5 << 8;
        *out = "Boot-out failed: 5: Input/output error\n";
    } else {
        *status = -1;
        *timed_out = 1;
        *out = "";
    }
    return 1;
}

static int f_snapshot(uid_t u)
{
    int v;
    if (!next_step(K_SNAPSHOT, (uint32_t)u, &v)) return -2;
    return v;
}

__attribute__((constructor)) static void pool_fault_control_init(void)
{
    hv_pool_fault_launchctl = f_launchctl;
    hv_pool_fault_snapshot = f_snapshot;
    static const char m[] = "hull-vm-runner: TEST-ONLY BUILD: pool fault hooks active (control file "
                            HV_FAULT_POOL_FILE ")\n";
    (void)!write(2, m, sizeof m - 1);
}
