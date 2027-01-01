/*
 * procs.c - whether any process has a uid: the slot ledger's quiet checks
 * and defence in depth (docs/proposals/2026-12-30-slot-ledger.md §7, §8).
 * No dependencies beyond libc, so the live cgroup test can use it as is.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif

int hv_uid_has_process(uid_t u)
{
#ifdef __APPLE__
    /* Every process whose effective or real uid is u, from the kernel's
     * complete table (sysctl), not a sample. Errors count as "has". */
    int which[2] = {KERN_PROC_UID, KERN_PROC_RUID};
    for (int i = 0; i < 2; i++) {
        int mib[4] = {CTL_KERN, KERN_PROC, which[i], (int)u};
        size_t len = 0;
        if (sysctl(mib, 4, NULL, &len, NULL, 0) != 0) return 1;
        if (len == 0) continue;
        struct kinfo_proc *kp = malloc(len);
        if (!kp) return 1;
        int rc = sysctl(mib, 4, kp, &len, NULL, 0);
        free(kp);
        if (rc != 0) return 1;
        if (len >= sizeof *kp) return 1;
    }
    return 0;
#else
    /* /proc: real, effective or saved uid. Unreadable /proc counts as "has". */
    DIR *d = opendir("/proc");
    if (!d) return 1;
    int found = 0;
    struct dirent *de;
    while (!found && (de = readdir(d))) {
        if (de->d_name[0] < '1' || de->d_name[0] > '9') continue;
        char p[64], buf[2048];
        snprintf(p, sizeof p, "/proc/%s/status", de->d_name);
        int fd = open(p, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;                       /* exited meanwhile */
        ssize_t n = read(fd, buf, sizeof buf - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = 0;
        char *l = strstr(buf, "\nUid:");
        unsigned long r, ef, sv;
        if (l && sscanf(l + 5, "%lu %lu %lu", &r, &ef, &sv) == 3 && (r == u || ef == u || sv == u)) found = 1;
    }
    closedir(d);
    return found;
#endif
}

/* Every uid in [base, base + n) at once: busy[i] = 1 if uid base + i has a
 * process (the same uids as hv_uid_has_process), else 0. Linux reads /proc
 * once, not once per uid: the ledger checks every released slot at startup,
 * and a scan per slot made the start O(slots x processes), seconds on a busy
 * host. Returns 0, or -1 (busy undefined) when the table cannot be read:
 * the caller counts every uid as unknown. */
int hv_uids_busy(uid_t base, int n, unsigned char *busy)
{
    if (n < 0 || (n > 0 && !busy)) return -1;
    if (n == 0) return 0;
    memset(busy, 0, (size_t)n);
#ifdef __APPLE__
    /* The kernel filters by uid: one sysctl pair per uid is already cheap. */
    for (int i = 0; i < n; i++) busy[i] = (unsigned char)(hv_uid_has_process((uid_t)(base + (uid_t)i)) != 0);
    return 0;
#else
    DIR *d = opendir("/proc");
    if (!d) return -1;
    struct dirent *de;
    while ((de = readdir(d))) {
        if (de->d_name[0] < '1' || de->d_name[0] > '9') continue;
        char p[64], buf[2048];
        snprintf(p, sizeof p, "/proc/%s/status", de->d_name);
        int fd = open(p, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;                       /* exited meanwhile */
        ssize_t r = read(fd, buf, sizeof buf - 1);
        close(fd);
        if (r <= 0) continue;
        buf[r] = 0;
        char *l = strstr(buf, "\nUid:");
        unsigned long id[3];
        if (!l || sscanf(l + 5, "%lu %lu %lu", &id[0], &id[1], &id[2]) != 3) continue;
        for (int k = 0; k < 3; k++)
            if (id[k] >= (unsigned long)base && id[k] - (unsigned long)base < (unsigned long)n)
                busy[id[k] - (unsigned long)base] = 1;
    }
    closedir(d);
    return 0;
#endif
}

/* The ledger's quiet answer for n slots whose identities are uids base..:
 * q[s] = 1 no process, 0 a process, -1 unknown (the table or the memory). */
void hv_uids_quiet(uid_t base, int n, signed char *q)
{
    if (n <= 0 || !q) return;
    unsigned char *busy = malloc((size_t)n);
    int ok = busy && hv_uids_busy(base, n, busy) == 0;
    for (int s = 0; s < n; s++) q[s] = (signed char)(!ok ? -1 : busy[s] ? 0 : 1);
    free(busy);
}
