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
