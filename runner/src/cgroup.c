/*
 * cgroup.c - per-VM cgroups (cgroup v2), system mode.
 *
 * The runner runs as a systemd service with Delegate=yes. At start it:
 *   1. reads its own cgroup from /proc/self/cgroup (".../hull-vm-runner.service");
 *   2. moves itself into a leaf "<service>/runner" (cgroup v2 allows no
 *      processes in a cgroup that distributes controllers to children);
 *   3. enables cpu, memory and pids for "<service>" and "<service>/vms".
 * Every VM is then started by the jailer with --parent-cgroup
 * "<service>/vms" and explicit memory.max / cpu.max / pids.max, so it gets a
 * cgroup of its own, bounded, and still inside the service: when the runner
 * dies, systemd's stop kills the VMs with it.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/magic.h>
#include <linux/sched.h>
#include <signal.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#endif

#define CG_ROOT "/sys/fs/cgroup"

static int write_str(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = write(fd, s, strlen(s));
    int e = errno;
    close(fd);
    errno = e;
    return n == (ssize_t)strlen(s) ? 0 : -1;
}

static int enable_controllers(const char *dir, HvErr *e)
{
    char p[600];
    snprintf(p, sizeof p, "%s/cgroup.subtree_control", dir);
    const char *ctl[] = {"+cpu", "+memory", "+pids", NULL};
    for (int i = 0; ctl[i]; i++) {
        if (write_str(p, ctl[i]) != 0) {
            hv_err_set(e, HV_DEPENDENCY, "confine",
                       "cannot enable %s in %s: %s (is the unit Delegate=yes?)", ctl[i] + 1, dir,
                       strerror(errno));
            return -1;
        }
    }
    return 0;
}

int hv_cgroup_setup(HvConfig *c, HvErr *e)
{
    c->cgroup_vms[0] = 0;
    if (!c->system || strcmp(c->vm.cgroups, "auto")) return 0;
    FILE *f = fopen("/proc/self/cgroup", "r");
    char line[512], own[400] = "";
    while (f && fgets(line, sizeof line, f)) {
        if (!strncmp(line, "0::", 3)) {
            snprintf(own, sizeof own, "%s", line + 3);
            own[strcspn(own, "\n")] = 0;
        }
    }
    if (f) fclose(f);
    if (!own[0] || !strcmp(own, "/")) {
        hv_err_set(e, HV_DEPENDENCY, "confine",
                   "no cgroup v2 service cgroup (run under systemd, or set vm.cgroups \"off\")");
        return -1;
    }
    /* Already moved by an earlier start of this process tree: own ends in /runner. */
    size_t ol = strlen(own);
    if (ol > 7 && !strcmp(own + ol - 7, "/runner")) own[ol - 7] = 0;
    char base[600], leaf[640], vms[640], pid[32];
    snprintf(base, sizeof base, CG_ROOT "%s", own);
    snprintf(leaf, sizeof leaf, "%s/runner", base);
    snprintf(vms, sizeof vms, "%s/vms", base);
    if ((mkdir(leaf, 0755) != 0 && errno != EEXIST) || (mkdir(vms, 0755) != 0 && errno != EEXIST)) {
        hv_err_set(e, HV_DEPENDENCY, "confine", "cannot create cgroups under %s: %s", base,
                   strerror(errno));
        return -1;
    }
    char procs[700];
    snprintf(procs, sizeof procs, "%s/cgroup.procs", leaf);
    snprintf(pid, sizeof pid, "%d", (int)getpid());
    if (write_str(procs, pid) != 0) {
        hv_err_set(e, HV_DEPENDENCY, "confine", "cannot move the runner into %s: %s", leaf,
                   strerror(errno));
        return -1;
    }
    /* The unit's UMask (0077) would make these 0700; limits are not secret,
     * and systemd's own cgroups are 0755. */
    if (chmod(leaf, 0755) != 0 || chmod(vms, 0755) != 0) {
        hv_err_set(e, HV_DEPENDENCY, "confine", "cannot set the mode of %s: %s", vms, strerror(errno));
        return -1;
    }
    if (enable_controllers(base, e) != 0 || enable_controllers(vms, e) != 0) return -1;
    snprintf(c->cgroup_vms, sizeof c->cgroup_vms, "%s/vms", own + 1);   /* relative to CG_ROOT */
    return 0;
}

/* jailer flags for one VM; returns how many argv slots were filled. */
int hv_cgroup_jailer_args(const HvConfig *c, int mem_mib, int vcpus, char store[4][96],
                          const char **argv, int max)
{
    if (!c->cgroup_vms[0] || max < 8) return 0;
    snprintf(store[0], 96, "memory.max=%llu",
             (unsigned long long)(mem_mib + c->vm.mem_overhead_mib) << 20);
    snprintf(store[1], 96, "cpu.max=%d 100000", vcpus * 100000);
    snprintf(store[2], 96, "pids.max=%d", c->vm.pids_max);
    int k = 0;
    argv[k++] = "--parent-cgroup";
    argv[k++] = c->cgroup_vms;
    for (int i = 0; i < 3; i++) {
        argv[k++] = "--cgroup";
        argv[k++] = store[i];
    }
    return k;
}

int hv_cgroup_sweep(const HvConfig *c)
{
    if (!c->cgroup_vms[0]) return 0;
    char vms[700];
    snprintf(vms, sizeof vms, CG_ROOT "/%s", c->cgroup_vms);
    DIR *d = opendir(vms);
    if (!d) return 0;
    int killed = 0;
    struct dirent *de;
    while ((de = readdir(d))) {
        if (de->d_name[0] == '.' || de->d_type != DT_DIR) continue;
        char p[1000], procs[1100], kill_[1100];
        snprintf(p, sizeof p, "%s/%s", vms, de->d_name);
        snprintf(procs, sizeof procs, "%s/cgroup.procs", p);
        snprintf(kill_, sizeof kill_, "%s/cgroup.kill", p);
        char buf[64];
        int fd = open(procs, O_RDONLY | O_CLOEXEC);
        ssize_t n = fd >= 0 ? read(fd, buf, sizeof buf) : 0;
        if (fd >= 0) close(fd);
        if (n > 0) {
            killed++;
            write_str(kill_, "1");                  /* Linux 5.14+: SIGKILL to all */
            for (int i = 0; i < 50 && rmdir(p) != 0 && errno == EBUSY; i++) usleep(100000);
        }
        rmdir(p);
    }
    closedir(d);
    return killed;
}

void hv_cgroup_remove(const HvConfig *c, const char *run_id)
{
    if (!c->cgroup_vms[0] || !run_id || !*run_id) return;
    char p[700];
    snprintf(p, sizeof p, CG_ROOT "/%s/%s", c->cgroup_vms, run_id);
    rmdir(p);
}

/* A VM's cgroup, made by the jailer under the runner's umask: readable by all,
 * as above (the limits it holds can be inspected without root). */
void hv_cgroup_expose(const HvConfig *c, const char *run_id)
{
    if (!c->cgroup_vms[0] || !run_id || !*run_id) return;
    char p[700];
    snprintf(p, sizeof p, CG_ROOT "/%s/%s", c->cgroup_vms, run_id);
    (void)chmod(p, 0755);
}

/* ── per-VM cgroups named by slot generation (slot-ledger proposal §6, §8) ── */

int hv_cgroup_vm_create(const HvConfig *c, const char *instance, HvErr *e)
{
    if (!c->cgroup_vms[0]) return 0;
    char p[700];
    if (snprintf(p, sizeof p, CG_ROOT "/%s/%s", c->cgroup_vms, instance) >= (int)sizeof p) {
        hv_err_set(e, HV_FAILED, "confine", "per-VM cgroup path too long");
        return -1;
    }
    if (mkdir(p, 0755) != 0) {
        /* A generation is new by construction (T1): an existing cgroup of
         * that name is not ours to reuse. */
        hv_err_set(e, HV_FAILED, "confine", "cannot create the VM's cgroup %s: %s", p, strerror(errno));
        return -1;
    }
    return 0;
}

int hv_cgroup_vm_open(const HvConfig *c, const char *instance)
{
    if (!c->cgroup_vms[0] || !instance || !*instance) return -1;
    char p[700];
    if (snprintf(p, sizeof p, CG_ROOT "/%s/%s", c->cgroup_vms, instance) >= (int)sizeof p) return -1;
    return open(p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

pid_t hv_fork_into_cgroup(int cgfd)
{
#if defined(__linux__) && defined(SYS_clone3) && defined(CLONE_INTO_CGROUP)
    /* clone3 without a stack: like fork, but the child starts in the cgroup
     * (no window outside it). No fallback to fork (§6). */
    struct clone_args a;
    memset(&a, 0, sizeof a);
    a.flags = CLONE_INTO_CGROUP;
    a.exit_signal = SIGCHLD;
    a.cgroup = (uint64_t)cgfd;
    return (pid_t)syscall(SYS_clone3, &a, sizeof a);
#else
    (void)cgfd;
    errno = ENOSYS;
    return -1;
#endif
}

int hv_cgroup_evidence(const HvConfig *c, const HvSlotRec *r)
{
#ifndef __linux__
    (void)c;
    (void)r;
    return HV_EV_UNKNOWN;
#else
    if (!c->cgroup_vms[0] || r->evidence != HV_LE_CGROUP) return HV_EV_UNKNOWN;
    char vms[700], want[800];
    snprintf(vms, sizeof vms, CG_ROOT "/%s", c->cgroup_vms);
    if (snprintf(want, sizeof want, "%s/%s", vms, r->generation) >= (int)sizeof want || strcmp(want, r->cgroup))
        return HV_EV_UNKNOWN;                       /* not the runner's current subtree */
    int dfd = open(vms, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return HV_EV_UNKNOWN;
    struct statfs sf;
    if (fstatfs(dfd, &sf) != 0 || sf.f_type != CGROUP2_SUPER_MAGIC) {
        close(dfd);
        return HV_EV_UNKNOWN;
    }
    int res = HV_EV_UNKNOWN;
    int g = openat(dfd, r->generation, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (g < 0) {
        /* Absent in an accessible cgroup2 hierarchy: T1 preceded the mkdir,
         * and the mkdir the only fork, so no process of g can exist. */
        res = errno == ENOENT ? HV_EV_GONE : HV_EV_UNKNOWN;
    } else {
        char buf[256];
        int ev = openat(g, "cgroup.events", O_RDONLY | O_CLOEXEC);
        ssize_t n = ev >= 0 ? read(ev, buf, sizeof buf - 1) : -1;
        if (ev >= 0) close(ev);
        int populated = -1;
        if (n > 0) {
            buf[n] = 0;
            char *pp = strstr(buf, "populated ");
            if (pp && (pp[10] == '0' || pp[10] == '1') && (pp[11] == '\n' || pp[11] == 0)) populated = pp[10] - '0';
        }
        if (populated == 1) {
            int k = openat(g, "cgroup.kill", O_WRONLY | O_CLOEXEC);
            if (k >= 0) {
                (void)!write(k, "1", 1);
                close(k);
            }
            res = HV_EV_ALIVE;
        } else if (populated == 0) {
            if (unlinkat(dfd, r->generation, AT_REMOVEDIR) == 0 || errno == ENOENT) res = HV_EV_GONE;
            else if (errno == EBUSY) res = HV_EV_ALIVE;
        }
        close(g);
    }
    close(dfd);
    if (res == HV_EV_GONE && hv_uid_has_process((uid_t)(c->vm.jail_uid_base + r->slot))) res = HV_EV_UNKNOWN;
    return res;
#endif
}

int hv_cgroup_orphans(const HvConfig *c, int (*named)(void *ctx, const char *name), void *ctx)
{
    if (!c->cgroup_vms[0]) return 0;
    char vms[700];
    snprintf(vms, sizeof vms, CG_ROOT "/%s", c->cgroup_vms);
    DIR *d = opendir(vms);
    if (!d) return errno == ENOENT ? 0 : 1;
    int left = 0;
    struct dirent *de;
    while ((de = readdir(d))) {
        if (de->d_name[0] == '.' || de->d_type != DT_DIR || named(ctx, de->d_name)) continue;
        char p[1000], k[1100];
        snprintf(p, sizeof p, "%s/%s", vms, de->d_name);
        snprintf(k, sizeof k, "%s/cgroup.kill", p);
        /* Never mapped to a slot by guesswork: ended, whatever it is. */
        (void)write_str(k, "1");
        int gone = 0;
        for (int i = 0; i < 50 && !(gone = rmdir(p) == 0 || errno == ENOENT); i++) usleep(100000);
        if (!gone) left++;
        hv_log(gone ? "slot ledger: an orphan cgroup was ended" : "slot ledger: an orphan cgroup cannot be ended",
               "\"cgroup\":\"%s\"", de->d_name);
    }
    closedir(d);
    return left;
}
