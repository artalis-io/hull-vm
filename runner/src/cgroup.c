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
