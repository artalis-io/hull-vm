/*
 * confine.c - confinement of the VMM process (docs/architecture.md §2.3),
 * apart from the VMM itself. A provider gives a VM its identity (the uid/gid
 * of its slot), the root its VMM sees, the exec wrapper, limits, and removal.
 *
 *   jailer  Firecracker's jailer (it can exec only Firecracker): a chroot at
 *           <jail_base>/<vmm>/<run>/root, the slot's uid/gid, a per-VM
 *           cgroup v2 with limits (cgroup.c). System mode, or dev as root.
 *   none    dev only, not an isolation boundary: a work directory under the
 *           state dir, the runner's own uid, no limits.
 *
 * The VMM driver asks it where things are (vmm_path), whom files belong to
 * (own), and how to exec; it never computes a jail path or a uid itself.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ── jailer ─────────────────────────────────────────────────────────────── */

static int j_setup(HvConfig *c, HvErr *e)
{
#if defined(__linux__)
    return hv_cgroup_setup(c, e);
#else
    (void)c;
    (void)e;
    return 0;
#endif
}

static int j_place(const HvConfig *c, HvVm *vm, const char *vmm, HvErr *e)
{
    vm->be.jailed = 1;
    vm->be.uid = (uid_t)(c->vm.jail_uid_base + vm->spec.slot);
    vm->be.gid = (gid_t)(c->vm.jail_uid_base + vm->spec.slot);
    if (snprintf(vm->be.root, sizeof vm->be.root, "%s/%s/%s/root", c->vm.jail_base, vmm,
                 vm->spec.run_id) >= (int)sizeof vm->be.root) {
        hv_err_set(e, HV_FAILED, "confine", "jail path too long");
        return -1;
    }
    if (hv_mkdirs(vm->be.root, 0750) != 0) {
        hv_err_set(e, HV_FAILED, "confine", "cannot create %s: %s", vm->be.root, strerror(errno));
        return -1;
    }
    if (chown(vm->be.root, 0, vm->be.gid) != 0) {
        hv_err_set(e, HV_FAILED, "confine", "cannot chown %s", vm->be.root);
        return -1;
    }
    return 0;
}

static void j_vmm_path(const HvVm *vm, const char *name, char *out, size_t n)
{
    (void)vm;
    snprintf(out, n, "/%s", name);           /* inside the chroot */
}

static int j_own(const HvVm *vm, const char *path)
{
    return chown(path, vm->be.uid, vm->be.gid);
}

static int j_wrap(const HvConfig *c, HvVm *vm, const char *exec, const char **argv, int max,
                  char store[][96])
{
    /* store[0..1]: uid, gid; store[2..5]: cgroup limits. */
    if (max < 40) return -1;
    snprintf(store[0], 96, "%u", (unsigned)vm->be.uid);
    snprintf(store[1], 96, "%u", (unsigned)vm->be.gid);
    int k = 0;
    argv[k++] = c->vm.jailer;
    argv[k++] = "--id";
    argv[k++] = vm->spec.run_id;
    argv[k++] = "--exec-file";
    argv[k++] = exec;
    argv[k++] = "--uid";
    argv[k++] = store[0];
    argv[k++] = "--gid";
    argv[k++] = store[1];
    argv[k++] = "--chroot-base-dir";
    argv[k++] = c->vm.jail_base;
    for (int i = 0; i < c->vm.jailer_argc && k < 30; i++) argv[k++] = c->vm.jailer_args[i];
    char (*cg)[96] = store + 2;
    k += hv_cgroup_jailer_args(c, vm->spec.mem_mib, vm->spec.vcpus, cg, argv + k, max - 2 - k);
    argv[k++] = "--";
    return k;
}

static void j_ready(const HvConfig *c, const HvVm *vm)
{
    hv_cgroup_expose(c, vm->spec.run_id);
}

/* The jail is <base>/<vmm>/<run>/root: remove its top, from the recorded root
 * (jail_base may have changed since) or else from the configured one. */
static void j_remove(const HvConfig *c, const char *vmm, const char *root, const char *run_id)
{
    char top[700], tail[96];
    snprintf(tail, sizeof tail, "/%s/%s/root", vmm, run_id);
    size_t rl = root ? strlen(root) : 0, tl = strlen(tail);
    if (rl > tl && rl - 5 < sizeof top && !strcmp(root + rl - tl, tail))
        snprintf(top, sizeof top, "%.*s", (int)(rl - 5), root);
    else
        snprintf(top, sizeof top, "%s/%s/%s", c->vm.jail_base, vmm, run_id);
    hv_rmtree(top);
    hv_cgroup_remove(c, run_id);
}

/* Startup, nothing live: every per-VM cgroup (killing what is left in it) and
 * every jail of this VMM. */
static int j_sweep(const HvConfig *c, const char *vmm)
{
    int killed = hv_cgroup_sweep(c);
    char top[700];
    snprintf(top, sizeof top, "%s/%s", c->vm.jail_base, vmm);
    DIR *d = opendir(top);
    struct dirent *de;
    while (d && (de = readdir(d))) {
        if (de->d_name[0] == '.') continue;
        char p[1000];
        snprintf(p, sizeof p, "%s/%s", top, de->d_name);
        hv_rmtree(p);
    }
    if (d) closedir(d);
    return killed;
}

static void j_extract_identity(const HvConfig *c, const HvVm *vm, uid_t *uid, gid_t *gid)
{
    (void)c;
    *uid = vm->be.uid;     /* owns nothing else while the slot is held */
    *gid = vm->be.gid;
}

static int j_supports(const char *vmm) { return !strcmp(vmm, "firecracker"); }

static int j_limits(const HvConfig *c) { return c->cgroup_vms[0] != 0; }

static const HvConfiner JAILER = {
    .name = "jailer",
    .supports = j_supports,
    .setup = j_setup,
    .place = j_place,
    .vmm_path = j_vmm_path,
    .own = j_own,
    .wrap = j_wrap,
    .ready = j_ready,
    .remove = j_remove,
    .sweep = j_sweep,
    .extract_identity = j_extract_identity,
    .limits_enforced = j_limits,
};

/* ── none (dev: not an isolation boundary) ─────────────────────────────── */

static int n_setup(HvConfig *c, HvErr *e)
{
    (void)c;
    (void)e;
    return 0;
}

static int n_place(const HvConfig *c, HvVm *vm, const char *vmm, HvErr *e)
{
    (void)vmm;
    vm->be.jailed = 0;
    vm->be.uid = getuid();
    vm->be.gid = getgid();
    snprintf(vm->be.root, sizeof vm->be.root, "%s/vms/%s", c->state_dir, vm->spec.run_id);
    if (hv_mkdirs(vm->be.root, 0750) != 0) {
        hv_err_set(e, HV_FAILED, "confine", "cannot create %s: %s", vm->be.root, strerror(errno));
        return -1;
    }
    return 0;
}

static void n_vmm_path(const HvVm *vm, const char *name, char *out, size_t n)
{
    snprintf(out, n, "%s/%s", vm->be.root, name);
}

static int n_own(const HvVm *vm, const char *path)
{
    (void)vm;
    (void)path;
    return 0;
}

static int n_wrap(const HvConfig *c, HvVm *vm, const char *exec, const char **argv, int max,
                  char store[][96])
{
    (void)c;
    (void)vm;
    (void)store;
    if (max < 1) return -1;
    argv[0] = exec;
    return 1;
}

static void n_ready(const HvConfig *c, const HvVm *vm)
{
    (void)c;
    (void)vm;
}

static void n_remove(const HvConfig *c, const char *vmm, const char *root, const char *run_id)
{
    (void)c;
    (void)vmm;
    (void)run_id;
    if (root && root[0]) hv_rmtree(root);
}

static int n_sweep(const HvConfig *c, const char *vmm)
{
    (void)c;
    (void)vmm;
    return 0;                 /* the work directories are under state/vms, purged at startup */
}

static void n_extract_identity(const HvConfig *c, const HvVm *vm, uid_t *uid, gid_t *gid)
{
    (void)vm;
    *uid = c->helper_uid;
    *gid = c->helper_gid;
}

static int n_limits(const HvConfig *c)
{
    (void)c;
    return 0;
}

static int n_supports(const char *vmm)
{
    (void)vmm;
    return 1;
}

static const HvConfiner NONE = {
    .name = "none",
    .supports = n_supports,
    .setup = n_setup,
    .place = n_place,
    .vmm_path = n_vmm_path,
    .own = n_own,
    .wrap = n_wrap,
    .ready = n_ready,
    .remove = n_remove,
    .sweep = n_sweep,
    .extract_identity = n_extract_identity,
    .limits_enforced = n_limits,
};

const HvConfiner *hv_confiner_named(const char *name)
{
    return name && !strcmp(name, "jailer") ? &JAILER : &NONE;
}

const HvConfiner *hv_confiner_select(const HvConfig *c)
{
    return hv_confiner_named(c->vm.isolation);
}
