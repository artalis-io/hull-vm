/*
 * confine.c - confinement of the VMM process (docs/architecture.md §2.3),
 * apart from the VMM itself. A provider gives a VM its identity (the uid/gid
 * of its slot), the root its VMM sees, the exec wrapper, limits, and removal.
 *
 *   jailer  Firecracker's jailer (it can exec only Firecracker): a chroot at
 *           <jail_base>/<vmm>/<run>/root, the slot's uid/gid, a per-VM
 *           cgroup v2 with limits (cgroup.c). System mode, or dev as root.
 *   sandbox macOS (vz only): the helper runs as one of a pool of hidden role
 *           accounts (one per slot), under a deny-by-default sandbox profile
 *           applied by an exec wrapper (hull-vm-sandbox), in a root of its own
 *           at <vm.sandbox.base>/<run>. No per-VM memory/CPU cap on the helper
 *           itself (the VMM caps the guest's). System mode, or dev as root.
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
#include <pwd.h>
#include <stdio.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <libproc.h>
#endif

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
    vm->be.confiner = "jailer";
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
 * (jail_base may have changed since) or else from the configured one. It
 * holds the drive images: renamed into <base>/.trash (root's, 0700: the
 * slot's uid, reused by the next VM, cannot reach it) and removed on a worker,
 * never on the event loop. */
static void j_remove(const HvConfig *c, const char *vmm, const char *root, const char *run_id)
{
    char top[700], tail[96];
    snprintf(tail, sizeof tail, "/%s/%s/root", vmm, run_id);
    size_t rl = root ? strlen(root) : 0, tl = strlen(tail);
    if (rl > tl && rl - 5 < sizeof top && !strcmp(root + rl - tl, tail))
        snprintf(top, sizeof top, "%.*s", (int)(rl - 5), root);
    else
        snprintf(top, sizeof top, "%s/%s/%s", c->vm.jail_base, vmm, run_id);
    char trash[700];
    snprintf(trash, sizeof trash, "%s/.trash", c->vm.jail_base);
    hv_rmtree_deferred(top, trash);
    hv_cgroup_remove(c, run_id);
}

/* Startup, nothing live: every per-VM cgroup (killing what is left in it),
 * every jail of this VMM, and what removal had not finished. */
static int j_sweep(const HvConfig *c, const char *vmm)
{
    int killed = hv_cgroup_sweep(c);
    char top[700];
    snprintf(top, sizeof top, "%s/.trash", c->vm.jail_base);
    hv_rmtree(top);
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

/* ── sandbox (macOS) ────────────────────────────────────────────────────── */

/* The pool: uid_base + slot, each a hidden role account the installer made
 * (name _hullvm*, shell /usr/bin/false, primary gid = uid). Virtualization.framework
 * needs a user record (launchd starts its VM service only for a uid getpwuid
 * knows), so an accountless uid cannot be used. */
#define SB_PREFIX "_hullvm"

static int sb_pool_account(uid_t uid, char *why, size_t n)
{
    struct passwd *pw = getpwuid(uid);
    if (!pw) return snprintf(why, n, "uid %u has no account (the installer creates the pool)", uid), -1;
    if (strncmp(pw->pw_name, SB_PREFIX, strlen(SB_PREFIX)) != 0 || strcmp(pw->pw_shell, "/usr/bin/false") ||
        pw->pw_gid != (gid_t)uid || uid == 0)
        return snprintf(why, n, "uid %u is %s (shell %s, gid %u): not a " SB_PREFIX "* pool account",
                        uid, pw->pw_name, pw->pw_shell, (unsigned)pw->pw_gid), -1;
    return 0;
}

/* Number of processes running as uid, or -1. */
static int sb_uid_procs(uid_t uid)
{
#if defined(__APPLE__)
    int n = proc_listpids(PROC_UID_ONLY, uid, NULL, 0);
    if (n <= 0) return n < 0 ? -1 : 0;
    pid_t *pids = calloc((size_t)n, 1);
    if (!pids) return -1;
    n = proc_listpids(PROC_UID_ONLY, uid, pids, n);
    int count = 0;
    for (int i = 0; i < n / (int)sizeof(pid_t); i++) count += pids[i] > 0;
    free(pids);
    return count;
#else
    (void)uid;
    return -1;
#endif
}

/* End the account's launchd user domain: the per-user agents (distnoted, lsd,
 * trustd, ...) launchd starts for it outlive the helper, and a later VM on the
 * same account must not share them. Blocking: workers and startup only.
 * Returns the processes still running as uid afterwards (0 = clean), or -1.
 *
 * Nothing running as the uid means no agent to share: no bootout then. A
 * bootout of an absent domain creates it and tears it down asynchronously,
 * and a helper started in that window fails inside Virtualization.framework
 * (launchd: "Domain is tearing down"). After a real bootout, launchd removes
 * the domain shortly after its last process exits: wait for that too. */
#define SB_DOMAIN_SETTLE_US 500000

/* DIAGNOSTIC (Stage 1): what runs as the pool account (pid:name, up to 12). */
static void sb_diag_procs(uid_t uid, const char *event, int a, int b)
{
#if defined(__APPLE__)
    char list[600] = "";
    size_t used = 0;
    int n = proc_listpids(PROC_UID_ONLY, uid, NULL, 0);
    pid_t *pids = n > 0 ? calloc((size_t)n, 1) : NULL;
    int count = 0;
    if (pids) {
        n = proc_listpids(PROC_UID_ONLY, uid, pids, n);
        for (int i = 0; i < n / (int)sizeof(pid_t); i++) {
            if (pids[i] <= 0) continue;
            if (count++ >= 12) continue;
            char name[64] = "?";
            (void)proc_name(pids[i], name, sizeof name);
            for (char *q = name; *q; q++)
                if (*q == '"' || *q == '\\' || (unsigned char)*q < 0x20) *q = '_';
            int w = snprintf(list + used, sizeof list - used, "%s%d:%s", used ? " " : "", (int)pids[i], name);
            if (w < 0 || (size_t)w >= sizeof list - used) break;
            used += (size_t)w;
        }
        free(pids);
    }
    hv_log("DIAG sandbox account", "\"uid\":%u,\"event\":\"%s\",\"a\":%d,\"b\":%d,\"procs\":%d,\"list\":\"%s\"",
           (unsigned)uid, event, a, b, count, list);
#else
    (void)uid; (void)event; (void)a; (void)b;
#endif
}

static int sb_bootout(uid_t uid)
{
    int running = sb_uid_procs(uid);
    uint64_t t0 = hv_now_ms();
    sb_diag_procs(uid, running <= 0 ? "bootout.skipped_nothing_running" : "bootout.begin", running, 0);
    if (running <= 0) return running;
    char dom[32];
    snprintf(dom, sizeof dom, "user/%u", (unsigned)uid);
    const char *argv[] = {"/bin/launchctl", "bootout", dom, NULL};
    const char *envp[] = {"PATH=/usr/bin:/bin", NULL};
    HvSpawn sp = {.argv = argv, .envp = envp, .timeout_s = 20, .out_max = 4096, .stdout_fd = -1};
    int st = 0;
    (void)hv_run(&sp, &st, NULL, NULL);       /* "no such domain" is fine: checked below */
    sb_diag_procs(uid, "bootout.launchctl_done", st, (int)(hv_now_ms() - t0));
    for (int i = 0; i < 40; i++) {            /* up to 4 s for its processes to go */
        int left = sb_uid_procs(uid);
        if (left < 0) return left;
        if (left == 0) {
            usleep(SB_DOMAIN_SETTLE_US);      /* then for launchd to drop the domain */
            int after = sb_uid_procs(uid);
            sb_diag_procs(uid, "bootout.settled", i, (int)(hv_now_ms() - t0));
            return after;
        }
        usleep(100000);
    }
    sb_diag_procs(uid, "bootout.gave_up", 40, (int)(hv_now_ms() - t0));
    return sb_uid_procs(uid);
}

static int sb_setup(HvConfig *c, HvErr *e)
{
#if !defined(__APPLE__)
    (void)c;
    hv_err_set(e, HV_USAGE, "bad_isolation", "vm.isolation \"sandbox\" is macOS only");
    return -1;
#else
    if (geteuid() != 0) {
        hv_err_set(e, HV_PRIV, "bad_isolation", "vm.isolation \"sandbox\" needs root "
                   "(system mode, or vm.isolation \"none\" for a dev runner)");
        return -1;
    }
    char why[200];
    for (int i = 0; i < c->vm.sandbox_uid_count; i++) {
        if (sb_pool_account((uid_t)(c->vm.sandbox_uid_base + i), why, sizeof why) != 0) {
            hv_err_set(e, HV_DEPENDENCY, "confine", "vm.sandbox pool: %s", why);
            return -1;
        }
    }
    if (hv_mkdirs(c->vm.sandbox_base, 0711) != 0 || chmod(c->vm.sandbox_base, 0711) != 0) {
        hv_err_set(e, HV_FAILED, "confine", "cannot create %s: %s", c->vm.sandbox_base, strerror(errno));
        return -1;
    }
    struct stat st;
    if (lstat(c->vm.sandbox_base, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != 0) {
        hv_err_set(e, HV_REFUSED, "confine", "%s must be a root-owned directory", c->vm.sandbox_base);
        return -1;
    }
    /* The sandbox profile matches resolved paths: a base reached through a
     * symlink (/var is one, to /private/var) would deny the helper its own
     * root. Refuse it here, with the path to use instead. */
    char real[PATH_MAX];
    if (!realpath(c->vm.sandbox_base, real) || strcmp(real, c->vm.sandbox_base) != 0) {
        hv_err_set(e, HV_USAGE, "confine", "vm.sandbox.base %s must be a canonical path (%s)",
                   c->vm.sandbox_base, realpath(c->vm.sandbox_base, real) ? real : strerror(errno));
        return -1;
    }
    return 0;
#endif
}

static int sb_place(const HvConfig *c, HvVm *vm, const char *vmm, HvErr *e)
{
    (void)vmm;
    vm->be.jailed = 1;                        /* an identity of its own: files are handed over */
    vm->be.confiner = "sandbox";
    vm->be.uid = (uid_t)(c->vm.sandbox_uid_base + vm->spec.slot);
    vm->be.gid = (gid_t)vm->be.uid;
    char why[200];
    if (vm->spec.slot < 0 || vm->spec.slot >= c->vm.sandbox_uid_count ||
        sb_pool_account(vm->be.uid, why, sizeof why) != 0) {
        hv_err_set(e, HV_FAILED, "confine", "slot %d: %s", vm->spec.slot,
                   vm->spec.slot < 0 || vm->spec.slot >= c->vm.sandbox_uid_count ? "out of range" : why);
        return -1;
    }
    /* The slot is free (the manager's table), so no VMM runs as this uid; what
     * may remain is the last VM's launchd user domain. Fail closed if anything
     * still runs as the uid after ending it. */
    int left = sb_bootout(vm->be.uid);
    if (left != 0) {
        hv_err_set(e, HV_FAILED, "confine", "uid %u: %d process(es) still running as it after "
                   "launchctl bootout", (unsigned)vm->be.uid, left);
        return -1;
    }
    if (snprintf(vm->be.root, sizeof vm->be.root, "%s/%s", c->vm.sandbox_base, vm->spec.run_id) >=
        (int)sizeof vm->be.root) {
        hv_err_set(e, HV_FAILED, "confine", "sandbox path too long");
        return -1;
    }
    hv_rmtree(vm->be.root);                   /* a stale root of this run id, if any */
    if (mkdir(vm->be.root, 0700) != 0 || chown(vm->be.root, vm->be.uid, vm->be.gid) != 0) {
        hv_err_set(e, HV_FAILED, "confine", "cannot create %s: %s", vm->be.root, strerror(errno));
        return -1;
    }
    return 0;
}

static void sb_vmm_path(const HvVm *vm, const char *name, char *out, size_t n)
{
    snprintf(out, n, "%s/%s", vm->be.root, name);
}

static int sb_own(const HvVm *vm, const char *path)
{
    return lchown(path, vm->be.uid, vm->be.gid);
}

/* hull-vm-sandbox --uid U --gid G --root ROOT -- EXEC [the driver's args]:
 * it drops to the pool account, applies the profile and execs EXEC, failing
 * closed (runner/vz/hull-vm-sandbox.c). */
static int sb_wrap(const HvConfig *c, HvVm *vm, const char *exec, const char **argv, int max,
                   char store[][96])
{
    if (max < 12) return -1;
    snprintf(store[0], 96, "%u", (unsigned)vm->be.uid);
    snprintf(store[1], 96, "%u", (unsigned)vm->be.gid);
    int k = 0;
    argv[k++] = c->vm.sandbox_wrapper;
    argv[k++] = "--uid";
    argv[k++] = store[0];
    argv[k++] = "--gid";
    argv[k++] = store[1];
    argv[k++] = "--root";
    argv[k++] = vm->be.root;
    argv[k++] = "--";
    argv[k++] = exec;
    return k;
}

static void sb_ready(const HvConfig *c, const HvVm *vm)
{
    (void)c;
    (void)vm;
}

/* Remove the VM's root (only under the configured base). It holds the drive
 * images: renamed into <base>/.trash (root's, 0700: the pool account, reused
 * by the next VM, cannot reach it) and removed on a worker. The account's
 * launchd user domain is ended when the slot is next placed, and at startup:
 * that waits on launchctl, which teardown (on the event loop) must not. */
static void sb_remove(const HvConfig *c, const char *vmm, const char *root, const char *run_id)
{
    (void)vmm;
    char p[700];
    size_t bl = strlen(c->vm.sandbox_base);
    if (root && root[0] && !strncmp(root, c->vm.sandbox_base, bl) && root[bl] == '/' && !strstr(root, ".."))
        snprintf(p, sizeof p, "%s", root);
    else if (run_id && run_id[0])
        snprintf(p, sizeof p, "%s/%s", c->vm.sandbox_base, run_id);
    else
        return;
    char trash[700];
    snprintf(trash, sizeof trash, "%s/.trash", c->vm.sandbox_base);
    hv_rmtree_deferred(p, trash);
}

/* Startup, nothing live: end every pool account's user domain and remove
 * every root under the base, and what removal had not finished (.trash).
 * Returns the accounts that still had processes. */
static int sb_sweep(const HvConfig *c, const char *vmm)
{
    (void)vmm;
    int dirty = 0;
    for (int i = 0; i < c->vm.sandbox_uid_count; i++)
        if (sb_bootout((uid_t)(c->vm.sandbox_uid_base + i)) != 0) dirty++;
    char t[700];
    snprintf(t, sizeof t, "%s/.trash", c->vm.sandbox_base);
    hv_rmtree(t);
    DIR *d = opendir(c->vm.sandbox_base);
    struct dirent *de;
    while (d && (de = readdir(d))) {
        if (de->d_name[0] == '.') continue;
        char p[1000];
        snprintf(p, sizeof p, "%s/%s", c->vm.sandbox_base, de->d_name);
        hv_rmtree(p);
    }
    if (d) closedir(d);
    return dirty;
}

static int sb_supports(const char *vmm) { return !strcmp(vmm, "vz"); }

/* The guest's memory and vCPUs are capped by the VMM; the helper process
 * itself has no hard memory or CPU cap on macOS (no cgroups). */
static int sb_limits(const HvConfig *c)
{
    (void)c;
    return 0;
}

static const HvConfiner SANDBOX = {
    .name = "sandbox",
    .supports = sb_supports,
    .setup = sb_setup,
    .place = sb_place,
    .vmm_path = sb_vmm_path,
    .own = sb_own,
    .wrap = sb_wrap,
    .ready = sb_ready,
    .remove = sb_remove,
    .sweep = sb_sweep,
    .extract_identity = j_extract_identity,   /* the pool account: owns nothing else */
    .limits_enforced = sb_limits,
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
    vm->be.confiner = "none";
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
    (void)vmm;
    (void)run_id;
    char trash[700];
    hv_state(c, trash, sizeof trash, "trash", NULL);   /* purged at start-up */
    if (root && root[0]) hv_rmtree_deferred(root, trash);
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
    if (name && !strcmp(name, "jailer")) return &JAILER;
    if (name && !strcmp(name, "sandbox")) return &SANDBOX;
    return &NONE;
}

const HvConfiner *hv_confiner_select(const HvConfig *c)
{
    return hv_confiner_named(c->vm.isolation);
}
