/*
 * backend_vz.c - Virtualization.framework on macOS (Apple silicon), through the
 * hull-vm-vz helper (runner/vz/hull-vm-vz.swift), one process per VM: it is to
 * this driver what Firecracker is to backend_fc.c.
 *
 * Files in the VM's root (confine.c: "sandbox" <vm.sandbox.base>/<run>, owned
 * by the VM's pool account; "none" <state>/vms/<run>):
 *   vmlinux, rootfs.ext4         copies (or links) of the shared images
 *   pkg.ext4, data.ext4, ...     the run's drives (disk_ext4.c), raw images
 *   vz.json                      the helper's configuration
 *   v.sock                       host-initiated streams ("CONNECT <port>", the
 *                                same handshake as Firecracker's hybrid vsock)
 *   v.sock_<port>                guest-initiated streams (the runner listens)
 *
 * Confinement: "sandbox" (hull-vm-sandbox: a pool account and a sandbox
 * profile; system mode or dev as root) or "none" (dev only). The helper is
 * started through the provider's exec wrapper, and every file it needs is
 * handed to the VM's identity (own).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#if defined(__APPLE__)

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

/* Its part of the kernel command line: the virtio console, the root device,
 * and how the guest ends the VM (the helper exits when the guest stops). */
#define VZ_BOOT_ARGS "console=hvc0 panic=1 quiet loglevel=3 root=/dev/vda ro rootfstype=ext4 " \
                     "hullvm.exit=poweroff"

static int copy_or_link(const char *src, const char *dst)
{
    if (link(src, dst) == 0) return 0;
    int in = open(src, O_RDONLY | O_CLOEXEC), out = -1;
    if (in < 0) return -1;
    out = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0444);
    if (out < 0) {
        close(in);
        return -1;
    }
    char buf[1 << 16];
    ssize_t r;
    int rc = 0;
    while ((r = read(in, buf, sizeof buf)) > 0)
        if (write(out, buf, (size_t)r) != r) { rc = -1; break; }
    close(in);
    if (close(out) != 0) rc = -1;
    return rc;
}

static int vz_prepare(const HvConfig *c, HvVm *vm, HvErr *e)
{
    const HvConfiner *cf = hv_confiner_select(c);
    if (cf->place(c, vm, "vz", e) != 0) return -1;
    char p[700], k[700], rfs[700];
    if (snprintf(k, sizeof k, "%s/vmlinux", vm->be.root) >= (int)sizeof k ||
        snprintf(rfs, sizeof rfs, "%s/rootfs.ext4", vm->be.root) >= (int)sizeof rfs) {
        hv_err_set(e, HV_FAILED, "vmm_start", "VM root path too long");
        return -1;
    }
    if (copy_or_link(vm->spec.kernel, k) != 0 || copy_or_link(vm->spec.rootfs, rfs) != 0) {
        hv_err_set(e, HV_FAILED, "vmm_start", "cannot place the images: %s", strerror(errno));
        return -1;
    }
    char args[1024];
    if (snprintf(args, sizeof args, "%s %s", VZ_BOOT_ARGS, vm->spec.guest_args) >= (int)sizeof args) {
        hv_err_set(e, HV_FAILED, "vmm_start", "kernel command line too long");
        return -1;
    }
    HvJson j;
    hv_json_init(&j);
    ShJsonWriter *w = &j.w;
    sh_json_write_object_start(w);
    sh_json_write_kv_string(w, "kernel", k);
    sh_json_write_kv_string(w, "cmdline", args);
    sh_json_write_kv_string(w, "rootfs", rfs);
    sh_json_write_key(w, "drives");
    sh_json_write_array_start(w);
    for (int i = 0; i < vm->spec.ndrives; i++) {
        if (snprintf(p, sizeof p, "%s/%s.ext4", vm->be.root, vm->spec.drives[i].name) >= (int)sizeof p ||
            strlen(p) >= sizeof vm->spec.drives[i].host_path) {
            hv_json_free(&j);
            hv_err_set(e, HV_FAILED, "vmm_start", "drive path too long");
            return -1;
        }
        if (hv_move_file(vm->spec.drives[i].host_path, p) != 0) {
            hv_json_free(&j);
            hv_err_set(e, HV_FAILED, "vmm_start", "cannot place %s: %s", p, strerror(errno));
            return -1;
        }
        if (chmod(p, 0600) != 0 || cf->own(vm, p) != 0) {
            hv_json_free(&j);
            hv_err_set(e, HV_FAILED, "confine", "cannot hand %s to the VM: %s", p, strerror(errno));
            return -1;
        }
        snprintf(vm->spec.drives[i].host_path, sizeof vm->spec.drives[i].host_path, "%s", p);
        sh_json_write_object_start(w);
        sh_json_write_kv_string(w, "path", p);
        sh_json_write_kv_bool(w, "ro", vm->spec.drives[i].read_only);
        sh_json_write_object_end(w);
    }
    sh_json_write_array_end(w);
    sh_json_write_kv_int(w, "cpus", vm->spec.vcpus);
    sh_json_write_kv_int(w, "mem_mib", vm->spec.mem_mib);
    snprintf(p, sizeof p, "%s/v.sock", vm->be.root);      /* no longer than <root>/vmlinux: fits */
    sh_json_write_kv_string(w, "uds", p);
    sh_json_write_key(w, "listen");
    sh_json_write_array_start(w);
    /* The helper relays only the guest-initiated ports it is given: the guest
     * contract's, for this VM's kind. */
    if (!strcmp(vm->spec.kind, "run")) sh_json_write_int(w, HV_PORT_EGRESS);
    if (!strcmp(vm->spec.kind, "job")) {
        sh_json_write_int(w, HV_PORT_JOB_STDOUT);
        sh_json_write_int(w, HV_PORT_JOB_STDERR);
    }
    sh_json_write_array_end(w);
    sh_json_write_object_end(w);
    char *cfg = hv_json_take(&j);
    snprintf(p, sizeof p, "%s/vz.json", vm->be.root);     /* as long as <root>/vmlinux: fits */
    int rc = cfg ? hv_write_file(p, cfg, strlen(cfg), 0400) : -1;
    free(cfg);
    if (rc == 0) rc = cf->own(vm, p);
    if (rc != 0) {
        hv_err_set(e, HV_FAILED, "vmm_start", "cannot write %s", p);
        return -1;
    }
    return 0;
}

static int vz_start(const HvConfig *c, HvVm *vm, HvErr *e)
{
    int cp[2];
    if (pipe(cp) != 0) {
        hv_err_set(e, HV_FAILED, "vmm_start", "cannot create the console pipe");
        return -1;
    }
    hv_set_cloexec(cp[0]);
    char cfgp[700];
    if (snprintf(cfgp, sizeof cfgp, "%s/vz.json", vm->be.root) >= (int)sizeof cfgp) {
        hv_err_set(e, HV_FAILED, "vmm_start", "VM root path too long");
        return -1;
    }
    const HvConfiner *cf = hv_confiner_select(c);
    const char *argv[24];
    char store[8][96];
    int k = cf->wrap(c, vm, c->vm.vz, argv, 20, store);
    if (k < 0) {
        close(cp[0]);
        close(cp[1]);
        hv_err_set(e, HV_FAILED, "confine", "cannot build the confined command");
        return -1;
    }
    argv[k++] = cfgp;
    argv[k] = NULL;
    pid_t pid = fork();
    if (pid < 0) {
        close(cp[0]);
        close(cp[1]);
        hv_err_set(e, HV_FAILED, "vmm_start", "cannot start the VMM");
        return -1;
    }
    if (pid == 0) {
        setsid();
        int null = open("/dev/null", O_RDONLY);
        if (null >= 0) dup2(null, 0);
        dup2(cp[1], 1);
        dup2(cp[1], 2);
        hv_gate_child(vm);                 /* the launch gate: exits unless authorized */
        /* Option A (slot-ledger proposal §12): the child itself drops to the
         * slot's pool identity, then execs the wrapper in its no-root mode. */
        if (vm->be.jailed) {
            if (setgroups(0, NULL) != 0 || setgid(vm->be.gid) != 0 || setuid(vm->be.uid) != 0) _exit(126);
            if (getuid() != vm->be.uid || geteuid() != vm->be.uid || getgid() != vm->be.gid ||
                getegid() != vm->be.gid || setuid(0) == 0)
                _exit(126);
        }
        hv_close_from3();
        if (chdir(vm->be.root) != 0) _exit(126);
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, NULL);
        signal(SIGPIPE, SIG_DFL);
        const char *envp[] = {"PATH=/usr/bin:/bin", NULL};
        execve(argv[0], (char *const *)argv, (char *const *)envp);
        _exit(127);
    }
    close(cp[1]);
    vm->console_fd = cp[0];
    vm->pid = pid;
    vm->be.starttime = hv_proc_starttime(pid);
    return 0;
}

static int vz_stream_connect(KlEventCtx *ev, HvVm *vm, uint32_t port, int timeout_ms, HvDialCb cb,
                             void *ud)
{
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (snprintf(sa.sun_path, sizeof sa.sun_path, "%s/v.sock", vm->be.root) >= (int)sizeof sa.sun_path)
        return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    hv_set_nonblock(fd);
    hv_set_cloexec(fd);
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0 && errno != EINPROGRESS && errno != EAGAIN) {
        close(fd);
        return -1;
    }
    char pre[32];
    snprintf(pre, sizeof pre, "CONNECT %u\n", port);
    return hv_dial_fd(ev, fd, pre, "OK ", timeout_ms, cb, ud);
}

static int vz_stream_listen(const HvConfig *c, HvVm *vm, uint32_t port, HvErr *e)
{
    char path[700];
    if (snprintf(path, sizeof path, "%s/v.sock_%u", vm->be.root, port) >= (int)sizeof path) {
        hv_err_set(e, HV_FAILED, "transport", "VM root path too long");
        return -1;
    }
    int fd = hv_listen_unix(path, 0, 0, 0, e);
    if (fd >= 0 && hv_confiner_select(c)->own(vm, path) != 0) {   /* the helper connects to it */
        close(fd);
        hv_err_set(e, HV_FAILED, "transport", "cannot hand %s to the VM", path);
        return -1;
    }
    return fd;
}

/* The VMM's own stop: the helper asks the guest (requestStop). The guest
 * contract's control port is tried first, by the core. */
static int vz_request_stop(HvVm *vm)
{
    return (vm->pid > 0 && !vm->exited) ? kill(vm->pid, SIGTERM) : 0;
}

static int vz_kill(HvVm *vm)
{
    return (vm->pid > 0 && !vm->exited) ? kill(vm->pid, SIGKILL) : 0;
}

static int vz_cleanup(const HvConfig *c, HvVm *vm)
{
    hv_confiner_select(c)->remove(c, "vz", vm->be.root, vm->spec.run_id);
    return 0;
}

static int vz_reap_stale(const HvConfig *c, const ShJsonValue *meta, HvKeep *keep)
{
    int pid = sh_json_as_int(sh_json_get(meta, "pid"), 0);
    double st = sh_json_as_double(sh_json_get(meta, "starttime"), 0);
    int killed = 0;
    if (pid > 0 && st > 0 && (double)hv_proc_starttime(pid) == st) {
        killed = kill(pid, SIGKILL) == 0;
        for (int i = 0; i < 50 && (double)hv_proc_starttime(pid) == st; i++) usleep(100000);
    }
    const char *root = hv_json_str(meta, "root"), *id = hv_json_str(meta, "run_id");
    int gone = !(pid > 0 && st > 0 && (double)hv_proc_starttime(pid) == st);
    if (keep && gone) hv_ext4_keep_drive(root, keep);   /* as Firecracker: the helper is gone */
    const char *conf = hv_json_str(meta, "confinement");
    if (id) hv_confiner_named(conf)->remove(c, "vz", root, id);   /* the provider that placed it */
    return killed;
}

/* Startup, nothing live: what the confinement provider could have left (for
 * "sandbox": the pool accounts' launchd user domains and the VM roots). */
static int vz_sweep(const HvConfig *c)
{
    return hv_confiner_select(c)->sweep(c, "vz");
}

static int vz_meta_json(HvVm *vm, ShJsonWriter *w)
{
    sh_json_write_object_start(w);
    sh_json_write_kv_string(w, "backend", "vz");
    sh_json_write_kv_string(w, "run_id", vm->spec.run_id);
    sh_json_write_kv_string(w, "root", vm->be.root);
    sh_json_write_kv_string(w, "confinement", vm->be.confiner ? vm->be.confiner : "none");
    sh_json_write_kv_int(w, "pid", vm->pid);
    sh_json_write_kv_int(w, "starttime", (int64_t)vm->be.starttime);
    return sh_json_write_object_end(w);
}

/* The slot ledger's evidence kind: the pool uid (§12). There is no cheap
 * predicate for the loop: a VZ slot is fenced at its VM's end and released
 * by the ordered termination protocol (§12.3, vz_reclaim), which blocks and
 * so runs only on a worker (the scheduler's probes) or at startup. */
static HvLedgerEvidence vz_evidence_kind(const HvConfig *c) { (void)c; return HV_LE_POOL; }
/* §7 step 5: no process with the slot's pool uid (a complete sysctl table).
 * A slot that is not quiet is fenced; nothing here releases one. */
/* §7 step 6: the pool's per-VM resources are its accounts. Those inside
 * the range are the slots' (the quiet check); those outside are orphans. */
static int vz_orphans(const HvConfig *c, int (*named)(void *ctx, const char *name), void *ctx)
{
    (void)named;
    (void)ctx;
    if (strcmp(c->vm.isolation, "sandbox")) return 0;
    return hv_pool_orphans(c);
}
/* §12.3, on a worker or at startup only (blocking). */
static int vz_reclaim(const HvConfig *c, const HvSlotRec *r, const char *caller)
{
    if (strcmp(c->vm.isolation, "sandbox") || r->evidence != HV_LE_POOL) return HV_EV_UNKNOWN;
    return hv_pool_reclaim(c, r, caller);
}
static void vz_quiet(const HvConfig *c, int n, signed char *q)
{
    if (strcmp(c->vm.isolation, "sandbox")) {
        memset(q, 1, (size_t)n);
        return;
    }
    hv_uids_quiet((uid_t)c->vm.sandbox_uid_base, n, q);
}

static const HvBackend VZ = {
    .name = "vz",
    .hypervisor = "hvf",
    .jobs = 1,
    .drive_from_tree = hv_ext4_drive_from_tree,
    .disk_extract = hv_ext4_disk_extract,
    .prepare = vz_prepare,
    .stream_listen = vz_stream_listen,
    .start = vz_start,
    .stream_connect = vz_stream_connect,
    .request_stop = vz_request_stop,
    .kill = vz_kill,
    .cleanup = vz_cleanup,
    .reap_stale = vz_reap_stale,
    .evidence_kind = vz_evidence_kind,
    .evidence = NULL,
    .quiet = vz_quiet,
    .reclaim = vz_reclaim,
    .orphans = vz_orphans,
    .sweep = vz_sweep,
    .meta_json = vz_meta_json,
};

const HvBackend *hv_backend_vz(void) { return &VZ; }

#else
const HvBackend *hv_backend_vz(void) { return NULL; }
#endif
