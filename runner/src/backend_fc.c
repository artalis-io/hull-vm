/*
 * backend_fc.c - Firecracker on Linux/KVM, through the jailer (system mode)
 * or directly (dev mode, vm.isolation "none": not an isolation boundary).
 *
 * Files in the VM's root (confine.c: with the jailer, its chroot
 * <jail_base>/firecracker/<run>/root):
 *   vmlinux, rootfs.ext4         hard links (or copies) of the shared images
 *   pkg.ext4, data.ext4, ...     private drives, owned by the run's uid, 0600
 *   vm.json                      Firecracker --config-file
 *   api.sock                     Firecracker API: jail uid only; never guest-reachable
 *   v.sock                       vsock, host-initiated streams (CONNECT <port>)
 *   v.sock_<port>                vsock, guest-initiated streams (runner listens)
 *
 * The jailer (run as root) chroots, creates the VM's cgroup, drops to the
 * run's uid/gid (jail_uid_base + slot, one per concurrent VM) and execs
 * Firecracker, whose own seccomp filters then apply. There is no network
 * device: vsock is the only guest/host channel.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <dirent.h>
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

/* Firecracker's part of the kernel command line: its console and root device,
 * and how its guest ends the VM. The guest contract's own arguments (init=,
 * hullvm.*) come from the core. Chosen at compile time: the runner and its
 * guests run on the host's architecture.
 *   x86_64:  reboot=k makes a guest reboot exit Firecracker (i8042 reset), so
 *            the init ends the VM with a reboot.
 *   aarch64: Firecracker exits on the guest's PSCI SYSTEM_OFF, so the init
 *            powers off. */
#if defined(__x86_64__)
#define BOOT_ARGS "console=ttyS0 reboot=k panic=1 pci=off quiet loglevel=3 root=/dev/vda ro " \
                  "rootfstype=ext4 random.trust_cpu=on hullvm.exit=reboot"
#elif defined(__aarch64__)
#define BOOT_ARGS "console=ttyS0 panic=1 quiet loglevel=3 root=/dev/vda ro rootfstype=ext4 " \
                  "hullvm.exit=poweroff"
#else
/* macOS (dev builds) and other hosts: Firecracker does not run there; the
 * driver is compiled for the process double's tests only. */
#define BOOT_ARGS "console=ttyS0 panic=1 root=/dev/vda ro rootfstype=ext4 hullvm.exit=reboot"
#endif

static int fc_drive_from_tree(const HvConfig *c, const char *tree, const char *out_base,
                              const char *label, int ro, int size_mib, uid_t owner,
                              char *path_out, size_t n, HvErr *e)
{
    (void)ro;
    snprintf(path_out, n, "%s.ext4", out_base);
    return hv_mkfs_ext4(c, tree, path_out, label, size_mib, owner, e);
}

/* The drive is moved out of the jail (the extractor cannot traverse it, and
 * root never reads the image), checked to be a plain file with one link, and
 * handed to the extracting uid: the VM's own slot uid when jailed (it owns
 * nothing else while the slot is held), never the shared helper uid. debugfs
 * then dumps each listed file as that uid, under RLIMIT_FSIZE. */
static int fc_disk_extract(const HvConfig *c, HvVm *vm, const char *drive, const char *scratch,
                           const char *const *gpaths, const char *const *names,
                           const uint64_t *caps, int n, const char *dest, uid_t *uid_out,
                           gid_t *gid_out, HvErr *e)
{
    uid_t xuid;
    gid_t xgid;
    hv_confiner_select(c)->extract_identity(c, vm, &xuid, &xgid);
    int drop = c->system;
    char jimg[700], img[700];
    if (snprintf(jimg, sizeof jimg, "%s/%s.ext4", vm->be.root, drive) >= (int)sizeof jimg ||
        snprintf(img, sizeof img, "%s/%s.ext4", scratch, drive) >= (int)sizeof img) {
        hv_err_set(e, HV_FAILED, "disk_extract", "path too long");
        return -1;
    }
    if (hv_move_file(jimg, img) != 0) {
        hv_err_set(e, HV_FAILED, "disk_extract", "cannot move the %s drive out of the jail", drive);
        return -1;
    }
    int rc = -1;
    if (drop) {
        /* The jail was writable by the VMM: a regular file, and never a link
         * root would follow. */
        int ifd = open(img, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        struct stat ist;
        int ok = ifd >= 0 && fstat(ifd, &ist) == 0 && S_ISREG(ist.st_mode) && ist.st_nlink == 1 &&
                 fchown(ifd, xuid, xgid) == 0 && fchmod(ifd, 0400) == 0;
        if (ifd >= 0) close(ifd);
        if (!ok) {
            hv_err_set(e, HV_FAILED, "disk_extract", "cannot hand the %s drive to the extractor", drive);
            goto out;
        }
    }
    if (hv_mkdirs(dest, 0700) != 0 || (drop && chown(dest, xuid, xgid) != 0)) {
        hv_err_set(e, HV_FAILED, "disk_extract", "cannot create %s", dest);
        goto out;
    }
    for (int i = 0; i < n; i++) {
        char cmd[1400];
        /* -p: the file's mode from the image (the built app is executable);
         * its owner cannot be set by this uid and is not used: the stage
         * worker keeps only the exec bit. */
        if (snprintf(cmd, sizeof cmd, "dump -p %s %s/%s", gpaths[i], dest, names[i]) >= (int)sizeof cmd) {
            hv_err_set(e, HV_FAILED, "disk_extract", "path too long");
            goto out;
        }
        const char *argv[] = {c->vm.debugfs, "-R", cmd, img, NULL};
        HvSpawn s = {.argv = argv, .cwd = dest, .uid = xuid, .gid = xgid, .drop = drop,
                     .timeout_s = 300, .out_max = 4096, .stdout_fd = -1, .fsize_max = caps[i]};
        int st = 0;
        char *o = NULL;
        size_t on = 0;
        if (hv_run(&s, &st, &o, &on) != 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            if (WIFSIGNALED(st) && WTERMSIG(st) == SIGXFSZ)
                hv_err_set(e, HV_FAILED, "disk_extract", "%s in the %s drive is over %llu bytes",
                           gpaths[i], drive, (unsigned long long)caps[i]);
            else
                hv_err_set(e, HV_FAILED, "disk_extract", "debugfs: %s", o ? o : "did not run");
            free(o);
            goto out;
        }
        free(o);
    }
    *uid_out = xuid;
    *gid_out = xgid;
    rc = 0;
out:
    unlink(img);
    return rc;
}

static int link_or_copy(const char *src, const char *dst)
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
    /* The runner's umask is 077: shared images must stay readable by the
     * jail's uid, and are never writable. */
    if (fchmod(out, 0444) != 0) rc = -1;
    close(out);
    return rc;
}

static int fc_prepare(const HvConfig *c, HvVm *vm, HvErr *e)
{
    const HvConfiner *cf = hv_confiner_select(c);
    if (cf->place(c, vm, "firecracker", e) != 0) return -1;
    char p[700];
    snprintf(p, sizeof p, "%s/vmlinux", vm->be.root);
    if (link_or_copy(vm->spec.kernel, p) != 0) goto fail_img;
    snprintf(p, sizeof p, "%s/rootfs.ext4", vm->be.root);
    if (link_or_copy(vm->spec.rootfs, p) != 0) goto fail_img;
    for (int i = 0; i < vm->spec.ndrives; i++) {
        snprintf(p, sizeof p, "%s/%s.ext4", vm->be.root, vm->spec.drives[i].name);
        if (hv_move_file(vm->spec.drives[i].host_path, p) != 0) goto fail_img;
        if (cf->own(vm, p) != 0) goto fail_img;
        chmod(p, 0600);
        snprintf(vm->spec.drives[i].host_path, sizeof vm->spec.drives[i].host_path, "%s", p);
    }
    /* vm.json: paths as the VMM sees them (in its chroot, when confined). */
    HvJson j;
    hv_json_init(&j);
    ShJsonWriter *w = &j.w;
    char path[700], args[1024];
    /* Build guests log at a higher level: a failed build's kernel messages
     * (e.g. a seccomp kill) belong in its log. */
    snprintf(args, sizeof args, "%s %s%s", BOOT_ARGS, vm->spec.guest_args,
             strcmp(vm->spec.kind, "build") ? "" : " loglevel=6 audit=1");
    sh_json_write_object_start(w);
    sh_json_write_key(w, "boot-source");
    sh_json_write_object_start(w);
    cf->vmm_path(vm, "vmlinux", path, sizeof path);
    sh_json_write_kv_string(w, "kernel_image_path", path);
    sh_json_write_kv_string(w, "boot_args", args);
    sh_json_write_object_end(w);
    sh_json_write_key(w, "drives");
    sh_json_write_array_start(w);
    sh_json_write_object_start(w);
    sh_json_write_kv_string(w, "drive_id", "rootfs");
    cf->vmm_path(vm, "rootfs.ext4", path, sizeof path);
    sh_json_write_kv_string(w, "path_on_host", path);
    sh_json_write_kv_bool(w, "is_root_device", true);
    sh_json_write_kv_bool(w, "is_read_only", true);
    sh_json_write_object_end(w);
    for (int i = 0; i < vm->spec.ndrives; i++) {
        sh_json_write_object_start(w);
        sh_json_write_kv_string(w, "drive_id", vm->spec.drives[i].name);
        char dn[64];
        snprintf(dn, sizeof dn, "%s.ext4", vm->spec.drives[i].name);
        cf->vmm_path(vm, dn, path, sizeof path);
        sh_json_write_kv_string(w, "path_on_host", path);
        sh_json_write_kv_bool(w, "is_root_device", false);
        sh_json_write_kv_bool(w, "is_read_only", vm->spec.drives[i].read_only);
        sh_json_write_object_end(w);
    }
    sh_json_write_array_end(w);
    sh_json_write_key(w, "machine-config");
    sh_json_write_object_start(w);
    sh_json_write_kv_int(w, "vcpu_count", vm->spec.vcpus);
    sh_json_write_kv_int(w, "mem_size_mib", vm->spec.mem_mib);
    sh_json_write_kv_bool(w, "smt", false);
    sh_json_write_object_end(w);
    sh_json_write_key(w, "vsock");
    sh_json_write_object_start(w);
    sh_json_write_kv_int(w, "guest_cid", 3);
    cf->vmm_path(vm, "v.sock", path, sizeof path);
    sh_json_write_kv_string(w, "uds_path", path);
    sh_json_write_object_end(w);
    sh_json_write_object_end(w);
    char *cfg = hv_json_take(&j);
    snprintf(p, sizeof p, "%s/vm.json", vm->be.root);
    int rc = hv_write_file(p, cfg, strlen(cfg), 0400);
    free(cfg);
    if (rc != 0 || cf->own(vm, p) != 0) {
        hv_err_set(e, HV_FAILED, "vmm_start", "cannot write %s", p);
        return -1;
    }
    return 0;
fail_img:
    hv_err_set(e, HV_FAILED, "vmm_start", "cannot place %s: %s", p, strerror(errno));
    return -1;
}

/* Firecracker forwards a guest connection to vsock port P to <uds>_P: the
 * listener lives in the jail, owned by the VM's uid (only its VMM connects). */
static int fc_stream_listen(const HvConfig *c, HvVm *vm, uint32_t port, HvErr *e)
{
    char path[700];
    snprintf(path, sizeof path, "%s/v.sock_%u", vm->be.root, port);
    int fd = hv_listen_unix(path, 0, 0, 0, e);
    if (fd >= 0 && hv_confiner_select(c)->own(vm, path) != 0) {
        close(fd);
        hv_err_set(e, HV_FAILED, "transport", "cannot hand %s to the VM", path);
        return -1;
    }
    return fd;
}

static int fc_start(const HvConfig *c, HvVm *vm, HvErr *e)
{
    /* The VMM's output goes to the runner through a pipe (a capped log sink),
     * never straight to a file the guest could fill. */
    int cp[2];
    if (pipe(cp) != 0) {
        hv_err_set(e, HV_FAILED, "vmm_start", "cannot create the console pipe");
        return -1;
    }
    hv_set_cloexec(cp[0]);
    int log = cp[1];
    const HvConfiner *cf = hv_confiner_select(c);
    const char *argv[64];
    char store[8][96], api[600], cfgp[600];
    int k = cf->wrap(c, vm, c->vm.firecracker, argv, 48, store);
    if (k < 0) {
        close(log);
        close(cp[0]);
        hv_err_set(e, HV_FAILED, "confine", "cannot build the confined command");
        return -1;
    }
    cf->vmm_path(vm, "api.sock", api, sizeof api);
    cf->vmm_path(vm, "vm.json", cfgp, sizeof cfgp);
    argv[k++] = "--api-sock";
    argv[k++] = api;
    argv[k++] = "--config-file";
    argv[k++] = cfgp;
    argv[k++] = "--level";
    argv[k++] = "Warning";
    argv[k++] = "--show-level";
    argv[k] = NULL;
    pid_t pid = fork();
    if (pid < 0) {
        close(log);
        close(cp[0]);
        hv_err_set(e, HV_FAILED, "vmm_start", "cannot start the VMM");
        return -1;
    }
    if (pid == 0) {
        setsid();
        int null = open("/dev/null", O_RDONLY);
        if (null >= 0) dup2(null, 0);
        dup2(log, 1);
        dup2(log, 2);
        hv_close_from3();
        if (chdir(vm->be.root) != 0) _exit(126);
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, NULL);
        signal(SIGPIPE, SIG_DFL);
        const char *envp[] = {"PATH=/usr/sbin:/usr/bin:/sbin:/bin", NULL};
        execve(argv[0], (char *const *)argv, (char *const *)envp);
        _exit(127);
    }
    close(log);
    vm->console_fd = cp[0];
    vm->pid = pid;
    vm->be.starttime = hv_proc_starttime(pid);
    return 0;
}

static int fc_connect(HvVm *vm)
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
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0 && errno != EINPROGRESS &&
        errno != EAGAIN) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Firecracker's hybrid vsock: connect to the run's v.sock, send
 * "CONNECT <port>\n", and the stream is the guest's once "OK <n>\n" arrives. */
static int fc_stream_connect(KlEventCtx *ev, HvVm *vm, uint32_t port, int timeout_ms, HvDialCb cb,
                             void *ud)
{
    int fd = fc_connect(vm);
    if (fd < 0) return -1;
    char pre[32];
    snprintf(pre, sizeof pre, "CONNECT %u\n", port);
    return hv_dial_fd(ev, fd, pre, "OK ", timeout_ms, cb, ud);
}

/* PUT /actions {"action_type":"SendCtrlAltDel"}: the guest init gets SIGINT.
 * x86_64 only (an i8042 key sequence); on aarch64 Firecracker has no such
 * action, and the guest contract's control port is the stop. */
static int fc_request_stop(HvVm *vm)
{
#if !defined(__x86_64__)
    (void)vm;
    return -1;
#endif
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (snprintf(sa.sun_path, sizeof sa.sun_path, "%s/api.sock", vm->be.root) >= (int)sizeof sa.sun_path)
        return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    hv_set_cloexec(fd);
    struct timeval tv = {1, 0};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        close(fd);
        return -1;
    }
    static const char body[] = "{\"action_type\":\"SendCtrlAltDel\"}";
    char req[256];
    int n = snprintf(req, sizeof req,
                     "PUT /actions HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
                     "Content-Length: %zu\r\n\r\n%s", sizeof body - 1, body);
    ssize_t w = send(fd, req, (size_t)n, 0);
    char resp[64];
    ssize_t r = w == n ? recv(fd, resp, sizeof resp, 0) : -1;
    close(fd);
    return r > 0 ? 0 : -1;
}

static int fc_kill(HvVm *vm)
{
    if (vm->pid > 0 && !vm->exited) return kill(vm->pid, SIGKILL);
    return 0;
}

static int fc_cleanup(const HvConfig *c, HvVm *vm)
{
    hv_confiner_select(c)->remove(c, "firecracker", vm->be.root, vm->spec.run_id);
    return 0;
}

static int fc_reap_stale(const HvConfig *c, const ShJsonValue *meta)
{
    int pid = sh_json_as_int(sh_json_get(meta, "pid"), 0);
    double st = sh_json_as_double(sh_json_get(meta, "starttime"), 0);
    int killed = 0;
    if (pid > 0 && st > 0 && (double)hv_proc_starttime(pid) == st) {
        killed = kill(pid, SIGKILL) == 0;
        for (int i = 0; i < 50 && (double)hv_proc_starttime(pid) == st; i++) usleep(100000);
    }
    const char *root = hv_json_str(meta, "root"), *id = hv_json_str(meta, "run_id");
    /* Removed by the confinement that made it, as recorded. */
    const char *conf = hv_json_str(meta, "confinement");
    if (!conf) conf = sh_json_as_bool(sh_json_get(meta, "jailed"), false) ? "jailer" : "none";
    if (id) hv_confiner_named(conf)->remove(c, "firecracker", root, id);
    return killed;
}

static int fc_sweep(const HvConfig *c)
{
    return hv_confiner_select(c)->sweep(c, "firecracker");
}

static void fc_ready(const HvConfig *c, HvVm *vm)
{
    hv_confiner_select(c)->ready(c, vm);
}

static int fc_meta_json(HvVm *vm, ShJsonWriter *w)
{
    sh_json_write_object_start(w);
    sh_json_write_kv_string(w, "backend", "firecracker");
    sh_json_write_kv_string(w, "run_id", vm->spec.run_id);
    sh_json_write_kv_string(w, "root", vm->be.root);
    sh_json_write_kv_string(w, "confinement", vm->be.jailed ? "jailer" : "none");
    sh_json_write_kv_bool(w, "jailed", vm->be.jailed);
    sh_json_write_kv_int(w, "uid", (int64_t)vm->be.uid);
    sh_json_write_kv_int(w, "pid", vm->pid);
    sh_json_write_kv_int(w, "starttime", (int64_t)vm->be.starttime);
    return sh_json_write_object_end(w);
}

static const HvBackend FC = {
    .name = "firecracker",
    .hypervisor = "kvm",
    .drive_from_tree = fc_drive_from_tree,
    .prepare = fc_prepare,
    .disk_extract = fc_disk_extract,
    .stream_listen = fc_stream_listen,
    .start = fc_start,
    .stream_connect = fc_stream_connect,
    .request_stop = fc_request_stop,
    .kill = fc_kill,
    .cleanup = fc_cleanup,
    .reap_stale = fc_reap_stale,
    .sweep = fc_sweep,
    .ready = fc_ready,
    .meta_json = fc_meta_json,
};

const HvBackend *hv_backend_firecracker(void) { return &FC; }
