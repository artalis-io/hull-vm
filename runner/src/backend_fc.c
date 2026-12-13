/*
 * backend_fc.c - Firecracker on Linux/KVM, through the jailer (system mode)
 * or directly (dev mode, vm.isolation "none": not an isolation boundary).
 *
 * Jail layout (<jail_base>/firecracker/<run>/root, the VMM's chroot):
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
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define BOOT_ARGS "console=ttyS0 reboot=k panic=1 pci=off quiet loglevel=3 root=/dev/vda ro " \
                  "rootfstype=ext4 init=/sbin/hull-vm-init random.trust_cpu=on"

static int fc_binary_supported(const char *path, char *why, size_t n)
{
    char arch[16];
    if (hv_elf_arch(path, arch, sizeof arch, why, n) != 0) {
        size_t l = strlen(why);
        struct utsname u;
        uname(&u);
        snprintf(why + l, n - l, "; this host boots linux-%s guests", u.machine);
        return -1;
    }
    struct utsname u;
    uname(&u);
    const char *host = !strcmp(u.machine, "arm64") ? "aarch64" : u.machine;
    if (strcmp(arch, host)) {
        snprintf(why, n, "the app binary is linux-%s; this host boots linux-%s guests", arch, host);
        return -1;
    }
    return 0;
}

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
    uid_t xuid = vm->jailed ? vm->uid : c->helper_uid;
    gid_t xgid = vm->jailed ? vm->gid : c->helper_gid;
    int drop = c->system;
    char jimg[700], img[700];
    if (snprintf(jimg, sizeof jimg, "%s/%s.ext4", vm->root, drive) >= (int)sizeof jimg ||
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
        if (snprintf(cmd, sizeof cmd, "dump %s %s/%s", gpaths[i], dest, names[i]) >= (int)sizeof cmd) {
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
    vm->jailed = !strcmp(c->vm.isolation, "jailer");
    if (vm->jailed) {
        vm->uid = (uid_t)(c->vm.jail_uid_base + vm->spec.slot);
        vm->gid = (gid_t)(c->vm.jail_uid_base + vm->spec.slot);
        snprintf(vm->root, sizeof vm->root, "%s/firecracker/%s/root", c->vm.jail_base,
                 vm->spec.run_id);
    } else {
        vm->uid = getuid();
        vm->gid = getgid();
        snprintf(vm->root, sizeof vm->root, "%s/vms/%s", c->state_dir, vm->spec.run_id);
    }
    if (hv_mkdirs(vm->root, 0750) != 0) {
        hv_err_set(e, HV_FAILED, "jail", "cannot create %s: %s", vm->root, strerror(errno));
        return -1;
    }
    if (vm->jailed && chown(vm->root, 0, vm->gid) != 0) {
        hv_err_set(e, HV_FAILED, "jail", "cannot chown %s", vm->root);
        return -1;
    }
    char p[700];
    snprintf(p, sizeof p, "%s/vmlinux", vm->root);
    if (link_or_copy(vm->spec.kernel, p) != 0) goto fail_img;
    snprintf(p, sizeof p, "%s/rootfs.ext4", vm->root);
    if (link_or_copy(vm->spec.rootfs, p) != 0) goto fail_img;
    for (int i = 0; i < vm->spec.ndrives; i++) {
        snprintf(p, sizeof p, "%s/%s.ext4", vm->root, vm->spec.drives[i].name);
        if (hv_move_file(vm->spec.drives[i].host_path, p) != 0) goto fail_img;
        if (vm->jailed && chown(p, vm->uid, vm->gid) != 0) goto fail_img;
        chmod(p, 0600);
        snprintf(vm->spec.drives[i].host_path, sizeof vm->spec.drives[i].host_path, "%s", p);
    }
    /* vm.json */
    const char *pre = vm->jailed ? "" : vm->root;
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
    snprintf(path, sizeof path, "%s/vmlinux", pre);
    sh_json_write_kv_string(w, "kernel_image_path", path);
    sh_json_write_kv_string(w, "boot_args", args);
    sh_json_write_object_end(w);
    sh_json_write_key(w, "drives");
    sh_json_write_array_start(w);
    sh_json_write_object_start(w);
    sh_json_write_kv_string(w, "drive_id", "rootfs");
    snprintf(path, sizeof path, "%s/rootfs.ext4", pre);
    sh_json_write_kv_string(w, "path_on_host", path);
    sh_json_write_kv_bool(w, "is_root_device", true);
    sh_json_write_kv_bool(w, "is_read_only", true);
    sh_json_write_object_end(w);
    for (int i = 0; i < vm->spec.ndrives; i++) {
        sh_json_write_object_start(w);
        sh_json_write_kv_string(w, "drive_id", vm->spec.drives[i].name);
        snprintf(path, sizeof path, "%s/%s.ext4", pre, vm->spec.drives[i].name);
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
    snprintf(path, sizeof path, "%s/v.sock", pre);
    sh_json_write_kv_string(w, "uds_path", path);
    sh_json_write_object_end(w);
    sh_json_write_object_end(w);
    char *cfg = hv_json_take(&j);
    snprintf(p, sizeof p, "%s/vm.json", vm->root);
    int rc = hv_write_file(p, cfg, strlen(cfg), 0400);
    free(cfg);
    if (rc != 0 || (vm->jailed && chown(p, vm->uid, vm->gid) != 0)) {
        hv_err_set(e, HV_FAILED, "jail", "cannot write %s", p);
        return -1;
    }
    return 0;
fail_img:
    hv_err_set(e, HV_FAILED, "jail", "cannot place %s: %s", p, strerror(errno));
    return -1;
}

static int fc_host_listen_path(HvVm *vm, uint32_t port, char *out, size_t n)
{
    snprintf(out, n, "%s/v.sock_%u", vm->root, port);
    return 0;
}

static int fc_prepare_listener(HvVm *vm, const char *path)
{
    if (vm->jailed && chown(path, vm->uid, vm->gid) != 0) return -1;
    return chmod(path, 0600);
}

static int fc_start(const HvConfig *c, HvVm *vm, HvErr *e)
{
    /* The VMM's output goes to the runner through a pipe (a capped log sink),
     * never straight to a file the guest could fill. */
    int cp[2];
    if (pipe(cp) != 0) {
        hv_err_set(e, HV_FAILED, "log", "cannot create the console pipe");
        return -1;
    }
    hv_set_cloexec(cp[0]);
    int log = cp[1];
    const char *argv[56];
    int k = 0;
    char uid[16], gid[16], api[600], cfgp[600];
    char cgstore[4][96];
    if (vm->jailed) {
        snprintf(uid, sizeof uid, "%u", (unsigned)vm->uid);
        snprintf(gid, sizeof gid, "%u", (unsigned)vm->gid);
        argv[k++] = c->vm.jailer;
        argv[k++] = "--id";
        argv[k++] = vm->spec.run_id;
        argv[k++] = "--exec-file";
        argv[k++] = c->vm.firecracker;
        argv[k++] = "--uid";
        argv[k++] = uid;
        argv[k++] = "--gid";
        argv[k++] = gid;
        argv[k++] = "--chroot-base-dir";
        argv[k++] = c->vm.jail_base;
        for (int i = 0; i < c->vm.jailer_argc && k < 30; i++) argv[k++] = c->vm.jailer_args[i];
        k += hv_cgroup_jailer_args(c, vm->spec.mem_mib, vm->spec.vcpus, cgstore, argv + k, 40 - k);
        argv[k++] = "--";
        argv[k++] = "--api-sock";
        argv[k++] = "/api.sock";
        argv[k++] = "--config-file";
        argv[k++] = "/vm.json";
    } else {
        snprintf(api, sizeof api, "%s/api.sock", vm->root);
        snprintf(cfgp, sizeof cfgp, "%s/vm.json", vm->root);
        argv[k++] = c->vm.firecracker;
        argv[k++] = "--api-sock";
        argv[k++] = api;
        argv[k++] = "--config-file";
        argv[k++] = cfgp;
    }
    argv[k++] = "--level";
    argv[k++] = "Warning";
    argv[k++] = "--show-level";
    argv[k] = NULL;
    pid_t pid = fork();
    if (pid < 0) {
        close(log);
        close(cp[0]);
        hv_err_set(e, HV_FAILED, "fork", "cannot start the VMM");
        return -1;
    }
    if (pid == 0) {
        setsid();
        int null = open("/dev/null", O_RDONLY);
        if (null >= 0) dup2(null, 0);
        dup2(log, 1);
        dup2(log, 2);
        hv_close_from3();
        if (chdir(vm->root) != 0) _exit(126);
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
    vm->starttime = hv_proc_starttime(pid);
    return 0;
}

static int fc_connect(HvVm *vm, uint32_t port)
{
    (void)port;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (snprintf(sa.sun_path, sizeof sa.sun_path, "%s/v.sock", vm->root) >= (int)sizeof sa.sun_path)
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

static int fc_connect_preamble(HvVm *vm, uint32_t port, char *out, size_t n)
{
    (void)vm;
    return snprintf(out, n, "CONNECT %u\n", port);
}

/* PUT /actions {"action_type":"SendCtrlAltDel"}: the guest init gets SIGINT. */
static int fc_request_stop(HvVm *vm)
{
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (snprintf(sa.sun_path, sizeof sa.sun_path, "%s/api.sock", vm->root) >= (int)sizeof sa.sun_path)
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

static void cleanup_paths(const HvConfig *c, int jailed, const char *root, const char *run_id)
{
    if (jailed) {
        /* The jail is <jail_base>/firecracker/<run>/root: remove its top from
         * the recorded root (jail_base may have changed since), or else from
         * the configured jail_base. */
        char top[700], tail[64];
        snprintf(tail, sizeof tail, "/firecracker/%s/root", run_id);
        size_t rl = root ? strlen(root) : 0, tl = strlen(tail);
        if (rl > tl && rl - 5 < sizeof top && !strcmp(root + rl - tl, tail))
            snprintf(top, sizeof top, "%.*s", (int)(rl - 5), root);
        else
            snprintf(top, sizeof top, "%s/firecracker/%s", c->vm.jail_base, run_id);
        hv_rmtree(top);
        hv_cgroup_remove(c, run_id);
    } else if (root && root[0]) {
        hv_rmtree(root);
    }
}

static int fc_cleanup(const HvConfig *c, HvVm *vm)
{
    cleanup_paths(c, vm->jailed, vm->root, vm->spec.run_id);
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
    int jailed = sh_json_as_bool(sh_json_get(meta, "jailed"), false);
    if (id) cleanup_paths(c, jailed, root, id);
    return killed;
}

/* Startup sweep: every per-VM cgroup (and any VMM still in it), and every
 * jail under <jail_base>/firecracker: nothing is live yet. */
static int fc_sweep(const HvConfig *c)
{
    int killed = hv_cgroup_sweep(c);
    if (strcmp(c->vm.isolation, "jailer")) return killed;
    char top[700];
    snprintf(top, sizeof top, "%s/firecracker", c->vm.jail_base);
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

static int fc_meta_json(HvVm *vm, ShJsonWriter *w)
{
    sh_json_write_object_start(w);
    sh_json_write_kv_string(w, "backend", "firecracker");
    sh_json_write_kv_string(w, "run_id", vm->spec.run_id);
    sh_json_write_kv_string(w, "root", vm->root);
    sh_json_write_kv_bool(w, "jailed", vm->jailed);
    sh_json_write_kv_int(w, "uid", (int64_t)vm->uid);
    sh_json_write_kv_int(w, "pid", vm->pid);
    sh_json_write_kv_int(w, "starttime", (int64_t)vm->starttime);
    return sh_json_write_object_end(w);
}

static const HvBackend FC = {
    .name = "firecracker",
    .binary_supported = fc_binary_supported,
    .drive_from_tree = fc_drive_from_tree,
    .prepare = fc_prepare,
    .disk_extract = fc_disk_extract,
    .host_listen_path = fc_host_listen_path,
    .prepare_listener = fc_prepare_listener,
    .start = fc_start,
    .connect = fc_connect,
    .connect_preamble = fc_connect_preamble,
    .request_stop = fc_request_stop,
    .kill = fc_kill,
    .cleanup = fc_cleanup,
    .reap_stale = fc_reap_stale,
    .sweep = fc_sweep,
    .meta_json = fc_meta_json,
};

const HvBackend *hv_backend_firecracker(void) { return &FC; }

const HvBackend *hv_backend_select(const HvConfig *c, HvErr *e)
{
    if (!strcmp(c->vm.backend, "firecracker")) return hv_backend_firecracker();
    if (!strcmp(c->vm.backend, "process") && !c->system) return hv_backend_process();
    hv_err_set(e, HV_USAGE, "bad_backend", "unknown or disallowed vm.backend %s", c->vm.backend);
    return NULL;
}
