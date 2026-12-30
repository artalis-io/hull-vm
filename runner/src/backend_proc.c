/*
 * backend_proc.c - TEST-ONLY backend: the guest contract (docs/guest.md) run
 * as host processes, with NO isolation. Lets the runner's lifecycle, review
 * binding, loopback publication, readiness, logs and cleanup run on a host
 * without KVM (macOS, CI). The config refuses it in system mode.
 *
 *   run    <pkg>/app --hull-p <free port> --hull-b 127.0.0.1 --hull-verify-sig
 *          <pkg>/signer.pub in <data>/app, with package.sig and input/ copied in;
 *          connect(80) dials that port (no preamble).
 *   build  hull-vm-build (guest/build/hull-vm-build.c, the steps the build guest runs) with
 *          SRC / OUT / HULL from the drives and the runner config.
 *   job    hull-vm-job (guest/build/hull-vm-job.c, the steps a job guest runs) the same
 *          way, with the guest command line in HV_JOB_ARGS. Its stdout and stderr
 *          streams connect to the listeners stream_listen made (v.sock_<port> in
 *          HV_JOB_STREAMS), as a guest's would to its vsock ports.
 *
 * The broker's guest-initiated streams are not produced: broker tests dial the
 * host listener directly.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int copy_tree(const char *src, const char *dst, mode_t fmode_ro)
{
    if (hv_mkdirs(dst, 0755) != 0) return -1;
    DIR *d = opendir(src);
    if (!d) return -1;
    struct dirent *de;
    int rc = 0;
    while (rc == 0 && (de = readdir(d))) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char s[4096], t[4096];
        hv_path_join(s, sizeof s, src, de->d_name);
        hv_path_join(t, sizeof t, dst, de->d_name);
        struct stat st;
        if (lstat(s, &st) != 0) { rc = -1; break; }
        if (S_ISDIR(st.st_mode)) {
            rc = copy_tree(s, t, fmode_ro);
        } else if (S_ISREG(st.st_mode)) {
            int in = open(s, O_RDONLY | O_NOFOLLOW), out = open(t, O_WRONLY | O_CREAT | O_EXCL, 0600);
            if (in < 0 || out < 0) rc = -1;
            char buf[65536];
            ssize_t r;
            while (rc == 0 && (r = read(in, buf, sizeof buf)) > 0)
                if (write(out, buf, (size_t)r) != r) rc = -1;
            if (in >= 0) close(in);
            if (out >= 0) close(out);
            chmod(t, (st.st_mode & 0100) ? (fmode_ro | 0111) : fmode_ro);
        }
    }
    closedir(d);
    return rc;
}

static int p_drive_from_tree(const HvConfig *c, const char *tree, const char *out_base,
                             const char *label, int ro, int size_mib, uid_t owner, char *path_out,
                             size_t n, HvErr *e)
{
    (void)c; (void)label; (void)size_mib; (void)owner;
    snprintf(path_out, n, "%s", out_base);
    if (!tree) {
        if (hv_mkdirs(out_base, 0755) == 0) return 0;
    } else if (copy_tree(tree, out_base, ro ? 0444 : 0644) == 0) {
        return 0;
    }
    hv_err_set(e, HV_FAILED, "disk_make", "cannot prepare %s", out_base);
    return -1;
}

static int p_prepare(const HvConfig *c, HvVm *vm, HvErr *e)
{
    snprintf(vm->be.root, sizeof vm->be.root, "%s/vms/%s", c->state_dir, vm->spec.run_id);
    if (hv_mkdirs(vm->be.root, 0700) != 0) {
        hv_err_set(e, HV_FAILED, "confine", "cannot create %s", vm->be.root);
        return -1;
    }
    for (int i = 0; i < vm->spec.ndrives; i++) {
        /* (memcpy: gcc's -Wrestrict cannot tell these two fields of *vm apart) */
        size_t l = strnlen(vm->spec.drives[i].host_path, sizeof vm->be.drive_paths[i] - 1);
        memcpy(vm->be.drive_paths[i], vm->spec.drives[i].host_path, l);
        vm->be.drive_paths[i][l] = 0;
    }
    vm->be.uid = getuid();
    vm->be.gid = getgid();
    return 0;
}

static const char *drive(HvVm *vm, const char *name)
{
    for (int i = 0; i < vm->spec.ndrives; i++)
        if (!strcmp(vm->spec.drives[i].name, name)) return vm->be.drive_paths[i];
    return NULL;
}

/* rel ("/a/b/c") opened under root one component at a time, none followed
 * if it is a link: a guest that turns a directory into a link to somewhere
 * else gets ELOOP or ENOTDIR, never that somewhere. */
static int open_beneath(const char *root, const char *rel)
{
    int dfd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    char buf[1024];
    if (dfd < 0 || snprintf(buf, sizeof buf, "%s", rel) >= (int)sizeof buf) {
        if (dfd >= 0) close(dfd);
        errno = ENAMETOOLONG;
        return -1;
    }
    char *save = NULL;
    char *c = strtok_r(buf, "/", &save);
    while (c) {
        char *next = strtok_r(NULL, "/", &save);
        if (!strcmp(c, ".") || !strcmp(c, "..")) {
            close(dfd);
            errno = EACCES;
            return -1;
        }
        int fd = openat(dfd, c, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | (next ? O_DIRECTORY : 0));
        int err = errno;
        close(dfd);
        if (fd < 0) {
            errno = err;
            return -1;
        }
        if (!next) return fd;
        dfd = fd;
        c = next;
    }
    close(dfd);
    errno = ENOENT;
    return -1;
}

/* The "drive" is a directory the guest process wrote: plain files only, each
 * under its cap, no link followed on the way (test backend: no privilege
 * change). An absent file is skipped; anything else that is not a plain
 * file under its cap is refused (extract_not_file, extract_over_cap). */
static int p_disk_extract(const HvConfig *c, HvVm *vm, const char *drv, const char *scratch,
                          const char *const *gpaths, const char *const *names,
                          const uint64_t *caps, int n, const char *dest, uid_t *uid_out,
                          gid_t *gid_out, HvErr *e)
{
    (void)c;
    (void)scratch;
    const char *root = drive(vm, drv);
    if (!root || hv_mkdirs(dest, 0700) != 0) {
        hv_err_set(e, HV_FAILED, "disk_extract", "no %s drive", drv);
        return -1;
    }
    for (int i = 0; i < n; i++) {
        char d[1200];
        if (snprintf(d, sizeof d, "%s/%s", dest, names[i]) >= (int)sizeof d) goto fail;
        int in = open_beneath(root, gpaths[i]);
        if (in < 0) {
            if (errno == ENOENT) continue;          /* absent in the guest */
            if (errno == ELOOP || errno == ENOTDIR || errno == EACCES) {
                hv_err_set(e, HV_FAILED, "extract_not_file", "%s in the %s drive is not a plain file", gpaths[i], drv);
                return -1;
            }
            goto fail;
        }
        struct stat st;
        if (fstat(in, &st) != 0 || !S_ISREG(st.st_mode)) {
            close(in);
            hv_err_set(e, HV_FAILED, "extract_not_file", "%s in the %s drive is not a plain file", gpaths[i], drv);
            return -1;
        }
        if ((uint64_t)st.st_size > caps[i]) {
            close(in);
            hv_err_set(e, HV_FAILED, "extract_over_cap", "%s in the %s drive is over %llu bytes", gpaths[i], drv,
                       (unsigned long long)caps[i]);
            return -1;
        }
        int out = open(d, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, st.st_mode & 0700);
        char buf[65536];
        ssize_t r = 0;
        uint64_t total = 0;
        int over = 0;
        while (out >= 0 && (r = read(in, buf, sizeof buf)) > 0) {
            total += (uint64_t)r;
            if (total > caps[i]) { over = 1; r = -1; break; }   /* it grew while being read */
            if (write(out, buf, (size_t)r) != r) { r = -1; break; }
        }
        close(in);
        if (out >= 0 && close(out) != 0) r = -1;
        if (over) {
            unlink(d);
            hv_err_set(e, HV_FAILED, "extract_over_cap", "%s in the %s drive is over %llu bytes", gpaths[i], drv,
                       (unsigned long long)caps[i]);
            return -1;
        }
        if (out < 0 || r < 0) goto fail;
    }
    *uid_out = getuid();
    *gid_out = getgid();
    return 0;
fail:
    hv_err_set(e, HV_FAILED, "disk_extract", "cannot read the %s drive", drv);
    return -1;
}

static int p_stream_listen(const HvConfig *c, HvVm *vm, uint32_t port, HvErr *e)
{
    (void)c;
    char path[700];
    snprintf(path, sizeof path, "%s/v.sock_%u", vm->be.root, port);
    return hv_listen_unix(path, 0, 0, 0, e);
}

static int free_port(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t l = sizeof a;
    int port = -1;
    if (fd >= 0 && bind(fd, (struct sockaddr *)&a, sizeof a) == 0 &&
        getsockname(fd, (struct sockaddr *)&a, &l) == 0)
        port = ntohs(a.sin_port);
    if (fd >= 0) close(fd);
    return port;
}

static int p_start(const HvConfig *c, HvVm *vm, HvErr *e)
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
    char home[700], cwd[700], port[16], app[700], sig[700], script[1024];
    snprintf(home, sizeof home, "HOME=%s/home", vm->be.root);
    hv_mkdirs(home + 5, 0700);
    const char *argv[16];
    const char *envp[8];
    char srcv[800], outv[800], hullv[600], jobv[300], strv[720];
    int build = !strcmp(vm->spec.kind, "build"), job = !strcmp(vm->spec.kind, "job");
    if (build || job) {
        char exe[512];
        snprintf(exe, sizeof exe, "%s", c->exe);
        /* The steps the guest init runs, built beside the runner
         * (guest/build/hull-vm-build.c -DHV_BUILD_MAIN, hull-vm-job.c -DHV_JOB_MAIN). */
        snprintf(script, sizeof script, "%s/%s", dirname(exe), job ? "hull-vm-job" : "hull-vm-build");
        snprintf(srcv, sizeof srcv, "SRC=%s", drive(vm, "src"));
        snprintf(outv, sizeof outv, "OUT=%s", drive(vm, "out"));
        snprintf(hullv, sizeof hullv, "HULL=%s", c->hull);
        argv[0] = script;
        argv[1] = NULL;
        envp[0] = "PATH=/usr/bin:/bin:/usr/sbin:/sbin";
        envp[1] = home;
        envp[2] = srcv;
        envp[3] = outv;
        envp[4] = hullv;
        envp[5] = "LC_ALL=C";
        envp[6] = NULL;
        if (job) {
            snprintf(jobv, sizeof jobv, "HV_JOB_ARGS=%s", vm->spec.guest_args);
            envp[5] = jobv;            /* the job's own environment comes from its spec */
            snprintf(strv, sizeof strv, "HV_JOB_STREAMS=%s", vm->be.root);
            envp[6] = strv;
            envp[7] = NULL;
        }
        snprintf(cwd, sizeof cwd, "%s", vm->be.root);
    } else {
        snprintf(cwd, sizeof cwd, "%s/app", drive(vm, "data"));
        hv_mkdirs(cwd, 0755);
        const char *in = drive(vm, "input");
        if (in) {
            char dst[800];
            snprintf(dst, sizeof dst, "%s/input", cwd);
            copy_tree(in, dst, 0444);
        }
        vm->be.proc_port = free_port();
        snprintf(port, sizeof port, "%d", vm->be.proc_port);
        snprintf(app, sizeof app, "%s/app", drive(vm, "pkg"));
        snprintf(sig, sizeof sig, "%s/signer.pub", drive(vm, "pkg"));
        char sigsrc[800], sigdst[800];
        snprintf(sigsrc, sizeof sigsrc, "%s/package.sig", drive(vm, "pkg"));
        snprintf(sigdst, sizeof sigdst, "%s/package.sig", cwd);
        char *sd = NULL;
        size_t sn = 0;
        if (hv_read_file(sigsrc, 4u << 20, &sd, &sn) == 0) {
            hv_write_file(sigdst, sd, sn, 0444);
            free(sd);
        }
        argv[0] = app;
        argv[1] = "--hull-p";
        argv[2] = port;
        argv[3] = "--hull-b";
        argv[4] = "127.0.0.1";
        argv[5] = "--hull-verify-sig";
        argv[6] = sig;
        argv[7] = NULL;
        envp[0] = "PATH=/usr/bin:/bin";
        envp[1] = home;
        envp[2] = "LC_ALL=C";
        envp[3] = NULL;
        dprintf(log, "hull-vm-init: (process backend, NO isolation) app on 127.0.0.1:%d\n",
                vm->be.proc_port);
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(log);
        close(cp[0]);
        hv_err_set(e, HV_FAILED, "vmm_start", "cannot start");
        return -1;
    }
    if (pid == 0) {
        setsid();
        int null = open("/dev/null", O_RDONLY);
        if (null >= 0) dup2(null, 0);
        dup2(log, 1);
        dup2(log, 2);
        hv_gate_child(vm);                 /* the launch gate: exits unless authorized */
        hv_close_from3();
        if (chdir(cwd) != 0) _exit(126);
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, NULL);
        signal(SIGPIPE, SIG_DFL);
        execve(argv[0], (char *const *)argv, (char *const *)envp);
        _exit(127);
    }
    close(log);
    vm->console_fd = cp[0];
    vm->pid = pid;
    vm->be.starttime = hv_proc_starttime(pid);
    return 0;
}

static int p_connect_fd(HvVm *vm, uint32_t port)
{
    if (port != 80 || vm->be.proc_port <= 0) return -1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    hv_set_nonblock(fd);
    hv_set_cloexec(fd);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)vm->be.proc_port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    return fd;
}

/* The test double's "guest" listens on a loopback TCP port: no handshake. */
static int p_stream_connect(KlEventCtx *ev, HvVm *vm, uint32_t port, int timeout_ms, HvDialCb cb,
                            void *ud)
{
    int fd = p_connect_fd(vm, port);
    if (fd < 0) return -1;
    return hv_dial_fd(ev, fd, NULL, NULL, timeout_ms, cb, ud);
}

static int p_request_stop(HvVm *vm)
{
    return (vm->pid > 0 && !vm->exited) ? kill(-vm->pid, SIGTERM) : 0;
}

static int p_kill(HvVm *vm)
{
    return (vm->pid > 0 && !vm->exited) ? kill(-vm->pid, SIGKILL) : 0;
}

static int p_cleanup(const HvConfig *c, HvVm *vm)
{
    (void)c;
    return hv_rmtree(vm->be.root);
}

static int p_reap_stale(const HvConfig *c, const ShJsonValue *meta, HvKeep *keep)
{
    (void)c;
    /* The drives never move into the root here: a kept drive is where it was. */
    struct stat sb;
    if (keep && keep->dest && lstat(keep->dest, &sb) == 0 && S_ISREG(sb.st_mode)) keep->kept = 1;
    /* Only the same process (pid plus start time) that this backend started:
     * after a reboot the pid may be anyone's. */
    int pid = sh_json_as_int(sh_json_get(meta, "pid"), 0);
    double st = sh_json_as_double(sh_json_get(meta, "starttime"), 0);
    int killed = pid > 0 && st > 0 && (double)hv_proc_starttime(pid) == st &&
                 kill(-pid, SIGKILL) == 0;
    const char *root = hv_json_str(meta, "root");
    if (root) hv_rmtree(root);
    return killed;
}

static int p_meta_json(HvVm *vm, ShJsonWriter *w)
{
    sh_json_write_object_start(w);
    sh_json_write_kv_string(w, "backend", "process");
    sh_json_write_kv_string(w, "run_id", vm->spec.run_id);
    sh_json_write_kv_string(w, "root", vm->be.root);
    sh_json_write_kv_int(w, "pid", vm->pid);
    sh_json_write_kv_int(w, "starttime", (int64_t)vm->be.starttime);
    return sh_json_write_object_end(w);
}

/* Development only: the pid evidence (§8 of the slot-ledger proposal),
 * documented as weaker; system mode refuses this backend. */
static HvLedgerEvidence p_evidence_kind(const HvConfig *c) { (void)c; return HV_LE_PID; }
static int p_evidence(const HvConfig *c, const HvSlotRec *r) { (void)c; return hv_ledger_pid_evidence(r); }

static const HvBackend PROC = {
    .name = "process",
    .jobs = 1,
    .drive_from_tree = p_drive_from_tree,
    .prepare = p_prepare,
    .disk_extract = p_disk_extract,
    .stream_listen = p_stream_listen,
    .start = p_start,
    .stream_connect = p_stream_connect,
    .request_stop = p_request_stop,
    .kill = p_kill,
    .cleanup = p_cleanup,
    .reap_stale = p_reap_stale,
    .evidence_kind = p_evidence_kind,
    .evidence = p_evidence,
    .meta_json = p_meta_json,
};

const HvBackend *hv_backend_process(void) { return &PROC; }
