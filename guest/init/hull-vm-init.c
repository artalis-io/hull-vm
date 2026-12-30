/*
 * hull-vm-init - PID 1 of a Hull-VM guest (run and build guests).
 *
 * The guest contract (docs/architecture.md §2.8), the same for every VMM.
 * The kernel command line carries hullvm.mode=run|build|job and, for run,
 * hullvm.port / ingress / egress / input / control; hullvm.exit says how this
 * guest ends its VM (reboot, the default, or poweroff), which the VMM driver
 * chooses. Drives are found by their ext4 label (the host writes it), never
 * by device name:
 *
 * run:
 *   root      the root image (read-only: base OS, this init, resolv.conf)
 *   pkg       package (read-only)    -> /pkg   app, package.sig, signer.pub, sources
 *   data      data (read-write)      -> /data  guest-owned; the app works in /data/app
 *   input     input (read-only, optional) -> bind-mounted read-only at /data/app/input
 *
 *   The app runs as uid/gid 1000 in /data/app, where /pkg/package.sig is
 *   bind-mounted read-only:
 *     /pkg/app --hull-p <port> --hull-b 127.0.0.1 --hull-verify-sig /pkg/signer.pub
 *   so the Hull runtime itself refuses to start unless the signature verifies
 *   under the pinned key and the policy it runs with is the one that was
 *   signed (signature.c, hl_sig_check_runtime_policy).
 *
 *   ingress  vsock :<ingress>  ->  tcp 127.0.0.1:<port>   (host-initiated)
 *   dns      udp 127.0.0.1:53  answers every A query with 127.0.0.2
 *   egress   tcp 127.0.0.2:443 ->  vsock host:<egress>     (raw TLS to the broker)
 *
 *   No network device exists; these vsock streams are the only way in or out.
 *   The helpers bind as root, then drop to nobody (65534).
 *   When the app exits, the guest ends its VM (hullvm.exit). A stop asks the
 *   app to stop, with a 5 s grace: "stop" from the host (CID 2) on the vsock
 *   control port (any VMM), or SIGINT / SIGTERM (the VMM's own stop, e.g.
 *   Firecracker's Ctrl-Alt-Del).
 *
 * build:
 *   src  source (read-only) -> /src,  out  output (rw) -> /out
 *   Runs the build steps (guest/build/hull-vm-build.c, compiled in) as uid
 *   1000, then powers off.
 *   No vsock, no network: the build guest cannot reach anything.
 *
 * job (hull-vm-jobs/1, docs/jobs.md), booted from the build image:
 *   src  the job's input (read-only) -> /src,  out  its own drive (rw) -> /out
 *   Runs the job steps (guest/build/hull-vm-job.c, compiled in) as uid 1000
 *   with hullvm.job and hullvm.env.* from the command line: copy /src to
 *   /out/work, run `hull <test|build> .` there, write /out/result.json last,
 *   then power off. The program's stdout and stderr are two guest-initiated
 *   vsock streams to the host, ports 1101 and 1102, connected as uid 1000
 *   before the program starts. Nothing else: no ingress, no egress, no DNS.
 *
 * Every line this init writes starts with "hull-vm-init: " on the console,
 * which the runner collects as the run log.
 *
 * Build: cc -static -O2 -o hull-vm-init hull-vm-init.c   (Linux, glibc or musl;
 *        it includes ../build/hull-vm-job.c and ../build/hull-vm-build.c)
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _GNU_SOURCE
#include "../build/hull-vm-job.c"   /* includes ../build/hull-vm-build.c */

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/vm_sockets.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define APP_UID 1000
#define APP_GID 1000
#define NOBODY 65534
#define HOST_CID 2

static char g_mode[16] = "run";
static int g_port = 8080, g_ingress = 80, g_egress = 1080, g_input = 0, g_test_exit_s = 0;
static int g_control = 0;              /* vsock port for the host's stop request, 0: none */
static int g_exit_cmd = RB_AUTOBOOT;   /* how this guest ends its VM: hullvm.exit */
static volatile sig_atomic_t g_stop = 0;

__attribute__((format(printf, 1, 2))) static void logf_(const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    int n = snprintf(buf, sizeof buf, "hull-vm-init: ");
    va_start(ap, fmt);
    n += vsnprintf(buf + n, sizeof buf - (size_t)n - 2, fmt, ap);
    va_end(ap);
    if (n > (int)sizeof buf - 2) n = (int)sizeof buf - 2;
    buf[n++] = '\n';
    ssize_t w = write(2, buf, (size_t)n);
    (void)w;
}

static void die_poweroff(const char *what)
{
    logf_("fatal: %s: %s", what, strerror(errno));
    sync();
    reboot(g_exit_cmd);
    _exit(1);
}

static int mnt(const char *src, const char *dst, const char *type, unsigned long fl,
               const char *data)
{
    mkdir(dst, 0755);
    if (mount(src, dst, type, fl, data) != 0) {
        if (errno == EBUSY && !strcmp(type ? type : "", "devtmpfs")) return 0;  /* kernel automount */
        logf_("mount %s on %s: %s", src, dst, strerror(errno));
        return -1;
    }
    return 0;
}

static void num(const char *v, long lo, long hi, int *out)
{
    char *end = NULL;
    errno = 0;
    long n = strtol(v, &end, 10);
    if (!errno && end != v && *end == 0 && n >= lo && n <= hi) *out = (int)n;
}

/* The hullvm.* settings in `line` (a NUL-terminated kernel command line,
 * modified in place). Separate from read_cmdline so it can be checked on its
 * own (formal/guest-args). */
static void parse_cmdline(char *line)
{
    for (char *tok = strtok(line, " \n"); tok; tok = strtok(NULL, " \n")) {
        if (strncmp(tok, "hullvm.", 7) != 0) continue;
        char *k = tok + 7, *v = strchr(k, '=');
        if (!v) continue;
        *v++ = 0;
        /* Bad values are ignored and the defaults kept. */
        if (!strcmp(k, "mode")) snprintf(g_mode, sizeof g_mode, "%s", v);
        else if (!strcmp(k, "port")) num(v, 1, 65535, &g_port);
        else if (!strcmp(k, "ingress")) num(v, 1, 0x7fffffff, &g_ingress);
        else if (!strcmp(k, "egress")) num(v, 1, 0x7fffffff, &g_egress);
        else if (!strcmp(k, "control")) num(v, 1, 0x7fffffff, &g_control);
        else if (!strcmp(k, "input")) num(v, 0, 1, &g_input);
        else if (!strcmp(k, "test_exit_s")) num(v, 1, 3600, &g_test_exit_s);
        else if (!strcmp(k, "exit"))
            g_exit_cmd = !strcmp(v, "poweroff") ? RB_POWER_OFF : RB_AUTOBOOT;
    }
}

/* The command line as read, before parse_cmdline cuts it up: the job steps
 * read hullvm.job and hullvm.env.* from it themselves (hvj_parse). */
static char g_cmdline[4096];

/* One decision for the boot arguments: both parse_cmdline and g_cmdline get
 * the whole line, or neither does. A line that cannot be opened or read to
 * its end, or is longer than 4095 bytes, leaves the defaults (run mode) and
 * an empty g_cmdline, so a job guest never runs a partial spec: it has no
 * pkg drive, and an empty line is no job spec either. */
static void read_cmdline(void)
{
    char buf[sizeof g_cmdline];
    int fd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    ssize_t n = hvj_read_all(fd, buf, sizeof buf);
    int err = errno;
    close(fd);
    if (n < 0) {
        logf_("boot arguments ignored: %s", err == E2BIG ? "longer than 4095 bytes" : strerror(err));
        return;
    }
    if (n == 0) return;
    memcpy(g_cmdline, buf, (size_t)n + 1);
    parse_cmdline(buf);
}

static void lo_up(void)
{
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    snprintf(ifr.ifr_name, IFNAMSIZ, "lo");
    if (s < 0 || ioctl(s, SIOCGIFFLAGS, &ifr) != 0) die_poweroff("lo flags");
    ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
    if (ioctl(s, SIOCSIFFLAGS, &ifr) != 0) die_poweroff("lo up");
    close(s);
}

static void drop_to(uid_t uid, gid_t gid)
{
    if (setgroups(0, NULL) != 0 || setgid(gid) != 0 || setuid(uid) != 0) _exit(70);
}

/* Copy bytes both ways until both directions end. */
static void relay(int a, int b)
{
    char buf[65536];
    int open_a = 1, open_b = 1;
    while (open_a || open_b) {
        struct pollfd p[2] = {{a, open_a ? POLLIN : 0, 0}, {b, open_b ? POLLIN : 0, 0}};
        if (poll(p, 2, -1) < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < 2; i++) {
            int from = i ? b : a, to = i ? a : b;
            if (!(p[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            ssize_t n = read(from, buf, sizeof buf);
            if (n <= 0) {
                shutdown(to, SHUT_WR);
                if (i) open_b = 0; else open_a = 0;
                if (n < 0 && errno != ECONNRESET) return;
                if (n < 0) return;
                continue;
            }
            for (ssize_t off = 0; off < n;) {
                ssize_t w = write(to, buf + off, (size_t)(n - off));
                if (w <= 0) return;
                off += w;
            }
        }
    }
}

static int tcp_connect_lo(int port)
{
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (s < 0 || connect(s, (struct sockaddr *)&a, sizeof a) != 0) {
        if (s >= 0) close(s);
        return -1;
    }
    return s;
}

static int vsock_connect_host(int port)
{
    int s = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_vm a = {.svm_family = AF_VSOCK, .svm_cid = HOST_CID, .svm_port = (unsigned)port};
    if (s < 0 || connect(s, (struct sockaddr *)&a, sizeof a) != 0) {
        int err = errno;
        if (s >= 0) close(s);
        errno = err;
        return -1;
    }
    return s;
}

/* Accept loop: for each connection fork a relay to dial(). */
static void forwarder(int ls, int (*dial)(int), int arg, const char *name)
{
    signal(SIGCHLD, SIG_IGN);
    for (;;) {
        int c = accept4(ls, NULL, NULL, SOCK_CLOEXEC);
        if (c < 0) {
            if (errno == EINTR) continue;
            logf_("%s: accept: %s", name, strerror(errno));
            _exit(1);
        }
        pid_t pid = fork();
        if (pid < 0) {                 /* out of processes: refuse this one */
            close(c);
            continue;
        }
        if (pid == 0) {
            close(ls);
            int d = dial(arg);
            if (d < 0) _exit(0);   /* refused upstream: close the client */
            relay(c, d);
            _exit(0);
        }
        close(c);
    }
}

static pid_t spawn_ingress(void)
{
    int ls = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_vm a = {.svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_ANY,
                            .svm_port = (unsigned)g_ingress};
    if (ls < 0 || bind(ls, (struct sockaddr *)&a, sizeof a) != 0 || listen(ls, 64) != 0)
        die_poweroff("ingress listen");
    pid_t pid = fork();
    if (pid < 0) die_poweroff("fork ingress");
    if (pid == 0) {
        drop_to(NOBODY, NOBODY);
        forwarder(ls, tcp_connect_lo, g_port, "ingress");
    }
    close(ls);
    return pid;
}

static pid_t spawn_egress(void)
{
    int ls = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(443)};
    inet_pton(AF_INET, "127.0.0.2", &a.sin_addr);
    if (ls < 0 || bind(ls, (struct sockaddr *)&a, sizeof a) != 0 || listen(ls, 64) != 0)
        die_poweroff("egress listen");
    pid_t pid = fork();
    if (pid < 0) die_poweroff("fork egress");
    if (pid == 0) {
        drop_to(NOBODY, NOBODY);
        forwarder(ls, vsock_connect_host, g_egress, "egress");
    }
    close(ls);
    return pid;
}

/* Minimal DNS responder: every A question -> 127.0.0.2, anything else NODATA. */
static pid_t spawn_dns(void)
{
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(53)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (s < 0 || bind(s, (struct sockaddr *)&a, sizeof a) != 0) die_poweroff("dns bind");
    pid_t pid = fork();
    if (pid < 0) die_poweroff("fork dns");
    if (pid != 0) {
        close(s);
        return pid;
    }
    drop_to(NOBODY, NOBODY);
    unsigned char q[512], r[600];
    for (;;) {
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        ssize_t n = recvfrom(s, q, sizeof q, 0, (struct sockaddr *)&from, &fl);
        if (n < 12) continue;
        if (q[2] & 0x80) continue;                     /* a response, not a query */
        if (((q[4] << 8) | q[5]) != 1) continue;       /* exactly one question */
        size_t p = 12;
        while (p < (size_t)n && q[p] != 0) {
            if (q[p] & 0xC0) { p = (size_t)n; break; } /* no compression in questions */
            p += (size_t)q[p] + 1;
        }
        if (p + 5 > (size_t)n) continue;
        size_t qend = p + 5;                            /* zero label + qtype + qclass */
        unsigned qtype = (unsigned)((q[p + 1] << 8) | q[p + 2]);
        memcpy(r, q, qend);
        r[2] = 0x81 | (q[2] & 0x01);                    /* QR, RD copied */
        r[3] = 0x80;                                    /* RA, NOERROR */
        r[4] = 0; r[5] = 1;                             /* QDCOUNT */
        r[6] = 0; r[7] = qtype == 1 ? 1 : 0;            /* ANCOUNT */
        r[8] = r[9] = r[10] = r[11] = 0;
        size_t m = qend;
        if (qtype == 1) {
            static const unsigned char ans[] = {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4,
                                                127, 0, 0, 2};
            memcpy(r + m, ans, sizeof ans);
            m += sizeof ans;
        }
        sendto(s, r, m, 0, (struct sockaddr *)&from, fl);
    }
}

/* The host's stop request, independent of the VMM: a stream from the host
 * (CID 2 only) to the control port carrying "stop" ends the app as a stop
 * signal to PID 1 would. It stays root: only root may signal PID 1. */
static pid_t spawn_control(void)
{
    if (g_control <= 0) return 0;
    int ls = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_vm a = {.svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_ANY,
                            .svm_port = (unsigned)g_control};
    if (ls < 0 || bind(ls, (struct sockaddr *)&a, sizeof a) != 0 || listen(ls, 4) != 0)
        die_poweroff("control listen");
    pid_t pid = fork();
    if (pid < 0) die_poweroff("fork control");
    if (pid != 0) {
        close(ls);
        return pid;
    }
    for (;;) {
        struct sockaddr_vm peer;
        socklen_t pl = sizeof peer;
        int c = accept4(ls, (struct sockaddr *)&peer, &pl, SOCK_CLOEXEC);
        if (c < 0) {
            if (errno == EINTR) continue;
            _exit(1);
        }
        if (peer.svm_cid != HOST_CID) {
            close(c);
            continue;
        }
        struct timeval tv = {2, 0};
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        char buf[16];
        ssize_t n = read(c, buf, sizeof buf - 1);
        if (n >= 4 && !memcmp(buf, "stop", 4)) {
            logf_("stop requested by the host (control port)");
            kill(1, SIGTERM);
            ssize_t w = write(c, "ok\n", 3);
            (void)w;
        }
        close(c);
    }
}

/* The block device whose ext4 label is `label`. The host labels every drive
 * it makes (pkg, data, input, src, out); device names are the VMM's business
 * (virtio-blk vdX, SCSI sdX), so the guest does not rely on them. Exactly one
 * device may carry a label. */
static int find_label(const char *label, char *dev, size_t n)
{
    DIR *d = opendir("/sys/block");
    if (!d) return -1;
    struct dirent *de;
    int found = 0;
    while ((de = readdir(d))) {
        if (de->d_name[0] == '.' || !strncmp(de->d_name, "loop", 4) || !strncmp(de->d_name, "ram", 3))
            continue;
        char p[300];
        snprintf(p, sizeof p, "/dev/%s", de->d_name);
        int fd = open(p, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        unsigned char sb[136];
        ssize_t r = pread(fd, sb, sizeof sb, 1024);   /* the ext4 superblock */
        close(fd);
        if (r != (ssize_t)sizeof sb || sb[56] != 0x53 || sb[57] != 0xEF) continue;
        char vol[17];
        memcpy(vol, sb + 120, 16);                     /* s_volume_name */
        vol[16] = 0;
        if (strcmp(vol, label)) continue;
        if (found++) {
            closedir(d);
            errno = EEXIST;
            return -1;                                 /* two drives claim it */
        }
        snprintf(dev, n, "%s", p);
    }
    closedir(d);
    if (!found) errno = ENOENT;
    return found == 1 ? 0 : -1;
}

static int mnt_label(const char *label, const char *dst, unsigned long fl, const char *data)
{
    char dev[300];
    if (find_label(label, dev, sizeof dev) != 0) {
        logf_("no single drive labelled %s: %s", label, strerror(errno));
        return -1;
    }
    return mnt(dev, dst, "ext4", fl, data);
}

static pid_t spawn_app(void)
{
    pid_t pid = fork();
    if (pid < 0) die_poweroff("fork app");
    if (pid != 0) return pid;
    setsid();
    signal(SIGINT, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
    signal(SIGALRM, SIG_DFL);
    char port[16];
    snprintf(port, sizeof port, "%d", g_port);
    drop_to(APP_UID, APP_GID);
    if (chdir("/data/app") != 0) _exit(71);
    /* A built Hull binary spells its runtime flags --hull-*; --hull-verify-sig
     * reads package.sig from the working directory (bind-mounted read-only). */
    char *const argv[] = {"/pkg/app", "--hull-p", port, "--hull-b", "127.0.0.1",
                          "--hull-verify-sig", "/pkg/signer.pub", NULL};
    char *const envp[] = {"PATH=/usr/bin:/bin", "HOME=/data/home", "LANG=C.UTF-8",
                          "HULL_CACHE_DIR=/data/home/.cache/hull", NULL};
    execve(argv[0], argv, envp);
    logf_("exec /pkg/app: %s", strerror(errno));
    _exit(127);
}

static pid_t spawn_build(void)
{
    pid_t pid = fork();
    if (pid < 0) die_poweroff("fork build");
    if (pid != 0) return pid;
    setsid();
    signal(SIGINT, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
    signal(SIGALRM, SIG_DFL);
    drop_to(APP_UID, APP_GID);
    if (chdir("/tmp") != 0) _exit(71);
    /* The build steps are compiled in (guest/build/hull-vm-build.c): the
     * build image has no shell. */
    if (clearenv() != 0 || setenv("PATH", "/usr/local/bin:/usr/bin:/bin", 1) != 0 ||
        setenv("HOME", "/tmp/home", 1) != 0 || setenv("LANG", "C.UTF-8", 1) != 0 ||
        setenv("SRC", "/src", 1) != 0 || setenv("OUT", "/out", 1) != 0 ||
        setenv("HULL", "/usr/local/bin/hull", 1) != 0)
        _exit(71);
    _exit(hv_build_steps());
}

static pid_t spawn_job(void)
{
    pid_t pid = fork();
    if (pid < 0) die_poweroff("fork job");
    if (pid != 0) return pid;
    setsid();
    signal(SIGINT, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
    signal(SIGALRM, SIG_DFL);
    drop_to(APP_UID, APP_GID);
    if (chdir("/tmp") != 0) _exit(71);
    if (clearenv() != 0 || setenv("PATH", "/usr/local/bin:/usr/bin:/bin", 1) != 0 ||
        setenv("HOME", "/tmp/home", 1) != 0 || setenv("SRC", "/src", 1) != 0 ||
        setenv("OUT", "/out", 1) != 0 || setenv("HULL", "/usr/local/bin/hull", 1) != 0)
        _exit(71);
    /* The streams first, as the job's own uid: if either cannot be
     * connected, the steps record that (step "streams": which stream, its
     * errno and connect time) and run nothing. */
    HvjStream o = hvj_open(vsock_connect_host, HVJ_STDOUT_PORT), e = hvj_open(vsock_connect_host, HVJ_STDERR_PORT);
    _exit(hv_job_steps(g_cmdline, o, e));
}

static void on_stop(int sig)
{
    (void)sig;
    g_stop = 1;
}

static void on_tick(int sig)
{
    (void)sig;
}

static void show_mounts(void)
{
    FILE *f = fopen("/proc/mounts", "r");
    char line[512];
    if (!f) return;
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = 0;
        logf_("mount: %s", line);
    }
    fclose(f);
}

static void ensure_dir(const char *p, mode_t m, uid_t u, gid_t g)
{
    mkdir(p, m);
    if (chown(p, u, g) != 0 || chmod(p, m) != 0) logf_("prepare %s: %s", p, strerror(errno));
}

int main(void)
{
    if (getpid() != 1) {
        fprintf(stderr, "hull-vm-init must run as PID 1\n");
        return 2;
    }
    mnt("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    mnt("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    mnt("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, "mode=0755");
    int con = open("/dev/console", O_RDWR | O_NOCTTY);
    if (con >= 0) {
        dup2(con, 0); dup2(con, 1); dup2(con, 2);
        if (con > 2) close(con);
    }
    mnt("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777");
    mnt("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755");
    reboot(RB_DISABLE_CAD);                    /* Ctrl-Alt-Del -> SIGINT to us */
    /* No SA_RESTART: a stop request or the grace tick must interrupt waitpid. */
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_stop;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sa.sa_handler = on_tick;
    sigaction(SIGALRM, &sa, NULL);
    read_cmdline();
    logf_("mode=%s", g_mode);
    lo_up();

    pid_t main_pid;
    pid_t helpers[4] = {0, 0, 0, 0};
    if (!strcmp(g_mode, "build")) {
        if (mnt_label("src", "/src", MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) != 0 ||
            mnt_label("out", "/out", MS_NOSUID | MS_NODEV, NULL) != 0)
            die_poweroff("build volumes");
        ensure_dir("/tmp/home", 0700, APP_UID, APP_GID);
        show_mounts();
        main_pid = spawn_build();
        logf_("build started pid=%d", (int)main_pid);
    } else if (!strcmp(g_mode, "job")) {
        if (mnt_label("src", "/src", MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) != 0 ||
            mnt_label("out", "/out", MS_NOSUID | MS_NODEV, NULL) != 0)
            die_poweroff("job volumes");
        ensure_dir("/tmp/home", 0700, APP_UID, APP_GID);
        show_mounts();
        main_pid = spawn_job();
        logf_("job started pid=%d", (int)main_pid);
    } else {
        if (mnt_label("pkg", "/pkg", MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) != 0 ||
            mnt_label("data", "/data", MS_NOSUID | MS_NODEV, NULL) != 0)
            die_poweroff("run volumes");
        ensure_dir("/data/app", 0755, APP_UID, APP_GID);
        ensure_dir("/data/home", 0700, APP_UID, APP_GID);
        int sfd = open("/data/app/package.sig", O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0444);
        if (sfd < 0) die_poweroff("package.sig mount point");
        close(sfd);
        if (mount("/pkg/package.sig", "/data/app/package.sig", NULL, MS_BIND, NULL) != 0 ||
            mount(NULL, "/data/app/package.sig", NULL,
                  MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0)
            die_poweroff("package.sig bind");
        if (g_input) {
            if (mnt_label("input", "/run/input", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
                          NULL) != 0)
                die_poweroff("input volume");
            ensure_dir("/data/app/input", 0555, 0, 0);
            if (mount("/run/input", "/data/app/input", NULL, MS_BIND, NULL) != 0 ||
                mount(NULL, "/data/app/input", NULL,
                      MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
                      NULL) != 0)
                die_poweroff("input bind");
        }
        show_mounts();
        helpers[0] = spawn_dns();
        helpers[1] = spawn_egress();
        helpers[2] = spawn_ingress();
        helpers[3] = spawn_control();
        main_pid = spawn_app();
        logf_("app started pid=%d port=%d ingress=vsock:%d egress=vsock:%d input=%d",
              (int)main_pid, g_port, g_ingress, g_egress, g_input);
    }

    time_t kill_at = 0;
    /* Qualification only (the runner sets it from a root-only setting): end the
     * app as if it had exited on its own, to test that path (Hull gives an app
     * no way to exit). */
    time_t test_exit_at = (!strcmp(g_mode, "run") && g_test_exit_s > 0 && g_test_exit_s <= 3600)
                              ? time(NULL) + g_test_exit_s : 0;
    int status = 0;
    for (;;) {
        if (test_exit_at && !g_stop && time(NULL) >= test_exit_at) {
            logf_("test hook: SIGKILL to the app after %ds", g_test_exit_s);
            kill(-main_pid, SIGKILL);
            test_exit_at = 0;
        }
        if (g_stop == 1) {
            g_stop = 2;
            logf_("stop requested: SIGTERM to pid %d (grace 5s)", (int)main_pid);
            kill(-main_pid, SIGTERM);
            kill_at = time(NULL) + 5;
        }
        if (kill_at && time(NULL) >= kill_at) {
            logf_("grace expired: SIGKILL");
            kill(-main_pid, SIGKILL);
            kill_at = 0;
        }
        if (kill_at || test_exit_at) alarm(1);
        pid_t pid = waitpid(-1, &status, 0);
        if (pid < 0) {
            if (errno == EINTR) continue;
            if (errno == ECHILD) break;
            continue;
        }
        if (pid == main_pid) {
            const char *what = !strcmp(g_mode, "build") ? "build" : !strcmp(g_mode, "job") ? "job" : "app";
            if (WIFEXITED(status))
                logf_("%s exited status=%d", what, WEXITSTATUS(status));
            else
                logf_("%s killed signal=%d", what, WTERMSIG(status));
            break;
        }
        for (int i = 0; i < 4; i++) {
            if (helpers[i] && pid == helpers[i]) {
                logf_("helper %d exited unexpectedly; stopping the app", i);
                helpers[i] = 0;
                kill(-main_pid, SIGKILL);
            }
        }
    }
    for (int i = 0; i < 4; i++)
        if (helpers[i] > 0) kill(helpers[i], SIGKILL);
    sync();
    logf_("powering off");
    reboot(g_exit_cmd);
    return 0;
}
