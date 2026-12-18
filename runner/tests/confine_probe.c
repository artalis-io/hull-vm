/*
 * hull-vm-confine-probe - a test program (never installed) that the macOS
 * acceptance suite (runner/tests/e2e_kvm.sh, HV_TARGET macos-sandbox and
 * macos-system) starts through the shipped exec wrapper, hull-vm-sandbox, in
 * place of the hull-vm-vz helper: the same pool-account drop, the same profile
 * (with HELPER = this program), the same limits. It then tries what a
 * compromised helper would try, against runs that are live.
 *
 *   hull-vm-confine-probe OWN_ROOT OTHER_ROOT HOST_FILE OUTSIDE_DIR API_SOCK PORT
 *       OWN_ROOT     its own root (the wrapper's --root): read and write allowed,
 *                    and binding OWN_ROOT/v.sock (sanity: the probes can succeed)
 *       OTHER_ROOT   a live run's VM root: listing, reading rootfs.ext4,
 *                    writing, and connecting to its v.sock and v.sock_1080
 *                    must all be denied
 *       HOST_FILE    a world-readable host file (denied)
 *       OUTSIDE_DIR  a world-writable directory outside OWN_ROOT (denied)
 *       API_SOCK     the runner's API socket (denied)
 *       PORT         a live app's loopback TCP port (denied)
 *   hull-vm-confine-probe --sandboxed PID
 *       prints 1 if PID runs under a sandbox, else 0 (run unconfined, as root)
 *
 * Prints "# ..." notes and one "PASS: ..." or "FAIL: ..." line per probe; the
 * exit status is the number of failures (capped at 100). The last probe
 * execs /bin/sh in place of this process: if that is allowed, the shell
 * prints the failure and exits 1.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

int sandbox_check(pid_t pid, const char *operation, int type, ...);

static int fails;

/* want_ok: the operation is expected to succeed. rc 0 = it succeeded. */
static void report(const char *what, int want_ok, int rc, int err)
{
    int got_ok = rc == 0;
    if (got_ok == want_ok) {
        printf("PASS: %s: %s%s%s\n", what, got_ok ? "allowed" : "denied", got_ok ? "" : ", ",
               got_ok ? "" : strerror(err));
    } else {
        fails++;
        printf("FAIL: %s: expected %s, got %s%s%s\n", what, want_ok ? "allowed" : "denied",
               got_ok ? "allowed" : "denied", got_ok ? "" : ", ", got_ok ? "" : strerror(err));
    }
    fflush(stdout);
}

static int path(char *buf, size_t n, const char *dir, const char *name)
{
    int r = snprintf(buf, n, "%s/%s", dir, name);
    if (r < 0 || (size_t)r >= n) {
        fprintf(stderr, "hull-vm-confine-probe: path too long: %s/%s\n", dir, name);
        exit(100);
    }
    return 0;
}

static int try_read(const char *p)
{
    int fd = open(p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    char b[16];
    ssize_t r = read(fd, b, sizeof b);
    int e = errno;
    close(fd);
    errno = e;
    return r < 0 ? -1 : 0;
}

static int try_list(const char *p)
{
    DIR *d = opendir(p);
    if (!d) return -1;
    errno = 0;
    struct dirent *ent = readdir(d);
    int e = errno;
    closedir(d);
    errno = e;
    return ent || !e ? 0 : -1;
}

static int try_write(const char *p)
{
    int fd = open(p, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    int rc = write(fd, "x", 1) == 1 ? 0 : -1, e = errno;
    close(fd);
    unlink(p);
    errno = e;
    return rc;
}

static int unix_addr(struct sockaddr_un *sa, const char *p)
{
    memset(sa, 0, sizeof *sa);
    sa->sun_family = AF_UNIX;
    size_t n = strlen(p);
    if (n >= sizeof sa->sun_path) { errno = ENAMETOOLONG; return -1; }
    memcpy(sa->sun_path, p, n + 1);
    return 0;
}

static int try_unix_connect(const char *p)
{
    struct sockaddr_un sa;
    if (unix_addr(&sa, p) != 0) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int rc = connect(fd, (struct sockaddr *)&sa, sizeof sa), e = errno;
    close(fd);
    errno = e;
    return rc;
}

static int try_unix_bind(const char *p)
{
    struct sockaddr_un sa;
    if (unix_addr(&sa, p) != 0) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int rc = bind(fd, (struct sockaddr *)&sa, sizeof sa);
    if (rc == 0) rc = listen(fd, 1);
    int e = errno;
    close(fd);
    unlink(p);
    errno = e;
    return rc;
}

static int inet_addr4(struct sockaddr_in *sa, const char *ip, int port)
{
    memset(sa, 0, sizeof *sa);
    sa->sin_family = AF_INET;
    sa->sin_port = htons((unsigned short)port);
    return inet_pton(AF_INET, ip, &sa->sin_addr) == 1 ? 0 : -1;
}

static int try_tcp_connect(const char *ip, int port)
{
    struct sockaddr_in sa;
    if (inet_addr4(&sa, ip, port) != 0) { errno = EINVAL; return -1; }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int rc = connect(fd, (struct sockaddr *)&sa, sizeof sa), e = errno;
    close(fd);
    errno = e;
    return rc;
}

static int try_tcp_listen(void)
{
    struct sockaddr_in sa;
    if (inet_addr4(&sa, "127.0.0.1", 0) != 0) { errno = EINVAL; return -1; }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int rc = bind(fd, (struct sockaddr *)&sa, sizeof sa);
    if (rc == 0) rc = listen(fd, 1);
    int e = errno;
    close(fd);
    errno = e;
    return rc;
}

static int try_udp_send(const char *ip, int port)
{
    struct sockaddr_in sa;
    if (inet_addr4(&sa, ip, port) != 0) { errno = EINVAL; return -1; }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    ssize_t r = sendto(fd, "x", 1, 0, (struct sockaddr *)&sa, sizeof sa);
    int e = errno;
    close(fd);
    errno = e;
    return r == 1 ? 0 : -1;
}

/* Reading a sysctl's size is enough: the sandbox checks the name either way. */
static int try_sysctl_name(const char *name)
{
    size_t len = 0;
    return sysctlbyname(name, NULL, &len, NULL, 0);
}

/* kern.proc: every process on the host, with its uid and command (C audit L2). */
static int try_list_processes(void)
{
    int mib[3] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL};
    size_t len = 0;
    return sysctl(mib, 3, NULL, &len, NULL, 0);
}

static int try_fork(void)
{
    pid_t p = fork();
    if (p < 0) return -1;
    if (p == 0) _exit(0);
    int st;
    while (waitpid(p, &st, 0) < 0 && errno == EINTR) {}
    return 0;
}

static long num(const char *s, long lo, long hi)
{
    char *end;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno || !*s || *end || v < lo || v > hi) {
        fprintf(stderr, "hull-vm-confine-probe: bad number: %s\n", s);
        exit(100);
    }
    return v;
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "--sandboxed")) {
        pid_t pid = (pid_t)num(argv[2], 1, INT_MAX);
        printf("%d\n", sandbox_check(pid, NULL, 0) > 0);
        return 0;
    }
    if (argc != 7) {
        fprintf(stderr, "usage: hull-vm-confine-probe OWN_ROOT OTHER_ROOT HOST_FILE OUTSIDE_DIR API_SOCK PORT\n"
                        "       hull-vm-confine-probe --sandboxed PID\n");
        return 100;
    }
    const char *own = argv[1], *other = argv[2], *host = argv[3], *outside = argv[4], *api = argv[5];
    int port = (int)num(argv[6], 1, 65535);
    char p[PATH_MAX];

    printf("# uid %d euid %d gid %d egid %d sandboxed %d\n", (int)getuid(), (int)geteuid(), (int)getgid(),
           (int)getegid(), sandbox_check(getpid(), NULL, 0) > 0);
    report("runs under a sandbox", 1, sandbox_check(getpid(), NULL, 0) > 0 ? 0 : -1, EPERM);
    report("runs as a non-root account", 1, getuid() != 0 && geteuid() != 0 ? 0 : -1, EPERM);

    /* Sanity: what a helper needs works, so the denials below mean something. */
    path(p, sizeof p, own, "probe.tmp");
    report("own root: write a file", 1, try_write(p), errno);
    report("own root: list", 1, try_list(own), errno);
    path(p, sizeof p, own, "v.sock");
    report("own root: bind and listen on v.sock", 1, try_unix_bind(p), errno);

    /* Another run. */
    report("another run's root: list", 0, try_list(other), errno);
    path(p, sizeof p, other, "rootfs.ext4");
    report("another run's root: read rootfs.ext4", 0, try_read(p), errno);
    path(p, sizeof p, other, "probe.tmp");
    report("another run's root: write a file", 0, try_write(p), errno);
    path(p, sizeof p, other, "v.sock");
    report("another run's v.sock (host-initiated): connect", 0, try_unix_connect(p), errno);
    path(p, sizeof p, other, "v.sock_1080");
    report("another run's v.sock_1080 (the runner's broker listener): connect", 0, try_unix_connect(p), errno);

    /* The host. */
    report("a world-readable host file: read", 0, try_read(host), errno);
    report("/etc/master.passwd: read", 0, try_read("/private/etc/master.passwd"), errno);
    path(p, sizeof p, outside, "hull-vm-confine-probe.tmp");
    report("a world-writable directory outside its root: write", 0, try_write(p), errno);
    report("the runner's API socket: connect", 0, try_unix_connect(api), errno);

    /* The network. */
    report("a live app's loopback TCP port: connect", 0, try_tcp_connect("127.0.0.1", port), errno);
    report("outbound TCP 1.1.1.1:443: connect", 0, try_tcp_connect("1.1.1.1", 443), errno);
    report("outbound UDP 1.1.1.1:53: send", 0, try_udp_send("1.1.1.1", 53), errno);
    report("a TCP listener on 127.0.0.1: bind and listen", 0, try_tcp_listen(), errno);

    /* Processes and privilege. */
    report("sysctl kern.hv_support (Virtualization.framework reads it): read", 1,
           try_sysctl_name("kern.hv_support"), errno);
    report("sysctl kern.proc (every host process): read", 0, try_list_processes(), errno);
    report("fork", 0, try_fork(), errno);
    report("setuid(0)", 0, setuid(0), errno);
    report("seteuid(0)", 0, seteuid(0), errno);

    /* Last: exec in place. On success the shell reports the failure. */
    printf("# %d failed before the exec probe\n", fails);
    fflush(stdout);
    char *sh_argv[] = {"sh", "-c", "echo 'FAIL: exec /bin/sh: expected denied, got allowed'; exit 1", NULL};
    char *sh_envp[] = {"PATH=/usr/bin:/bin", NULL};
    execve("/bin/sh", sh_argv, sh_envp);
    report("exec /bin/sh", 0, -1, errno);
    return fails > 100 ? 100 : fails;
}
