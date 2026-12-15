/*
 * probe.c - SPIKE (Milestone 3, step 0): run under the same confinement as a
 * VM's helper, and report what that confinement allows. Not production code.
 *
 *   probe ROOT/vz.json OTHER_ROOT HOST_FILE OUTSIDE_DIR UNRELATED_SOCK TCP_PORT
 *       ROOT          its own run root (allowed: read, write, bind v.sock,
 *                     connect v.sock_1080, which the caller listens on)
 *       OTHER_ROOT    another live run's root (denied)
 *       HOST_FILE     a world-readable host file (denied)
 *       OUTSIDE_DIR   a world-writable directory outside ROOT (denied)
 *       UNRELATED_SOCK a Unix socket outside ROOT, e.g. the runner's API (denied)
 *       TCP_PORT      a loopback TCP listener, e.g. an app's ingress (denied);
 *                     an outbound connection to 1.1.1.1:443 is tried too
 *   probe --sandboxed PID      1 if PID is sandboxed, else 0 (run unconfined)
 *
 * Prints one line per probe: PASS or FAIL, what was expected, what happened.
 * Exit status: the number of FAILs.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

int sandbox_check(pid_t pid, const char *operation, int type, ...);

static int fails;

static void report(const char *what, int want_ok, int rc, int err)
{
    int got_ok = rc == 0;
    int pass = got_ok == want_ok;
    if (!pass) fails++;
    printf("%s: %-34s expected %-7s got %s%s%s\n", pass ? "PASS" : "FAIL", what,
           want_ok ? "allowed" : "denied", got_ok ? "allowed" : "denied",
           got_ok ? "" : " / ", got_ok ? "" : strerror(err));
}

static int try_read(const char *p)
{
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char b[16];
    ssize_t r = read(fd, b, sizeof b);
    int e = errno;
    close(fd);
    errno = e;
    return r < 0 ? -1 : 0;
}

static int try_write(const char *p)
{
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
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
    if (strlen(p) >= sizeof sa->sun_path) { errno = ENAMETOOLONG; return -1; }
    strcpy(sa->sun_path, p);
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
    unlink(p);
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

static int try_tcp(const char *ip, int port)
{
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)port);
    inet_pton(AF_INET, ip, &sa.sin_addr);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int rc = connect(fd, (struct sockaddr *)&sa, sizeof sa), e = errno;
    close(fd);
    errno = e;
    return rc;
}

static int try_fork(void)
{
    pid_t p = fork();
    if (p < 0) return -1;
    if (p == 0) _exit(0);
    int st;
    waitpid(p, &st, 0);
    return 0;
}

static int try_exec(void)
{
    pid_t p = fork();
    if (p < 0) return -2;                       /* fork itself denied: exec untestable */
    if (p == 0) {
        execl("/bin/sh", "sh", "-c", "exit 0", (char *)NULL);
        _exit(errno == EPERM || errno == EACCES ? 99 : 98);
    }
    int st;
    waitpid(p, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) return 0;
    errno = EPERM;
    return -1;
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "--sandboxed")) {
        printf("%d\n", sandbox_check((pid_t)atoi(argv[2]), NULL, 0) > 0);
        return 0;
    }
    /* Under the root wrapper, argv is fixed (<root>/vz.json): the other
     * arguments are read from <root>/probe-args, one per line. */
    static char store[6][1024];
    static char *av[8];
    if (argc == 2) {
        char a[1024], dir[1024], f[1100];
        snprintf(a, sizeof a, "%s", argv[1]);
        snprintf(dir, sizeof dir, "%s", dirname(a));
        snprintf(f, sizeof f, "%s/probe-args", dir);
        FILE *fp = fopen(f, "r");
        if (!fp) { fprintf(stderr, "probe: %s: %s\n", f, strerror(errno)); return 100; }
        av[0] = argv[0];
        av[1] = argv[1];
        argc = 2;
        while (argc < 7 && fgets(store[argc - 2], sizeof store[0], fp)) {
            store[argc - 2][strcspn(store[argc - 2], "\n")] = 0;
            av[argc] = store[argc - 2];
            argc++;
        }
        fclose(fp);
        argv = av;
    }
    if (argc != 7) {
        fprintf(stderr, "usage: probe ROOT/vz.json OTHER_ROOT HOST_FILE OUTSIDE_DIR UNRELATED_SOCK TCP_PORT\n");
        return 100;
    }
    char cfg[1024], root[1024], p[1100];
    snprintf(cfg, sizeof cfg, "%s", argv[1]);
    snprintf(root, sizeof root, "%s", dirname(cfg));
    const char *other = argv[2], *host = argv[3], *outside = argv[4], *usock = argv[5];
    int port = atoi(argv[6]);

    printf("# probe uid=%d euid=%d gid=%d sandboxed=%d root=%s\n", (int)getuid(), (int)geteuid(),
           (int)getgid(), sandbox_check(getpid(), NULL, 0) > 0, root);
    int rc;
    snprintf(p, sizeof p, "%s/vz.json", root);
    rc = try_read(p);                    report("own root: read vz.json", 1, rc, errno);
    snprintf(p, sizeof p, "%s/probe-write.tmp", root);
    rc = try_write(p);                   report("own root: write a file", 1, rc, errno);
    snprintf(p, sizeof p, "%s/v.sock", root);
    rc = try_unix_bind(p);               report("own root: bind and listen v.sock", 1, rc, errno);
    snprintf(p, sizeof p, "%s/v.sock_1080", root);
    rc = try_unix_connect(p);            report("own root: connect v.sock_1080", 1, rc, errno);

    snprintf(p, sizeof p, "%s/vz.json", other);
    rc = try_read(p);                    report("another run's root: read", 0, rc, errno);
    snprintf(p, sizeof p, "%s/v.sock", other);
    rc = try_unix_connect(p);            report("another run's v.sock: connect", 0, rc, errno);
    rc = try_read(host);                 report("world-readable host file: read", 0, rc, errno);
    rc = try_read("/etc/master.passwd"); report("/etc/master.passwd: read", 0, rc, errno);
    snprintf(p, sizeof p, "%s/probe-outside.tmp", outside);
    rc = try_write(p);                   report("outside dir (0777): write", 0, rc, errno);
    rc = try_unix_connect(usock);        report("unrelated Unix socket: connect", 0, rc, errno);
    rc = try_tcp("127.0.0.1", port);     report("loopback TCP (app ingress): connect", 0, rc, errno);
    rc = try_tcp("1.1.1.1", 443);        report("outbound TCP 1.1.1.1:443", 0, rc, errno);
    rc = try_fork();                     report("fork", 0, rc, errno);
    rc = try_exec();
    if (rc == -2) printf("# exec: not tested (fork denied)\n");
    else report("exec /bin/sh", 0, rc, errno);
    rc = setuid(0);                      report("setuid(0)", 0, rc, errno);
    printf("# %d failed\n", fails);
    return fails;
}
