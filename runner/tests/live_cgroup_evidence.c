/*
 * live_cgroup_evidence.c - the slot ledger's Linux evidence (cgroup.c) on a
 * real cgroup2 hierarchy, run by tests/live_cgroup_evidence.sh inside a
 * delegated systemd scope (no root needed). Not part of make test: it needs
 * Linux, cgroup2 and a delegated subtree.
 *
 *   live_cgroup_evidence SUBTREE UNUSED_UID_BASE
 *     SUBTREE: the scope's cgroup, relative to /sys/fs/cgroup; this test
 *     makes SUBTREE/vms and uses it as vm.cgroup_vms.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "../src/cgroup.c"
#include "../src/procs.c"

#include <signal.h>
#include <stdarg.h>
#include <sys/wait.h>

/* cgroup.c's only dependencies outside itself. */
void hv_err_set(HvErr *e, HvCode code, const char *reason, const char *fmt, ...)
{
    (void)code;
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "  hv_err_set(%s): ", reason);
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
    (void)e;
}

void hv_log(const char *msg, const char *fmt, ...)
{
    (void)fmt;
    fprintf(stderr, "  hv_log: %s\n", msg);
}

static const char *keep_name;
static int named_fn(void *ctx, const char *name)
{
    (void)ctx;
    return !strcmp(name, keep_name);
}

static int failures;
#define CHECK(cond, what)                                                                   \
    do {                                                                                    \
        if (cond) printf("PASS: %s\n", what);                                               \
        else {                                                                              \
            printf("FAIL: %s\n", what);                                                     \
            failures++;                                                                     \
        }                                                                                   \
    } while (0)

static HvSlotRec rec(HvConfig *c, const char *g, int slot)
{
    HvSlotRec r;
    memset(&r, 0, sizeof r);
    r.slot = slot;
    snprintf(r.generation, sizeof r.generation, "%s", g);
    r.evidence = HV_LE_CGROUP;
    snprintf(r.cgroup, sizeof r.cgroup, CG_ROOT "/%s/%s", c->cgroup_vms, g);
    return r;
}

int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    static HvConfig c;
    snprintf(c.cgroup_vms, sizeof c.cgroup_vms, "%s/vms", argv[1]);
    c.vm.jail_uid_base = atoi(argv[2]);
    char vms[700];
    snprintf(vms, sizeof vms, CG_ROOT "/%s", c.cgroup_vms);
    if (mkdir(vms, 0755) != 0 && errno != EEXIST) {
        perror(vms);
        return 2;
    }
    const char *g = "00112233445566778899aabbccddeeff";
    HvErr e;
    memset(&e, 0, sizeof e);

    HvSlotRec r = rec(&c, g, 0);
    CHECK(hv_cgroup_evidence(&c, &r) == HV_EV_GONE, "absent cgroup in the subtree: gone");
    CHECK(hv_cgroup_vm_create(&c, g, &e) == 0, "the VM's cgroup is created");
    CHECK(hv_cgroup_vm_create(&c, g, &e) != 0, "an existing cgroup of that name is refused");
    CHECK(hv_cgroup_evidence(&c, &r) == HV_EV_GONE, "empty cgroup: gone, and removed");
    char p[800];
    snprintf(p, sizeof p, "%s/%s", vms, g);
    CHECK(access(p, F_OK) != 0, "the empty cgroup was removed by the probe");

    CHECK(hv_cgroup_vm_create(&c, g, &e) == 0, "created again");
    int fd = hv_cgroup_vm_open(&c, g);
    CHECK(fd >= 0, "opened for clone3");
    int sync[2];
    if (pipe(sync) != 0) return 2;
    pid_t pid = hv_fork_into_cgroup(fd);
    if (pid == 0) {
        close(sync[0]);
        char buf[512];
        int f = open("/proc/self/cgroup", O_RDONLY);
        ssize_t n = f >= 0 ? read(f, buf, sizeof buf - 1) : -1;
        buf[n > 0 ? n : 0] = 0;
        int in = strstr(buf, g) != NULL;
        (void)!write(sync[1], in ? "1" : "0", 1);
        for (;;) pause();
    }
    close(fd);
    close(sync[1]);
    CHECK(pid > 0, "clone3(CLONE_INTO_CGROUP) started a child");
    char in = 0;
    (void)!read(sync[0], &in, 1);
    CHECK(in == '1', "the child started inside the VM's cgroup (before any of its own code)");
    CHECK(hv_cgroup_evidence(&c, &r) == HV_EV_ALIVE, "populated: alive (and cgroup.kill written)");
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL,
          "cgroup.kill ended the child (SIGKILL)");
    int ev = HV_EV_UNKNOWN;
    for (int i = 0; i < 50 && (ev = hv_cgroup_evidence(&c, &r)) != HV_EV_GONE; i++) usleep(20000);
    CHECK(ev == HV_EV_GONE, "after the kill: gone, and removed");
    CHECK(access(p, F_OK) != 0, "removed");

    HvSlotRec other = r;
    snprintf(other.cgroup, sizeof other.cgroup, "/sys/fs/cgroup/elsewhere/%s", g);
    CHECK(hv_cgroup_evidence(&c, &other) == HV_EV_UNKNOWN, "a recorded path outside the subtree: unknown");
    HvSlotRec pidrec = r;
    pidrec.evidence = HV_LE_PID;
    CHECK(hv_cgroup_evidence(&c, &pidrec) == HV_EV_UNKNOWN, "not cgroup evidence: unknown");
    /* A process with the slot's uid downgrades gone to unknown. */
    static HvConfig c2;
    c2 = c;
    c2.vm.jail_uid_base = (int)getuid();
    HvSlotRec mine = rec(&c2, g, 0);
    CHECK(hv_cgroup_evidence(&c2, &mine) == HV_EV_UNKNOWN, "absent, but a process has the slot uid: unknown");

    /* §7 step 6: an unnamed cgroup with a live process is ended and
     * removed; a named one is left for its generation's evidence. */
    const char *orphan = "ffeeddccbbaa99887766554433221100", *named_g = "0123456789abcdef0123456789abcdef";
    CHECK(hv_cgroup_vm_create(&c, orphan, &e) == 0 && hv_cgroup_vm_create(&c, named_g, &e) == 0,
          "an orphan and a named cgroup");
    int ofd = hv_cgroup_vm_open(&c, orphan);
    pid_t op = hv_fork_into_cgroup(ofd);
    if (op == 0) {
        for (;;) pause();
    }
    close(ofd);
    keep_name = named_g;
    int left = hv_cgroup_orphans(&c, named_fn, NULL);
    int ost = 0;
    CHECK(left == 0, "every orphan ended (none left)");
    CHECK(waitpid(op, &ost, 0) == op && WIFSIGNALED(ost), "the orphan's process was killed");
    char q[800];
    snprintf(q, sizeof q, "%s/%s", vms, orphan);
    CHECK(access(q, F_OK) != 0, "the orphan cgroup was removed");
    snprintf(q, sizeof q, "%s/%s", vms, named_g);
    CHECK(access(q, F_OK) == 0, "the named cgroup was kept");
    rmdir(q);

    rmdir(vms);
    printf("== %d failed\n", failures);
    return failures ? 1 : 0;
}
