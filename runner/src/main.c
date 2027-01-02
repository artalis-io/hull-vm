/*
 * main.c - hull-vm-runner.
 *
 * usage: hull-vm-runner [--config PATH] [serve | check-config | version]
 *        hull-vm-runner stage-worker dir|file < PATH NUL [SKIP NUL]...   (internal)
 *
 *   serve         end what a previous runner left running (grants are never
 *                 persisted, so none survive), then serve the local API on the
 *                 configured Unix socket, or on a systemd-activated one
 *   check-config  validate runner.json, trust.json, policy.json and the
 *                 dependencies they name
 *   version       print the version
 *
 * Exit status: the errors table (0 ok, 2 usage, 6 dependency, 11 priv, ...).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

/* Sanitizer builds (make asan): LeakSanitizer's exit-time scan needs ptrace
 * and prctl, which a sealed worker may not use, and workers run with a clean
 * environment, so the default is set here. The unit tests keep leak checks. */
#if defined(__SANITIZE_ADDRESS__)
#define HV_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define HV_ASAN 1
#endif
#endif
#ifdef HV_ASAN
const char *__asan_default_options(void);
const char *__asan_default_options(void) { return "detect_leaks=0:abort_on_error=1"; }
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif

static int self_exe(char *out, size_t n, const char *argv0)
{
#if defined(__linux__)
    ssize_t l = readlink("/proc/self/exe", out, n - 1);
    if (l > 0) {
        out[l] = 0;
        return 0;
    }
#elif defined(__APPLE__)
    char tmp[PATH_MAX];
    uint32_t sz = sizeof tmp;
    if (_NSGetExecutablePath(tmp, &sz) == 0 && realpath(tmp, out)) return 0;
#endif
    return realpath(argv0, out) ? 0 : -1;
}

static int fail(HvErr *e)
{
    fprintf(stderr, "hull-vm-runner: %s: %s\n", e->reason, e->detail);
    return e->code ? (int)e->code : 1;
}

/* POST path (with body) to the running runner's API; prints the reply. */
static int api_post(const HvConfig *c, const char *path, const char *body)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd >= 0) hv_set_cloexec(fd);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (fd < 0 || snprintf(sa.sun_path, sizeof sa.sun_path, "%s", c->socket) >= (int)sizeof sa.sun_path ||
        connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        fprintf(stderr, "hull-vm-runner: cannot reach the runner at %s (is it running?)\n", c->socket);
        if (fd >= 0) close(fd);
        return HV_FAILED;
    }
    char req[1024];
    int k = snprintf(req, sizeof req,
                     "POST %s HTTP/1.1\r\nHost: runner\r\nContent-Type: application/json\r\n"
                     "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                     path, strlen(body), body);
    if (k < 0 || (size_t)k >= sizeof req || write(fd, req, (size_t)k) != k) {
        close(fd);
        return HV_FAILED;
    }
    char resp[8192];
    size_t got = 0;
    ssize_t r;
    while (got < sizeof resp - 1 && (r = read(fd, resp + got, sizeof resp - 1 - got)) > 0) got += (size_t)r;
    close(fd);
    resp[got] = 0;
    char *b = strstr(resp, "\r\n\r\n");
    printf("%s\n", b ? b + 4 : resp);
    return !strncmp(resp, "HTTP/1.1 200", 12) ? 0 : HV_REFUSED;
}

/* A relative cgroup path of plain components: no empty, "." or ".."
 * component, no leading or trailing slash. */
static int cgroup_rel_ok(const char *p, size_t n)
{
    if (n == 0 || p[0] == '/' || p[n - 1] == '/') return 0;
    size_t comp = 0, dots = 0;
    for (size_t i = 0; i <= n; i++) {
        char ch = i < n ? p[i] : '/';
        if (ch == '/') {
            if (comp == 0 || (comp == dots && comp <= 2)) return 0;
            comp = dots = 0;
            continue;
        }
        comp++;
        dots += ch == '.';
    }
    return 1;
}

static int ledger_main(HvConfig *c, const HvBackend *be, int argc, char **argv)
{
    HvErr e = {0};
    const char *sub = argc > 0 ? argv[0] : "";
    if (!strcmp(sub, "drain")) return api_post(c, "/v1/ledger/drain", "{}");
    if (!strcmp(sub, "probe")) {
        char body[64];
        if (argc != 2 || !*argv[1] || strspn(argv[1], "0123456789") != strlen(argv[1])) {
            fprintf(stderr, "usage: hull-vm-runner ledger probe SLOT\n");
            return HV_USAGE;
        }
        snprintf(body, sizeof body, "{\"slot\":%s}", argv[1]);
        return api_post(c, "/v1/ledger/probe", body);
    }
    /* status and release read the ledger themselves. The per-VM cgroups'
     * parent is the running runner's, recorded at its start (an admin
     * command runs outside the runner's unit). */
    char cg[700], *t = NULL;
    size_t tn = 0;
    hv_state(c, cg, sizeof cg, "runner.cgroup", NULL);
    if (hv_read_file(cg, sizeof c->cgroup_vms - 1, &t, &tn) == 0 && tn > 0 && tn < sizeof c->cgroup_vms &&
        strspn(t, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._@:+-/") == tn &&
        cgroup_rel_ok(t, tn)) {
        memcpy(c->cgroup_vms, t, tn);
        c->cgroup_vms[tn] = 0;
    }
    free(t);
#ifdef __linux__
    /* System mode always runs with per-VM cgroups: without the subtree the
     * commands would weigh less evidence than §10 requires. */
    if (c->system && !c->cgroup_vms[0]) {
        hv_err_set(&e, HV_DEPENDENCY, "ledger",
                   "cannot learn the per-VM cgroup subtree from %s (start the runner once to record it)", cg);
        return fail(&e);
    }
#endif
    hv_priv_init(c, be);
    if (hv_priv_ledger_admin(argc, argv, stdout, &e) != 0) return fail(&e);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "stage-worker")) return hv_stage_worker_main(argc, argv);
    if (argc >= 2 && !strcmp(argv[1], "parse-worker")) return hv_parse_worker_main(argc, argv);

    const char *path = "/etc/hull-vm/runner.json";
    const char *cmd = "serve";
    int largc = 0;
    char **largv = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--config") && i + 1 < argc) {
            path = argv[++i];
        } else if (!strcmp(argv[i], "ledger")) {
            /* hull-vm-runner [--config P] ledger SUBCOMMAND ... (proposal §9, §10) */
            cmd = "ledger";
            largc = argc - i - 1;
            largv = argv + i + 1;
            break;
        } else if (!strcmp(argv[i], "serve") || !strcmp(argv[i], "check-config") ||
                   !strcmp(argv[i], "version") || !strcmp(argv[i], "build-config")) {
            cmd = argv[i];
        } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            printf("usage: hull-vm-runner [--config PATH] [serve | check-config | version | build-config | ledger ...]\n");
            return 0;
        } else {
            fprintf(stderr, "hull-vm-runner: unknown argument %s\n", argv[i]);
            return HV_USAGE;
        }
    }
    if (!strcmp(cmd, "version")) {
        printf("hull-vm-runner %s\n", HV_VERSION);
        return 0;
    }
    if (!strcmp(cmd, "build-config")) {
        /* The build's settings that change behaviour (recorded in the
         * release's BUILD-CONFIG and checked against it). */
        printf("pool_reclaim_auto=%d\n", hv_pool_reclaim_auto());
        return 0;
    }
    static HvConfig cfg;
    HvErr e = {0};
    if (hv_config_load(&cfg, path, &e) != 0) return fail(&e);
    if (self_exe(cfg.exe, sizeof cfg.exe, argv[0]) != 0) {
        hv_err_set(&e, HV_FAILED, "self_exe", "cannot resolve this binary's path");
        return fail(&e);
    }
    if (hv_config_preflight(&cfg, &e) != 0) return fail(&e);
    const char *tge = getenv("HULL_VM_TEST_GUEST_EXIT_S");
    if (tge && *tge) {
        char *end = NULL;
        long v = strtol(tge, &end, 10);
        if (*end || v < 1 || v > 3600) {
            hv_err_set(&e, HV_USAGE, "bad_value", "HULL_VM_TEST_GUEST_EXIT_S must be 1..3600");
            return fail(&e);
        }
        cfg.test_guest_exit_s = (int)v;
    }
    const char *tdl = getenv("HULL_VM_TEST_DUP_LABEL");
    if (tdl && *tdl) {
        if (strcmp(tdl, "1")) {
            hv_err_set(&e, HV_USAGE, "bad_value", "HULL_VM_TEST_DUP_LABEL must be 1");
            return fail(&e);
        }
        cfg.test_dup_label = 1;
    }
    const char *tih = getenv("HULL_VM_TEST_INPUT_HOLD_S");
    if (tih && *tih) {
        char *end = NULL;
        long v = strtol(tih, &end, 10);
        if (*end || v < 1 || v > 60 || cfg.system) {
            hv_err_set(&e, HV_USAGE, "bad_value",
                       "HULL_VM_TEST_INPUT_HOLD_S must be 1..60, and only in dev mode");
            return fail(&e);
        }
        cfg.test_input_hold_s = (int)v;
    }
    const char *tjh = getenv("HULL_VM_TEST_JOB_HOLD_S");
    if (tjh && *tjh) {
        char *end = NULL;
        long v = strtol(tjh, &end, 10);
        if (*end || v < 1 || v > 60) {
            hv_err_set(&e, HV_USAGE, "bad_value", "HULL_VM_TEST_JOB_HOLD_S must be 1..60");
            return fail(&e);
        }
        cfg.test_job_hold_s = (int)v;
    }
    const char *teh = getenv("HULL_VM_TEST_EXPORT_HOLD_S");
    if (teh && *teh) {
        char *end = NULL;
        long v = strtol(teh, &end, 10);
        if (*end || v < 1 || v > 60) {
            hv_err_set(&e, HV_USAGE, "bad_value", "HULL_VM_TEST_EXPORT_HOLD_S must be 1..60");
            return fail(&e);
        }
        cfg.test_export_hold_s = (int)v;
    }
    const HvBackend *be = hv_backend_select(&cfg, &e);
    if (!be) return fail(&e);
    if (!strcmp(cmd, "ledger")) return ledger_main(&cfg, be, largc, largv);
    if (strcmp(cmd, "check-config") && hv_confiner_select(&cfg)->setup(&cfg, &e) != 0) return fail(&e);
    if (!strcmp(cmd, "check-config")) {
        printf("{\"ok\":true,\"mode\":\"%s\",\"backend\":\"%s\",\"isolation\":\"%s\","
               "\"hypervisor\":\"%s\",\"socket\":\"%s\"}\n",
               cfg.system ? "system" : "dev", be->name, cfg.vm.isolation, cfg.hypervisor, cfg.socket);
        return 0;
    }

    signal(SIGPIPE, SIG_IGN);
    /* Resolver lookups run on a shared pool and cannot be cancelled: bound
     * each one (glibc reads this at resolver init; before any lookup). */
    setenv("RES_OPTIONS", "timeout:2 attempts:2", 1);
    /* Every run holds loopback, vsock and broker descriptors: the soft limit
     * (often 1024) must not be what bounds the host. Use the hard limit. */
    struct rlimit nof;
    if (getrlimit(RLIMIT_NOFILE, &nof) == 0 && nof.rlim_cur < nof.rlim_max) {
        rlim_t want = nof.rlim_max;
#ifdef __APPLE__
        if (want > (rlim_t)OPEN_MAX) want = (rlim_t)OPEN_MAX;   /* Darwin rejects more */
#endif
        nof.rlim_cur = want;
        if (setrlimit(RLIMIT_NOFILE, &nof) != 0)
            hv_log("cannot raise the descriptor limit", "\"soft\":%llu", (unsigned long long)nof.rlim_cur);
    }
    umask(077);

    KlHttpServer srv;
    KlHttpServerConfig sc;
    memset(&sc, 0, sizeof sc);
    sc.max_connections = 256;
    sc.read_timeout_ms = 30000;
    sc.max_body_size = 8u << 20;
    sc.install_signal_handlers = 1;
    sc.drain_timeout_ms = 2000;
    int act = kl_systemd_listen_fd();
    if (act > 0) {
        sc.listen_fd = act;
    } else {
        char dir[300];
        snprintf(dir, sizeof dir, "%s", cfg.socket);
        char *sl = strrchr(dir, '/');
        if (sl) {
            *sl = 0;
            hv_mkdirs(dir, 0755);
            /* A system runner's socket directory must be searchable by the
             * socket group whatever the umask: launchd's Umask 0077 would
             * leave it 0700 (systemd creates it 0755 itself). Only a
             * directory this runner owns is changed, by descriptor. */
            if (cfg.system) {
                int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                struct stat dst;
                const char *why = NULL;
                if (dfd < 0 || fstat(dfd, &dst) != 0) why = strerror(errno);
                else if (dst.st_uid != geteuid()) why = "not owned by the runner";
                else if (fchmod(dfd, 0755) != 0) why = strerror(errno);
                if (dfd >= 0) close(dfd);
                if (why) {
                    hv_err_set(&e, HV_FAILED, "listen", "socket directory %s: %s", dir, why);
                    return fail(&e);
                }
            }
        }
        sc.transport = KL_HTTP_SERVER_TRANSPORT_UNIX;
        sc.unix_socket_path = cfg.socket;
        sc.unix_socket_unlink = 1;
        sc.unix_socket_mode = cfg.system ? 0660 : 0600;
        sc.unix_socket_group = cfg.system ? cfg.socket_group : NULL;
    }
    if (kl_http_server_init(&srv, &sc) != 0) {
        hv_err_set(&e, HV_FAILED, "listen", "cannot serve on %s: %s", cfg.socket,
                   kl_strerror(srv.last_error));
        return fail(&e);
    }
    KlEventCtx *ev = kl_http_server_event_ctx(&srv);
    KlThreadPoolConfig tpc;
    memset(&tpc, 0, sizeof tpc);
    tpc.num_workers = 4;
    tpc.queue_capacity = 64;
    KlThreadPool *pool = kl_thread_pool_create(ev, &tpc);
    if (!pool || hv_children_init(ev) != 0) {
        hv_err_set(&e, HV_FAILED, "init", "cannot start the worker pool");
        return fail(&e);
    }
    HvManager *m = hv_manager_new(&cfg, be, &srv, pool);
    /* The slot ledger before anything else (docs/proposals/2026-12-30-slot-ledger.md
     * §7): if it cannot be established, the runner does not serve. */
    if (hv_priv_ledger_open(&e) != 0) return fail(&e);
    int reaped = 0, aborted = hv_manager_recover(m, &reaped);
    /* §7 step 6: a VMM on a slot identity outside the ledger that could not
     * be ended: the runner does not serve. */
    if (hv_priv_ledger_ok(&e) != 0) return fail(&e);
    if (aborted)
        hv_log("ended runs left by a previous runner; their grants are gone",
               "\"runs\":%d,\"vmms_killed\":%d", aborted, reaped);
    if (hv_api_register(&srv, m) != 0) {
        hv_err_set(&e, HV_FAILED, "routes", "cannot register the API");
        return fail(&e);
    }
    /* Per-VM memory, CPU and pids limits are enforced by the jailer's cgroups
     * only: say so when they are not (dev isolation, or cgroups off). */
    if (!hv_confiner_select(&cfg)->limits_enforced(&cfg))
        hv_log("per-VM memory, CPU and pids limits are NOT enforced by this confinement",
               "\"isolation\":\"%s\",\"cgroups\":\"%s\"", cfg.vm.isolation, cfg.vm.cgroups);
    if (cfg.deprecated[0])
        hv_log("deprecated configuration keys (read for now; see docs/runbook.md \"Configuration\")",
               "\"keys\":\"%s\"", cfg.deprecated);
    if (cfg.test_guest_exit_s)
        hv_log("TEST HOOK: run guests kill their app after a fixed time (qualification only)",
               "\"seconds\":%d", cfg.test_guest_exit_s);
    if (cfg.test_dup_label)
        hv_log("TEST HOOK: run guests get two drives labelled data and must refuse to boot "
               "(qualification only)", "\"label\":\"data\"");
    hv_log("serving", "\"socket\":\"%s\",\"mode\":\"%s\",\"backend\":\"%s\",\"isolation\":\"%s\","
                      "\"hypervisor\":\"%s\",\"version\":\"%s\",\"pool_reclaim_auto\":%d",
           act > 0 ? "(socket activation)" : cfg.socket, cfg.system ? "system" : "dev", be->name,
           cfg.vm.isolation, cfg.hypervisor, HV_VERSION, hv_pool_reclaim_auto());
    int run_rc = kl_http_server_run(&srv);
    if (run_rc != 0) {
        hv_log("the server stopped with an error", "\"error\":\"%s\"", kl_strerror(srv.last_error));
    }
    hv_log("shutting down: stopping runs", NULL);
    hv_manager_shutdown(m);
    kl_thread_pool_free(pool);
    kl_http_server_free(&srv);
    return run_rc != 0 ? HV_FAILED : 0;
}
