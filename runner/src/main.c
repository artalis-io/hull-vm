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

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "stage-worker")) return hv_stage_worker_main(argc, argv);
    if (argc >= 2 && !strcmp(argv[1], "parse-worker")) return hv_parse_worker_main(argc, argv);

    const char *path = "/etc/hull-vm/runner.json";
    const char *cmd = "serve";
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--config") && i + 1 < argc) {
            path = argv[++i];
        } else if (!strcmp(argv[i], "serve") || !strcmp(argv[i], "check-config") ||
                   !strcmp(argv[i], "version")) {
            cmd = argv[i];
        } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            printf("usage: hull-vm-runner [--config PATH] [serve | check-config | version]\n");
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
    const char *top = getenv("HULL_VM_TEST_OPS_PER_USER");
    if (top && *top) {
        char *end = NULL;
        long v = strtol(top, &end, 10);
        if (*end || v < 4 || v > HV_OPS_PER_USER_DEFAULT || cfg.system) {
            hv_err_set(&e, HV_USAGE, "bad_value",
                       "HULL_VM_TEST_OPS_PER_USER must be 4..1024, and only in dev mode");
            return fail(&e);
        }
        cfg.test_ops_per_user = (int)v;
    }
    const char *trk = getenv("HULL_VM_TEST_RECORD_KEEP_S");
    if (trk && *trk) {
        char *end = NULL;
        long v = strtol(trk, &end, 10);
        if (*end || v < 1 || v > 86400 || cfg.system) {
            hv_err_set(&e, HV_USAGE, "bad_value",
                       "HULL_VM_TEST_RECORD_KEEP_S must be 1..86400, and only in dev mode");
            return fail(&e);
        }
        cfg.test_record_keep_s = (int)v;
    }
    const HvBackend *be = hv_backend_select(&cfg, &e);
    if (!be) return fail(&e);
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
    int reaped = 0, aborted = hv_manager_recover(m, &reaped);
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
                      "\"hypervisor\":\"%s\",\"version\":\"%s\"",
           act > 0 ? "(socket activation)" : cfg.socket, cfg.system ? "system" : "dev", be->name,
           cfg.vm.isolation, cfg.hypervisor, HV_VERSION);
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
