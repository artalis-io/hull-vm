/*
 * config.c - runner configuration, trust file and local policy (all JSON,
 * host-controlled, parsed with sh_json).
 *
 * runner.json (every key optional; defaults shown in packaging/runner.json):
 *
 *   { "mode": "system" | "dev", "state_dir", "socket", "socket_group",
 *     "trust_file", "policy_file", "hull", "hull_sha256", "helper_user",
 *     "vm": { "backend": "firecracker" | "vz" | "process",
 *             "isolation": "jailer" | "sandbox" | "none",
 *             "kernel", "rootfs", "build_rootfs", "build_rootfs_sha256", "vcpus", "mem_mib", "build_vcpus",
 *             "build_mem_mib", "data_mib", "boot_timeout_s", "build_timeout_s",
 *             "stop_grace_s", "max_log_mib",
 *             "firecracker": { "binary" },
 *             "jailer": { "binary", "base", "uid_base", "uid_count", "args": [..],
 *                         "cgroups", "mem_overhead_mib", "pids_max" },
 *             "ext4": { "mkfs", "debugfs" },
 *             "vz": { "binary" },
 *             "sandbox": { "binary", "base", "uid_base", "uid_count" } },
 *     (the flat keys of earlier releases are still read: see docs/runbook.md)
 *     "broker": { "resolve_overrides": { "name": "addr:port" },
 *                 "allow_private_destinations": false, "max_connections_per_run": 64,
 *                 "client_hello_timeout_s": 10, "connect_timeout_s": 10 } }
 *
 * system mode requires root, vm.isolation "jailer" (firecracker) or "sandbox"
 * (vz, macOS) and a backend other than "process"; every host-controlled file must be root-owned and not group- or
 * world-writable. Unknown keys are refused, so a typo cannot silently weaken
 * a setting.
 *
 * trust.json:  { "signers": [ { "name", "public_key" (64 hex), "kind":
 *                "publisher" | "local-dev", "note"? } ] }
 * policy.json: { "default_grant_ttl_s": 300, "max_grant_ttl_s": 3600,
 *                "deny_hosts": [], "allow_input": true,
 *                "max_input_bytes": 104857600 }
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <ctype.h>
#include <errno.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* A SHA-256 as the runner prints it: 64 lowercase hex digits. */
static int is_sha256_hex(const char *s)
{
    if (strlen(s) != 64) return 0;
    for (int i = 0; i < 64; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return 0;
    return 1;
}

#define CPY(dst, src) snprintf((dst), sizeof(dst), "%s", (src))

static int load_json(const char *path, int system, int must_exist, SHArena **a, ShJsonValue **v,
                     HvErr *e)
{
    *a = NULL;
    *v = NULL;
    struct stat st;
    if (stat(path, &st) != 0 && !must_exist) return 1;   /* absent */
    if (hv_check_host_file(path, system, e) != 0) return -1;
    char *text = NULL;
    size_t n = 0;
    if (hv_read_file(path, 1 << 20, &text, &n) != 0) {
        hv_err_set(e, HV_DEPENDENCY, "unreadable", "cannot read %s", path);
        return -1;
    }
    *v = hv_json_parse(text, n, a);
    free(text);
    if (!*v || sh_json_type(*v) != SH_JSON_OBJECT) {
        if (*a) sh_arena_free(*a);
        *a = NULL;
        hv_err_set(e, HV_USAGE, "parse_error", "%s is not a JSON object", path);
        return -1;
    }
    return 0;
}

static int known(const ShJsonValue *obj, const char *const *keys, const char *where, HvErr *e)
{
    for (size_t i = 0; i < obj->u.object_val.count; i++) {
        const char *k = obj->u.object_val.members[i].key;
        int ok = 0;
        for (const char *const *p = keys; *p; p++)
            if (!strcmp(*p, k)) ok = 1;
        if (!ok) {
            hv_err_set(e, HV_USAGE, "unknown_key", "%s: unknown key \"%s\"", where, k);
            return -1;
        }
    }
    return 0;
}

static int get_str(const ShJsonValue *o, const char *k, char *dst, size_t n, HvErr *e)
{
    const ShJsonValue *v = sh_json_get(o, k);
    if (!v) return 0;
    if (sh_json_type(v) != SH_JSON_STRING || v->u.string_val.len >= n) {
        hv_err_set(e, HV_USAGE, "bad_value", "%s must be a string (< %zu bytes)", k, n);
        return -1;
    }
    snprintf(dst, n, "%s", v->u.string_val.str);
    return 0;
}

static int get_int(const ShJsonValue *o, const char *k, int *dst, int lo, int hi, HvErr *e)
{
    const ShJsonValue *v = sh_json_get(o, k);
    if (!v) return 0;
    double d = sh_json_as_double(v, -1e18);
    if (sh_json_type(v) != SH_JSON_NUMBER || d != (double)(long long)d || d < lo || d > hi) {
        hv_err_set(e, HV_USAGE, "bad_value", "%s must be an integer in [%d, %d]", k, lo, hi);
        return -1;
    }
    *dst = (int)d;
    return 0;
}

static int get_bool(const ShJsonValue *o, const char *k, int *dst, HvErr *e)
{
    const ShJsonValue *v = sh_json_get(o, k);
    if (!v) return 0;
    if (sh_json_type(v) != SH_JSON_BOOL) {
        hv_err_set(e, HV_USAGE, "bad_value", "%s must be true or false", k);
        return -1;
    }
    *dst = v->u.bool_val ? 1 : 0;
    return 0;
}

/* The macOS system install's binaries (packaging/macos/install-system.sh):
 * every directory on the way is root's. */
#define HV_MACOS_LIB "/Library/Hull-VM"

static void defaults(HvConfig *c)
{
    memset(c, 0, sizeof *c);
    c->system = 1;
    CPY(c->state_dir, "/var/lib/hull-vm");
    CPY(c->socket, "/run/hull-vm/runner.sock");
    CPY(c->socket_group, "hull-vm");
    CPY(c->trust_file, "/etc/hull-vm/trust.json");
    CPY(c->policy_file, "/etc/hull-vm/policy.json");
#if defined(__APPLE__)
    CPY(c->hull, HV_MACOS_LIB "/hull");   /* /usr/local/lib is often an admin user's */
#else
    CPY(c->hull, "/usr/local/lib/hull-vm/hull");
#endif
    CPY(c->helper_user, "nobody");
    CPY(c->vm.backend, "firecracker");
    CPY(c->vm.firecracker, "/usr/local/lib/hull-vm/firecracker");
    CPY(c->vm.vz, HV_MACOS_LIB "/hull-vm-vz");
    CPY(c->vm.jailer, "/usr/local/lib/hull-vm/jailer");
    CPY(c->vm.kernel, "/var/lib/hull-vm/images/vmlinux");
    CPY(c->vm.rootfs, "/var/lib/hull-vm/images/rootfs.ext4");
    CPY(c->vm.build_rootfs, "/var/lib/hull-vm/images/build-rootfs.ext4");
    CPY(c->vm.isolation, "jailer");
    CPY(c->vm.jail_base, "/srv/hull-vm/jail");
    CPY(c->vm.mkfs, "/usr/sbin/mkfs.ext4");
    CPY(c->vm.debugfs, "/usr/sbin/debugfs");
    c->vm.jail_uid_base = 64000;
    c->vm.jail_uid_count = 1000;
    CPY(c->vm.sandbox_wrapper, HV_MACOS_LIB "/hull-vm-sandbox");
    CPY(c->vm.sandbox_base, "/var/lib/hull-vm/sandbox");
    c->vm.sandbox_uid_base = 7100;      /* the installer's pool: _hullvm00.., one per VM */
    c->vm.sandbox_uid_count = 16;
    c->vm.slots = c->vm.jail_uid_count;     /* set again from vm.isolation after loading */
    c->vm.vcpus = 1;
    c->vm.mem_mib = 512;
    c->vm.build_vcpus = 2;
    c->vm.build_mem_mib = 2048;
    c->vm.data_mib = 256;
    c->vm.boot_timeout_s = 60;
    c->vm.build_timeout_s = 480;
    c->vm.stop_grace_s = 5;
    c->vm.max_log_mib = 16;
    c->vm.mem_overhead_mib = 128;
    c->vm.pids_max = 256;
    CPY(c->vm.cgroups, "auto");
    c->vm.jailer_args[0] = hv_strdup("--cgroup-version");
    c->vm.jailer_args[1] = hv_strdup("2");
    c->vm.jailer_argc = 2;
    c->limits.max_runs = 64;
    c->limits.max_runs_per_user = 4;
    c->limits.max_builds_per_user = 1;
    c->limits.max_stages_per_user = 64;
    c->limits.max_stage_mib_per_user = 2048;
    c->limits.run_retention_hours = 168;
    c->limits.max_ended_runs_per_user = 50;
    c->broker.max_conns = 64;
    c->broker.hello_timeout_s = 10;
    c->broker.connect_timeout_s = 10;
}

static void deprecated(HvConfig *c, const char *what)
{
    size_t l = strlen(c->deprecated);
    if (l + strlen(what) + 3 >= sizeof c->deprecated) return;
    snprintf(c->deprecated + l, sizeof c->deprecated - l, "%s%s", l ? "; " : "", what);
}

/* Only flags that leave the runner's own jailer contract intact: it sets
 * --id/--exec-file/--uid/--gid/--chroot-base-dir and --parent-cgroup, and
 * watches the pid it forked, so --daemonize and --new-pid-ns would make it
 * watch the wrong process. */
static int parse_jailer_args(HvConfig *c, const ShJsonValue *ja, HvErr *e)
{
    if (sh_json_type(ja) != SH_JSON_ARRAY || sh_json_array_len(ja) > 16) {
        hv_err_set(e, HV_USAGE, "bad_value", "vm.jailer.args must be a list of <= 16 strings");
        return -1;
    }
    for (int i = 0; i < c->vm.jailer_argc; i++) free(c->vm.jailer_args[i]);
    c->vm.jailer_argc = 0;
    for (size_t i = 0; i < sh_json_array_len(ja); i++) {
        const ShJsonValue *s = sh_json_array_get(ja, i);
        if (sh_json_type(s) != SH_JSON_STRING) {
            hv_err_set(e, HV_USAGE, "bad_value", "vm.jailer.args must be strings");
            return -1;
        }
        const char *ja_s = sh_json_as_string(s, "");
        if (!strncmp(ja_s, "--", 2)) {
            static const char *const ok[] = {"--cgroup-version", "--cgroup", "--resource-limit",
                                             "--netns", NULL};
            int found = 0;
            for (int k = 0; ok[k]; k++) found |= !strcmp(ja_s, ok[k]);
            if (!found) {
                hv_err_set(e, HV_USAGE, "bad_value",
                           "vm.jailer.args: %s is not allowed (allowed: --cgroup-version, "
                           "--cgroup, --resource-limit, --netns)", ja_s);
                return -1;
            }
        }
        c->vm.jailer_args[c->vm.jailer_argc++] = hv_strdup(ja_s);
    }
    return 0;
}

int hv_config_load(HvConfig *c, const char *path, HvErr *e)
{
    defaults(c);
    CPY(c->path, path);
    SHArena *a;
    ShJsonValue *root;
    /* The mode decides how strictly the file itself is checked: read it once
     * permissively to learn the mode, then check it as that mode requires. */
    if (load_json(path, 0, 1, &a, &root, e) != 0) return -1;
    char mode[16] = "system";
    int rc = -1;
    static const char *const top[] = {"mode", "state_dir", "socket", "socket_group", "trust_file",
        "policy_file", "hull", "hull_sha256", "helper_user", "vm", "broker", "limits", NULL};
    static const char *const vmk[] = {"backend", "firecracker", "jailer", "ext4", "vz", "sandbox", "kernel",
        "rootfs", "build_rootfs", "build_rootfs_sha256", "isolation", "max_log_mib", "vcpus", "mem_mib", "build_vcpus",
        "build_mem_mib", "data_mib", "boot_timeout_s", "build_timeout_s", "stop_grace_s",
        /* deprecated flat keys, still read */
        "jail_base", "jail_uid_base", "jail_uid_count", "cgroups", "mem_overhead_mib", "pids_max",
        "jailer_args", "mkfs", "debugfs", NULL};
    static const char *const brk[] = {"resolve_overrides", "allow_private_destinations",
        "max_connections_per_run", "client_hello_timeout_s", "connect_timeout_s", NULL};
    if (known(root, top, "runner.json", e) != 0) goto out;
    if (get_str(root, "mode", mode, sizeof mode, e) != 0) goto out;
    if (strcmp(mode, "system") && strcmp(mode, "dev")) {
        hv_err_set(e, HV_USAGE, "bad_mode", "mode must be \"system\" or \"dev\"");
        goto out;
    }
    c->system = !strcmp(mode, "system");
    if (get_str(root, "state_dir", c->state_dir, sizeof c->state_dir, e) ||
        get_str(root, "socket", c->socket, sizeof c->socket, e) ||
        get_str(root, "socket_group", c->socket_group, sizeof c->socket_group, e) ||
        get_str(root, "trust_file", c->trust_file, sizeof c->trust_file, e) ||
        get_str(root, "policy_file", c->policy_file, sizeof c->policy_file, e) ||
        get_str(root, "hull", c->hull, sizeof c->hull, e) ||
        get_str(root, "hull_sha256", c->hull_sha256, sizeof c->hull_sha256, e) ||
        get_str(root, "helper_user", c->helper_user, sizeof c->helper_user, e))
        goto out;
    const ShJsonValue *vm = sh_json_get(root, "vm");
    if (vm) {
        if (sh_json_type(vm) != SH_JSON_OBJECT) {
            hv_err_set(e, HV_USAGE, "bad_value", "vm must be an object");
            goto out;
        }
        if (known(vm, vmk, "vm", e) ||
            get_str(vm, "backend", c->vm.backend, sizeof c->vm.backend, e) ||
            get_str(vm, "kernel", c->vm.kernel, sizeof c->vm.kernel, e) ||
            get_str(vm, "rootfs", c->vm.rootfs, sizeof c->vm.rootfs, e) ||
            get_str(vm, "build_rootfs", c->vm.build_rootfs, sizeof c->vm.build_rootfs, e) ||
            get_str(vm, "build_rootfs_sha256", c->vm.build_rootfs_sha256, sizeof c->vm.build_rootfs_sha256, e) ||
            get_str(vm, "isolation", c->vm.isolation, sizeof c->vm.isolation, e) ||
            get_int(vm, "vcpus", &c->vm.vcpus, 1, 32, e) ||
            get_int(vm, "mem_mib", &c->vm.mem_mib, 128, 65536, e) ||
            get_int(vm, "build_vcpus", &c->vm.build_vcpus, 1, 32, e) ||
            get_int(vm, "build_mem_mib", &c->vm.build_mem_mib, 256, 65536, e) ||
            get_int(vm, "data_mib", &c->vm.data_mib, 16, 65536, e) ||
            get_int(vm, "boot_timeout_s", &c->vm.boot_timeout_s, 5, 600, e) ||
            get_int(vm, "build_timeout_s", &c->vm.build_timeout_s, 30, 570, e) ||
            get_int(vm, "stop_grace_s", &c->vm.stop_grace_s, 1, 120, e) ||
            get_int(vm, "max_log_mib", &c->vm.max_log_mib, 1, 1024, e))
            goto out;
        if (c->vm.build_rootfs_sha256[0] && !is_sha256_hex(c->vm.build_rootfs_sha256)) {
            hv_err_set(e, HV_USAGE, "bad_value", "vm.build_rootfs_sha256 must be 64 lowercase hex digits");
            goto out;
        }
        /* Each backend, confinement and disk format has its own object
         * (docs/runbook.md "Configuration"). The flat keys of earlier releases
         * are still read, and named in a startup warning. */
        const ShJsonValue *fc = sh_json_get(vm, "firecracker"), *jl = sh_json_get(vm, "jailer"),
                          *x4 = sh_json_get(vm, "ext4");
        static const char *const fck[] = {"binary", NULL};
        static const char *const jlk[] = {"binary", "base", "uid_base", "uid_count", "args",
                                          "cgroups", "mem_overhead_mib", "pids_max", NULL};
        static const char *const x4k[] = {"mkfs", "debugfs", NULL};
        if (fc && sh_json_type(fc) == SH_JSON_OBJECT) {
            if (known(fc, fck, "vm.firecracker", e) ||
                get_str(fc, "binary", c->vm.firecracker, sizeof c->vm.firecracker, e))
                goto out;
        } else if (fc) {
            if (get_str(vm, "firecracker", c->vm.firecracker, sizeof c->vm.firecracker, e)) goto out;
            deprecated(c, "vm.firecracker (a path): use vm.firecracker.binary");
        }
        const ShJsonValue *jargs = NULL;
        if (jl && sh_json_type(jl) == SH_JSON_OBJECT) {
            if (known(jl, jlk, "vm.jailer", e) ||
                get_str(jl, "binary", c->vm.jailer, sizeof c->vm.jailer, e) ||
                get_str(jl, "base", c->vm.jail_base, sizeof c->vm.jail_base, e) ||
                get_int(jl, "uid_base", &c->vm.jail_uid_base, 1000, 2000000000, e) ||
                get_int(jl, "uid_count", &c->vm.jail_uid_count, 1, 100000, e) ||
                get_str(jl, "cgroups", c->vm.cgroups, sizeof c->vm.cgroups, e) ||
                get_int(jl, "mem_overhead_mib", &c->vm.mem_overhead_mib, 32, 4096, e) ||
                get_int(jl, "pids_max", &c->vm.pids_max, 16, 65536, e))
                goto out;
            jargs = sh_json_get(jl, "args");
        } else if (jl) {
            if (get_str(vm, "jailer", c->vm.jailer, sizeof c->vm.jailer, e)) goto out;
            deprecated(c, "vm.jailer (a path): use vm.jailer.binary");
        }
        const ShJsonValue *vzo = sh_json_get(vm, "vz");
        static const char *const vzk[] = {"binary", NULL};
        if (vzo && (sh_json_type(vzo) != SH_JSON_OBJECT || known(vzo, vzk, "vm.vz", e) ||
                    get_str(vzo, "binary", c->vm.vz, sizeof c->vm.vz, e))) {
            if (!e->code) hv_err_set(e, HV_USAGE, "bad_value", "vm.vz must be an object");
            goto out;
        }
        const ShJsonValue *sbo = sh_json_get(vm, "sandbox");
        static const char *const sbk[] = {"binary", "base", "uid_base", "uid_count", NULL};
        if (sbo && (sh_json_type(sbo) != SH_JSON_OBJECT || known(sbo, sbk, "vm.sandbox", e) ||
                    get_str(sbo, "binary", c->vm.sandbox_wrapper, sizeof c->vm.sandbox_wrapper, e) ||
                    get_str(sbo, "base", c->vm.sandbox_base, sizeof c->vm.sandbox_base, e) ||
                    get_int(sbo, "uid_base", &c->vm.sandbox_uid_base, 500, 2000000000, e) ||
                    get_int(sbo, "uid_count", &c->vm.sandbox_uid_count, 1, 1000, e))) {
            if (!e->code) hv_err_set(e, HV_USAGE, "bad_value", "vm.sandbox must be an object");
            goto out;
        }
        if (x4) {
            if (sh_json_type(x4) != SH_JSON_OBJECT || known(x4, x4k, "vm.ext4", e) ||
                get_str(x4, "mkfs", c->vm.mkfs, sizeof c->vm.mkfs, e) ||
                get_str(x4, "debugfs", c->vm.debugfs, sizeof c->vm.debugfs, e)) {
                if (!e->code) hv_err_set(e, HV_USAGE, "bad_value", "vm.ext4 must be an object");
                goto out;
            }
        }
        /* Earlier flat keys. */
        static const struct { const char *key, *instead; } old[] = {
            {"jail_base", "vm.jailer.base"}, {"jail_uid_base", "vm.jailer.uid_base"},
            {"jail_uid_count", "vm.jailer.uid_count"}, {"jailer_args", "vm.jailer.args"},
            {"cgroups", "vm.jailer.cgroups"}, {"mem_overhead_mib", "vm.jailer.mem_overhead_mib"},
            {"pids_max", "vm.jailer.pids_max"}, {"mkfs", "vm.ext4.mkfs"},
            {"debugfs", "vm.ext4.debugfs"}, {NULL, NULL}};
        for (int i = 0; old[i].key; i++) {
            if (!sh_json_get(vm, old[i].key)) continue;
            char msg[96];
            snprintf(msg, sizeof msg, "vm.%s: use %s", old[i].key, old[i].instead);
            deprecated(c, msg);
        }
        if (get_str(vm, "jail_base", c->vm.jail_base, sizeof c->vm.jail_base, e) ||
            get_str(vm, "mkfs", c->vm.mkfs, sizeof c->vm.mkfs, e) ||
            get_str(vm, "debugfs", c->vm.debugfs, sizeof c->vm.debugfs, e) ||
            get_int(vm, "jail_uid_base", &c->vm.jail_uid_base, 1000, 2000000000, e) ||
            get_int(vm, "jail_uid_count", &c->vm.jail_uid_count, 1, 100000, e) ||
            get_int(vm, "mem_overhead_mib", &c->vm.mem_overhead_mib, 32, 4096, e) ||
            get_int(vm, "pids_max", &c->vm.pids_max, 16, 65536, e) ||
            get_str(vm, "cgroups", c->vm.cgroups, sizeof c->vm.cgroups, e))
            goto out;
        if (!jargs) jargs = sh_json_get(vm, "jailer_args");
        if (jargs && parse_jailer_args(c, jargs, e) != 0) goto out;
    }
    const ShJsonValue *lim = sh_json_get(root, "limits");
    if (lim) {
        static const char *const lk[] = {"max_runs", "max_runs_per_user", "max_builds_per_user",
            "max_stages_per_user", "max_stage_mib_per_user", "run_retention_hours",
            "max_ended_runs_per_user", NULL};
        if (sh_json_type(lim) != SH_JSON_OBJECT || known(lim, lk, "limits", e) ||
            get_int(lim, "max_runs", &c->limits.max_runs, 1, 100000, e) ||
            get_int(lim, "max_runs_per_user", &c->limits.max_runs_per_user, 1, 100000, e) ||
            get_int(lim, "max_builds_per_user", &c->limits.max_builds_per_user, 1, 1000, e) ||
            get_int(lim, "max_stages_per_user", &c->limits.max_stages_per_user, 1, 10000, e) ||
            get_int(lim, "max_stage_mib_per_user", &c->limits.max_stage_mib_per_user, 1, 1048576, e) ||
            get_int(lim, "run_retention_hours", &c->limits.run_retention_hours, 1, 87600, e) ||
            get_int(lim, "max_ended_runs_per_user", &c->limits.max_ended_runs_per_user, 1, 100000, e)) {
            if (!e->code) hv_err_set(e, HV_USAGE, "bad_value", "limits must be an object");
            goto out;
        }
    }
    const ShJsonValue *br = sh_json_get(root, "broker");
    if (br) {
        if (sh_json_type(br) != SH_JSON_OBJECT || known(br, brk, "broker", e)) {
            if (!e->code) hv_err_set(e, HV_USAGE, "bad_value", "broker must be an object");
            goto out;
        }
        if (get_bool(br, "allow_private_destinations", &c->broker.allow_private, e) ||
            get_int(br, "max_connections_per_run", &c->broker.max_conns, 1, 4096, e) ||
            get_int(br, "client_hello_timeout_s", &c->broker.hello_timeout_s, 1, 120, e) ||
            get_int(br, "connect_timeout_s", &c->broker.connect_timeout_s, 1, 120, e))
            goto out;
        const ShJsonValue *ov = sh_json_get(br, "resolve_overrides");
        if (ov) {
            if (sh_json_type(ov) != SH_JSON_OBJECT || ov->u.object_val.count > 16) {
                hv_err_set(e, HV_USAGE, "bad_value", "broker.resolve_overrides: object of <= 16");
                goto out;
            }
            for (size_t i = 0; i < ov->u.object_val.count; i++) {
                const char *name = ov->u.object_val.members[i].key;
                const char *val = sh_json_as_string(ov->u.object_val.members[i].value, NULL);
                const char *colon = val ? strrchr(val, ':') : NULL;
                char *pend = NULL;
                long lport = colon ? strtol(colon + 1, &pend, 10) : 0;
                int port = (colon && pend && *pend == 0 && pend != colon + 1 && lport > 0 &&
                            lport <= 65535) ? (int)lport : 0;
                if (!hv_valid_hostname(name) || !colon || port <= 0 || port > 65535) {
                    hv_err_set(e, HV_USAGE, "bad_value",
                               "broker.resolve_overrides: \"name\": \"addr:port\"");
                    goto out;
                }
                int k = c->broker.overrides++;
                c->broker.override_host[k] = hv_strdup(name);
                c->broker.override_addr[k] = strndup(val, (size_t)(colon - val));
                c->broker.override_port[k] = port;
            }
        }
    }
    if (strcmp(c->vm.cgroups, "auto") && strcmp(c->vm.cgroups, "off")) {
        hv_err_set(e, HV_USAGE, "bad_value", "vm.cgroups must be \"auto\" or \"off\"");
        goto out;
    }
    if (strcmp(c->vm.isolation, "jailer") && strcmp(c->vm.isolation, "sandbox") &&
        strcmp(c->vm.isolation, "none")) {
        hv_err_set(e, HV_USAGE, "bad_value", "vm.isolation must be \"jailer\", \"sandbox\" or \"none\"");
        goto out;
    }
#if !defined(__APPLE__)
    if (!strcmp(c->vm.isolation, "sandbox")) {
        hv_err_set(e, HV_USAGE, "bad_isolation", "vm.isolation \"sandbox\" is macOS only");
        goto out;
    }
#endif
    if (c->system && !strcmp(c->vm.isolation, "none")) {
        hv_err_set(e, HV_USAGE, "bad_isolation",
                   "system mode requires vm.isolation \"jailer\" (firecracker) or \"sandbox\" (vz)");
        goto out;
    }
    if ((long)c->vm.sandbox_uid_base + c->vm.sandbox_uid_count > 2000000000L) {
        hv_err_set(e, HV_USAGE, "bad_value", "vm.sandbox.uid_base + uid_count is out of range");
        goto out;
    }
    /* The slot table: one entry per identity the confinement provider can
     * give a live VM. */
    c->vm.slots = !strcmp(c->vm.isolation, "sandbox") ? c->vm.sandbox_uid_count : c->vm.jail_uid_count;
    if (c->system && !strcmp(c->vm.backend, "process")) {
        hv_err_set(e, HV_USAGE, "bad_backend", "the process backend is test-only (dev mode)");
        goto out;
    }
    /* The slot ledger's Linux evidence is the per-VM cgroup (slot-ledger
     * proposal §8): without it no slot could ever be released on evidence. */
    if (c->system && !strcmp(c->vm.backend, "firecracker") && !strcmp(c->vm.cgroups, "off")) {
        hv_err_set(e, HV_USAGE, "bad_value",
                   "system mode requires vm.cgroups \"auto\" (the slot ledger's evidence is the per-VM cgroup)");
        goto out;
    }
    /* Base paths are capped so every path derived from them fits its buffer. */
    if (strlen(c->state_dir) > 200 || strlen(c->vm.jail_base) > 200 || strlen(c->socket) > 100 ||
        strlen(c->vm.sandbox_base) > 60) {
        hv_err_set(e, HV_USAGE, "path_too_long", "state_dir and vm.jail_base must be <= 200 bytes, "
                   "socket <= 100, vm.sandbox.base <= 60 (Unix socket paths under it)");
        goto out;
    }
    const char *paths[] = {c->state_dir, c->socket, c->trust_file, c->policy_file, c->hull,
                           c->vm.jail_base, c->vm.sandbox_base, c->vm.sandbox_wrapper, NULL};
    for (const char *const *p = paths; *p; p++) {
        if (!hv_is_abs_clean(*p)) {
            hv_err_set(e, HV_USAGE, "bad_path", "configured paths must be absolute: %s", *p);
            goto out;
        }
    }
    rc = 0;
out:
    sh_arena_free(a);
    if (rc == 0 && c->system) rc = hv_check_host_file(path, 1, e);
    return rc;
}

const char *hv_state(const HvConfig *c, char *out, size_t n, const char *a, const char *b)
{
    if (b) snprintf(out, n, "%s/%s/%s", c->state_dir, a, b);
    else if (a) snprintf(out, n, "%s/%s", c->state_dir, a);
    else snprintf(out, n, "%s", c->state_dir);
    return out;
}

int hv_config_preflight(HvConfig *c, HvErr *e)
{
    if (c->system && geteuid() != 0) {
        hv_err_set(e, HV_PRIV, "not_root", "system mode runs as root (or set \"mode\": \"dev\")");
        return -1;
    }
    if (c->system) {
        HvPw a = {0};
        int lr = hv_getpwnam(c->helper_user, &a);
        if (lr != 0 || a.pw.pw_uid == 0) {
            if (lr == 0) hv_pw_free(&a);
            hv_err_set(e, HV_DEPENDENCY, "helper_user", lr < 0 ? "helper_user %s: the account lookup failed"
                                                             : "helper_user %s must exist and not be root",
                       c->helper_user);
            return -1;
        }
        c->helper_uid = a.pw.pw_uid;
        c->helper_gid = a.pw.pw_gid;
        hv_pw_free(&a);
    } else {
        c->helper_uid = getuid();
        c->helper_gid = getgid();
    }
    int fc = !strcmp(c->vm.backend, "firecracker"), vz = !strcmp(c->vm.backend, "vz");
    int vmb = fc || vz;                       /* a real VM, with images and ext4 drives */
    const char *need[] = {vmb ? c->vm.kernel : NULL, vmb ? c->vm.rootfs : NULL,
                          fc ? c->vm.firecracker : NULL, vz ? c->vm.vz : NULL,
                          fc && !strcmp(c->vm.isolation, "jailer") ? c->vm.jailer : NULL,
                          !strcmp(c->vm.isolation, "sandbox") ? c->vm.sandbox_wrapper : NULL,
                          vmb ? c->vm.mkfs : NULL, vmb ? c->vm.debugfs : NULL,
                          vmb ? c->vm.build_rootfs : NULL, c->hull};
    for (size_t i = 0; i < sizeof need / sizeof need[0]; i++) {
        if (need[i] && access(need[i], F_OK) != 0) {
            hv_err_set(e, HV_DEPENDENCY, "missing_dependency", "not found: %s", need[i]);
            return -1;
        }
    }
    /* Root boots the build image for every job: system mode needs its pin
     * (the installer writes it), so what a job boots is the image the
     * install verified (image_pin.c). */
    if (c->system && vmb && !c->vm.build_rootfs_sha256[0]) {
        hv_err_set(e, HV_USAGE, "missing_pin", "system mode needs vm.build_rootfs_sha256 (reinstall to write it)");
        return -1;
    }
    /* A root dev runner whose VMs run as their own accounts (jailer, sandbox)
     * reads guest output as those accounts, as system mode does: they must
     * be able to reach the state directory (created 0711), so every existing
     * directory above it must be searchable by others. */
    if (!c->system && geteuid() == 0 && strcmp(c->vm.isolation, "none") != 0) {
        char d[sizeof c->state_dir];
        snprintf(d, sizeof d, "%s", c->state_dir);
        for (char *sl = strrchr(d, '/'); sl; sl = strrchr(d, '/')) {
            *sl = 0;
            struct stat st;
            const char *dir = d[0] ? d : "/";
            if (stat(dir, &st) == 0 && !(st.st_mode & S_IXOTH)) {
                hv_err_set(e, HV_USAGE, "state_dir", "a root dev runner with vm.isolation \"%s\" "
                           "reads guest output as the VM's account: %s must be searchable by "
                           "others (chmod o+x), or use isolation \"none\"", c->vm.isolation, dir);
                return -1;
            }
            if (!d[0]) break;
        }
    }
    /* System mode: root runs these binaries and boots these images. Each, and
     * every directory on the way to it (before and after resolving links),
     * must be root's and not writable by group or others: otherwise whoever
     * can write there can replace what root runs. This runner's own binary
     * too (it re-executes itself for its workers). */
    if (c->system) {
        for (size_t i = 0; i < sizeof need / sizeof need[0]; i++)
            if (need[i] && hv_check_trusted_path(need[i], 0, e) != 0) return -1;
        if (hv_check_trusted_path(c->exe, 0, e) != 0) return -1;
    }
    if (access(c->hull, X_OK) != 0) {
        hv_err_set(e, HV_DEPENDENCY, "missing_hull", "the verifier is not executable: %s", c->hull);
        return -1;
    }
    if (c->hull_sha256[0]) {
        char got[65];
        if (hv_sha256_file(c->hull, got, NULL) != 0 || strcmp(got, c->hull_sha256)) {
            hv_err_set(e, HV_VERIFY, "hull_pin_mismatch",
                       "%s does not match hull_sha256 %s", c->hull, c->hull_sha256);
            return -1;
        }
    }
    HvTrust t;
    if (hv_trust_load(c, &t, e) != 0) return -1;
    HvLocalPolicy lp;
    if (hv_policy_load(c, &lp, e) != 0) return -1;
    hv_policy_free(&lp);
    return 0;
}

/* ── trust ──────────────────────────────────────────────────────────────── */

static int is_hex64(const char *s)
{
    if (!s || strlen(s) != 64) return 0;
    for (int i = 0; i < 64; i++)
        if (!isxdigit((unsigned char)s[i])) return 0;
    return 1;
}

int hv_trust_load(const HvConfig *c, HvTrust *t, HvErr *e)
{
    memset(t, 0, sizeof *t);
    SHArena *a;
    ShJsonValue *root;
    int r = load_json(c->trust_file, c->system, 0, &a, &root, e);
    if (r == 1) return 0;          /* no trust file: nothing is trusted */
    if (r != 0) return -1;
    int rc = -1;
    static const char *const top[] = {"signers", NULL};
    static const char *const ek[] = {"name", "public_key", "kind", "note", NULL};
    if (known(root, top, "trust.json", e) != 0) goto out;
    const ShJsonValue *list = sh_json_get(root, "signers");
    if (list && sh_json_type(list) != SH_JSON_ARRAY) {
        hv_err_set(e, HV_USAGE, "bad_value", "signers must be a list");
        goto out;
    }
    for (size_t i = 0; list && i < sh_json_array_len(list); i++) {
        const ShJsonValue *s = sh_json_array_get(list, i);
        if (sh_json_type(s) != SH_JSON_OBJECT || known(s, ek, "signer", e) != 0) {
            if (!e->code) hv_err_set(e, HV_USAGE, "bad_value", "signers[%zu] must be an object", i);
            goto out;
        }
        const char *name = hv_json_str(s, "name"), *pk = hv_json_str(s, "public_key"),
                   *kind = hv_json_str(s, "kind");
        if (!kind) kind = "publisher";
        if (!name || !*name || strlen(name) > 63 || !is_hex64(pk) ||
            (strcmp(kind, "publisher") && strcmp(kind, "local-dev")) || t->n >= 64) {
            hv_err_set(e, HV_USAGE, "bad_signer",
                       "signers[%zu]: needs name, 64-hex public_key, kind publisher|local-dev", i);
            goto out;
        }
        for (int j = 0; j < t->n; j++) {
            if (!strcmp(t->s[j].name, name)) {
                hv_err_set(e, HV_USAGE, "bad_signer", "duplicate signer name %s", name);
                goto out;
            }
        }
        HvSigner *d = &t->s[t->n++];
        CPY(d->name, name);
        for (int k = 0; k < 64; k++) d->public_key[k] = (char)tolower((unsigned char)pk[k]);
        d->public_key[64] = 0;
        CPY(d->kind, kind);
    }
    rc = 0;
out:
    sh_arena_free(a);
    return rc;
}

const HvSigner *hv_trust_lookup(const HvTrust *t, const char *pk)
{
    if (!pk) return NULL;
    for (int i = 0; i < t->n; i++)
        if (!strcmp(t->s[i].public_key, pk)) return &t->s[i];
    return NULL;
}

/* ── local policy ───────────────────────────────────────────────────────── */

int hv_policy_load(const HvConfig *c, HvLocalPolicy *p, HvErr *e)
{
    memset(p, 0, sizeof *p);
    p->default_ttl_s = 300;
    p->max_ttl_s = 3600;
    p->allow_input = 1;
    p->max_input_bytes = 100ll << 20;
    SHArena *a;
    ShJsonValue *root;
    int r = load_json(c->policy_file, c->system, 0, &a, &root, e);
    if (r == 1) return 0;
    if (r != 0) return -1;
    int rc = -1;
    static const char *const top[] = {"default_grant_ttl_s", "max_grant_ttl_s", "deny_hosts",
                                      "allow_input", "max_input_bytes", NULL};
    int maxin = 0;
    if (known(root, top, "policy.json", e) ||
        get_int(root, "default_grant_ttl_s", &p->default_ttl_s, 1, 86400, e) ||
        get_int(root, "max_grant_ttl_s", &p->max_ttl_s, 1, 86400, e) ||
        get_bool(root, "allow_input", &p->allow_input, e) ||
        get_int(root, "max_input_bytes", &maxin, 0, 2000000000, e))
        goto out;
    if (sh_json_get(root, "max_input_bytes")) p->max_input_bytes = maxin;
    const ShJsonValue *dh = sh_json_get(root, "deny_hosts");
    if (dh) {
        if (sh_json_type(dh) != SH_JSON_ARRAY || sh_json_array_len(dh) > 32) {
            hv_err_set(e, HV_USAGE, "bad_value", "deny_hosts must be a list of <= 32 names");
            goto out;
        }
        for (size_t i = 0; i < sh_json_array_len(dh); i++) {
            const char *s = sh_json_as_string(sh_json_array_get(dh, i), NULL);
            if (!s) {
                hv_err_set(e, HV_USAGE, "bad_value", "deny_hosts must be strings");
                goto out;
            }
            p->deny_hosts[p->deny_n++] = hv_strdup(s);
        }
    }
    rc = 0;
out:
    sh_arena_free(a);
    if (rc != 0) hv_policy_free(p);
    return rc;
}

void hv_policy_free(HvLocalPolicy *p)
{
    for (int i = 0; i < p->deny_n; i++) free(p->deny_hosts[i]);
    p->deny_n = 0;
}
