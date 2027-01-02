/*
 * hv.h - hull-vm-runner: shared declarations.
 *
 * The runner is one native binary on Keel (event loop, HTTP/1.1 over AF_UNIX,
 * timers, thread pool) and libhull (sealed workers, sh_json, SHA-256 via the
 * mbedTLS inside libhull). docs/design.md is the specification.
 *
 * Threading: everything that touches runner state runs on the Keel event-loop
 * thread. Blocking work (copying, hashing, `hull verify`, mkfs) runs on the
 * Keel thread pool against private job structs; its done callback, back on the
 * loop thread, publishes the result.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef HV_H
#define HV_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <grp.h>
#include <pwd.h>

#include <keel/keel.h>
#include "ledger.h"
#include <stdio.h>
#include <sh_json.h>

#define HV_VERSION "0.5.0"

/* ── errors (errors table shared with the CLI, docs/design.md §2) ───────── */

typedef enum {
    HV_OK = 0, HV_FAILED = 1, HV_USAGE = 2, HV_EXISTS = 3, HV_NOT_FOUND = 4,
    HV_REFUSED = 5, HV_DEPENDENCY = 6, HV_TIMEOUT = 7, HV_BUSY = 8, HV_LOCKED = 9,
    HV_VERIFY = 10, HV_PRIV = 11, HV_UNHEALTHY = 12, HV_UNMANAGED = 13
} HvCode;

typedef struct {
    HvCode code;           /* HV_OK = no error */
    char reason[64];       /* stable slug, e.g. "review_stale" */
    char detail[1024];     /* for humans */
    char *extra_json;      /* optional: raw JSON members ("\"k\":v,...") appended to the reply */
} HvErr;

void hv_err_set(HvErr *e, HvCode code, const char *reason, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));
void hv_err_extra(HvErr *e, const char *json_members);   /* takes a copy */
void hv_err_clear(HvErr *e);
const char *hv_code_name(HvCode c);
int hv_code_http(HvCode c);

/* ── util ───────────────────────────────────────────────────────────────── */

typedef struct {
    char *p;
    size_t len, cap;
} HvBuf;

int  hv_buf_add(HvBuf *b, const void *d, size_t n);
int  hv_buf_str(HvBuf *b, const char *s);
int  hv_buf_fmt(HvBuf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void hv_buf_free(HvBuf *b);
char *hv_buf_take(HvBuf *b);           /* NUL-terminated, caller frees */

void hv_log(const char *msg, const char *fmt_kv, ...)    /* JSON line on stderr */
    __attribute__((format(printf, 2, 3)));
char *hv_strdup(const char *s);
char *hv_base64(const unsigned char *d, size_t n);   /* RFC 4648, padded; malloc'd */
/* Allocation for the runner's own bookkeeping. Out of memory there leaves no
 * safe way to continue a root daemon's state machine: log and abort, so
 * systemd restarts the runner and recovery ends what was running. */
void *hv_xcalloc(size_t n, size_t size);
void *hv_xrealloc(void *p, size_t n, size_t size);
int  hv_hex(const uint8_t *in, size_t n, char *out);       /* out >= 2n+1 */
void hv_random_id(const char *prefix, char *out, size_t n);/* prefix + 12 hex */
int  hv_sha256_file(const char *path, char out_hex[65], uint64_t *size_out);
int  hv_sha256_fd(int fd, char out_hex[65], uint64_t *size_out);
int  hv_sha256_buf(const void *d, size_t n, char out_hex[65]);
int  hv_mkdirs(const char *path, mode_t mode);
int  hv_rmtree(const char *path);                    /* restores write bits first */
/* Remove a tree off the event loop (manager.c): rename it into `trash` (a
 * root-only 0700 directory, on the same filesystem; created if missing) and
 * remove it on a worker. The path is gone when this returns. In place when
 * the rename cannot be done or no worker pool exists yet (start-up). */
void hv_rmtree_deferred(const char *path, const char *trash);
void hv_close_from3(void);                           /* in a forked child */
int  hv_read_file(const char *path, size_t max, char **out, size_t *len);
int  hv_write_file(const char *path, const void *d, size_t n, mode_t mode);  /* atomic */
/* hv_write_file, then the file and its directory synced: a journal step. */
int  hv_write_file_sync(const char *path, const void *d, size_t n, mode_t mode);
int  hv_move_file(const char *src, const char *dst);   /* rename, or copy+unlink across filesystems */
int  hv_path_join(char *out, size_t n, const char *a, const char *b);
int  hv_is_abs_clean(const char *p);    /* absolute, no "." / ".." / "//" components */
int  hv_safe_relname(const char *name); /* relative, no "..", no NUL, bounded depth */
uint64_t hv_now_ms(void);               /* monotonic */
double hv_wall(void);                   /* wall clock seconds, for display only */
int  hv_set_nonblock(int fd);
int  hv_set_cloexec(int fd);
int  hv_check_host_file(const char *path, int system, HvErr *e);
/* A file root runs or trusts (binary, image, config): it and every directory
 * on the way to it, before and after resolving links, owned by root (or by
 * `owner`) and not writable by group or others. 0, or -1 with insecure_path. */
int  hv_check_trusted_path(const char *path, uid_t owner, HvErr *e);
/* The same walk to a directory, which must itself be one (not a link). */
int  hv_check_trusted_dir(const char *path, uid_t owner, HvErr *e);
/* Whether code acting for `uid` (an extracting or caller uid) must drop to
 * it: whenever this runner is root and `uid` is not (system mode, or a root
 * dev runner whose VMs run as their own accounts). */
int  hv_drop_for(uid_t uid);

/* JSON helpers. A writer appends to an HvBuf. */
typedef struct {
    ShJsonWriter w;
    ShJsonBuf jb;
} HvJson;
void hv_json_init(HvJson *j);
char *hv_json_take(HvJson *j);   /* NUL-terminated, caller frees */
void hv_json_free(HvJson *j);
/* Parse into an arena the caller frees with sh_arena_free. */
ShJsonValue *hv_json_parse(const char *s, size_t n, SHArena **arena_out);
const char *hv_json_str(const ShJsonValue *obj, const char *key);   /* NULL if absent / not a string */
/* Re-serialise a parsed value (object keys in document order). */
int hv_json_write_value(ShJsonWriter *w, const ShJsonValue *v);
/* Canonical form: object keys sorted bytewise, no whitespace, numbers as
 * hv_json_write_value writes them. -1 if an object repeats a key. */
int hv_json_write_canonical(ShJsonWriter *w, const ShJsonValue *v);
/* Splice pre-encoded members ("\"k\":v,...") or items ("a","b") into the
 * current object/array with the writer's own comma bookkeeping. */
int hv_json_splice(ShJsonWriter *w, const char *s, size_t n);
/* "key": value with a fixed number of decimals (sh_json's _fmt is %g). */
int hv_json_kv_fixed(ShJsonWriter *w, const char *key, double v, int decimals);

/* Subprocess (blocking; for worker threads and startup only). */
typedef struct {
    const char *const *argv;
    const char *const *envp;
    const char *cwd;
    uid_t uid; gid_t gid; int drop;     /* drop to uid/gid (no supplementary groups) */
    int timeout_s;
    uint64_t deadline_ms;               /* > 0: an absolute bound (hv_now_ms), in place of timeout_s */
    size_t out_max;                     /* combined stdout+stderr capture */
    int stdout_fd;                      /* >= 0: stdout goes here, not captured */
    uint64_t fsize_max;                 /* > 0: RLIMIT_FSIZE for the child (SIGXFSZ ends it) */
    int stdin_fd;                       /* > 0: the child's stdin (else /dev/null) */
} HvSpawn;
int hv_run(const HvSpawn *s, int *status_out, char **out, size_t *out_len);  /* 0 = ran */
/* Reap pid, waiting until deadline_ms (hv_now_ms clock) at most; past it, SIGKILL
 * the process (and its group when group) and reap. A child that runs as another
 * uid can stop itself, so a plain waitpid could block forever. Returns 1 if it
 * had to kill, 0 if the child exited by itself, -1 on error. */
int hv_reap_bounded(pid_t pid, int group, int *status, uint64_t deadline_ms);

/* Account lookups that are safe on any thread (getpwuid_r, getpwnam_r,
 * getgrnam_r): the record and its strings live in storage this call owns
 * (buf), valid until hv_pw_free / hv_gr_free. The buffer starts at cap
 * bytes (0: 1024) and doubles on ERANGE up to HV_LOOKUP_MAX. Returns 0
 * found, 1 no such entry, -1 the lookup failed (errno; ERANGE past the
 * bound): callers fail closed on both 1 and -1, and say which. */
#define HV_LOOKUP_MAX (1u << 20)
typedef struct { struct passwd pw; char *buf; size_t cap; } HvPw;
typedef struct { struct group gr; char *buf; size_t cap; } HvGr;
int  hv_getpwuid(uid_t uid, HvPw *o);
int  hv_getpwnam(const char *name, HvPw *o);
int  hv_getgrnam(const char *name, HvGr *o);
void hv_pw_free(HvPw *o);
void hv_gr_free(HvGr *o);
/* Process identity (host plumbing): a value that differs between two
 * processes that had the same pid. 0 if the process does not exist. Linux:
 * /proc/<pid>/stat start time; macOS: sysctl KERN_PROC start time. */
uint64_t hv_proc_starttime(pid_t pid);
/* Whether any process has uid u (Linux: real, effective or saved, /proc;
 * macOS: effective or real, sysctl). Errors count as yes. */
int hv_uid_has_process(uid_t u);
/* The same for every uid in [base, base + n) in one pass: busy[i] = 1 if
 * uid base + i has a process. 0, or -1 if the table cannot be read (every
 * uid unknown). */
int hv_uids_busy(uid_t base, int n, unsigned char *busy);
/* The ledger's quiet answer (HvBackend.quiet) for n slots with uids base..:
 * q[s] = 1 no process, 0 a process, -1 unknown. */
void hv_uids_quiet(uid_t base, int n, signed char *q);


/* ── config / trust / policy ────────────────────────────────────────────── */

typedef struct {
    char path[512];
    int system;                       /* mode "system" (root + jailer) vs "dev" */
    char state_dir[512], socket[256], socket_group[64];
    char trust_file[512], policy_file[512], hull[512], hull_sha256[65], helper_user[64];
    uid_t helper_uid; gid_t helper_gid;
    char exe[4096];                   /* this binary, for worker re-exec */
    char cgroup_vms[400];             /* "<service>/vms" under /sys/fs/cgroup, or "" */
    struct {
        char backend[32], firecracker[512], jailer[512], vz[512], kernel[512], rootfs[512],
             build_rootfs[512], isolation[16], jail_base[512], mkfs[512], debugfs[512];
        /* vm.build_rootfs_sha256: the build image's pinned digest (lowercase
         * hex), required in system mode. Verified off the event loop before
         * any job's VM is prepared (image_pin.c). */
        char build_rootfs_sha256[65];
        /* vm.sandbox (macOS): the exec wrapper, the per-VM roots, the pool of
         * role accounts (one per concurrent VM). */
        char sandbox_wrapper[512], sandbox_base[512];
        int sandbox_uid_base, sandbox_uid_count;
        /* How many VMs can be live at once: the confinement provider's
         * identity pool (vm.jailer.uid_count, vm.sandbox.uid_count). The
         * manager's slot table has this many entries. */
        int slots;
        int jail_uid_base, jail_uid_count, vcpus, mem_mib, build_vcpus, build_mem_mib,
            data_mib, boot_timeout_s, build_timeout_s, stop_grace_s, max_log_mib,
            mem_overhead_mib, pids_max;
        char cgroups[8];                    /* "auto" | "off" */
        char *jailer_args[16]; int jailer_argc;
    } vm;
    struct {
        int max_runs, max_runs_per_user, max_builds_per_user, max_stages_per_user;
        int max_stage_mib_per_user, run_retention_hours, max_ended_runs_per_user;
    } limits;
    struct {
        char *override_host[16], *override_addr[16]; int override_port[16]; int overrides;
        int allow_private, max_conns, hello_timeout_s, connect_timeout_s;
    } broker;
    /* Qualification only: HULL_VM_TEST_GUEST_EXIT_S in the runner's environment
     * (a root-owned systemd drop-in, never runner.json). The guest init SIGKILLs
     * the app that many seconds after starting it, so the path "the app exits
     * on its own after it is ready" can be tested (Hull gives an app no way to
     * exit; docs/qualification.md H8). 0 = off. */
    int test_guest_exit_s;
    /* Qualification only: HULL_VM_TEST_DUP_LABEL=1 in the runner's environment
     * (the same root-owned drop-in route). Every run gets a second drive
     * carrying the ext4 label "data", so the guest init must refuse to boot
     * (find_label: EEXIST). The regression test for duplicate-label refusal,
     * which the bounded proof (formal/drive-label) does not cover. 0 = off. */
    int test_dup_label;
    /* Tests only, dev mode: HULL_VM_TEST_INPUT_HOLD_S holds each input's
     * staging that many seconds after its operation is recorded, so a crash
     * between J1 and J2 can be tested. Refused in system mode. 0 = off. */
    int test_input_hold_s;
    /* Tests only: HULL_VM_TEST_JOB_HOLD_S holds each job that many seconds
     * after its guest exited and before its result is read and recorded (J5),
     * so a crash in that window can be tested. In system mode only root can
     * set it (the qualification drop-in, as HULL_VM_TEST_GUEST_EXIT_S); it
     * only delays. 0 = off. */
    int test_job_hold_s;
    /* Tests only: HULL_VM_TEST_EXPORT_HOLD_S holds each job that many seconds
     * in `exporting`, before its exports are collected, so a crash there can
     * be tested. In system mode as HULL_VM_TEST_JOB_HOLD_S. 0 = off. */
    int test_export_hold_s;
    char hypervisor[64];              /* probed at startup, for reporting ("kvm (x86_64)") */
    char deprecated[512];             /* deprecated config keys seen, for a startup warning */
} HvConfig;

int hv_config_load(HvConfig *c, const char *path, HvErr *e);
int hv_config_preflight(HvConfig *c, HvErr *e);
const char *hv_state(const HvConfig *c, char *out, size_t n, const char *a, const char *b);

typedef struct { char name[64]; char public_key[65]; char kind[16]; } HvSigner;
typedef struct { HvSigner s[64]; int n; } HvTrust;
int hv_trust_load(const HvConfig *c, HvTrust *t, HvErr *e);
const HvSigner *hv_trust_lookup(const HvTrust *t, const char *pk_hex);

typedef struct {
    int default_ttl_s, max_ttl_s, allow_input;
    int64_t max_input_bytes;
    char *deny_hosts[32]; int deny_n;
} HvLocalPolicy;
int  hv_policy_load(const HvConfig *c, HvLocalPolicy *p, HvErr *e);
void hv_policy_free(HvLocalPolicy *p);
int  hv_host_matches(const char *pattern, const char *host);
int  hv_valid_hostname(const char *h);

typedef struct {
    const char *name; int64_t size; const char *sha256;
} HvInputInfo;

/* Review of a package: permissions, effective policy, problems, digests.
 * All strings are malloc'd JSON fragments. */
typedef struct {
    char *permissions_json;       /* array */
    char *effective_json;         /* object */
    char *problems_json;          /* array */
    int problems;
    int workload_http;
    char policy_digest[72];       /* "sha256:" + hex */
} HvReview;
int  hv_review_build(const ShJsonValue *manifest, const HvLocalPolicy *lp, const HvConfig *c,
                     const HvInputInfo *input, HvReview *r);
void hv_review_free(HvReview *r);
int  hv_check_grant(const char *origin, const ShJsonValue *manifest, const HvLocalPolicy *lp,
                    int ttl_s, char host_out[254], int *ttl_out, HvErr *e);

/* ── staging (sealed worker) ───────────────────────────────────────────── */

typedef struct {
    char *name;           /* relative path */
    char sha256[65];
    int64_t size;
    int exec;
} HvFile;

typedef struct {
    HvFile *f; int n, cap;
} HvFileSet;

void hv_files_free(HvFileSet *s);
int  hv_files_find(const HvFileSet *s, const char *name);   /* index or -1 */
void hv_files_sort(HvFileSet *s);
int  hv_files_digest(const HvFileSet *s, char out[72]);     /* artifact digest */

/* Copy src (a directory, or a file when is_file) into dest_dir by running the
 * sealed stage worker as uid/gid (drop=1) and validating its frames. */
int hv_copy_in(const HvConfig *c, const char *src, int is_file, const char *dest_dir,
               uid_t uid, gid_t gid, int drop, const char *const *skip, HvFileSet *out,
               HvErr *e);
int hv_stage_worker_main(int argc, char **argv);            /* "stage-worker" mode */
int hv_parse_worker_main(int argc, char **argv);            /* "parse-worker" mode */
/* A ledger file's checked bytes, parsed by the sealed worker as the helper
 * uid; a fixed-size binary answer that the caller accepts only through
 * hv_ledger_accept (helpers.c). */
int hv_ledger_worker(const HvConfig *c, int marker, const char *bytes, size_t len, uint64_t request,
                     int slot, void *answer, size_t answer_size, HvErr *e);
int hv_ledger_worker_batch(const HvConfig *c, int n, const int *slots, const char *const *bytes,
                           const size_t *lens, uint64_t request_base, HvLedgerAnswer *answers, HvErr *e);
/* Untrusted JSON (package.sig, a build guest's result.json) is parsed only by
 * the sealed parse worker (parse_worker.c), run as uid/gid (drop=1) with the
 * file on its stdin. *out is the worker's fixed-shape summary (an object with
 * "valid"), the only thing root parses. 0 on success; -1 with e set if the
 * file cannot be opened or the worker failed. */
int hv_parse_untrusted(const HvConfig *c, const char *kind, const char *path, uid_t uid,
                       gid_t gid, int drop, SHArena **arena, ShJsonValue **out, HvErr *e);
int hv_hull_verify_run(const HvConfig *c, const char *pkg, const char *app, const char *key_hex,
                       int *status, char **out, size_t *outn, HvErr *e);
int hv_stage_read_frames(int fd, int dfd, HvFileSet *out, HvErr *e);
/* Caps the reading side enforces on one staging (the worker runs as the
 * caller, so its own caps are advisory): total bytes, entries, path depth.
 * Going over stops the read with "too_large". NULL or 0: the defaults. */
typedef struct { uint64_t max_bytes; unsigned max_files, max_depth; } HvStageCaps;
int hv_stage_read_frames_capped(int fd, int dfd, const HvStageCaps *caps, HvFileSet *out, HvErr *e);
int hv_copy_in_capped(const HvConfig *c, const char *src, int is_file, const char *dest_dir,
                      uid_t uid, gid_t gid, int drop, const char *const *skip,
                      const HvStageCaps *caps, HvFileSet *out, HvErr *e);
int hv_seal_tree(const char *root, HvFileSet *fs, gid_t group, int private_, HvErr *e);
int hv_rehash(const char *root, const HvFileSet *want, char digest_out[72], HvErr *e);

/* ── verification ───────────────────────────────────────────────────────── */

typedef struct {
    char status[16];         /* trusted | untrusted | missing | invalid */
    char reason[48];
    HvBuf detail;            /* JSON array members, comma-separated strings */
    char public_key[65];
    char binary_sha256[65];
    char platform[32];
    HvSigner signer; int has_signer;
    SHArena *arena; ShJsonValue *sig;   /* parsed package.sig (may be NULL) */
    const ShJsonValue *manifest;        /* points into sig, or NULL */
} HvSigReport;
int  hv_verify_decide(const HvConfig *c, const HvTrust *t, const char *pkg_dir, HvSigReport *r,
                      HvErr *e);
void hv_sigreport_free(HvSigReport *r);
int  hv_elf_arch(const char *path, char *arch, size_t n, char *why, size_t wn);

/* ── images ─────────────────────────────────────────────────────────────── */

int hv_copy_plain(const char *src_root, const char *dst_root, const HvFileSet *only, HvErr *e);
int hv_mkfs_ext4(const HvConfig *c, const char *tree, const char *img, const char *label,
                 int size_mib, uid_t owner, HvErr *e);

/* ── backend ────────────────────────────────────────────────────────────── */

/* slots.c: when a holder ends its slot hold (the ledger releases the slot
 * on evidence). Each returns 1 and clears *slot if the holder must call
 * hv_priv_slot_end now; 0 (nothing changed) otherwise.
 *   at finalize: not while a started VMM is unreaped (vm_started && !vm_gone);
 *   at exit: the VMM was reaped and finalize already ran (it kept the hold). */
int hv_slot_release_at_finalize(int *slot, int vm_started, int vm_gone);
int hv_slot_release_at_exit(int *slot, int finalized);

/* The guest contract's guest-initiated ports (docs/architecture.md): a run's
 * egress stream, and a job's stdout and stderr (raw bytes). A backend whose
 * transport must name the ports it relays relays these for that VM kind. */
#define HV_PORT_EGRESS 1080
#define HV_PORT_JOB_STDOUT 1101
#define HV_PORT_JOB_STDERR 1102

typedef struct { char name[16]; char host_path[512]; int read_only; } HvDrive;

typedef struct {
    char run_id[32]; char kind[8];          /* "run" | "build" | "job" */
    char kernel[512], rootfs[512];
    HvDrive drives[4]; int ndrives;
    int vcpus, mem_mib, slot;
    /* The slot generation this VM runs under (the ledger's): names its jail
     * and per-VM cgroup. Empty: the run id does (a pre-ledger record). */
    char instance[HV_LEDGER_GEN_LEN + 1];
    char guest_args[256];                   /* "hullvm.mode=run hullvm.port=8080 ..." */
    char log_path[512];
} HvVmSpec;

/* Backend and confinement state of one VM. The core never reads it (the
 * axis audit greps for it): it is what the VM interface hides. */
typedef struct {
    char root[512];                         /* jail root / workdir */
    uid_t uid; gid_t gid; int jailed;       /* the VM's confinement identity */
    const char *confiner;                   /* the provider that placed it (its name) */
    uint64_t starttime;                     /* with pid: the VMM's identity */
    int proc_port;                          /* process backend: app port */
    char drive_paths[4][512];               /* process backend: drive dirs */
} HvVmPriv;

typedef struct HvVm {
    HvVmSpec spec;                          /* what the core asks for */
    pid_t pid; int exited;                  /* the VMM process, as the core watches it */
    int console_fd;                         /* read end of the VMM's stdout/stderr, or -1 */
    /* The launch gate (slot-ledger proposal §6), set by the authorizer
     * (hv_priv_start) for the one start call: the forked child waits on it
     * with hv_gate_child before it execs anything. */
    int gated, gate_r, gate_w;
    HvVmPriv be;                            /* backend-private */
} HvVm;

/* A run's, build's or job's hold on one slot generation in the slot ledger
 * (priv_ledger.c). */
typedef struct { int slot; char gen[HV_LEDGER_GEN_LEN + 1]; } HvSlotHold;   /* slot -1: none */

/* In a backend's forked VMM child, after stdio is set up and before
 * hv_close_from3 and exec: close the gate's write end, read exactly one
 * byte (no retry on EINTR). 'g' returns (the authorizer recorded T2); EOF
 * exits 120 (the authorizer is gone or refused), any other byte 121, a read
 * error 122. The child never execs otherwise. A VM without a gate: returns. */
void hv_gate_child(const HvVm *vm);

/* A VM on the privileged side: its slot, and a generation that changes each
 * time the slot is prepared, so a stale reference is refused. */
typedef struct { int slot; uint32_t gen; } HvVmRef;

/* Confinement of the VMM process (confine.c; docs/architecture.md §2.3). */
typedef struct HvConfiner {
    const char *name;                                       /* "jailer" | "sandbox" | "none" */
    int  (*supports)(const char *vmm);                      /* valid VMM pairs */
    int  (*setup)(HvConfig *c, HvErr *e);                   /* startup (cgroups) */
    /* The VM's identity and the root its VMM sees: vm->be.{uid,gid,root,jailed}. */
    int  (*place)(const HvConfig *c, struct HvVm *vm, const char *vmm, HvErr *e);
    void (*vmm_path)(const struct HvVm *vm, const char *name, char *out, size_t n);
    int  (*own)(const struct HvVm *vm, const char *path);   /* hand a root file to the VM */
    /* argv prefix that execs `exec` confined (its own arguments follow);
     * store holds the strings. Slots used, or -1. */
    int  (*wrap)(const HvConfig *c, struct HvVm *vm, const char *exec, const char **argv,
                 int max, char store[][96]);
    void (*ready)(const HvConfig *c, const struct HvVm *vm);  /* limits visible */
    void (*remove)(const HvConfig *c, const char *vmm, const char *root, const char *run_id);
    int  (*sweep)(const HvConfig *c, const char *vmm);      /* startup; VMMs killed */
    /* Who parses what this VM wrote (never root; never shared while it runs). */
    void (*extract_identity)(const HvConfig *c, const struct HvVm *vm, uid_t *uid, gid_t *gid);
    int  (*limits_enforced)(const HvConfig *c);             /* per-VM memory/CPU/pids */
} HvConfiner;
const HvConfiner *hv_confiner_select(const HvConfig *c);   /* by vm.isolation */
const HvConfiner *hv_confiner_named(const char *name);     /* "jailer" | "sandbox" | "none" */

typedef void (*HvDialCb)(int fd, void *ud);      /* fd < 0 on failure */
/* Host plumbing (dial.c): finish connecting fd (owned) under a deadline; if
 * pre is set, send it and wait for one line starting with expect. */
int hv_dial_fd(KlEventCtx *ev, int fd, const char *pre, const char *expect, int timeout_ms,
               HvDialCb cb, void *ud);
/* A listening Unix socket at path (0600, owned by uid/gid when chown_it),
 * nonblocking and close-on-exec; -1 with e set. */
int hv_listen_unix(const char *path, int chown_it, uid_t uid, gid_t gid, HvErr *e);

/* A drive that a stale VM's removal must leave (a job's out drive, for
 * recovery): reap_stale moves the VM's drive `drive` to dest (which must not
 * exist) once its VMM is confirmed gone, if it is a plain file with one link,
 * and sets kept. Where the drive is already, kept says whether dest is there. */
typedef struct {
    const char *drive;
    const char *dest;
    int kept;
} HvKeep;

/* Termination evidence for one slot generation (docs/proposals/
 * 2026-12-30-slot-ledger.md §8): only GONE releases a slot. */
enum { HV_EV_GONE = 0, HV_EV_ALIVE = 1, HV_EV_UNKNOWN = -1 };

typedef struct HvBackend {
    const char *name;
    const char *hypervisor;      /* what the VMM needs ("kvm"), probed by host.c; NULL: no VM */
    /* Runs job VMs (kind "job", docs/jobs.md): src and out drives, and the
     * guest-initiated stdout and stderr streams on the job ports. Set only
     * for a backend whose job path has been qualified. */
    int jobs;
    int  (*drive_from_tree)(const HvConfig *c, const char *tree, const char *out_base,
                            const char *label, int ro, int size_mib, uid_t owner,
                            char *path_out, size_t n, HvErr *e);
    int  (*prepare)(const HvConfig *c, HvVm *vm, HvErr *e);
    /* Read files back from a guest-written drive (e.g. "out") into dest
     * (created; flat: names[i]), each at most caps[i] bytes. A guest file that
     * is missing is absent from dest; one over its cap fails the call
     * (reason extract_over_cap), and so does one that is not a plain file or
     * is reached through a link (extract_not_file). The drive is
     * guest-controlled: it is parsed unprivileged, and the uid used is
     * returned so the core can re-stage dest as that uid. scratch is a private
     * core-owned directory the backend may use. */
    int  (*disk_extract)(const HvConfig *c, HvVm *vm, const char *drive, const char *scratch,
                         const char *const *guest_paths, const char *const *names,
                         const uint64_t *caps, int n, const char *dest, uid_t *uid_out,
                         gid_t *gid_out, HvErr *e);
    /* Guest-initiated streams to host port `port` arrive on the returned
     * listening fd (nonblocking): every stream on it belongs to this VM. -1
     * with e set. */
    int  (*stream_listen)(const HvConfig *c, HvVm *vm, uint32_t port, HvErr *e);
    int  (*start)(const HvConfig *c, HvVm *vm, HvErr *e);     /* fork/exec; pid set */
    /* A host-initiated stream to guest port `port`: connect and complete any
     * transport handshake without blocking; cb(fd) on the loop with a
     * connected fd, or -1 on failure or after timeout_ms. 0 if started. */
    int  (*stream_connect)(KlEventCtx *ev, HvVm *vm, uint32_t port, int timeout_ms,
                           HvDialCb cb, void *ud);
    int  (*request_stop)(HvVm *vm);
    int  (*kill)(HvVm *vm);
    int  (*cleanup)(const HvConfig *c, HvVm *vm);
    /* End what a previous runner left of a run: kill its VMM if that exact
     * process (pid plus start time) still lives, remove its files. With keep,
     * that drive is kept first (HvKeep). Returns 1 if it killed a live VMM, 0
     * if there was none. */
    int  (*reap_stale)(const HvConfig *c, const ShJsonValue *meta, HvKeep *keep);
    /* The slot ledger's evidence kind for this backend's slots, and whether
     * the generation a record names is gone (HV_EV_*), from kernel or OS
     * state only. NULL evidence: always unknown (the slot stays fenced). */
    HvLedgerEvidence (*evidence_kind)(const HvConfig *c);
    int  (*evidence)(const HvConfig *c, const HvSlotRec *r);
    /* §7 step 5, for slots 0..n-1 at once (one process-table pass, not one
     * per slot): q[s] = 1 if slot s's identity (its jail or pool uid) has no
     * process, 0 if one does, -1 unknown. NULL: quiet (no separate identity). */
    void (*quiet)(const HvConfig *c, int n, signed char *q);
    /* §7 step 6: end every per-VM resource that `named` does not claim
     * (named(ctx, name) != 0: an outstanding generation's). Returns the
     * ones that could not be ended. NULL: none to check. */
    int  (*orphans)(const HvConfig *c, int (*named)(void *ctx, const char *name), void *ctx);
    /* A blocking reclamation of one generation (macOS §12.3: seconds, a
     * privileged command): HV_EV_*. Called only where blocking is allowed
     * (startup reconciliation; the scheduler's workers), never on the loop,
     * where `evidence` is used. NULL: `evidence` everywhere. */
    int  (*reclaim)(const HvConfig *c, const HvSlotRec *r, const char *caller);
    /* At startup, after reap_stale, with nothing live: remove everything this
     * backend could have left (records or not). Returns the VMMs it killed. */
    int  (*sweep)(const HvConfig *c);
    /* The guest is ready (limits may be made visible). Optional. */
    void (*ready)(const HvConfig *c, HvVm *vm);
    int  (*meta_json)(HvVm *vm, ShJsonWriter *w);
} HvBackend;

/* host.c: probed and reported, never driven. */
const char *hv_host_arch(void);                    /* "x86_64", "aarch64" */
int hv_hypervisor_probe(const char *hv, int system, char *detail, size_t n, HvErr *e);
int hv_host_can_boot(const HvBackend *be, const char *app, char *why, size_t n);

/* disk_ext4.c: the raw ext4 disk format, for drivers that attach raw images. */
int hv_ext4_drive_from_tree(const HvConfig *c, const char *tree, const char *out_base,
                            const char *label, int ro, int size_mib, uid_t owner,
                            char *path_out, size_t n, HvErr *e);
int hv_ext4_disk_extract(const HvConfig *c, HvVm *vm, const char *drive, const char *scratch,
                         const char *const *gpaths, const char *const *names,
                         const uint64_t *caps, int n, const char *dest, uid_t *uid_out,
                         gid_t *gid_out, HvErr *e);
/* A stale VM's drive <root>/<drive>.ext4 kept at keep->dest (HvKeep), for a
 * reaper whose VMM is confirmed gone. 0 kept, -1 not (nothing moved). */
int hv_ext4_keep_drive(const char *root, HvKeep *keep);

const HvBackend *hv_backend_firecracker(void);
const HvBackend *hv_backend_vz(void);              /* macOS only: NULL elsewhere */
const HvBackend *hv_backend_process(void);
/* host.c: the backend x isolation combination (refused if invalid) and the
 * probed hypervisor, recorded in c->hypervisor for reporting. */
const HvBackend *hv_backend_select(HvConfig *c, HvErr *e);
/* A backend by the name it records (for recovery); the test-only process
 * backend is never returned in system mode. */
const HvBackend *hv_backend_named(const char *name, int system);

/* ── event-loop plumbing ────────────────────────────────────────────────── */

typedef struct HvRelay HvRelay;
typedef void (*HvRelayDone)(HvRelay *r, void *ud);
/* Splice a<->b until both directions end. Takes ownership of both fds.
 * `pending`/`pending_len`: bytes to write to b first (copied). */
HvRelay *hv_relay_start(KlEventCtx *ev, int a, int b, const char *pending, size_t pending_len,
                        HvRelayDone done, void *ud);
void hv_relay_abort(HvRelay *r);   /* close both now (RST where possible); done fires */

typedef void (*HvChildFn)(pid_t pid, int status, void *ud);
int  hv_children_init(KlEventCtx *ev);
int  hv_children_watch(pid_t pid, HvChildFn fn, void *ud);

/* SNI */
int hv_parse_sni(const uint8_t *rec, size_t n, char host[254]);   /* 1 found, 0 none, -1 bad */

/* ── broker / ingress ───────────────────────────────────────────────────── */

typedef struct HvBroker HvBroker;
typedef void (*HvEventFn)(void *ud, const char *json_object);    /* audit line */
HvBroker *hv_broker_new(KlEventCtx *ev, KlThreadPool *pool, const HvConfig *c,
                        const char *run_id, HvEventFn ev_fn, void *ud);
int  hv_broker_listen(HvBroker *b, int lfd, HvErr *e);   /* takes the listening fd */
int  hv_broker_allow(HvBroker *b, const char *host, int ttl_s, uid_t by, char **grant_json);
int  hv_broker_revoke(HvBroker *b, const char *host, uid_t by, char **grant_json);
int  hv_broker_write_grants(HvBroker *b, ShJsonWriter *w);
void hv_broker_close(HvBroker *b);   /* ends all grants, aborts streams, stops listening */
void hv_broker_free(HvBroker *b);

typedef struct HvIngress HvIngress;
HvIngress *hv_ingress_new(KlEventCtx *ev, HvVmRef vm);
int  hv_ingress_listen(HvIngress *in, int *port_out, HvErr *e);
void hv_ingress_close(HvIngress *in);
void hv_ingress_free(HvIngress *in);

/* readiness: one HTTP probe over the guest ingress port; cb(ok) on the loop. */
typedef void (*HvProbeCb)(int ok, void *ud);
int hv_probe_start(KlEventCtx *ev, HvVmRef vm, int timeout_ms,
                   HvProbeCb cb, void *ud);

/* ── cgroups (system mode) ──────────────────────────────────────────────── */

int  hv_cgroup_setup(HvConfig *c, HvErr *e);
int  hv_cgroup_jailer_args(const HvConfig *c, int mem_mib, int vcpus, char store[4][96],
                           const char **argv, int max);
void hv_cgroup_remove(const HvConfig *c, const char *run_id);
/* Startup: kill whatever is still in each per-VM cgroup (cgroup.kill) and
 * remove the cgroups. Returns the cgroups that still held processes. */
int  hv_cgroup_sweep(const HvConfig *c);
void hv_cgroup_expose(const HvConfig *c, const char *run_id);
/* The slot ledger's Linux evidence (proposal §6, §8): the per-VM cgroup
 * <cgroup_vms>/<generation>, made after T1 (hv_cgroup_vm_create: refuses an
 * existing one), the VMM forked straight into it (hv_fork_into_cgroup:
 * clone3(CLONE_INTO_CGROUP), no fallback), and the predicate: gone iff the
 * runner's current subtree is cgroup2 and <generation> is absent, or
 * reports populated 0 and is removed, and no process has the slot's uid;
 * alive iff populated 1 (cgroup.kill is written); unknown otherwise. */
int  hv_cgroup_vm_create(const HvConfig *c, const char *instance, HvErr *e);
int  hv_cgroup_vm_open(const HvConfig *c, const char *instance);
pid_t hv_fork_into_cgroup(int cgfd);
int  hv_cgroup_evidence(const HvConfig *c, const HvSlotRec *r);
/* Every cgroup under cgroup_vms not claimed by `named`: killed
 * (cgroup.kill), waited for (bounded) and removed. Returns those left. */
int  hv_cgroup_orphans(const HvConfig *c, int (*named)(void *ctx, const char *name), void *ctx);

/* pool_reclaim.c: the macOS termination protocol (slot-ledger proposal §12.2,
 * §12.3). Automatic release is a build setting (HV_POOL_RECLAIM_AUTO, off by
 * default; on only in a qualification candidate): on, every caller runs the
 * same steps and needs the same evidence. */
int hv_pool_reclaim_auto(void);   /* the build's setting: 0 or 1 */
/* U from configuration and the record only, every check of §12.2: 0 or -1 (why). */
int hv_pool_uid_ok(const HvConfig *c, int slot, uint32_t rec_uid, char *why, size_t n);
/* `launchctl bootout user/U` for slot and generation: U validated, each run
 * classified and audited (the event log). The whole teardown has a hard 2 s
 * monotonic budget from its first attempt: each run may use only what is
 * left of it (past that the run is killed and reaped: the wrapper's timeout,
 * never an exit status), each retry interval is clamped to it, and no run
 * starts once it is spent. Only launchd's transient "tearing down" is
 * retried, every 100 ms. HV_BOOTOUT_TORN_DOWN (exit 0, the domain absent
 * included) or HV_BOOTOUT_FAILED (anything else, the budget spent included). */
int hv_pool_bootout(const HvConfig *c, int slot, const char *gen, uint32_t rec_uid, const char *caller);
/* A complete snapshot of the processes whose effective or real uid is u
 * (proc_listpids by uid and by ruid, each retried until a call returns fewer
 * than the buffer holds): 0 with *count (and up to cap pids), or -1 if
 * incomplete. */
int hv_pool_snapshot(uid_t u, pid_t *pids, int cap, int *count);
/* 0.5 s for launchd to drop torn-down domains (an observed bound, macOS 26;
 * production 0002a4c's settle), before the final enumeration. */
void hv_pool_settle(void);
/* §12.3's sequence for one generation: the helper gone, the domain torn
 * down, a complete empty snapshot, 0.5 s for launchd to drop the domain and
 * a second complete empty snapshot; a remaining process of U is killed (its
 * uid verified) and the teardown and snapshots repeated, 3 rounds at most.
 * Returns the decision (HV_EV_*), logged, with the step it stopped at.
 * act 0: observe only (the helper's identity and a snapshot; no teardown,
 * no kill, never "gone"). */
int hv_pool_reclaim_decide(const HvConfig *c, const HvSlotRec *r, const char *caller, int act, const char **step);
/* The caller of an operator's `ledger release`. The scheduler is "probe",
 * startup "reconcile". */
#define HV_RECLAIM_OPERATOR "operator"
/* The sequence for the backend: acting, for every caller, with automatic
 * release on; with it off, only the operator acts and nothing is released. */
int hv_pool_reclaim(const HvConfig *c, const HvSlotRec *r, const char *caller);
/* §7 step 6 on macOS: processes on _hullvm* accounts outside the configured
 * range, ended; returns the accounts left with one (or not enumerable). */
int hv_pool_orphans(const HvConfig *c);

/* ── capped logs ────────────────────────────────────────────────────────── */

typedef struct HvLogSink HvLogSink;
HvLogSink *hv_logsink_new(KlEventCtx *ev, const char *path, uint64_t cap);
int  hv_logsink_attach(HvLogSink *s, int fd);    /* read fd (takes ownership) until EOF */
void hv_logsink_write(HvLogSink *s, const char *d, size_t n);
void hv_logsink_close(HvLogSink *s);             /* drain and stop reading */
void hv_logsink_free(HvLogSink *s);

/* spool.c: one guest output stream, raw bytes in a file, at most cap bytes
 * kept; over() is called once on the first byte past the cap. */
typedef struct HvSpool HvSpool;
typedef void (*HvSpoolCb)(HvSpool *s, void *ud);
HvSpool *hv_spool_new(KlEventCtx *ev, const char *path, uint64_t cap, int listen_fd /* taken */,
                      HvSpoolCb over, void *ud);
void hv_spool_drain(HvSpool *s);                 /* the VM is gone: read what is left, stop */
uint64_t hv_spool_size(const HvSpool *s);        /* bytes kept */
uint64_t hv_spool_truncated(const HvSpool *s);   /* bytes received past the cap, not kept */
int  hv_spool_over(const HvSpool *s);
int  hv_spool_ended(const HvSpool *s);           /* no more bytes will arrive */
void hv_spool_free(HvSpool *s);

/* evlog.c: a job's event log, fixed records; event seq n is record n - 1.
 * An output event names a range of its stream's spool, not the bytes. */
enum { HV_EV_STATE = 1, HV_EV_OUTPUT = 2, HV_EV_END = 3 };
#define HV_EVLOG_MAX 1000000u                    /* records; far above what a job can write */
typedef struct {
    uint64_t offset;                             /* output: the byte offset in the stream */
    uint32_t t_ms;                               /* since admission */
    uint32_t len;                                /* output: bytes */
    uint8_t type;                                /* HV_EV_* */
    uint8_t arg;                                 /* output: stream 0/1; state, end: the state */
} HvEvent;
typedef struct {
    int fd;
    uint32_t n;                                  /* events, = the last seq */
    uint64_t emitted[2];                         /* each stream's bytes covered by output events */
    int ended;                                   /* the last event is the end */
} HvEvLog;
int  hv_evlog_open(HvEvLog *l, const char *path, int create);   /* drops a torn tail */
int  hv_evlog_append(HvEvLog *l, const HvEvent *ev);           /* refused after the end */
int  hv_evlog_get(const HvEvLog *l, uint32_t seq, HvEvent *ev);
void hv_evlog_close(HvEvLog *l);

/* ── manager & api ──────────────────────────────────────────────────────── */

/* admission.c: per-owner counters of work in flight, and run admission. */
#define HV_INFLIGHT_SLOTS 64
typedef struct { uid_t uid; int n; } HvInFlight;
int hv_inflight_count(const HvInFlight *a, uid_t uid);   /* 0 if none */
/* Add d to uid's count. A new owner takes a free entry; -1 when all
 * HV_INFLIGHT_SLOTS are taken (nothing changes). d <= 0 for an absent owner
 * changes nothing. */
int hv_inflight_add(HvInFlight *a, uid_t uid, int d);
int hv_inflight_total(const HvInFlight *a);
typedef enum { HV_ADMIT_OK, HV_ADMIT_USER_LIMIT, HV_ADMIT_HOST_LIMIT } HvAdmit;
/* A new run, for an owner with `mine` active runs on a host with `all` VMs:
 * the per-owner limit is checked first, then the host's. */
HvAdmit hv_admit_run(int mine, int all, int max_per_user, int max_total);
/* A new build (it boots a VM), on a host with `all` VMs, for an owner with
 * `mine_builds` builds in flight: the host's limit is checked first, then the
 * owner's build limit (the opposite order to runs; kept as it was). */
HvAdmit hv_admit_build(int all, int mine_builds, int max_total, int max_builds_per_user);

/* What this host enforces, as the privileged side reports it (hv_priv_facts):
 * the core decides from these facts, never from backend names. */
typedef struct {
    int guest_vm;              /* the backend boots a VM (guest RAM, vCPUs, fixed-size drives) */
    int vmm_caps;              /* the confinement caps the VMM process's memory, CPU and pids */
    int jobs;                  /* the backend runs job VMs (HvBackend.jobs) */
    int guest_mem_mib, guest_vcpus;   /* the build guest's configured size */
} HvHostFacts;

/* hull-vm-jobs/1 limits (docs/jobs.md). Valued limits come first; the rest
 * can only be named in "mandatory". */
enum {
    HV_LIM_WALL_MS, HV_LIM_MEM_MIB, HV_LIM_VCPUS, HV_LIM_DISK_MIB, HV_LIM_STDOUT_BYTES,
    HV_LIM_STDERR_BYTES, HV_LIM_EXPORT_BYTES,
    HV_LIM_VALUED,                       /* count of the valued limits */
    HV_LIM_VMM_MEMORY = HV_LIM_VALUED, HV_LIM_VMM_CPU, HV_LIM_VMM_PIDS, HV_LIM_GUEST_PIDS,
    HV_LIM_COUNT
};
typedef enum { HV_ENF_UNSUPPORTED, HV_ENF_GUEST, HV_ENF_HOST } HvEnforce;
const char *hv_limit_name(int lim);
int hv_limit_index(const char *name);            /* -1 if unknown */
const char *hv_enforce_name(HvEnforce e);
HvEnforce hv_limit_enforcement(const HvHostFacts *f, int lim);
/* A profile's ceilings and defaults for the valued limits (0 = from facts). */
typedef struct {
    int64_t def[HV_LIM_VALUED], max[HV_LIM_VALUED];
} HvLimitTable;
/* Steps 6 and 7 of the pre-staging checks: every mandatory limit is
 * host-enforced (else "limit_not_enforceable"), and each requested value
 * (req_set[i] nonzero) is within 1..max (else "limit_over_ceiling"). The
 * effective values (requested or default) go to eff. Pure. */
int hv_admit_limits(const HvHostFacts *f, const HvLimitTable *t, const int64_t *req,
                    const int *req_set, const int *mandatory, int64_t *eff, HvErr *e);
/* ── privileged operations (priv.c) ─────────────────────────────────────── */
/* The only way the core (manager.c, ingress.c) reaches anything that needs
 * root in system mode; runner/tests/check_priv_boundary.sh enforces it. In
 * process today; the privilege split moves this side into a root helper
 * (docs/proposals/2026-12-19-runner-privilege-split.md). */
void hv_priv_init(const HvConfig *c, const HvBackend *be);
int  hv_priv_stage(const char *src, int is_file, const char *dest_dir, uid_t uid, gid_t gid,
                   int drop, const char *const *skip, HvFileSet *out, HvErr *e);
/* Hull's verifier as the helper uid (helpers.c): its exit status and output
 * (16 KiB) for the caller to judge; key_hex: the trusted signer's key, or NULL. */
int  hv_priv_hull_verify(const char *pkg_dir, const char *app, const char *key_hex, int *status,
                         char **out, size_t *outn, HvErr *e);
int  hv_priv_seal(const char *root, HvFileSet *fs, gid_t group, int private_, HvErr *e);
int  hv_priv_prepare(const HvVmSpec *spec, HvVmRef *ref, HvErr *e);   /* spec->slot */
int  hv_priv_listen(HvVmRef ref, uint32_t port, HvErr *e);
/* Start the VM's VMM behind the launch gate: fork, record T2 for hold
 * (durable), and only then authorize the child to exec. If T2 cannot be
 * recorded the child is refused (it exits 120) and the start still returns
 * 0 with its pid: the process exists until the caller reaps it. */
int  hv_priv_start(HvVmRef ref, const HvSlotHold *hold, pid_t *pid, int *console_fd, HvErr *e);
int  hv_priv_dial(KlEventCtx *ev, HvVmRef ref, uint32_t port, int timeout_ms, HvDialCb cb, void *ud);
int  hv_priv_stop(HvVmRef ref);
int  hv_priv_kill(HvVmRef ref);
void hv_priv_exited(HvVmRef ref);              /* the VMM was reaped: never signal it again */
int  hv_priv_remove(HvVmRef ref);              /* the slot's entry is free afterwards */
void hv_priv_expose(HvVmRef ref);
int  hv_priv_extract(HvVmRef ref, const char *drive, const char *scratch, const char *const *guest_paths,
                     const char *const *names, const uint64_t *caps, int n, const char *dest, HvErr *e);
/* The parse worker over a package's JSON as the helper uid (as_vm NULL), or
 * over what was extracted from a VM as the identity that extracted it; and
 * staging extracted files as that identity. */
int  hv_priv_parse(const char *kind, const char *path, const HvVmRef *as_vm, SHArena **arena,
                   ShJsonValue **out, HvErr *e);
int  hv_priv_stage_extracted(HvVmRef ref, const char *src, const char *dest_dir, HvFileSet *out,
                             HvErr *e);
int  hv_priv_record(HvVmRef ref, ShJsonWriter *w);
int  hv_priv_reap(const ShJsonValue *meta, HvKeep *keep);   /* 1 killed a live VMM, 0 none, -1 unknown backend */
int  hv_priv_sweep(void);                     /* VMMs killed */
/* hv_priv_stage with caps the reading (privileged) side enforces. */
int  hv_priv_stage_capped(const char *src, int is_file, const char *dest_dir, uid_t uid, gid_t gid,
                          int drop, const HvStageCaps *caps, HvFileSet *out, HvErr *e);
void hv_priv_facts(HvHostFacts *f);           /* what this host enforces */
const HvConfig *hv_priv_config(void);
const HvBackend *hv_priv_backend(void);

/* The slot ledger (priv_ledger.c, docs/proposals/2026-12-30-slot-ledger.md).
 * A run, build or job holds one slot generation; it never frees the slot
 * itself: it ends its hold, and the slot is released only on evidence. */
int  hv_priv_ledger_open(HvErr *e);           /* startup, before recovery: -1 refuses to serve */
int  hv_priv_slot_reserve(int owner_kind, const char *owner_id, HvSlotHold *h, HvErr *e);   /* T1 */
int  hv_priv_slot_launched(const HvSlotHold *h, pid_t pid, HvErr *e);                    /* T2 */
/* The owner is done with the slot; exit_seen: it reaped the VMM. h cleared. */
void hv_priv_slot_end(HvSlotHold *h, int exit_seen);
int  hv_priv_slot_held(const HvSlotHold *h);  /* the ledger still names this generation */
int  hv_priv_slots_used(void);                /* §2 `used`: every slot not durably released */
int  hv_priv_ledger_reconcile(void);          /* after recovery (§7 steps 4-6); slots left fenced */
/* After reconciliation: 0 if the runner may serve; -1 (why in e) if an
 * orphan could not be ended (§7 step 6). */
int  hv_priv_ledger_ok(HvErr *e);
int  hv_ledger_pid_evidence(const HvSlotRec *r);   /* the development evidence (§8) */
/* The re-probe schedule (§8): on the loop, hv_priv_ledger_due marks up to
 * max due slots in flight (at most one per slot generation) and returns
 * them; each runs on a worker (hv_priv_ledger_probe_run: evidence only,
 * may block) and is applied on the loop (hv_priv_ledger_probe_done: only to
 * the same generation and seq, else discarded as stale). Backoff 1 s,
 * doubling, 30 s cap, never stopping. */
typedef struct { int slot; uint64_t attempt; HvSlotRec rec; int ev; } HvProbe;
int  hv_priv_ledger_due(uint64_t now_ms, HvProbe *out, int max);
void hv_priv_ledger_probe_run(HvProbe *p);
void hv_priv_ledger_probe_done(HvProbe *p, uint64_t now_ms);
int  hv_priv_ledger_probe_now(int slot);      /* reset a slot's backoff (ledger probe) */
void hv_priv_ledger_health(ShJsonWriter *w, uint64_t now_ms);
/* §9 step 1: no T1 after this returns (reserve refuses "draining"). */
void hv_priv_ledger_drain(void);
/* The ledger admin commands (§9, §10), with the runner stopped except for
 * status: argv[0] is "status" or "release". 0 or -1 (e). */
int  hv_priv_ledger_admin(int argc, char **argv, FILE *out, HvErr *e);

typedef struct HvManager HvManager;
HvManager *hv_manager_new(HvConfig *c, const HvBackend *be, KlHttpServer *srv,
                          KlThreadPool *pool);
int  hv_manager_recover(HvManager *m, int *reaped);   /* returns runs ended; *reaped = live VMMs killed */
void hv_manager_shutdown(HvManager *m);
int  hv_api_register(KlHttpServer *srv, HvManager *m);

/* Manager services for the jobs module (jobs.c). */
const HvConfig *hv_manager_config(HvManager *m);
const HvBackend *hv_manager_backend(HvManager *m);
/* The caller, by peer credentials, if it may use the API. */
int  hv_api_caller(HvManager *m, KlHttpRequest *req, uid_t *uid, gid_t *gid, HvErr *e);
char *hv_api_err_json(const HvErr *e);       /* {"ok":false,...}; caller frees */
int  hv_manager_submit(HvManager *m, void (*work)(void *), void (*done)(void *), void *job);
typedef struct Reply HvReply;
/* Suspend a request; its eventual reply carries header (name: value) if set. */
HvReply *hv_reply_suspend(HvManager *m, KlHttpRequest *req, const char *hname, const char *hvalue);
void hv_reply_finish(HvReply *r, int status, char *body /* taken */);
KlEventCtx *hv_manager_ev(HvManager *m);
/* VM slots, shared by runs, builds and jobs. alloc: the lowest free slot, or
 * -1. take: that slot if it is free (recovery and fencing), else -1. */
int  hv_manager_vms_total(HvManager *m);     /* live VMs: runs, builds and jobs */

/* hull-vm-jobs/1 (jobs.c): capability discovery, operation records, inputs,
 * jobs. */
/* image_pin.c: an image checked against its pinned digest. Thread-safe; a
 * check may hash the whole file, so it runs on a worker, never the loop. */
typedef struct HvImagePin HvImagePin;
HvImagePin *hv_image_pin_new(const char *path, const char *want_sha256);  /* "" = unpinned */
void hv_image_pin_free(HvImagePin *p);
int  hv_image_pin_check(HvImagePin *p, char got[65], HvErr *e);
unsigned hv_image_pin_hashes(HvImagePin *p);  /* how many times it hashed (tests) */

void hv_jobs_init(HvManager *m);
void hv_jobs_reap(void);                      /* startup, before the purge and the sweep */
int  hv_jobs_recover(int *jobs_ended);        /* before the API serves; operations failed */
void hv_jobs_gc(void);
int  hv_jobs_register(KlHttpServer *srv);
void hv_jobs_shutdown(void);                  /* kill and record every live job's VMM */

#endif /* HV_H */
