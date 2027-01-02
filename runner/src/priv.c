/*
 * priv.c - the runner's privileged operations: the only way the core reaches
 * them (docs/proposals/2026-12-19-runner-privilege-split.md, step 2).
 *
 * Every operation here needs root in system mode: running a worker as another
 * uid, a jail, a VMM, a signal to another uid's process, files handed to a
 * VM's uid. The core (manager.c, ingress.c) calls these and nothing below
 * them; runner/tests/check_priv_boundary.sh keeps it that way. Today they run
 * in-process and call the backend, confinement, stage and helper code
 * directly. The process split moves this side into the root helper (privd)
 * and turns each call into a request of the proposal's protocol.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <errno.h>
#include <pthread.h>
#include <string.h>
#include <unistd.h>

static struct {
    const HvConfig *c;
    const HvBackend *be;
} P;

static void vm_table_init(int n);

const HvConfig *hv_priv_config(void) { return P.c; }
const HvBackend *hv_priv_backend(void) { return P.be; }

void hv_priv_init(const HvConfig *c, const HvBackend *be)
{
    P.c = c;
    P.be = be;
    vm_table_init(c->vm.slots);
}

/* ── workers as another uid ─────────────────────────────────────────────── */

int hv_priv_stage(const char *src, int is_file, const char *dest_dir, uid_t uid, gid_t gid,
                  int drop, const char *const *skip, HvFileSet *out, HvErr *e)
{
    return hv_copy_in(P.c, src, is_file, dest_dir, uid, gid, drop, skip, out, e);
}


int hv_priv_stage_capped(const char *src, int is_file, const char *dest_dir, uid_t uid, gid_t gid,
                         int drop, const HvStageCaps *caps, HvFileSet *out, HvErr *e)
{
    return hv_copy_in_capped(P.c, src, is_file, dest_dir, uid, gid, drop, NULL, caps, out, e);
}

/* What this host enforces, for the core's admission decisions: whether the
 * backend boots a VM (guest RAM and vCPUs, drives of a fixed size), and
 * whether the confinement caps the VMM process. */
void hv_priv_facts(HvHostFacts *f)
{
    memset(f, 0, sizeof *f);
    f->guest_vm = P.be->hypervisor != NULL;
    f->jobs = P.be->jobs;
    f->vmm_caps = hv_confiner_select(P.c)->limits_enforced(P.c);
    f->guest_mem_mib = P.c->vm.build_mem_mib;
    f->guest_vcpus = P.c->vm.build_vcpus;
}

int hv_priv_hull_verify(const char *pkg_dir, const char *app, const char *key_hex, int *status,
                        char **out, size_t *outn, HvErr *e)
{
    return hv_hull_verify_run(P.c, pkg_dir, app, key_hex, status, out, outn, e);
}

int hv_priv_seal(const char *root, HvFileSet *fs, gid_t group, int private_, HvErr *e)
{
    return hv_seal_tree(root, fs, group, private_, e);
}

/* ── VMs ────────────────────────────────────────────────────────────────── */

/* One entry per slot: the VM's spec and its backend state live here, not in
 * the core. The core holds an HvVmRef (slot plus generation): an operation on
 * a reference whose VM was removed, or whose slot now holds another VM, is
 * refused, so a late stop or kill can never reach the next VM in that slot.
 * Each operation works on a copy taken under the lock (a stop may block for
 * seconds on a worker) and writes back only what it changed, only if the
 * entry is still the same VM. */
enum { VM_FREE, VM_PREPARED, VM_STARTED };
typedef struct {
    int state;
    uint32_t gen;
    HvVm vm;
    int extracted;             /* the identity that read its out drive: */
    uid_t xuid;                /* what parses and stages the extracted files */
    gid_t xgid;
} VmEntry;
static VmEntry *V;
static int NV;
static uint32_t GEN;
static pthread_mutex_t VL = PTHREAD_MUTEX_INITIALIZER;

static void vm_table_init(int n)
{
    NV = n > 0 ? n : 0;
    V = hv_xcalloc((size_t)(NV ? NV : 1), sizeof *V);
}

/* A copy of the live entry ref names, or -1. */
static int vm_get(HvVmRef ref, HvVm *out)
{
    int rc = -1;
    pthread_mutex_lock(&VL);
    if (ref.slot >= 0 && ref.slot < NV && V[ref.slot].state != VM_FREE && V[ref.slot].gen == ref.gen) {
        *out = V[ref.slot].vm;
        rc = 0;
    }
    pthread_mutex_unlock(&VL);
    return rc;
}

/* Write back vm (and state, if >= 0) if ref still names the entry. */
static void vm_put(HvVmRef ref, const HvVm *vm, int state)
{
    pthread_mutex_lock(&VL);
    if (ref.slot >= 0 && ref.slot < NV && V[ref.slot].state != VM_FREE && V[ref.slot].gen == ref.gen) {
        V[ref.slot].vm = *vm;
        if (state >= 0) V[ref.slot].state = state;
    }
    pthread_mutex_unlock(&VL);
}

int hv_priv_prepare(const HvVmSpec *spec, HvVmRef *ref, HvErr *e)
{
    ref->slot = -1;
    ref->gen = 0;
    int slot = spec->slot;
    pthread_mutex_lock(&VL);
    if (slot < 0 || slot >= NV || V[slot].state != VM_FREE) {
        pthread_mutex_unlock(&VL);
        hv_err_set(e, HV_FAILED, "prepare", "slot %d is not free", slot);
        return -1;
    }
    /* Taken even if prepare fails: remove must still undo what it made. */
    V[slot].state = VM_PREPARED;
    V[slot].gen = ++GEN ? GEN : ++GEN;
    memset(&V[slot].vm, 0, sizeof V[slot].vm);
    V[slot].extracted = 0;
    V[slot].vm.spec = *spec;
    V[slot].vm.console_fd = -1;
    ref->slot = slot;
    ref->gen = V[slot].gen;
    HvVm vm = V[slot].vm;
    pthread_mutex_unlock(&VL);
    int rc = P.be->prepare(P.c, &vm, e);
    vm_put(*ref, &vm, -1);
    return rc;
}

int hv_priv_listen(HvVmRef ref, uint32_t port, HvErr *e)
{
    HvVm vm;
    if (vm_get(ref, &vm) != 0) {
        hv_err_set(e, HV_FAILED, "stream_listen", "no such VM");
        return -1;
    }
    return P.be->stream_listen(P.c, &vm, port, e);
}

int hv_priv_start(HvVmRef ref, const HvSlotHold *hold, pid_t *pid, int *console_fd, HvErr *e)
{
    HvVm vm;
    *pid = -1;
    *console_fd = -1;
    if (vm_get(ref, &vm) != 0) {
        hv_err_set(e, HV_FAILED, "start", "no such VM");
        return -1;
    }
    /* The gate (slot-ledger proposal §6): its write end exists only here.
     * Both ends are close-on-exec; every other child the runner forks
     * closes inherited descriptors before it does anything
     * (tests/check_fork_sites.sh), and the VMM child closes its copy of the
     * write end before it reads. */
    int g[2];
    if (pipe(g) != 0) {
        hv_err_set(e, HV_FAILED, "vmm_start", "cannot create the launch gate");
        return -1;
    }
    hv_set_cloexec(g[0]);
    hv_set_cloexec(g[1]);
    vm.gated = 1;
    vm.gate_r = g[0];
    vm.gate_w = g[1];
    int rc = P.be->start(P.c, &vm, e);
    close(g[0]);
    vm.gated = 0;
    vm.gate_r = vm.gate_w = -1;
    if (rc == 0) {
        /* T2, durable, before the byte. If it fails the child gets EOF and
         * exits 120 without exec; it is still a process the caller reaps. */
        HvErr t2 = {0};
        if (hv_priv_slot_launched(hold, vm.pid, &t2) == 0) {
            ssize_t w;
            do w = write(g[1], "g", 1);
            while (w < 0 && errno == EINTR);
            if (w != 1) hv_log("launch gate: cannot authorize the VMM; it exits", "\"pid\":%d", (int)vm.pid);
        } else {
            hv_log("launch gate: T2 not durable; the VMM is refused", "\"pid\":%d,\"reason\":\"%s\"",
                   (int)vm.pid, t2.reason);
        }
        hv_err_clear(&t2);
    }
    close(g[1]);
    *pid = vm.pid;
    *console_fd = vm.console_fd;
    vm.console_fd = -1;           /* the caller's now */
    vm_put(ref, &vm, rc == 0 ? VM_STARTED : -1);
    return rc;
}

int hv_priv_dial(KlEventCtx *ev, HvVmRef ref, uint32_t port, int timeout_ms, HvDialCb cb, void *ud)
{
    HvVm vm;
    if (vm_get(ref, &vm) != 0) return -1;
    return P.be->stream_connect(ev, &vm, port, timeout_ms, cb, ud);
}

int hv_priv_stop(HvVmRef ref)
{
    HvVm vm;
    if (vm_get(ref, &vm) != 0) return -1;
    return P.be->request_stop(&vm);
}

int hv_priv_kill(HvVmRef ref)
{
    HvVm vm;
    if (vm_get(ref, &vm) != 0) return -1;
    return P.be->kill(&vm);
}

void hv_priv_exited(HvVmRef ref)
{
    pthread_mutex_lock(&VL);
    if (ref.slot >= 0 && ref.slot < NV && V[ref.slot].state != VM_FREE && V[ref.slot].gen == ref.gen)
        V[ref.slot].vm.exited = 1;
    pthread_mutex_unlock(&VL);
}

int hv_priv_remove(HvVmRef ref)
{
    HvVm vm;
    if (vm_get(ref, &vm) != 0) return 0;
    int rc = P.be->cleanup(P.c, &vm);
    pthread_mutex_lock(&VL);
    if (V[ref.slot].gen == ref.gen) {
        V[ref.slot].state = VM_FREE;
        memset(&V[ref.slot].vm, 0, sizeof V[ref.slot].vm);
    }
    pthread_mutex_unlock(&VL);
    return rc;
}

void hv_priv_expose(HvVmRef ref)
{
    HvVm vm;
    if (P.be->ready && vm_get(ref, &vm) == 0) P.be->ready(P.c, &vm);
}

int hv_priv_extract(HvVmRef ref, const char *drive, const char *scratch, const char *const *guest_paths,
                    const char *const *names, const uint64_t *caps, int n, const char *dest, HvErr *e)
{
    HvVm vm;
    if (vm_get(ref, &vm) != 0) {
        hv_err_set(e, HV_FAILED, "extract", "no such VM");
        return -1;
    }
    uid_t xuid = 0;
    gid_t xgid = 0;
    if (P.be->disk_extract(P.c, &vm, drive, scratch, guest_paths, names, caps, n, dest, &xuid,
                           &xgid, e) != 0)
        return -1;
    pthread_mutex_lock(&VL);
    if (V[ref.slot].state != VM_FREE && V[ref.slot].gen == ref.gen) {
        V[ref.slot].extracted = 1;
        V[ref.slot].xuid = xuid;
        V[ref.slot].xgid = xgid;
    }
    pthread_mutex_unlock(&VL);
    return 0;
}

/* The identity that extracted ref's drive, or -1 if it has not. */
static int vm_extractor(HvVmRef ref, uid_t *uid, gid_t *gid)
{
    int rc = -1;
    pthread_mutex_lock(&VL);
    if (ref.slot >= 0 && ref.slot < NV && V[ref.slot].state != VM_FREE && V[ref.slot].gen == ref.gen &&
        V[ref.slot].extracted) {
        *uid = V[ref.slot].xuid;
        *gid = V[ref.slot].xgid;
        rc = 0;
    }
    pthread_mutex_unlock(&VL);
    return rc;
}

int hv_priv_parse(const char *kind, const char *path, const HvVmRef *as_vm, SHArena **arena,
                  ShJsonValue **out, HvErr *e)
{
    if (!as_vm)   /* a package's JSON: the helper uid */
        return hv_parse_untrusted(P.c, kind, path, P.c->helper_uid, P.c->helper_gid,
                                  P.c->system && geteuid() == 0, arena, out, e);
    uid_t u;
    gid_t g;
    if (vm_extractor(*as_vm, &u, &g) != 0) {
        hv_err_set(e, HV_FAILED, "parse_worker", "nothing was extracted from that VM");
        return -1;
    }
    return hv_parse_untrusted(P.c, kind, path, u, g, hv_drop_for(u), arena, out, e);
}

int hv_priv_stage_extracted(HvVmRef ref, const char *src, const char *dest_dir, HvFileSet *out,
                            HvErr *e)
{
    uid_t u;
    gid_t g;
    if (vm_extractor(ref, &u, &g) != 0) {
        hv_err_set(e, HV_FAILED, "stage_worker", "nothing was extracted from that VM");
        return -1;
    }
    return hv_copy_in(P.c, src, 0, dest_dir, u, g, hv_drop_for(u), NULL, out, e);
}

int hv_priv_record(HvVmRef ref, ShJsonWriter *w)
{
    HvVm vm;
    if (vm_get(ref, &vm) != 0) return -1;
    return P.be->meta_json(&vm, w);
}

/* ── recovery ───────────────────────────────────────────────────────────── */

int hv_priv_reap(const ShJsonValue *meta, HvKeep *keep)
{
    /* With the backend that started it, not the one configured now; never
     * with the process backend's reaper in system mode. */
    const char *bn = meta && sh_json_type(meta) == SH_JSON_OBJECT ? hv_json_str(meta, "backend") : NULL;
    const HvBackend *rb = hv_backend_named(bn, P.c->system);
    if (!rb) return -1;
    return rb->reap_stale(P.c, meta, keep) > 0;
}

int hv_priv_sweep(void)
{
    return P.be->sweep ? P.be->sweep(P.c) : 0;
}
