/*
 * priv.c - the runner's privileged operations: the only way the core reaches
 * them (docs/proposals/2026-12-19-runner-privilege-split.md, step 2).
 *
 * Every operation here needs root in system mode: running a worker as another
 * uid, a jail, a VMM, a signal to another uid's process, files handed to a
 * VM's uid. The core (manager.c, ingress.c) calls these and nothing below
 * them; runner/tests/check_priv_boundary.sh keeps it that way. Today they run
 * in-process and call the backend, confinement, stage and verify code
 * directly. The process split moves this side into the root helper (privd)
 * and turns each call into a request of the proposal's protocol.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

static struct {
    const HvConfig *c;
    const HvBackend *be;
} P;

void hv_priv_init(const HvConfig *c, const HvBackend *be)
{
    P.c = c;
    P.be = be;
}

/* ── workers as another uid ─────────────────────────────────────────────── */

int hv_priv_stage(const char *src, int is_file, const char *dest_dir, uid_t uid, gid_t gid,
                  int drop, const char *const *skip, HvFileSet *out, HvErr *e)
{
    return hv_copy_in(P.c, src, is_file, dest_dir, uid, gid, drop, skip, out, e);
}

int hv_priv_parse(const char *kind, const char *path, uid_t uid, gid_t gid, int drop,
                  SHArena **arena, ShJsonValue **out, HvErr *e)
{
    return hv_parse_untrusted(P.c, kind, path, uid, gid, drop, arena, out, e);
}

int hv_priv_verify(const HvTrust *t, const char *pkg_dir, HvSigReport *r, HvErr *e)
{
    return hv_verify_decide(P.c, t, pkg_dir, r, e);
}

int hv_priv_seal(const char *root, HvFileSet *fs, gid_t group, int private_, HvErr *e)
{
    return hv_seal_tree(root, fs, group, private_, e);
}

/* ── VMs ────────────────────────────────────────────────────────────────── */

int hv_priv_prepare(HvVm *vm, HvErr *e)
{
    return P.be->prepare(P.c, vm, e);
}

int hv_priv_listen(HvVm *vm, uint32_t port, HvErr *e)
{
    return P.be->stream_listen(P.c, vm, port, e);
}

int hv_priv_start(HvVm *vm, HvErr *e)
{
    return P.be->start(P.c, vm, e);
}

int hv_priv_dial(KlEventCtx *ev, HvVm *vm, uint32_t port, int timeout_ms, HvDialCb cb, void *ud)
{
    return P.be->stream_connect(ev, vm, port, timeout_ms, cb, ud);
}

int hv_priv_stop(HvVm *vm)
{
    return P.be->request_stop(vm);
}

int hv_priv_kill(HvVm *vm)
{
    return P.be->kill(vm);
}

int hv_priv_remove(HvVm *vm)
{
    return P.be->cleanup(P.c, vm);
}

void hv_priv_expose(HvVm *vm)
{
    if (P.be->ready) P.be->ready(P.c, vm);
}

int hv_priv_extract(HvVm *vm, const char *drive, const char *scratch, const char *const *guest_paths,
                    const char *const *names, const uint64_t *caps, int n, const char *dest,
                    uid_t *uid_out, gid_t *gid_out, HvErr *e)
{
    return P.be->disk_extract(P.c, vm, drive, scratch, guest_paths, names, caps, n, dest,
                              uid_out, gid_out, e);
}

int hv_priv_record(HvVm *vm, ShJsonWriter *w)
{
    return P.be->meta_json(vm, w);
}

/* ── recovery ───────────────────────────────────────────────────────────── */

int hv_priv_reap(const ShJsonValue *meta)
{
    /* With the backend that started it, not the one configured now; never
     * with the process backend's reaper in system mode. */
    const char *bn = meta && sh_json_type(meta) == SH_JSON_OBJECT ? hv_json_str(meta, "backend") : NULL;
    const HvBackend *rb = hv_backend_named(bn, P.c->system);
    if (!rb) return -1;
    return rb->reap_stale(P.c, meta) > 0;
}

int hv_priv_sweep(void)
{
    return P.be->sweep ? P.be->sweep(P.c) : 0;
}
