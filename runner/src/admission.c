/*
 * admission.c - the runner's admission accounting: per-owner counters of work
 * in flight (builds, stage jobs), and the run-admission decision.
 *
 * Pure functions on caller-owned data, apart from the manager, so they can be
 * checked on their own (docs/proposals/2026-12-13-cbmc.md, target 5). The
 * manager gathers the counts (its run list) and reports the errors.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <string.h>

int hv_inflight_count(const HvInFlight *a, uid_t uid)
{
    for (int i = 0; i < HV_INFLIGHT_SLOTS; i++)
        if (a[i].n && a[i].uid == uid) return a[i].n;
    return 0;
}

int hv_inflight_add(HvInFlight *a, uid_t uid, int d)
{
    for (int i = 0; i < HV_INFLIGHT_SLOTS; i++)
        if (a[i].n && a[i].uid == uid) {
            a[i].n += d;
            return 0;
        }
    if (d <= 0) return 0;
    for (int i = 0; i < HV_INFLIGHT_SLOTS; i++)
        if (!a[i].n) {
            a[i].uid = uid;
            a[i].n = d;
            return 0;
        }
    return -1;
}

int hv_inflight_total(const HvInFlight *a)
{
    int all = 0;
    for (int i = 0; i < HV_INFLIGHT_SLOTS; i++) all += a[i].n;
    return all;
}

HvAdmit hv_admit_run(int mine, int all, int max_per_user, int max_total)
{
    if (mine >= max_per_user) return HV_ADMIT_USER_LIMIT;
    if (all >= max_total) return HV_ADMIT_HOST_LIMIT;
    return HV_ADMIT_OK;
}

HvAdmit hv_admit_build(int all, int mine_builds, int max_total, int max_builds_per_user)
{
    if (all >= max_total) return HV_ADMIT_HOST_LIMIT;
    if (mine_builds >= max_builds_per_user) return HV_ADMIT_USER_LIMIT;
    return HV_ADMIT_OK;
}

/* ── hull-vm-jobs/1 limits ──────────────────────────────────────────────── */

static const char *const LIMIT_NAMES[HV_LIM_COUNT] = {
    "wall_ms", "mem_mib", "vcpus", "disk_mib", "stdout_bytes", "stderr_bytes", "export_bytes",
    "vmm_memory", "vmm_cpu", "vmm_pids", "guest_pids"};

const char *hv_limit_name(int lim)
{
    return lim >= 0 && lim < HV_LIM_COUNT ? LIMIT_NAMES[lim] : "unknown";
}

int hv_limit_index(const char *name)
{
    for (int i = 0; name && i < HV_LIM_COUNT; i++)
        if (!strcmp(name, LIMIT_NAMES[i])) return i;
    return -1;
}

const char *hv_enforce_name(HvEnforce e)
{
    return e == HV_ENF_HOST ? "host" : e == HV_ENF_GUEST ? "guest" : "unsupported";
}

/* "host": the runner or the host kernel enforces it, outside the guest's
 * control. The runner's own timers, spool caps, extraction caps and stage
 * caps hold on every backend; the guest's size and fixed-size drives need a
 * VM; the VMM process's caps need a confinement that sets them. */
HvEnforce hv_limit_enforcement(const HvHostFacts *f, int lim)
{
    switch (lim) {
    case HV_LIM_WALL_MS:
    case HV_LIM_STDOUT_BYTES:
    case HV_LIM_STDERR_BYTES:
    case HV_LIM_EXPORT_BYTES:
        return HV_ENF_HOST;
    case HV_LIM_MEM_MIB:
    case HV_LIM_VCPUS:
    case HV_LIM_DISK_MIB:
        return f->guest_vm ? HV_ENF_HOST : HV_ENF_UNSUPPORTED;
    case HV_LIM_VMM_MEMORY:
    case HV_LIM_VMM_CPU:
    case HV_LIM_VMM_PIDS:
        return f->vmm_caps ? HV_ENF_HOST : HV_ENF_UNSUPPORTED;
    case HV_LIM_GUEST_PIDS:
        return f->guest_vm ? HV_ENF_GUEST : HV_ENF_UNSUPPORTED;
    default:
        return HV_ENF_UNSUPPORTED;
    }
}

int hv_admit_limits(const HvHostFacts *f, const HvLimitTable *t, const int64_t *req,
                    const int *req_set, const int *mandatory, int64_t *eff, HvErr *e)
{
    for (int i = 0; i < HV_LIM_COUNT; i++)
        if (mandatory[i] && hv_limit_enforcement(f, i) != HV_ENF_HOST) {
            hv_err_set(e, HV_REFUSED, "limit_not_enforceable",
                       "%s is mandatory but this host enforces it: %s", LIMIT_NAMES[i],
                       hv_enforce_name(hv_limit_enforcement(f, i)));
            return -1;
        }
    for (int i = 0; i < HV_LIM_VALUED; i++) {
        if (!req_set[i]) {
            eff[i] = t->def[i];
            continue;
        }
        if (req[i] < 1 || req[i] > t->max[i]) {
            hv_err_set(e, HV_REFUSED, "limit_over_ceiling", "%s must be 1..%lld", LIMIT_NAMES[i],
                       (long long)t->max[i]);
            return -1;
        }
        eff[i] = req[i];
    }
    return 0;
}
