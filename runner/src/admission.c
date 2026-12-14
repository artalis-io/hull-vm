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
