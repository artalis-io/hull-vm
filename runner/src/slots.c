/*
 * slots.c - the VM slot table. Each live VM (run or build) holds one slot,
 * which selects its confinement identity (the jailer's uid/gid range:
 * vm.jailer.uid_count). Pure functions on the caller's table, apart from the
 * manager, so they can be checked on their own (docs/proposals/
 * 2026-12-13-cbmc.md, target 5).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

int hv_slot_alloc(unsigned char *slots, int n)
{
    for (int i = 0; i < n; i++) {
        if (!slots[i]) {
            slots[i] = 1;
            return i;
        }
    }
    return -1;
}

void hv_slot_free(unsigned char *slots, int n, int s)
{
    if (s >= 0 && s < n) slots[s] = 0;
}
