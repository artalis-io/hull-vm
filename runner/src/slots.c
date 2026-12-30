/*
 * slots.c - when a run's or build's slot hold ends. The slot ledger
 * (priv_ledger.c) owns slots and allocates them; a holder only says when it is
 * done, and the ledger releases the slot on termination evidence alone
 * (docs/proposals/2026-12-30-slot-ledger.md). These decisions keep a holder
 * from ending its hold while its VMM may still run unreaped, so the ledger is
 * asked only once the owner's own view agrees. Pure functions, apart from the
 * manager, so they can be checked on their own (formal/slots).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

int hv_slot_release_at_finalize(int *slot, int vm_started, int vm_gone)
{
    /* A VMM that has not reported its exit (killed, but not yet reaped) keeps
     * its hold: on_vm_exit ends it. */
    if (*slot < 0 || (vm_started && !vm_gone)) return 0;
    *slot = -1;
    return 1;
}

int hv_slot_release_at_exit(int *slot, int finalized)
{
    /* The VMM's exit was seen: end a hold finalize had to keep. */
    if (!finalized || *slot < 0) return 0;
    *slot = -1;
    return 1;
}
