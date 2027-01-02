/*
 * ledger_store.h - the slot ledger in memory and on disk: startup
 * reconstruction with the marker state machine and migration (docs/proposals/
 * 2026-12-30-slot-ledger.md §3.4, §7 steps 1-3, §9 steps 1-3), and the
 * durable transition (§4, §5). The evidence steps of reconstruction (§7 steps
 * 4-6: probes, quiet released slots, orphans) are the caller's, through the
 * backend; this module never decides that a process is gone.
 *
 * The in-memory table is a cache of the ledger, never the other way round: a
 * slot changes in memory only after its record is durable (or, when
 * durability is unknown, to the more conservative of the two states).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef HV_LEDGER_STORE_H
#define HV_LEDGER_STORE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "ledger.h"

/* What the store needs from the runner. The worker turns bytes into fields
 * (§3.3) and is not trusted: whatever it returns is accepted only through
 * hv_ledger_accept / hv_ledger_marker_accept. */
typedef struct {
    /* 0 if the worker answered; the answer, exactly answer_size bytes, in
     * answer (an HvLedgerAnswer, or an HvLedgerMarkerAnswer if marker). */
    int (*parse)(void *ctx, int marker, const char *bytes, size_t len, uint64_t request, int slot,
                 void *answer, size_t answer_size);
    /* Optional: n records in one worker call, item i bound to request_base
     * + i (0 if the batch ran; a refused item has an all-zero answer). */
    int (*parse_many)(void *ctx, int n, const int *slots, const char *const *bytes, const size_t *lens,
                      uint64_t request_base, HvLedgerAnswer *answers);
    int (*digest)(const void *bytes, size_t len, char out[65]);   /* SHA-256, lowercase hex */
    int (*entropy)(void *buf, size_t len);                         /* getentropy: 0 or -1 */
    uint64_t (*now)(void *ctx);                                    /* wall clock: informational only */
    void *ctx;
    char boot_id[HV_LEDGER_BOOT_LEN + 1];                          /* this boot's, lowercase */
} HvLedgerEnv;

typedef struct {
    const char *dir;            /* <state>/slots; its ancestors already checked as trusted */
    uid_t owner;                /* root in system mode */
    int cfg_slots;              /* vm.slots: 1..4096 */
    HvLedgerExpect expect;      /* evidence kind and its configuration (slot_count ignored) */
    /* For an uninitialized ledger (§3.4), from the caller's own scan of
     * state/ and the host: */
    int pre_ledger_state;       /* any run, build, job or VM record, per-VM cgroup or pool-uid process */
    int prior_ledger_use;       /* state/ shows a ledger existed: its absence is refused */
    /* 0: the runner (creates, migrates, raises). HV_LEDGER_ADMIN: an admin
     * command with the runner stopped: takes the lock, but only opens an
     * initialized ledger as it is. HV_LEDGER_INSPECT: read-only, no lock and
     * no write of any kind (ledger status while a runner runs). */
    int mode;
} HvLedgerOpen;

typedef struct {
    int known;                  /* rec is the slot's record */
    int uncertain;              /* the last write's durability is unknown (§5): rec is the newer one */
    int quiet_owed;             /* in memory: a released slot found not quiet (§7 step 5) whose fence
                                 * could not be recorded: not allocatable. 1: the check was unknown
                                 * (cleared by a quiet check); 2: a process was seen (cleared only
                                 * by the recorded fence) */
    int fence_owed;             /* in memory: a reserved or launched slot no holder will settle again
                                 * whose fence (T5/T8) could not be recorded: 1 + its HvLedgerFence.
                                 * Not allocatable; retried by the schedule; bound to owed_gen */
    char owed_gen[HV_LEDGER_GEN_LEN + 1];
    HvSlotRec rec;
    char why[160];              /* !known: why the generation is unknown */
} HvLedgerSlot;

typedef struct {
    int dfd, lockfd;
    uid_t owner;
    HvLedgerEnv env;
    HvLedgerExpect x;           /* x.slot_count == m.slot_count */
    HvMarker m;
    int cfg_slots;
    HvLedgerSlot *slot;         /* m.slot_count entries in use, cap allocated */
    int cap;
    uint64_t request;           /* the last worker request id */
    int stale_tmp;              /* leftover tmps removed at open (reported) */
    int migrated;               /* this open ran (or resumed) a migration */
    uint64_t dropped;           /* worker answers refused */
} HvLedger;

enum { HV_LEDGER_ADMIN = 1, HV_LEDGER_INSPECT = 2 };

/* §7 steps 1-3 and the marker state machine (§3.4), migration included (§9):
 * 0 with every slot either known or fenced with its generation unknown
 * (hv_ledger_ambiguous); -1 (the reason in why): refuse to serve. */
int hv_ledger_open(HvLedger *L, const HvLedgerOpen *o, const HvLedgerEnv *env, char *why, size_t n);
void hv_ledger_close(HvLedger *L);

/* The one durable transition (§4, §5). `next` carries the fields the
 * transition sets (state; for T1 and REFENCE also owner and owner_id; for T2
 * pid and starttime; for a fence its reason); the store sets slot, seq,
 * boot_id, the generation (a fresh one for T1 and REFENCE, else the
 * current), evidence, fence_since and the timestamps, and keeps the process
 * identity through fenced, releasing and released. Refused (-1, nothing
 * written) unless the slot is known and t is allowed from its cached state;
 * T1 also needs the released record to be certain.
 *   0   durable: the cache is the new record;
 *   -1  did not take effect: the cache is unchanged;
 *   -2  durability unknown (§5): the cache is the new record, marked
 *       uncertain. On disk is the old or the new one; either is safe to
 *       recover from, and a later write (seq + 1) supersedes both. An
 *       uncertain slot is never allocatable: the caller retries with
 *       hv_ledger_rewrite, or moves on with the next transition. */
int hv_ledger_commit(HvLedger *L, int s, HvLedgerTrans t, const HvSlotRec *next, char *why, size_t n);

/* Write an uncertain slot's cached record again (seq + 1): 0 (certain now),
 * -1 or -2 as above. A certain slot: 0, nothing written. */
int hv_ledger_rewrite(HvLedger *L, int s, char *why, size_t n);

/* `used` (§2): every slot not durably released, unknown and uncertain ones
 * included, beyond vm.slots too. */
int hv_ledger_used(const HvLedger *L);
/* The lowest slot below vm.slots that is durably released, or -1. */
int hv_ledger_pick(const HvLedger *L);
/* Slots fenced with their generation unknown (released by operator recovery only). */
int hv_ledger_ambiguous(const HvLedger *L);

/* Operator recovery (§10), with the runner stopped (HV_LEDGER_ADMIN), after
 * the caller has established host quiescence: slot s, whose generation is
 * unknown (missing or unreadable record), gets its file moved into
 * quarantine/ (kept, never read for decisions) and a fresh released record.
 * 0, or -1 (nothing changed in the ledger). */
int hv_ledger_quarantine_reset(HvLedger *L, int s, char *why, size_t n);

/* §9 rollback: the marker becomes rolled_back, durably (the caller has
 * checked every precondition, under the lock). 0 or -1. */
int hv_ledger_mark_rolled_back(HvLedger *L, char *why, size_t n);

#endif
