/*
 * ledger.h - the slot ledger's pure core (docs/proposals/
 * 2026-12-30-slot-ledger.md): the record and marker types, the canonical
 * encoding, the validator, the root-side acceptance of a parse-worker answer,
 * and the transition table. No I/O, no allocation, no libc beyond string and
 * snprintf, so CBMC can include it unchanged (the implementation-level proofs).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef HV_LEDGER_H
#define HV_LEDGER_H

#include <stddef.h>
#include <stdint.h>

#define HV_LEDGER_SLOTS_MAX 4096               /* slot numbers 0..4095 */
#define HV_LEDGER_BYTES_MAX 4096               /* a record or the marker, encoded */
#define HV_LEDGER_INT_MAX 9007199254740991ULL  /* 2^53 - 1: exact in any JSON reader */
#define HV_LEDGER_GEN_LEN 32                   /* lowercase hex, 128 bits */
#define HV_LEDGER_BOOT_LEN 36                  /* a lowercase canonical UUID */
#define HV_LEDGER_OWNER_MAX 64
#define HV_LEDGER_PATH_MAX 512
#define HV_LEDGER_PID_MAX 2147483647LL

#define HV_LEDGER_SCHEMA "hull-vm-slot/1"
#define HV_LEDGER_MARKER_SCHEMA "hull-vm-ledger/1"

/* §2. 0 is "no record" (only as a transition's origin: migration). */
typedef enum {
    HV_LS_NONE = 0, HV_LS_RESERVED, HV_LS_LAUNCHED, HV_LS_FENCED, HV_LS_RELEASING, HV_LS_RELEASED
} HvLedgerState;

/* HV_LO_NONE: a generation T1 did not create (migration, REFENCE): no owner key. */
typedef enum { HV_LO_NONE = 0, HV_LO_RUN, HV_LO_BUILD, HV_LO_JOB } HvLedgerOwner;
typedef enum { HV_LE_CGROUP = 1, HV_LE_POOL, HV_LE_PID } HvLedgerEvidence;
typedef enum { HV_LF_RECOVERY = 1, HV_LF_TEARDOWN, HV_LF_MIGRATION, HV_LF_WRITE_FAILURE } HvLedgerFence;

typedef struct {
    int slot;
    char generation[HV_LEDGER_GEN_LEN + 1];
    HvLedgerState state;
    uint64_t seq;
    char boot_id[HV_LEDGER_BOOT_LEN + 1];
    HvLedgerOwner owner;
    char owner_id[HV_LEDGER_OWNER_MAX + 1];
    HvLedgerEvidence evidence;
    char cgroup[HV_LEDGER_PATH_MAX + 1];       /* HV_LE_CGROUP */
    uint32_t uid;                              /* HV_LE_POOL */
    int has_process;
    int64_t pid;
    uint64_t starttime;
    HvLedgerFence fence;                       /* HV_LS_FENCED only */
    uint64_t fence_since;
    uint64_t created_at, updated_at;           /* informational: no decision reads them */
} HvSlotRec;

typedef enum { HV_LM_MIGRATING = 1, HV_LM_INITIALIZED, HV_LM_ROLLED_BACK } HvMarkerState;
typedef enum { HV_LMO_FRESH = 1, HV_LMO_PRE_LEDGER, HV_LMO_AFTER_ROLLBACK } HvMarkerOrigin;

typedef struct {
    HvMarkerState state;
    HvMarkerOrigin origin;
    int slot_count;                            /* 1..4096, never decreases */
    uint64_t seq;
    char boot_id[HV_LEDGER_BOOT_LEN + 1];
    uint64_t created_at, updated_at;
} HvMarker;

/* What the runner itself computes for a slot from its own configuration
 * (§3.3: the record's copies are only compared with these). */
typedef struct {
    HvLedgerEvidence evidence;                 /* the configured backend's kind */
    const char *cgroup_vms;                    /* HV_LE_CGROUP: <vm.cgroup_vms> */
    uint32_t uid_base;                         /* HV_LE_POOL: vm.sandbox.uid_base */
    int slot_count;                            /* the marker's */
} HvLedgerExpect;

/* Field rules (§3.2), state-specific presence included. 0 if valid; else -1
 * with a reason in why. */
int hv_ledger_rec_valid(const HvSlotRec *r, char *why, size_t n);
int hv_ledger_marker_valid(const HvMarker *m, char *why, size_t n);

/* The canonical encoding (§3.2), with its trailing newline and NUL. The
 * length, or -1 if r is not valid or out is too small (nothing usable is
 * written then). */
int hv_ledger_rec_encode(const HvSlotRec *r, char *out, size_t n);
int hv_ledger_marker_encode(const HvMarker *m, char *out, size_t n);

/* Root's acceptance of a parse-worker answer for the bytes it read (§3.3):
 * the answer must be bound to (request id, slot, digest), valid, re-encode
 * to exactly the bytes, and agree with what root computes for the slot.
 * 0 to accept; -1 with a reason. */
typedef struct {
    uint64_t request;
    int slot;
    char digest[65];                           /* SHA-256 of the bytes, lowercase hex, as the worker computed it */
    HvSlotRec rec;
} HvLedgerAnswer;
int hv_ledger_accept(const char *bytes, size_t len, const char digest[65], uint64_t request,
                     int slot, const HvLedgerAnswer *a, const HvLedgerExpect *x, char *why, size_t n);

/* The marker's answer, accepted the same way (bound, valid, canonical). */
typedef struct {
    uint64_t request;
    char digest[65];
    HvMarker m;
} HvLedgerMarkerAnswer;
int hv_ledger_marker_accept(const char *bytes, size_t len, const char digest[65], uint64_t request,
                            const HvLedgerMarkerAnswer *a, char *why, size_t n);

/* §4: the only transitions. */
typedef enum {
    HV_LT_RESERVE = 1,         /* T1  released -> reserved (a new generation) */
    HV_LT_LAUNCH,              /* T2  reserved -> launched */
    HV_LT_ABANDON,             /* T3  reserved -> releasing (with evidence) */
    HV_LT_EXITED_GONE,         /* T4  launched -> releasing (exit seen and evidence) */
    HV_LT_FENCE,               /* T5  launched -> fenced; T8 reserved -> fenced */
    HV_LT_EVIDENCE_GONE,       /* T6  fenced -> releasing */
    HV_LT_RELEASED,            /* T7  releasing -> released */
    HV_LT_REFENCE,             /* §7 step 5: released -> fenced (a new generation); migration: none -> fenced */
} HvLedgerTrans;

/* 0 and *to set if t is allowed from `from`; -1 (and *to untouched) if not. */
int hv_ledger_step(HvLedgerState from, HvLedgerTrans t, HvLedgerState *to);

/* Allocatable: only a released slot (§2). Counted in `used`: every other
 * state, an unknown slot included (the caller counts unknown slots too). */
int hv_ledger_allocatable(HvLedgerState s);

const char *hv_ledger_state_name(HvLedgerState s);

/* §12.2: the classification of one `launchctl bootout user/U` (pure, so the
 * implementation-level proof covers it: formal/ledger-core). ran: the command
 * was started and reaped (hv_run returned 0); timed_out: the wrapper's own
 * bound ended it (hv_run's status -1), which is never read as an exit status;
 * status: its wait status; out, out_len: its combined output.
 *   TORN_DOWN      exit 0. The domain was torn down, or was already absent:
 *                  launchctl reports both the same way (§12.4 window 1).
 *   TEARING_DOWN   exit 124 with exactly HV_BOOTOUT_TEARING_DOWN_OUT: launchd
 *                  is still tearing the domain down (a concurrent or immediately
 *                  repeated bootout, window 1). Transient: the caller retries,
 *                  bounded, and never treats it as torn down.
 *   FAILED         everything else: not run, a timeout, a signal, any other
 *                  exit, or 124 with any other output. */
#define HV_BOOTOUT_TEARING_DOWN_OUT "Boot-out failed: 124: Domain is tearing down\n"
enum { HV_BOOTOUT_TORN_DOWN = 0, HV_BOOTOUT_TEARING_DOWN = 1, HV_BOOTOUT_FAILED = 2 };
int hv_ledger_bootout_classify(int ran, int timed_out, int status, const char *out, size_t out_len);

#endif
