/*
 * op_lifecycle.c - hull-vm-jobs/1 operation-record lifecycle, obligation-aware
 * quota accounting, conservative historical reconciliation, and GC expiration
 * (issue #76).
 *
 * Obligation-aware admission invariant:
 *   Let ops_count be the user's current operation records (<= ops_limit) and
 *   obligations be the exact maximum additional operation records needed to
 *   retire every currently admitted uncleaned job owned by that user:
 *     - 0 for a cleaned job or a job that already has an in-flight DELETE op;
 *     - 2 for an active uncancelled job without an in-flight DELETE (1 cancel
 *       + 1 delete, distinct durable receipts);
 *     - 1 for a terminal or already-cancelling uncleaned job without an
 *       in-flight DELETE (1 delete).
 *   Ordinary admission requires ops_count + obligations + cost <= ops_limit
 *   (cost = 1 for POST /v1/inputs; cost = 3 for POST /v1/jobs because it adds
 *   1 op and 2 obligations). Every authorized retirement increases ops_count
 *   by 1 and decreases obligations by 1 or 2, preserving ops_count +
 *   obligations <= ops_limit and guaranteeing ops_count < ops_limit whenever
 *   any admitted resource still requires retirement.
 *
 * Pure integer-millisecond policy module (no I/O, no dynamic allocation, no
 * floating-point arithmetic). Included unchanged by formal/op-lifecycle.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <string.h>

static int ends_with(const char *s, const char *suf)
{
    size_t sl = strlen(s), sufl = strlen(suf);
    return sl >= sufl && memcmp(s + sl - sufl, suf, sufl) == 0;
}

HvOpKind hv_op_kind(const char *verb)
{
    if (!verb) return HV_OP_UNKNOWN;
    if (!strcmp(verb, "POST /v1/inputs")) return HV_OP_INPUT;
    if (!strcmp(verb, "POST /v1/jobs")) return HV_OP_JOB;
    if (!strncmp(verb, "DELETE /v1/jobs/", 16) && verb[16] != '\0') return HV_OP_DELETE;
    if (!strncmp(verb, "POST /v1/jobs/", 14) && strlen(verb) > 21 && ends_with(verb, "/cancel"))
        return HV_OP_CANCEL;
    return HV_OP_UNKNOWN;
}

int hv_op_job_obligation(int is_terminal, int cancel_requested, int is_cleaned, int delete_in_flight)
{
    if (is_cleaned || delete_in_flight) return 0;
    if (!is_terminal && !cancel_requested) return 2;
    return 1;
}

HvOpQuotaDecision hv_op_quota_decide(HvOpKind kind, int ops_count, int obligations,
                                     int ops_limit, int target_retirable)
{
    if (ops_limit <= 0 || ops_count < 0 || obligations < 0 || ops_count >= ops_limit)
        return HV_OP_QUOTA_DENY_HARD;
    int64_t headroom = (int64_t)ops_limit - (int64_t)ops_count - (int64_t)obligations;
    if (kind == HV_OP_JOB) {
        /* 1 op record + 2 retirement obligations (cancel + delete) for the new job. */
        return headroom >= 3 ? HV_OP_QUOTA_ALLOW : HV_OP_QUOTA_DENY_ADMIT;
    }
    if (kind == HV_OP_CANCEL || kind == HV_OP_DELETE) {
        if (headroom >= 1) return HV_OP_QUOTA_ALLOW;
        return target_retirable ? HV_OP_QUOTA_ALLOW_RESERVE : HV_OP_QUOTA_DENY_RESERVE;
    }
    /* HV_OP_INPUT or HV_OP_UNKNOWN: 1 op record, 0 retirement obligation. */
    return headroom >= 1 ? HV_OP_QUOTA_ALLOW : HV_OP_QUOTA_DENY_ADMIT;
}

int64_t hv_op_done_cleaned_at_ms(HvOpKind kind, int64_t finished_ms, int job_is_cleaned)
{
    if (finished_ms <= 0) return 0;
    if ((kind == HV_OP_DELETE || kind == HV_OP_CANCEL) && job_is_cleaned) return finished_ms;
    return 0;
}

HvOpReconcileAction hv_op_reconcile(HvOpKind kind, HvOpState state, int has_cleanup_note,
                                    int has_delete_receipt, int64_t finished_ms, int64_t cleaned_ms,
                                    int job_present, int job_is_cleaned, int64_t job_cleaned_ms,
                                    int64_t now_ms, int64_t *out_ms)
{
    if (out_ms) *out_ms = 0;
    if (now_ms <= 0 || state == HV_OP_ST_PENDING) return HV_OP_RECONCILE_NONE;
    if (state == HV_OP_ST_FAILED) {
        if (finished_ms > 0) return HV_OP_RECONCILE_NONE;
        if (out_ms) *out_ms = now_ms;
        return HV_OP_RECONCILE_SET_FINISHED;
    }
    /* state == HV_OP_ST_DONE */
    switch (kind) {
    case HV_OP_INPUT:
        if (!has_cleanup_note) {
            if (out_ms) *out_ms = now_ms;
            return HV_OP_RECONCILE_RESTART_INPUT;
        }
        if (cleaned_ms <= 0) {
            if (out_ms) *out_ms = now_ms;
            return HV_OP_RECONCILE_SET_CLEANED;
        }
        return HV_OP_RECONCILE_NONE;

    case HV_OP_JOB:
        if (cleaned_ms > 0) {
            if (!has_cleanup_note) {
                if (out_ms) *out_ms = cleaned_ms;
                return (job_present && job_is_cleaned) ? HV_OP_RECONCILE_COPY_JOB_CLEANUP
                                                       : HV_OP_RECONCILE_ORPHAN_JOB;
            }
            return HV_OP_RECONCILE_NONE;
        }
        if (job_present && !job_is_cleaned) return HV_OP_RECONCILE_NONE;
        if (job_present && job_is_cleaned) {
            if (out_ms) *out_ms = job_cleaned_ms > 0 ? job_cleaned_ms : now_ms;
            return HV_OP_RECONCILE_COPY_JOB_CLEANUP;
        }
        /* !job_present: job directory is gone; conservative retention from now. */
        if (out_ms) *out_ms = now_ms;
        return HV_OP_RECONCILE_ORPHAN_JOB;

    case HV_OP_DELETE:
        if (cleaned_ms > 0) return HV_OP_RECONCILE_NONE;
        if (job_present && !job_is_cleaned) return HV_OP_RECONCILE_NONE;
        /* DELETE reaches OP_DONE (HTTP 200 with receipt) only after job_clean()
         * completes. Use finished_ms only when both finished_ms > 0 and a durable
         * 200 delete receipt exists; otherwise fall back conservatively to now_ms. */
        if (out_ms) {
            int64_t ts = (finished_ms > 0 && has_delete_receipt) ? finished_ms : now_ms;
            if (job_present && job_is_cleaned && job_cleaned_ms > ts) ts = job_cleaned_ms;
            *out_ms = ts;
        }
        return HV_OP_RECONCILE_SET_CLEANED;

    case HV_OP_CANCEL:
        if (cleaned_ms > 0) return HV_OP_RECONCILE_NONE;
        if (job_present && !job_is_cleaned) return HV_OP_RECONCILE_NONE;
        if (job_present && job_is_cleaned) {
            if (out_ms) {
                if (job_cleaned_ms > 0)
                    *out_ms = finished_ms > job_cleaned_ms ? finished_ms : job_cleaned_ms;
                else
                    *out_ms = now_ms;
            }
            return HV_OP_RECONCILE_SET_CLEANED;
        }
        /* !job_present: cannot verify historical job cleanup time; retain conservatively. */
        if (out_ms) *out_ms = now_ms;
        return HV_OP_RECONCILE_SET_CLEANED;

    case HV_OP_UNKNOWN:
    default:
        if (cleaned_ms > 0) return HV_OP_RECONCILE_NONE;
        if (out_ms) *out_ms = now_ms;
        return HV_OP_RECONCILE_SET_CLEANED;
    }
}

int hv_op_gc_expired(HvOpState state, int64_t finished_ms, int64_t cleaned_ms,
                     int64_t now_ms, int64_t keep_ms)
{
    if (state == HV_OP_ST_PENDING || keep_ms < 0 || now_ms <= 0) return 0;
    int64_t since = state == HV_OP_ST_FAILED ? finished_ms : cleaned_ms;
    if (since <= 0 || now_ms <= since) return 0;
    return now_ms - since > keep_ms ? 1 : 0;
}
