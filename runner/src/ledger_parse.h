/*
 * ledger_parse.h - ledger JSON into fields: the parse worker's side
 * (ledger_parse.c). Root never calls these; it accepts the result only
 * through hv_ledger_accept.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef HV_LEDGER_PARSE_H
#define HV_LEDGER_PARSE_H

#include <sh_json.h>

#include "ledger.h"

/* 0 and the fields (valid per hv_ledger_rec_valid / _marker_valid), or -1
 * with a reason: not one object, a duplicate or unknown key, a wrong type, a
 * number that is not an integer in 0..2^53-1, an unsupported schema. */
int hv_ledger_parse_rec(const ShJsonValue *doc, HvSlotRec *r, char *why, size_t n);
int hv_ledger_parse_marker(const ShJsonValue *doc, HvMarker *m, char *why, size_t n);

#endif
