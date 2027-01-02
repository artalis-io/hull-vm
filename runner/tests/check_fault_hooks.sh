#!/bin/sh
# The runner carries no fault hooks: they are compiled only into the unit
# tests that use them (Makefile: test_ledger_io, test_ledger_store and
# test_pool_reclaim, -DHV_FAULT_HOOKS).
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
bin=$1
if nm "$bin" 2>/dev/null | grep -qE 'hv_ledger_fault|hv_pool_fault_'; then
    echo "check_fault_hooks: $bin has a fault hook (hv_ledger_fault or hv_pool_fault_*)" >&2
    exit 1
fi
if strings "$bin" | grep -q '(fault hook)'; then
    echo "check_fault_hooks: $bin has fault-hook code" >&2
    exit 1
fi
echo "check_fault_hooks: no fault hooks in $bin"
