#!/bin/sh
# The runner carries no fault hooks: they are compiled only into the unit
# test that uses them (Makefile: test_ledger_io, -DHV_FAULT_HOOKS).
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
bin=$1
if nm "$bin" 2>/dev/null | grep -q 'hv_ledger_fault'; then
    echo "check_fault_hooks: $bin has the hv_ledger_fault hook" >&2
    exit 1
fi
if strings "$bin" | grep -q '(fault hook)'; then
    echo "check_fault_hooks: $bin has fault-hook code" >&2
    exit 1
fi
echo "check_fault_hooks: no fault hooks in $bin"
