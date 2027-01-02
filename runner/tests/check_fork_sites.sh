#!/bin/sh
# check_fork_sites.sh - the launch gate's descriptor rule (docs/proposals/
# 2026-12-30-slot-ledger.md §6), checked mechanically:
#   1. every fork() in the runner's sources has its child close every
#      inherited descriptor (hv_close_from3) before it does any work or
#      execs, so a forked worker never keeps the gate's write end;
#   2. every backend's VMM start child waits on the gate (hv_gate_child)
#      before hv_close_from3 and exec;
#   3. only priv.c opens the gate or writes the authorization byte.
# A child that execs at once is covered by O_CLOEXEC; the gate's ends are
# both close-on-exec (priv.c).
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
cd "$(dirname "$0")/../src"
fail=0

# 1. Within 30 lines after each fork() or hv_fork_into_cgroup(), the child calls hv_close_from3.
for f in *.c; do
    awk -v F="$f" '
        /= .*(fork\(\);|hv_fork_into_cgroup\()/ { pending = NR; next }
        pending && /hv_close_from3\(\);/ { pending = 0 }
        pending && NR > pending + 30 { printf "%s:%d: fork() child without hv_close_from3\n", F, pending; bad = 1; pending = 0 }
        END { if (pending) { printf "%s:%d: fork() child without hv_close_from3\n", F, pending; bad = 1 } exit bad }
    ' "$f" || fail=1
done

# 2. Each backend's fork child: hv_gate_child, then hv_close_from3.
for f in backend_*.c; do
    awk -v F="$f" '
        /= .*(fork\(\);|hv_fork_into_cgroup\()/ { inchild = NR; gate = 0; next }
        inchild && /hv_gate_child\(vm\);/ { gate = 1 }
        inchild && /hv_close_from3\(\);/ {
            if (!gate) { printf "%s:%d: VMM child closes descriptors without waiting on the gate\n", F, NR; bad = 1 }
            inchild = 0
        }
        END { exit bad }
    ' "$f" || fail=1
    grep -q "hv_gate_child(vm);" "$f" || { echo "$f: no hv_gate_child in the VMM child"; fail=1; }
done

# 3. The gate is opened and authorized in priv.c only.
if grep -n 'gated = 1\|write(g\[1\], "g"' $(ls *.c | grep -v '^priv\.c$'); then
    echo "check_fork_sites: the gate is opened or authorized outside priv.c" >&2
    fail=1
fi

[ "$fail" = 0 ] || { echo "check_fork_sites: FAILED" >&2; exit 1; }
echo "check_fork_sites: ok ($(grep -lE '= .*(fork\(\);|hv_fork_into_cgroup\()' *.c | tr '\n' ' '))"
