#!/bin/sh
# live_cgroup_evidence.sh - runs live_cgroup_evidence.c (the slot ledger's
# Linux evidence) on a real cgroup2 hierarchy, inside a transient delegated
# systemd user scope: no root. Linux with cgroup2 and a user manager only;
# not part of make test.
#
#   runner/tests/live_cgroup_evidence.sh [UNUSED_UID_BASE]
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
here=$(cd "$(dirname "$0")" && pwd)
runner=$(cd "$here/.." && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
uidbase=${1:-63950}
${CC:-cc} -std=c11 -Wall -Wextra -Wshadow -Wformat=2 -Wno-unused-parameter -Wno-format-truncation -Werror \
    -O2 -D_GNU_SOURCE -I"$runner/src" -I"$runner/vendor/keel/include" -I"$runner/third_party/hull/include" \
    -o "$out/t" "$here/live_cgroup_evidence.c"
# shellcheck disable=SC2016
exec systemd-run --user --scope --quiet -p Delegate=yes sh -c '
    cg=$(sed -n "s|^0::/||p" /proc/self/cgroup)
    # cgroup v2: no processes in a cgroup with children; move this shell to a leaf.
    mkdir -p "/sys/fs/cgroup/$cg/leaf"
    echo $$ > "/sys/fs/cgroup/$cg/leaf/cgroup.procs"
    "$0" "$cg" "$1"
' "$out/t" "$uidbase"
