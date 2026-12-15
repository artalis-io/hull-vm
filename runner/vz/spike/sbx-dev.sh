#!/bin/sh
# sbx-dev.sh - SPIKE: vm.vz.binary for the dev-sbx phase. The helper under the
# profile, as the runner's own (non-root) user: tests the profile alone.
root=$(dirname "$1")
exec /usr/bin/sandbox-exec -f "$SPIKE_T/hvsbx.sb" -D RUN_ROOT="$root" -D HELPER="$SPIKE_HELPER" "$SPIKE_HELPER" "$1"
