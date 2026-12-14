#!/usr/bin/env bash
# qual-dropin.sh - QUALIFICATION ONLY: runtime systemd drop-ins for
# hull-vm-runner, used by runner/tests/e2e_kvm.sh (REAPER=1, GUEST_EXIT=1,
# DUP_LABEL=1).
#
# The operator installs it root-owned next to the installer copies and allows
# it in the qualification sudo rule (docs/runbook.md "Qualify"). Never install
# it on a host that is not being qualified.
#
# usage: qual-dropin.sh reaper | guest-exit SECONDS | dup-label | reset
#   reaper      KillMode=process: when the runner dies, systemd leaves its VMMs
#               running, so the restarted runner's own reaper must end them
#               (the shipped unit has KillMode=mixed: systemd kills them first)
#   guest-exit  HULL_VM_TEST_GUEST_EXIT_S=SECONDS: run guests SIGKILL their app
#               that long after starting it (the "app exits on its own" path)
#   dup-label   HULL_VM_TEST_DUP_LABEL=1: run guests get a second drive
#               labelled "data", so their init must refuse to boot (EEXIST)
#   reset       remove all of them
#
# The drop-ins live under /run, so a reboot removes them too. systemd re-reads
# them here; restart the runner for guest-exit and dup-label to apply.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 11; }
D=/run/systemd/system/hull-vm-runner.service.d
usage() { echo "usage: qual-dropin.sh reaper | guest-exit SECONDS | dup-label | reset" >&2; exit 2; }
case "${1:-}" in
    reaper)
        [ $# = 1 ] || usage
        install -d -m 0755 "$D"
        printf '[Service]\nKillMode=process\n' > "$D/50-qual-reaper.conf" ;;
    guest-exit)
        [ $# = 2 ] && [[ "$2" =~ ^[0-9]{1,4}$ ]] && [ "$2" -ge 1 ] && [ "$2" -le 3600 ] || usage
        install -d -m 0755 "$D"
        printf '[Service]\nEnvironment=HULL_VM_TEST_GUEST_EXIT_S=%d\n' "$2" > "$D/50-qual-guest-exit.conf" ;;
    dup-label)
        [ $# = 1 ] || usage
        install -d -m 0755 "$D"
        printf '[Service]\nEnvironment=HULL_VM_TEST_DUP_LABEL=1\n' > "$D/50-qual-dup-label.conf" ;;
    reset)
        [ $# = 1 ] || usage
        rm -f "$D/50-qual-reaper.conf" "$D/50-qual-guest-exit.conf" "$D/50-qual-dup-label.conf"
        rmdir "$D" 2>/dev/null || true ;;
    *) usage ;;
esac
systemctl daemon-reload
systemctl show hull-vm-runner.service -p KillMode -p Environment
