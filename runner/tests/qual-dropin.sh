#!/usr/bin/env bash
# qual-dropin.sh - QUALIFICATION ONLY: runtime systemd drop-ins for
# hull-vm-runner, used by runner/tests/e2e_kvm.sh (REAPER=1, GUEST_EXIT=1,
# DUP_LABEL=1, CRASH=1 for jobs), and the root side of its trusted-path checks (every system
# target; on macOS the suite, already root, runs it directly).
#
# The operator installs it root-owned next to the installer copies and allows
# it in the qualification sudo rule (docs/runbook.md "Qualify"). Never install
# it on a host that is not being qualified.
#
# usage: qual-dropin.sh reaper | guest-exit SECONDS | dup-label |
#        job-hold SECONDS | export-hold SECONDS | reset
#        qual-dropin.sh trusted-paths RUNNER
#   reaper      KillMode=process: when the runner dies, systemd leaves its VMMs
#               running, so the restarted runner's own reaper must end them
#               (the shipped unit has KillMode=mixed: systemd kills them first)
#   guest-exit  HULL_VM_TEST_GUEST_EXIT_S=SECONDS: run guests SIGKILL their app
#               that long after starting it (the "app exits on its own" path)
#   dup-label   HULL_VM_TEST_DUP_LABEL=1: run guests get a second drive
#               labelled "data", so their init must refuse to boot (EEXIST)
#   job-hold    HULL_VM_TEST_JOB_HOLD_S=SECONDS (1-60): each job is held that
#               long after its guest exited, before its result is recorded,
#               so the runner can be crashed with the result on the drive
#   export-hold HULL_VM_TEST_EXPORT_HOLD_S=SECONDS (1-60): each job is held
#               that long in `exporting`
#   reset       remove all of them
#   trusted-paths RUNNER (the installed system runner, at its only allowed
#               paths): `check-config` on copies of the installed
#               configuration must refuse a binary root would run, and the
#               configuration itself, when reached through a path a non-root
#               user could change; a control case must pass. Prints one
#               "PASS: ..." or "FAIL: ..." line per case; changes nothing
#               outside a temporary directory under /var/lib, removed after.
#
# The drop-ins live under /run, so a reboot removes them too. systemd re-reads
# them here; restart the runner for guest-exit, dup-label, job-hold and
# export-hold to apply.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 11; }
D=/run/systemd/system/hull-vm-runner.service.d
usage() { echo "usage: qual-dropin.sh reaper | guest-exit SECONDS | dup-label | job-hold SECONDS | export-hold SECONDS | reset | trusted-paths RUNNER" >&2; exit 2; }

# The pinned verifier ("hull", same bytes, so hull_sha256 still matches) is
# placed in each kind of directory, and a copy of the installed configuration
# points at it. Only the path differs between the cases.
trusted_paths() {
    local R=$1 C=/etc/hull-vm/runner.json H T op n=0
    H=$(perl -MJSON::PP -e 'local $/; open my $f, "<", $ARGV[0] or die; print decode_json(<$f>)->{hull} // ""' "$C")
    [ -n "$H" ] || H=$(dirname "$R")/hull                  # the default, next to the runner
    op=${SUDO_UID:-65534}; [ "$op" != 0 ] || op=65534      # a non-root owner
    T=$(mktemp -d /var/lib/hull-vm-trusted.XXXXXX) && T=$(cd "$T" && pwd -P) || exit 10
    trap 'rm -rf "$T"' EXIT
    chmod 755 "$T"
    mkdir "$T/safe" "$T/gw" "$T/sticky" "$T/user"
    chmod 755 "$T/safe" "$T/user"; chmod 775 "$T/gw"; chmod 1777 "$T/sticky"; chown "$op" "$T/user"
    for d in safe gw sticky user; do install -m 755 "$H" "$T/$d/hull"; done
    install -m 775 "$H" "$T/safe/hull-gw"
    ln -s "$T/gw/hull" "$T/safe/hull-link"
    cfg() { # HULL_PATH OUT
        perl -MJSON::PP -e 'local $/; open my $f, "<", $ARGV[0] or die; my $j = decode_json(<$f>);
            $j->{hull} = $ARGV[1]; print JSON::PP->new->canonical->encode($j)' "$C" "$1" > "$2"; chmod 644 "$2"; }
    one() { # WHAT WANT(ok|refused) CONFIG
        local out; out=$("$R" --config "$3" check-config 2>&1) || true; n=$((n+1))
        case "$2:$out" in
            ok:*'"ok":true'*) echo "PASS: $1: accepted" ;;
            refused:*insecure_path*) echo "PASS: $1: refused (${out##*: })" ;;
            *) echo "FAIL: $1: expected $2, got: $out" ;;
        esac; }
    cfg "$T/safe/hull" "$T/safe/c0.json";     one "control: the verifier in a root-only directory" ok "$T/safe/c0.json"
    cfg "$T/gw/hull" "$T/safe/c1.json";       one "the verifier in a group-writable directory" refused "$T/safe/c1.json"
    cfg "$T/sticky/hull" "$T/safe/c2.json";   one "the verifier in a world-writable sticky directory (as /tmp)" refused "$T/safe/c2.json"
    cfg "$T/user/hull" "$T/safe/c3.json";     one "the verifier in a directory a non-root user owns" refused "$T/safe/c3.json"
    cfg "$T/safe/hull-gw" "$T/safe/c4.json";  one "the verifier itself group-writable" refused "$T/safe/c4.json"
    cfg "$T/safe/hull-link" "$T/safe/c5.json"; one "a root-only path that links into a group-writable directory" refused "$T/safe/c5.json"
    cfg "$T/safe/hull" "$T/gw/runner.json";   one "the configuration itself in a group-writable directory" refused "$T/gw/runner.json"
    echo "# trusted-paths: $n cases"
}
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
    job-hold|export-hold)
        [ $# = 2 ] && [[ "$2" =~ ^[1-9][0-9]?$ ]] && [ "$2" -le 60 ] || usage
        install -d -m 0755 "$D"
        V=HULL_VM_TEST_JOB_HOLD_S; [ "$1" = export-hold ] && V=HULL_VM_TEST_EXPORT_HOLD_S
        printf '[Service]\nEnvironment=%s=%d\n' "$V" "$2" > "$D/50-qual-$1.conf" ;;
    trusted-paths)
        [ $# = 2 ] || usage
        case "$2" in /usr/local/lib/hull-vm/hull-vm-runner|/Library/Hull-VM/hull-vm-runner) ;; *) usage ;; esac
        trusted_paths "$2"; exit 0 ;;
    reset)
        [ $# = 1 ] || usage
        rm -f "$D/50-qual-reaper.conf" "$D/50-qual-guest-exit.conf" "$D/50-qual-dup-label.conf" \
              "$D/50-qual-job-hold.conf" "$D/50-qual-export-hold.conf"
        rmdir "$D" 2>/dev/null || true ;;
    *) usage ;;
esac
systemctl daemon-reload
systemctl show hull-vm-runner.service -p KillMode -p Environment
