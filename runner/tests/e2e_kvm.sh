#!/usr/bin/env bash
# e2e_kvm.sh - VM acceptance through the normal CLI: the same user-visible
# checks on every backend, with backend-specific checks recorded as such.
#
# usage: runner/tests/e2e_kvm.sh WORK_DIR
#
# HV_TARGET selects the host (default linux-system):
#   linux-system  a SYSTEM runner (root + jailer) installed with
#                 packaging/install-system.sh: Firecracker on KVM. This is the
#                 qualification target of Milestones 1 and 2.
#   macos-dev     a DEV runner this script starts itself: the vz backend
#                 (Virtualization.framework) with isolation "none". Needs
#                 RUNNER (hull-vm-runner), VZ_HELPER (hull-vm-vz), IMAGES (an
#                 aarch64 image set: vmlinux, rootfs.ext4, build-rootfs.ext4),
#                 E2FS (the e2fsprogs sbin directory), and a WORK_DIR prepared
#                 with SETUP_ONLY=1 on an aarch64 Linux host (the packages are
#                 linux-aarch64), on a short path without symlinks (macOS Unix
#                 socket paths are short). HULL is the host's hull (the
#                 verifier). Restart and crash act on that runner process; the
#                 guest-exit hook is set in its environment.
#   macos-sandbox the same DEV runner, run as ROOT with vm.isolation "sandbox":
#                 each VMM runs as one of a pool of hidden role accounts
#                 (_hullvm*, created beforehand) under the sandbox profile
#                 (hull-vm-sandbox). Also needs SANDBOX_BIN (hull-vm-sandbox),
#                 POOL_UID (the first pool uid), POOL_COUNT, and RUNNER,
#                 VZ_HELPER and SANDBOX_BIN root-owned, each in a directory
#                 chain that is root's and not group- or world-writable (the
#                 wrapper execs only such a helper: not under /private/tmp). VM roots go under SBX_BASE (default
#                 /private/tmp/hull-vm-sbx; must not exist, or be root's). Run
#                 it with sudo -H, on a WORK_DIR copied as root.
#                 Also needs CONFINE_PROBE (hull-vm-confine-probe, built by
#                 `make -C runner` on macOS, never installed): the suite runs
#                 it through the wrapper as a spare pool account, against live
#                 runs, to check the confinement from inside.
#   macos-system  the SYSTEM runner installed by packaging/macos/install-system.sh
#                 (LaunchDaemon io.artalis.hull-vm-runner: root, vz, isolation
#                 "sandbox"). Run the script with sudo -H: the CLI and the API
#                 calls run as SUDO_USER (a member of group hull-vm), and only
#                 the operator's actions run as root: restart and crash
#                 (launchctl), the test hooks (EnvironmentVariables in a copy of
#                 the plist, restored when the script ends), reading the
#                 runner's log, and the caller-identity checks as other uids.
#                 Needs a WORK_DIR owned by SUDO_USER, prepared as for
#                 macos-dev, with WORK_DIR/trust.json installed as
#                 /etc/hull-vm/trust.json, and CONFINE_PROBE as for
#                 macos-sandbox (the installed wrapper runs it).
# A check that does not apply to the target is logged as "N/A (why)" and
# counted apart: it is not a pass.
#
# Needs, on the host:
#   - hull-vm-runner installed by packaging/install-system.sh, with WORK_DIR/trust.json
#     as its trust file (this script writes it: run it once with SETUP_ONLY=1,
#     install, then run it again);
#   - the caller in group hull-vm (the script uses `sg hull-vm`);
#   - CLI=<hull-vm binary>, HULL=<pinned hull>, SAMPLE=<repo>/sample;
#   - outbound HTTPS to example.com and proof.ovh.net (the brokered origins);
#   - optional: docker (caller identity checks as other uids),
#     RESTART=1 with `sudo -n systemctl restart hull-vm-runner` allowed;
#     CRASH=1: SIGKILL the runner with a run live (`sudo -n systemctl kill
#     --kill-whom=main --signal=SIGKILL hull-vm-runner` if allowed, otherwise the
#     script asks the operator to run it and waits CRASH_WAIT seconds, default 600);
#     CRASH=1 also crashes it twice with a job held after its guest exited
#     (job-hold, export-hold: drop-ins on linux-system, the plist or the dev
#     runner's environment elsewhere): recovered from the kept drive;
#     UP_WAIT (macos-system): seconds to wait for the runner to answer after a
#     (re)start, default 30;
#     REAPER=1 (with CRASH=1): crash once more with KillMode=process, so the
#     restarted runner itself must kill the stale VMM;
#     GUEST_EXIT=1: the app exits on its own after the run is ready (the guest
#     init kills it after GUEST_EXIT_S seconds, default 20: Hull gives an app no
#     way to exit). DUP_LABEL=1: a run gets two drives labelled "data"; the
#     guest init must refuse to boot (EEXIST). REAPER, GUEST_EXIT, DUP_LABEL and the
#     jobs part of CRASH need runner/tests/qual-dropin.sh
#     installed root-owned (QUAL_DROPIN, default /usr/local/lib/hull-vm-qual/)
#     and allowed by `sudo -n`; its drop-ins are removed when the script ends;
#     HULL_DEV=<hull source tree after `make && make platform`>: also check a
#     package built by a development Hull.
#
# Writes WORK_DIR/qualification.log: every command and its observed result.
# SPDX-License-Identifier: AGPL-3.0-or-later
set -u
# Hull refuses keys, caches and build stores under group-writable directories
# (a umask of 002 breaks every build), and nothing here may wait on a prompt.
umask 022
exec </dev/null
TDIR=$(cd "$(dirname "$0")" && pwd -P)     # this script's directory (qual-dropin.sh)
W=${1:?usage: e2e_kvm.sh WORK_DIR}
mkdir -p "$W"; W=$(cd "$W" && pwd -P); chmod 700 "$W"
CLI=${CLI:?set CLI to the hull-vm binary}
HULL=${HULL:?set HULL to the pinned hull}
SAMPLE=${SAMPLE:?set SAMPLE to the repo sample/ directory}
export HULL_STATE_DIR=$W/cli-state
LOG=$W/qualification.log
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  PASS: $1" | tee -a "$LOG"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL: $1 ${2:+(got: $2)}" | tee -a "$LOG"; }
sec() { echo "== $1" | tee -a "$LOG"; }
NA=0
na()  { NA=$((NA+1)); echo "  N/A: $1 ($2)" | tee -a "$LOG"; }
TARGET=${HV_TARGET:-linux-system}
# Root actions on a Linux system install. QUAL_ROOT=<path>: the automated
# qualification's one root door (packaging/qual/qual-root.sh, run with sudo -n);
# otherwise the operator's per-command sudo rules (docs/runbook.md "Qualify").
QD=${QUAL_DROPIN:-/usr/local/lib/hull-vm-qual/qual-dropin.sh}
qroot() { # restart | crash | journal SINCE | dropin ARGS... | as UID GID -- CMD...
    if [ -n "${QUAL_ROOT:-}" ]; then sudo -n "$QUAL_ROOT" "$@"; return; fi
    case "$1" in
        restart) sudo -n /usr/bin/systemctl restart hull-vm-runner ;;
        crash)   sudo -n /usr/bin/systemctl kill --kill-whom=main --signal=SIGKILL hull-vm-runner ;;
        journal) sudo -n /usr/bin/journalctl -u hull-vm-runner --since "$2" --no-pager -o cat ;;
        dropin)  shift; sudo -n "$QD" "$@" ;;
        *) echo "qroot $1: needs QUAL_ROOT" >&2; return 2 ;;
    esac
}
# Interrupted: leave through the EXIT traps (they stop a dev runner, put the
# plist or drop-ins back), which bash skips on a fatal signal.
trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP
start_gap() { :; }   # linux-system: see there
case "$TARGET" in
    linux-system)
        VMM=firecracker; STATE=/var/lib/hull-vm; SOCK=/run/hull-vm/runner.sock
        clix() { sg hull-vm -c "$(printf '%q ' "$CLI" "$@")"; }
        apix() { sg hull-vm -c "curl -s --unix-socket $SOCK $(printf '%q ' "$@")"; }
        nonloop() { ss -ltn | awk '{print $4}' | grep ":$1\$" | grep -v '^127.0.0.1:'; }
        # A restart returns when systemd has started the process, not when it
        # serves: the runner reconciles its slot ledger first (§7).
        up() { for _ in $(seq 1 300); do apix http://x/v1/health 2>/dev/null | grep -q '"ok":true' && return 0; sleep 0.2; done; return 1; }
        runner_restart() { qroot restart; up; }
        # Before a deliberate crash: the shipped unit restarts the runner only
        # within systemd's start limit (5 starts in 10 s), and the suite's own
        # restarts now serve in well under a second. So the crash waits until
        # the last start is 10.5 s old: systemd's restart is then never
        # refused (kvm-qual 53180710300 on spark: a sixth start in 10 s was).
        start_gap() {
            local t now w
            t=$(systemctl show -p ExecMainStartTimestampMonotonic --value hull-vm-runner)
            now=$(awk '{printf "%d", $1 * 1000000}' /proc/uptime)
            w=$(( ${t:-0} + 10500000 - now ))
            [ "$w" -gt 0 ] && sleep "$(awk -v w="$w" 'BEGIN {printf "%.2f", w / 1000000}')"
            return 0
        }
        svc_pid() { local p; p=$(systemctl show -p MainPID --value hull-vm-runner); [ "${p:-0}" != 0 ] && echo "$p"; }
        ;;
    macos-dev|macos-sandbox)
        VMM=hull-vm-vz; STATE=$W/state; SOCK=$W/cli-state/runner.sock; VMROOTS=$STATE/vms; RLOG=$W/runner.log
        RUNNER=${RUNNER:?set RUNNER}; VZ_HELPER=${VZ_HELPER:?set VZ_HELPER}
        IMAGES=${IMAGES:?set IMAGES}; E2FS=${E2FS:?set E2FS}
        ISO=none; SBX_JSON=""
        if [ "$TARGET" = macos-sandbox ]; then
            [ "$(id -u)" = 0 ] || { echo "macos-sandbox runs as root (sudo -H)"; exit 2; }
            # The runner reads build output as the VM's pool account, which
            # must reach the state dir under WORK_DIR: search only, no listing.
            chmod 711 "$W"
            SANDBOX_BIN=${SANDBOX_BIN:?set SANDBOX_BIN}; POOL_UID=${POOL_UID:?set POOL_UID}; POOL_COUNT=${POOL_COUNT:?set POOL_COUNT}
            # The VM roots: a root-owned base the pool accounts can traverse
            # (WORK_DIR is 0700), created by the runner (0711).
            ISO=sandbox; VMROOTS=${SBX_BASE:-/private/tmp/hull-vm-sbx}; SBXW=$SANDBOX_BIN
            CONFINE_PROBE=${CONFINE_PROBE:?set CONFINE_PROBE}
            SBX_JSON=",\"sandbox\":{\"binary\":\"$SANDBOX_BIN\",\"base\":\"$VMROOTS\",\"uid_base\":$POOL_UID,\"uid_count\":$POOL_COUNT}"
        fi
        export HULL_VM_RUNNER=dev
        clix() { "$CLI" "$@"; }
        apix() { curl -s --unix-socket "$SOCK" "$@"; }
        nonloop() { lsof -nP -iTCP:"$1" -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $9}' | grep -v '^127.0.0.1:'; }
        runner_start() { # [VAR=value ...]: the dev runner, until it answers
            env "$@" "$RUNNER" --config "$W/runner.json" serve >> "$W/runner.log" 2>&1 &
            echo $! > "$W/runner.pid"
            for _ in $(seq 1 100); do apix http://x/v1/health >/dev/null 2>&1 && return 0; sleep 0.1; done
            echo "the dev runner did not start:"; tail -5 "$W/runner.log"; exit 2
        }
        runner_stop() { local p; p=$(cat "$W/runner.pid" 2>/dev/null) || return 0
            kill -TERM "$p" 2>/dev/null; for _ in $(seq 1 100); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done; }
        runner_restart() { runner_stop; runner_start "$@"; }
        ;;
    macos-system)
        [ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] \
            || { echo "macos-system runs with sudo -H as a member of hull-vm"; exit 2; }
        VMM=hull-vm-vz; STATE=/private/var/lib/hull-vm; SOCK=$STATE/run/runner.sock
        VMROOTS=$STATE/sandbox; RLOG=/var/log/hull-vm/runner.log; SBXW=/Library/Hull-VM/hull-vm-sandbox
        CONFINE_PROBE=${CONFINE_PROBE:?set CONFINE_PROBE}
        LABEL=io.artalis.hull-vm-runner; PLIST=/Library/LaunchDaemons/$LABEL.plist
        # The daemon's own pid, from launchd (not by name: a dev runner may be running too).
        svc_pid() { launchctl print "system/$LABEL" 2>/dev/null | awk '$1=="pid" && $2=="=" {print $3; exit}'; }
        POOL_UID=$(plutil -extract vm.sandbox.uid_base raw /etc/hull-vm/runner.json)
        POOL_COUNT=$(plutil -extract vm.sandbox.uid_count raw /etc/hull-vm/runner.json)
        [ "$(stat -f %Su "$W")" = "$SUDO_USER" ] || { echo "$W must be owned by $SUDO_USER"; exit 2; }
        unset HULL_VM_RUNNER
        clix() { sudo -u "$SUDO_USER" env HULL_STATE_DIR="$HULL_STATE_DIR" "$CLI" "$@"; }
        apix() { sudo -u "$SUDO_USER" curl -s --unix-socket "$SOCK" "$@"; }
        nonloop() { lsof -nP -iTCP:"$1" -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $9}' | grep -v '^127.0.0.1:'; }
        up() { # until the runner answers on its socket (UP_WAIT seconds, default 30)
            for _ in $(seq 1 $(( ${UP_WAIT:-30} * 5 ))); do apix http://x/v1/health >/dev/null 2>&1 && return 0; sleep 0.2; done
            echo "the system runner did not answer:"; tail -5 "$RLOG"; return 1
        }
        cp "$PLIST" "$W/plist.orig"; PLIST_CHANGED=""
        plist_env() { # [VAR=value ...]: reload the daemon with exactly these test variables
            cp "$W/plist.orig" "$PLIST"
            local kv
            for kv in "$@"; do
                /usr/libexec/PlistBuddy -c "Add :EnvironmentVariables dict" "$PLIST" 2>/dev/null
                /usr/libexec/PlistBuddy -c "Add :EnvironmentVariables:${kv%%=*} string ${kv#*=}" "$PLIST"
            done
            [ $# -gt 0 ] && PLIST_CHANGED=1 || PLIST_CHANGED=""
            launchctl bootout "system/$LABEL" 2>/dev/null
            for _ in $(seq 1 50); do launchctl print "system/$LABEL" >/dev/null 2>&1 || break; sleep 0.2; done
            launchctl bootstrap system "$PLIST"; up
        }
        runner_restart() { # [VAR=value ...]
            if [ $# -gt 0 ] || [ -n "$PLIST_CHANGED" ]; then plist_env "$@"
            else launchctl kickstart -k "system/$LABEL"; sleep 1; up; fi
        }
        ;;
    *) echo "unknown HV_TARGET $TARGET"; exit 2 ;;
esac
SBX=""; case "$TARGET" in macos-sandbox|macos-system) SBX=1 ;; esac
vmm_count() { pgrep -x "$VMM" | wc -l | tr -d ' '; }
# The slot ledger (#74), as any API caller sees it in /v1/health. Per-VM
# cgroups are named by the slot's generation (vms/<generation>), not the run.
VMSCG=/sys/fs/cgroup/system.slice/hull-vm-runner.service/vms
vm_cgroups() { find "$VMSCG" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l | tr -d ' '; }
ledger() { apix http://x/v1/health | jq -c "${1:-.ledger}"; }
ledger_quiet() { # what: no slot used or fenced, no write failure, no unresolved orphan (waits 40 s)
    local q='.ledger | .used == 0 and (.fenced | length) == 0 and .write_failures == 0 and .orphans_unresolved == false and .draining == false'
    for _ in $(seq 1 40); do [ "$(ledger "$q")" = true ] && break; sleep 1; done
    [ "$(ledger "$q")" = true ] && ok "$1: slot ledger quiet (nothing used or fenced, no write failure)" \
        || bad "$1: slot ledger" "$(ledger)"
}
sha256_of() { if command -v sha256sum >/dev/null; then sha256sum < "$1"; else shasum -a 256 < "$1"; fi | cut -d' ' -f1; }
bytes_of() { stat -c %s "$1" 2>/dev/null || stat -f %z "$1"; }
vm_root() { # a VM's root: the jail (Firecracker), or the backend's work directory (vz)
    if [ "$TARGET" = linux-system ]; then echo "/srv/hull-vm/jail/firecracker/$1"; else echo "$VMROOTS/$1"; fi; }
# Firecracker jails are named by the slot's generation (#74), not the run, and
# the jail base is root's (0700): a lookup by run id would pass without looking.
# So: no jail left at all, where this account can list the base; N/A otherwise.
JAILS=/srv/hull-vm/jail/firecracker
jails_gone() { # what
    if [ -r "$JAILS" ] && [ -x "$JAILS" ]; then
        local n; n=$(find "$JAILS" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' ')
        [ "$n" = 0 ] && ok "$1: jails removed (none left under $JAILS)" || bad "$1: jails left" "$(ls "$JAILS" | tr '\n' ' ')"
    else
        na "$1: jails removed" "$JAILS is root's (0700); this account cannot list it (the VMM and its per-VM cgroup are checked)"
    fi
}
hv()  { echo "\$ hull-vm $*" >>"$LOG"; clix "$@"; }
hvy() { echo "\$ hull-vm $* (approved: y)" >>"$LOG"; printf 'y\ny\n' | clix "$@"; }
field() { awk -v k="$1" '$1==k{print $2}' "$2"; }
fetch() { curl -s --max-time 60 "$1"; }

setup() {
    mkdir -p "$W/keys" "$W/cli-state"; chmod 700 "$W/cli-state"
    if [ ! -f "$W/keys/publisher.key" ]; then
        ( cd "$W/keys" && "$HULL" keygen publisher >/dev/null && "$HULL" keygen other >/dev/null )
        "$HULL" sign-platform --dir "$W/keys/" "$W/keys/publisher" >/dev/null 2>&1
    fi
    [ -f "$W/cli-state/dev.pub" ] || "$CLI" dev-key init >/dev/null 2>&1
    printf '{"signers":[{"name":"qual-publisher","public_key":"%s","kind":"publisher"},{"name":"qual-local-dev","public_key":"%s","kind":"local-dev"}]}\n' \
        "$(cut -c1-64 "$W/keys/publisher.pub")" "$(cut -c1-64 "$W/cli-state/dev.pub")" > "$W/trust.json"
    build() { # dir key [hosts-sed]
        rm -rf "$W/$1"; mkdir -p "$W/$1"; cp "$SAMPLE/app.ts" "$W/$1/"
        [ -n "${3:-}" ] && sed -i "$3" "$W/$1/app.ts"
        "$HULL" build --sign "$W/keys/$2.key" --platform-sig "$W/keys/platform.sig" -o "$W/$1/app" "$W/$1" >"$W/build-$1.log" 2>&1
    }
    build pkg publisher
    build pkg-other other
    build pkg-stream publisher 's|hosts: \["example.com", "www.example.org"\]|hosts: ["example.com", "www.example.org", "proof.ovh.net"]|'
    rm -rf "$W/src"; mkdir -p "$W/src"; cp "$SAMPLE/app.ts" "$W/src/"
    rm -rf "$W/missing"; mkdir "$W/missing"; cp "$W/pkg/app" "$W/pkg/app.ts" "$W/missing/"
    rm -rf "$W/tman"; cp -r "$W/pkg" "$W/tman"
    jq -c '.manifest.hosts += ["attacker.example"]' "$W/pkg/package.sig" > "$W/tman/package.sig"
    rm -rf "$W/tbin"; cp -r "$W/pkg" "$W/tbin"; printf x >> "$W/tbin/app"
    # Approval binding: chg-a, and chg-b (the same app re-signed after a change).
    for d in chg-a chg-b; do
        rm -rf "${W:?}/${d:?}"; mkdir "$W/$d"; cp "$SAMPLE/app.ts" "$W/$d/"
        [ "$d" = chg-b ] && sed -i 's/hull-vm-sample/hull-vm-sample-v2/' "$W/$d/app.ts"
        "$HULL" build --sign "$W/keys/publisher.key" --platform-sig "$W/keys/platform.sig" -o "$W/$d/app" "$W/$d" >/dev/null 2>&1
    done
    rm -rf "$W/crash"; mkdir "$W/crash"
    printf 'import { app } from "hull:app";\napp.manifest({ modules: ["hull/http-server@1"] });\napp.get("/", (_q, r) => r.json({}));\nthrow new Error("boom at startup");\n' > "$W/crash/app.ts"
    "$HULL" build --sign "$W/keys/publisher.key" --platform-sig "$W/keys/platform.sig" -o "$W/crash/app" "$W/crash" >/dev/null 2>&1
    printf 'id,amount\n1,10\n2,32\n' > "$W/data.csv"
    echo "HOST-ONLY SECRET" > "$W/host-secret.txt"
    if [ -n "${HULL_DEV:-}" ]; then # a development Hull: no gethull.dev layer (signed by the trusted publisher)
        rm -rf "$W/devh"; mkdir -p "$W/devh"; cp "$SAMPLE/app.ts" "$W/devh/"
        "$HULL_DEV/build/hull" sign-platform --dir "$HULL_DEV/build/" "$W/keys/publisher" >/dev/null 2>&1
        "$HULL_DEV/build/hull" build --no-verify-platform --sign "$W/keys/publisher.key" \
            --platform-sig "$HULL_DEV/build/platform.sig" -o "$W/devh/app" "$W/devh" >"$W/build-devh.log" 2>&1
    fi
}

if [ -n "${SETUP_ONLY:-}" ]; then
    setup
    for d in pkg pkg-other pkg-stream chg-a chg-b crash ${HULL_DEV:+devh}; do
        [ -f "$W/$d/package.sig" ] || { echo "setup: $d was not built (see $W/build-$d.log, if any)"; exit 1; }
    done
    echo "trust file: $W/trust.json"; exit 0
fi
: > "$LOG"
if [ "$TARGET" = linux-system ]; then
    setup
    { echo "# hull-vm KVM qualification $(date -u +%FT%TZ) on $(hostname) ($(uname -m), $(uname -r))"
      echo "# target linux-system"
      echo "# runner $(sha256sum /usr/local/lib/hull-vm/hull-vm-runner | cut -c1-64)"
      echo "# cli    $(sha256sum "$CLI" | cut -c1-64)"
      ( cd /var/lib/hull-vm/images && sha256sum vmlinux rootfs.ext4 build-rootfs.ext4 ) | sed 's/^/# /'
      echo "# firecracker $(/usr/local/lib/hull-vm/firecracker --version | head -1)"; } >> "$LOG"
    cmp -s "$W/trust.json" /etc/hull-vm/trust.json || { echo "install $W/trust.json as /etc/hull-vm/trust.json first"; exit 2; }
elif [ "$TARGET" = macos-system ]; then
    [ -f "$W/trust.json" ] && [ -d "$W/pkg" ] && [ -d "$W/chg-a" ] || { echo "prepare $W with SETUP_ONLY=1 on aarch64 Linux first"; exit 2; }
    cmp -s "$W/trust.json" /etc/hull-vm/trust.json || { echo "install $W/trust.json as /etc/hull-vm/trust.json first"; exit 2; }
    L=/Library/Hull-VM
    { echo "# hull-vm VM acceptance $(date -u +%FT%TZ) on $(hostname) ($(uname -m), macOS $(sw_vers -productVersion))"
      echo "# target macos-system (launchd $LABEL: vz, isolation sandbox, pool uids $POOL_UID+$POOL_COUNT; CLI as $SUDO_USER)"
      for f in hull-vm-runner hull-vm-vz hull-vm-sandbox hull e2fsprogs/mke2fs e2fsprogs/debugfs; do
          echo "# $f $(shasum -a 256 "$L/$f" | cut -c1-64)"; done
      echo "# cli    $(shasum -a 256 "$CLI" | cut -c1-64)"
      echo "# probe  $(shasum -a 256 "$CONFINE_PROBE" | cut -c1-64)"
      ( cd /var/lib/hull-vm/images && shasum -a 256 vmlinux rootfs.ext4 build-rootfs.ext4 ) | sed 's/^/# /'; } >> "$LOG"
    trap '[ -n "$PLIST_CHANGED" ] && plist_env' EXIT
    up || exit 2
    sec "the installed helper"
    ! grep -aq 'hull-vm-vz-test-fault' "$L/hull-vm-vz" && ok "hull-vm-vz is a release build (no test fault)" \
        || bad "hull-vm-vz is the test build (HV_TEST_LATE_START)"
else
    # The work dir was prepared (SETUP_ONLY=1) on an aarch64 Linux host.
    [ -f "$W/trust.json" ] && [ -d "$W/pkg" ] && [ -d "$W/chg-a" ] || { echo "prepare $W with SETUP_ONLY=1 on aarch64 Linux first"; exit 2; }
    printf '{"default_grant_ttl_s":300,"max_grant_ttl_s":3600,"deny_hosts":[],"allow_input":true}\n' > "$W/policy.json"
    cat > "$W/runner.json" <<CFG
{"mode":"dev","state_dir":"$STATE","socket":"$SOCK","trust_file":"$W/trust.json",
 "policy_file":"$W/policy.json","hull":"$HULL",
 "vm":{"backend":"vz","isolation":"$ISO","kernel":"$IMAGES/vmlinux","rootfs":"$IMAGES/rootfs.ext4",
       "build_rootfs":"$IMAGES/build-rootfs.ext4","boot_timeout_s":60,"vz":{"binary":"$VZ_HELPER"},
       "ext4":{"mkfs":"$E2FS/mkfs.ext4","debugfs":"$E2FS/debugfs"}$SBX_JSON}}
CFG
    { echo "# hull-vm VM acceptance $(date -u +%FT%TZ) on $(hostname) ($(uname -m), macOS $(sw_vers -productVersion))"
      if [ "$TARGET" = macos-sandbox ]; then
          echo "# target macos-sandbox (vz, isolation sandbox: pool uids $POOL_UID+$POOL_COUNT, a root dev runner)"
          echo "# sandbox $(shasum -a 256 "$SANDBOX_BIN" | cut -c1-64)"
          echo "# probe   $(shasum -a 256 "$CONFINE_PROBE" | cut -c1-64)"
      else
          echo "# target macos-dev (vz, isolation none: development, not an isolation boundary)"
      fi
      echo "# runner $(shasum -a 256 "$RUNNER" | cut -c1-64)"
      echo "# vz     $(shasum -a 256 "$VZ_HELPER" | cut -c1-64)"
      grep -aq 'hull-vm-vz-test-fault' "$VZ_HELPER" && echo "# vz is the TEST build: start's completion runs 3 s late (HV_TEST_LATE_START)"
      echo "# cli    $(shasum -a 256 "$CLI" | cut -c1-64)"
      ( cd "$IMAGES" && shasum -a 256 vmlinux rootfs.ext4 build-rootfs.ext4 ) | sed 's/^/# /'; } >> "$LOG"
    trap 'runner_stop' EXIT
    runner_start
fi

if [ "$TARGET" = linux-system ]; then
    sec "slot ledger: the install, upgrade from a pre-ledger runner (#74, proposal §7, §9)"
    # The first start after the install: on a host whose state a pre-ledger runner
    # wrote, the ledger migrates (every slot fenced, reason migration), and the
    # startup probes release each slot whose cgroup is gone and whose uid is quiet.
    # The installer returns once systemd started the runner; a migrating start
    # commits two records per slot before serving (about 20 s for 1000 slots).
    up && ok "the runner serves after the install" || bad "the runner does not answer after the install (60 s)"
    INST=$(date -d "@$(stat -c %Z /usr/local/lib/hull-vm/hull-vm-runner)" '+%Y-%m-%d %H:%M:%S')
    LJ=$(qroot journal "$INST" 2>/dev/null | grep -E '^slot ledger|"slot_count"' | head -1)
    echo "first ledger start since the install ($INST): $LJ" >> "$LOG"
    case "$LJ" in
      *'"migrated":1'*) ok "upgrade: the first start after the install ran the migration ($(grep -o '"slot_count":[0-9]*' <<<"$LJ"))" ;;
      *'"migrated":0'*) na "upgrade from a pre-ledger runner" "this host's state already had a ledger at the install" ;;
      *) bad "upgrade: no ledger start in the journal since the install" "$INST" ;;
    esac
    [ "$(ledger '.ledger.slot_count')" -ge 1 ] && ok "slot ledger open: $(ledger '.ledger | {slot_count, used, ambiguous}')" \
        || bad "slot ledger" "$(ledger)"
    ledger_quiet "after the install"
fi

sec "signed package: review, approval, launch, loopback, input, host files"
hv check "$W/pkg" --input "$W/data.csv" > "$W/check.out"; rc=$?
[ $rc = 0 ] && grep -q '^signature    trusted  qual-publisher' "$W/check.out" && ok "check: trusted, launchable (rc 0)" || bad "check" "rc=$rc"
hvy run "$W/pkg" --input "$W/data.csv" > "$W/run.out" 2>"$W/run.err"
R1=$(field run "$W/run.out"); U1=$(field url "$W/run.out")
case "$U1" in http://127.0.0.1:*) ok "launched $R1 at $U1 (loopback)";; *) bad "launch" "$(tail -3 "$W/run.err")";; esac
fetch "$U1" | grep -q hull-vm-sample && ok "app answers at the printed URL" || bad "app answers"
fetch "${U1}read?name=data.csv" | grep -q 'id,amount' && ok "selected input readable at input/data.csv" || bad "input readable"
fetch "${U1}read?name=host-secret.txt" | grep -q not_found && ok "another host file is not there" || bad "host file absent"
fetch "${U1}etc-hosts" | grep -q 'hull-vm guest' && ok "/etc/hosts in the app is the guest's, not the host's" || bad "guest /etc/hosts"
P1=${U1##*:}; P1=${P1%/}
[ -z "$(nonloop "$P1")" ] && ok "published on 127.0.0.1 only" || bad "loopback only"

sec "per-VM cgroup with limits"
if [ -n "$SBX" ]; then
    sec "sandbox confinement: the VMM runs as a pool account, in its own root"
    VP=$(pgrep -x "$VMM" | head -1); VU=$(ps -o uid= -p "$VP" | tr -d ' ')
    [ -n "$VU" ] && [ "$VU" -ge "$POOL_UID" ] && [ "$VU" -lt $((POOL_UID + POOL_COUNT)) ] \
        && ok "VMM runs as pool uid $VU ($(id -nu "$VU" 2>/dev/null))" || bad "VMM uid" "$VU"
    [ "$(stat -f '%u %Lp' "$VMROOTS/$R1")" = "$VU 700" ] && ok "its root $VMROOTS/$R1 is owned by it, mode 0700" \
        || bad "VM root ownership" "$(stat -f '%u %Lp' "$VMROOTS/$R1" 2>&1)"
    na "per-VM cgroup with limits" "Linux jailer cgroups; on macOS the VMM caps guest memory and vCPUs, the helper itself has no hard cap"
elif [ "$TARGET" != linux-system ]; then
    na "per-VM cgroup with limits" "backend-specific: Linux jailer cgroups; the vz backend in dev mode has no confinement"
else
# $R1 is the only run: its VMM is the only one. The jail id is the slot's
# generation (#74), which also names its cgroup.
[ "$(vmm_count)" = 1 ] || bad "one VMM for the one live run" "$(vmm_count)"
FCP=$(pgrep -x firecracker | head -1)
CG=$(sed -n 's/^0:://p' /proc/$FCP/cgroup 2>/dev/null)
G1=${CG##*/}
case "$CG" in */hull-vm-runner.service/vms/*)
    [[ "$G1" =~ ^[0-9a-f]{32}$ ]] && tr '\0' ' ' < /proc/$FCP/cmdline | grep -q -- "--id $G1 " \
        && ok "VMM in its own cgroup, named by its slot's generation, its jail id ($CG)" \
        || bad "per-VM cgroup name or jail id" "$CG: $(tr '\0' ' ' < /proc/$FCP/cmdline | cut -c1-200)"
    [ "$(ledger '.ledger.used')" -ge 1 ] && [ "$(ledger "[.ledger.fenced[] | select(.generation == \"$G1\")] | length")" = 0 ] \
        && ok "slot ledger: the live VM's slot is used, not fenced" || bad "slot ledger while live" "$(ledger)"
    MM=$(cat /sys/fs/cgroup$CG/memory.max); CM=$(cat /sys/fs/cgroup$CG/cpu.max); PM=$(cat /sys/fs/cgroup$CG/pids.max)
    [ "$MM" = $(( (512 + 128) * 1048576 )) ] && [ "$CM" = "100000 100000" ] && [ "$PM" = 256 ] \
        && ok "limits: memory.max $MM, cpu.max $CM, pids.max $PM" || bad "cgroup limits" "$MM / $CM / $PM";;
  *) bad "VMM cgroup" "$CG";;
esac
fi

sec "HTTPS through the broker (real origin, end-to-end TLS)"
F="${U1}fetch?url=https://example.com/"
fetch "$F" | grep -q '"ok":false' && ok "denied before any grant" || bad "denied before grant"
hv allow "$R1" https://example.com --ttl 5m >/dev/null && fetch "$F" | grep -q '"status":200' && ok "allowed during a 5 min grant" || bad "allowed during grant"
hv revoke "$R1" https://example.com >/dev/null && fetch "$F" | grep -q '"ok":false' && ok "denied after revoke" || bad "denied after revoke"
hv allow "$R1" https://example.com --ttl 10s >/dev/null; fetch "$F" | grep -q '"status":200' && ok "allowed inside a 10 s grant" || bad "allowed inside 10s"
sleep 11; fetch "$F" | grep -q '"ok":false' && ok "denied after automatic expiry" || bad "denied after expiry"
hv allow "$R1" https://www.google.com >/dev/null 2>&1; [ $? = 5 ] && ok "grant for an origin the manifest does not request: refused (rc 5)" || bad "unrequested grant refused"

sec "one run cannot use another run's grant"
hvy run "$W/pkg" > "$W/run2.out" 2>/dev/null; R2=$(field run "$W/run2.out"); U2=$(field url "$W/run2.out")
hv allow "$R1" https://example.com --ttl 5m >/dev/null
fetch "${U1}fetch?url=https://example.com/" | grep -q '"status":200' && fetch "${U2}fetch?url=https://example.com/" | grep -q '"ok":false' \
    && ok "run $R1 granted, run $R2 denied for the same origin" || bad "cross-run"
if [ -n "$SBX" ]; then
    u1=$(stat -f %u "$VMROOTS/$R1" 2>/dev/null); u2=$(stat -f %u "$VMROOTS/$R2" 2>/dev/null)
    [ -n "$u1" ] && [ -n "$u2" ] && [ "$u1" != "$u2" ] && ok "two live runs, two pool accounts ($u1, $u2)" || bad "pool accounts" "$u1 / $u2"
fi

[ "$TARGET" != linux-system ] && sec "confinement from inside a helper (the wrapper runs a probe as a spare pool account)"
if [ -n "$SBX" ]; then
    # The probe runs through the installed wrapper exactly as a helper does
    # (pool-account drop, the profile with HELPER = the probe, the limits),
    # in a root of its own, while R1 and R2 are live: it is "another run"
    # trying to reach R1, the host and the network.
    n=0; m=0
    for VP in $(pgrep -x "$VMM"); do n=$((n+1)); [ "$("$CONFINE_PROBE" --sandboxed "$VP")" = 1 ] && m=$((m+1)); done
    [ "$n" -ge 2 ] && [ "$m" = "$n" ] && ok "every live VMM is sandboxed ($m of $n)" || bad "live VMMs sandboxed" "$m of $n"
    PU=""
    for i in $(seq 0 $((POOL_COUNT - 1))); do u=$((POOL_UID + i))
        [ "$u" != "$u1" ] && [ "$u" != "$u2" ] && [ -z "$(pgrep -U "$u")" ] && { PU=$u; break; }; done
    if [ -z "$PU" ]; then bad "a spare pool account for the probe" "none free of $POOL_COUNT"
    else
        # Not under /private/tmp: the wrapper refuses a helper in a directory
        # others can write (checked below).
        PB=$(mktemp -d /private/var/hv-probe.XXXXXX); chmod 711 "$PB"
        install -o root -g wheel -m 755 "$CONFINE_PROBE" "$PB/hull-vm-confine-probe"
        mkdir "$PB/root"; chown "$PU:$PU" "$PB/root"; chmod 700 "$PB/root"
        echo "\$ $SBXW --uid $PU --gid $PU --root $PB/root -- $PB/hull-vm-confine-probe $PB/root $VMROOTS/$R1 /private/etc/hosts /private/tmp $SOCK $P1" >> "$LOG"
        "$SBXW" --uid "$PU" --gid "$PU" --root "$PB/root" -- "$PB/hull-vm-confine-probe" \
            "$PB/root" "$VMROOTS/$R1" /private/etc/hosts /private/tmp "$SOCK" "$P1" > "$W/probe.out" 2>&1; prc=$?
        grep '^#' "$W/probe.out" | sed 's/^/  /' >> "$LOG"
        case "$(head -1 "$W/probe.out")" in "# uid $PU euid $PU gid $PU egid $PU sandboxed 1")
            ok "probe runs as pool uid $PU ($(id -nu "$PU" 2>/dev/null)), sandboxed";;
          *) bad "probe identity (wrapper rc $prc)" "$(head -2 "$W/probe.out")";; esac
        np=0
        while IFS= read -r l; do case "$l" in
            PASS:*) np=$((np+1)); ok "probe: ${l#PASS: }";;
            FAIL:*) np=$((np+1)); bad "probe: ${l#FAIL: }";; esac; done < "$W/probe.out"
        [ "$np" = 24 ] && ok "the probe ran all 24 checks" || bad "probe checks run" "$np of 24, wrapper rc $prc: $(tail -1 "$W/probe.out")"
        # The wrapper's own check (the backstop to the runner's): a helper in
        # a group-writable directory, or named through a link, is refused
        # (status 125) before it drops privileges or runs anything.
        mkdir "$PB/gw"; chmod 775 "$PB/gw"
        install -o root -g wheel -m 755 "$CONFINE_PROBE" "$PB/gw/hull-vm-confine-probe"
        ln -s hull-vm-confine-probe "$PB/via-link"
        for H in "$PB/gw/hull-vm-confine-probe" "$PB/via-link"; do
            wout=$("$SBXW" --uid "$PU" --gid "$PU" --root "$PB/root" -- "$H" \
                "$PB/root" "$VMROOTS/$R1" /private/etc/hosts /private/tmp "$SOCK" "$P1" 2>&1); wrc=$?
            echo "\$ $SBXW ... -- $H: rc $wrc: $(echo "$wout" | head -1)" >> "$LOG"
            [ "$wrc" = 125 ] && grep -q 'refused: helper' <<<"$wout" \
                && ok "wrapper refuses a helper at ${H#"$PB"/} (rc 125, nothing run)" || bad "wrapper refuses ${H#"$PB"/}" "rc $wrc: $(echo "$wout" | head -1)"
        done
        rm -rf "$PB"
        sleep 1; [ -z "$(pgrep -U "$PU")" ] && ok "nothing left running as $PU" || bad "processes left as $PU" "$(pgrep -U "$PU" | tr '\n' ' ')"
    fi
elif [ "$TARGET" = macos-dev ]; then
    na "confinement from inside a helper" "dev mode has no confinement provider"
fi

case "$TARGET" in linux-system|macos-system)
sec "trusted paths: the system runner refuses what non-root users could replace"
    # check-config of the installed runner on copies of its configuration,
    # as root (runner/tests/qual-dropin.sh trusted-paths): the pinned verifier
    # placed in unsafe directories, a link into one, the configuration in
    # one, and a control case.
    if [ "$TARGET" = linux-system ]; then
        qroot dropin trusted-paths /usr/local/lib/hull-vm/hull-vm-runner > "$W/trusted.out" 2>&1
    else
        bash "$TDIR/qual-dropin.sh" trusted-paths /Library/Hull-VM/hull-vm-runner > "$W/trusted.out" 2>&1
    fi
    nt=0
    while IFS= read -r l; do case "$l" in
        PASS:*) nt=$((nt+1)); ok "${l#PASS: }";;
        FAIL:*) nt=$((nt+1)); bad "${l#FAIL: }";; esac; done < "$W/trusted.out"
    [ "$nt" = 7 ] && ok "all 7 trusted-path cases ran" || bad "trusted-path cases run" "$nt of 7: $(tail -2 "$W/trusted.out" | tr '\n' ' ')"
    ;;
esac

sec "grants cut live streams (revoke and expiry)"
hvy run "$W/pkg-stream" > "$W/run3.out" 2>/dev/null; R3=$(field run "$W/run3.out"); U3=$(field url "$W/run3.out")
hv allow "$R3" https://proof.ovh.net --ttl 5m >/dev/null
( fetch "${U3}stream?url=https://proof.ovh.net/files/1Gb.dat" > "$W/stream1.out" ) & fpid=$!; sleep 5
hv revoke "$R3" https://proof.ovh.net >> "$LOG"; wait "$fpid"   # only the fetch (a dev runner is a job too)
grep -q '"phase":"body"' "$W/stream1.out" && grep -q '"code":"io_error"' "$W/stream1.out" \
    && ok "revoke cut an in-flight stream: $(jq -c '{bytes,ms,error:.error.code}' "$W/stream1.out")" || bad "revoke cut stream" "$(cat "$W/stream1.out")"
hv allow "$R3" https://proof.ovh.net --ttl 8s >/dev/null
fetch "${U3}stream?url=https://proof.ovh.net/files/1Gb.dat" > "$W/stream2.out"
ms=$(jq -r .ms "$W/stream2.out")
[ "$(jq -r .error.code "$W/stream2.out")" = io_error ] && [ "$ms" -ge 7500 ] && [ "$ms" -le 9500 ] \
    && ok "expiry cut an in-flight stream at ${ms} ms of an 8 s grant" || bad "expiry cut stream" "$(cat "$W/stream2.out")"
hv logs "$R3" --tail 200 | grep -q '"reason":"expired","cancelled_streams":1' && ok "broker log: expired, 1 stream cancelled" || bad "broker expiry log"

sec "signature and trust failures stop before launch"
for c in "pkg-other:untrusted" "missing:missing" "tman:invalid" "tbin:invalid"; do
    d=${c%%:*}; want=${c##*:}
    hv check "$W/$d" > "$W/check-$d.out" 2>&1; crc=$?
    hvy run "$W/$d" > /dev/null 2>"$W/run-$d.err"; rrc=$?
    grep -qi "^signature    $want" "$W/check-$d.out" && [ $crc = 10 ] && [ $rrc = 10 ] \
        && ok "$d: $want; check rc 10, run refused rc 10" || bad "$d" "check=$crc run=$rrc $(grep -m1 '^signature' "$W/check-$d.out")"
done

if [ -n "${HULL_DEV:-}" ]; then
    sec "package built by a development Hull (no gethull.dev layer), trusted signer"
    hv check "$W/devh" > "$W/check-devh.out" 2>&1; crc=$?
    hvy run "$W/devh" > /dev/null 2>"$W/run-devh.err"; rrc=$?
    cat "$W/check-devh.out" >> "$LOG"
    grep -q 'dev_hull_build' "$W/check-devh.out" && grep -q 'development (non-release) Hull' "$W/check-devh.out" \
        && [ $crc = 10 ] && [ $rrc = 10 ] && ok "devh: invalid (dev_hull_build) with the reason in words; check rc 10, run refused rc 10" \
        || bad "devh" "check=$crc run=$rrc $(grep -m1 '^signature' "$W/check-devh.out")"
fi

sec "approval is bound to the reviewed artifact and policy"
# chg-a is reviewed; chg-b, the same app changed and re-signed, is what then runs.
rm -rf "${W:?}/chg"; cp -r "$W/chg-a" "$W/chg"
D=$(hv check "$W/chg" | awk '/^review /{print $2}')
rm -rf "${W:?}/chg"; cp -r "$W/chg-b" "$W/chg"
hv run "$W/chg" --approve "$D" > /dev/null 2>"$W/chg.err"; rc=$?
[ $rc = 5 ] && grep -q 'review changed since it was approved' "$W/chg.err" && ok "re-signed change after approval: refused before launch (CLI)" || bad "changed after approval" "rc=$rc"
SID=$(apix -d "{\"path\":\"$W/chg\"}" http://x/v1/stage | jq -r .stage_id)
r=$(apix -d "{\"stage_id\":\"$SID\",\"review_digest\":\"$D\"}" http://x/v1/runs)
[ "$(echo "$r" | jq -r .reason)" = review_stale ] && ok "the runner itself refuses the stale approval (review_stale)" || bad "runner stale" "$r"
D2=$(hv check "$W/pkg" --input "$W/data.csv" | awk '/^review /{print $2}')
echo "3,99" >> "$W/data.csv"
hv run "$W/pkg" --input "$W/data.csv" --approve "$D2" > /dev/null 2>&1; [ $? = 5 ] && ok "input changed after approval: refused" || bad "input changed"

sec "source tree: disposable build guest, local signing, review, launch"
hvy run "$W/src" > "$W/src.out" 2>"$W/src.err"; R4=$(field run "$W/src.out"); U4=$(field url "$W/src.out")
grep -q '^signature    trusted  qual-local-dev (local-dev)' "$W/src.out" && grep -q 'locally built and locally signed' "$W/src.out" \
    && ok "built and signed locally; reviewed as local-dev with the provenance note" || bad "source review" "$(tail -3 "$W/src.err")"
fetch "$U4" | grep -q hull-vm-sample && ok "locally built app answers at $U4" || bad "source app answers"
BID=$(grep -o 'built b-[0-9a-f]*' "$W/src.err" | cut -d' ' -f2)
left=0; for n in src-tree drives out-files vm-record.json; do [ -e "$STATE/builds/$BID/$n" ] && left=1; done
[ -n "$BID" ] && [ $left = 0 ] && [ -e "$STATE/builds/$BID/built" ] && ok "build $BID: intermediates removed, built/ kept" || bad "build intermediates" "$BID"

sec "teardown"
# Stop first: four live runs are the per-user limit (limits.max_runs_per_user).
for r in $R1 $R2 $R3 $R4; do hv stop "$r" >> "$LOG"; done
hvy run "$W/crash" > /dev/null 2>"$W/crash.err"; rc=$?
[ $rc = 12 ] && grep -q 'boom at startup' "$W/crash.err" && ok "failed startup: rc 12 with the app's own error in the log tail" || bad "failed startup" "rc=$rc"
hv logs "$R1" --tail 40 | grep -q 'hull-vm-init: powering off' && ok "stop: guest app got SIGTERM, guest powered off (guest exit path)" || bad "graceful stop"
hv logs "$R1" --tail 60 | grep -q 'stop requested by the host (control port)' \
    && ok "stop: delivered through the guest contract's control port (not the VMM's)" || bad "stop over the control port"
[ "$(vmm_count)" = 0 ] && ok "no VMM left" || bad "VMMs left" "$(vmm_count)"
for u in "$U1" "$U2" "$U3" "$U4"; do curl -s --max-time 2 "$u" >/dev/null && bad "listener still up: $u"; done; ok "all loopback listeners closed"
if [ "$TARGET" = linux-system ]; then
    jails_gone "teardown"
    [ "$(vm_cgroups)" = 0 ] && ok "per-VM cgroups removed (none left under vms/)" || bad "cgroups left" "$(ls "$VMSCG")"
    ledger_quiet "after teardown"
else
    left=0; for r in $R1 $R2 $R3 $R4; do [ -e "$VMROOTS/$r" ] && left=1; done
    [ $left = 0 ] && ok "VM work directories removed (backend-specific: vz)" || bad "VM work directories left"
    if [ -n "$SBX" ]; then
        # Removal renames a root into the provider's .trash (root's, 0700) and
        # a worker removes it there, off the event loop.
        for _ in $(seq 1 60); do [ -z "$(ls -A "$VMROOTS/.trash" 2>/dev/null)" ] && break; sleep 0.5; done
        tm=$(stat -f %Su:%Lp "$VMROOTS/.trash" 2>/dev/null)
        [ "$tm" = root:700 ] && [ -z "$(ls -A "$VMROOTS/.trash")" ] \
            && ok "removed roots finished on a worker (.trash root:700, empty)" || bad "removal through .trash" "$tm: $(ls -A "$VMROOTS/.trash" 2>&1 | head -3 | tr '\n' ' ')"
    fi
fi
hv status "$R1" | grep -q 'run_ended\|revoked\|expired' && ok "grants ended with the run" || bad "grants ended"

if [ "$TARGET" = macos-system ]; then
    sec "caller identity (other uids, run by root as each uid)"
    hvy run "$W/pkg" > "$W/run5.out" 2>/dev/null; R5=$(field run "$W/run5.out")
    G=$(dscl . -read /Groups/hull-vm PrimaryGroupID | awk '{print $2}')
    as() { # uid:gid cli-args: the CLI as that identity, with a state dir of its own
        local u=${1%%:*} g=${1##*:}; local st=/private/tmp/hv-as-$u
        rm -rf "$st"
        # (root's sudo rule does not allow an arbitrary -g, so drop privileges
        # directly; the state dir is made after the drop, as chown refuses
        # uids such as nobody's 4294967294; cwd / as the caller's is not readable;
        # HOME set, as 12345 has no user record to take one from)
        /usr/bin/python3 -I -c 'import os,sys; u,g=int(sys.argv[1]),int(sys.argv[2]); os.setgroups([]); os.setgid(g); os.setuid(u); os.chdir("/"); os.mkdir(sys.argv[4], 0o700); os.execve(sys.argv[3], [sys.argv[3]] + sys.argv[5:], {"HULL_STATE_DIR": sys.argv[4], "HOME": "/var/empty", "PATH": "/usr/bin:/bin"})' \
            "$u" "$g" "$CLI" "$st" $2 >/dev/null 2>>"$W/as.err"; echo "rc=$?"
        rm -rf "$st"
    }
    [ "$(as 12345:12345 status)" = rc=6 ] && ok "uid outside group hull-vm: the socket refuses it (rc 6)" || bad "outside group" "$(as 12345:12345 status)"
    [ "$(as 12345:$G status)" = rc=11 ] && ok "uid with the socket's gid but not a member: runner refuses (rc 11)" || bad "peercred check" "$(as 12345:$G status)"
    # Another caller in the group: nobody, whose own user record is all the
    # runner's check needs (with hull-vm as its primary gid here).
    other=$(( $(id -u nobody) & 0xffffffff )); echo "other caller: uid $other" >> "$LOG"   # id prints -2
    [ "$(as "$other:$G" "stop $R5")" = rc=4 ] && [ "$(as "$other:$G" "allow $R5 https://example.com")" = rc=4 ] \
        && ok "another member cannot see, stop or grant on this run (not_found)" || bad "ownership"
    hv status "$R5" | grep -q '^status       ready' && ok "the run is untouched" || bad "run untouched"
    hv stop "$R5" >/dev/null
elif [ "$TARGET" != linux-system ]; then
    sec "caller identity (other uids, via a container with only the runner socket)"
    na "caller identity" "system mode only: a dev runner serves its own uid, with no socket group"
elif [ -n "${QUAL_ROOT:-}" ] || command -v docker >/dev/null; then
    G=$(getent group hull-vm | cut -d: -f3)
    if [ -n "${QUAL_ROOT:-}" ]; then
        # The wrapper runs the installed CLI as UID:GID with no other groups.
        sec "caller identity (other uids, set by the qualification wrapper)"
        as() { local u=${1%%:*} g=${1##*:}; qroot as "$u" "$g" -- $2 2>&1 | tail -1; }
    else
        sec "caller identity (other uids, via a container with only the runner socket)"
        IMG=$(sed -n 's/^BASE_IMAGE=//p' "$SAMPLE/../guest/images/deps.lock")
        as() { docker run --rm -u "$1" -e HULL_STATE_DIR=/tmp/st -v /run/hull-vm:/run/hull-vm -v "$CLI":/hv:ro "$IMG" bash -c "mkdir -m700 -p /tmp/st; /hv $2; echo rc=\$?" 2>&1 | tail -1; }
    fi
    hvy run "$W/pkg" > "$W/run5.out" 2>/dev/null; R5=$(field run "$W/run5.out")
    [ "$(as 12345:12345 status)" = rc=6 ] && ok "uid outside group hull-vm: the socket refuses it (rc 6)" || bad "outside group"
    [ "$(as 12345:$G status)" = rc=11 ] && ok "uid with the socket's gid but not a member: runner refuses (rc 11)" || bad "peercred check"
    # Another caller in the group: any other local account (uid >= 1000), or
    # else nobody. Its own passwd entry is all the runner's check needs.
    other=$(getent passwd | awk -F: -v me="$(id -u)" '$3>=1000 && $3<60000 && $3!=me {print $3; exit}')
    [ -n "$other" ] || other=$(getent passwd nobody | cut -d: -f3)
    echo "other caller: uid $other" >> "$LOG"
    [ "$(as "$other:$G" "stop $R5")" = rc=4 ] && [ "$(as "$other:$G" "allow $R5 https://example.com")" = rc=4 ] \
        && ok "another member cannot see, stop or grant on this run (not_found)" || bad "ownership"
    hv status "$R5" | grep -q '^status       ready' && ok "the run is untouched" || bad "run untouched"
    hv stop "$R5" >/dev/null
fi

sec "guest jobs (hull-vm-jobs/1): hull test, hull build with an export, an output cap, a cancel ($VMM)"
# Every run is stopped by now: a job VM needs no headroom from them.
JH="Hull-VM-Protocol: hull-vm-jobs/1"
japix() { apix -H "$JH" "$@"; }
b64d() { if base64 --help 2>&1 | grep -q -- '-d'; then base64 -d; else base64 -D; fi; }
QOP=$(date +%s)-$$                             # ops are per caller and persist across suite runs
jwait() {  # jwait ID -> final job json in $W/job.json (up to 10 min)
    for _ in $(seq 600); do
        japix "http://x/v1/jobs/$1" > "$W/job.json"
        [ "$(jq -r .terminal "$W/job.json")" = true ] && return 0
        sleep 1
    done
    return 1
}
jreq() {  # jreq OP INPUT SUB LIMITS [EXTRA] -> a POST /v1/jobs body
    local extra='{}'
    [ -n "${5:-}" ] && extra=$5
    jq -nc --arg op "$1" --arg in "$2" --arg sub "$3" --argjson l "$4" \
        "{protocol:\"hull-vm-jobs/1\",op:\$op,profile:\"hull-build-test-v1\",input:\$in,program:\"hull\",argv:[\$sub,\".\"],
          env:{LANG:\"C.UTF-8\"},limits:\$l,mandatory:[\"wall_ms\"],on_output_limit:\"stop\"} + $extra"
}
jin() {  # jin OP LIMITS -> input id for $W/jfx
    japix -d "$(jq -nc --arg p "$W/jfx" --arg op "$1" --argjson l "$2" \
        '{protocol:"hull-vm-jobs/1",op:$op,path:$p,profile:"hull-build-test-v1",limits:$l,mandatory:["wall_ms"]}')" \
        http://x/v1/inputs | jq -r '.input // empty'
}
jout() { japix "http://x/v1/jobs/$1/output/$2?offset=0&max=262144" | jq -r .data | b64d; }
mkdir -p "$W/jfx" && cp -R "$SAMPLE/app.ts" "$SAMPLE/tests" "$W/jfx/"
caps=$(japix http://x/v1/jobs/capabilities)
{
    [ "$(echo "$caps" | jq -r '.profiles[0].jobs')" = true ] && [ "$(echo "$caps" | jq -r .host.guest_vm)" = true ] \
        && [ "$(echo "$caps" | jq -r '.profiles[0].image.sha256 | length')" = 64 ] \
        && [ "$(echo "$caps" | jq -r .limits.mem_mib.enforcement)" = host ] \
        && ok "jobs: capabilities: jobs in a guest VM, the build image named by digest, guest RAM host-enforced" || bad "jobs: capabilities" "$caps"
    # System installs pin the build image (vm.build_rootfs_sha256): the
    # advertised digest is the pin, and it is the installed image's.
    if [ "$TARGET" = linux-system ] || [ "$TARGET" = macos-system ]; then
        [ "$(echo "$caps" | jq -r '.profiles[0].image.sha256')" = "$(sha256_of /var/lib/hull-vm/images/build-rootfs.ext4)" ] \
            && ok "jobs: the advertised build image digest is the pin, the installed image's" || bad "jobs: image pin" "$(echo "$caps" | jq -c '.profiles[0].image')"
    fi
    L='{"wall_ms":300000}'
    JIN=$(jin "kvm-job-input-$QOP" "$L")
    [ -n "$JIN" ] && ok "jobs: input staged as the caller ($JIN)" || bad "jobs: input"

    # hull test . in a job guest.
    JA=$(japix -d "$(jreq "kvm-job-test-$QOP" "$JIN" test "$L")" http://x/v1/jobs | jq -r '.job // empty')
    jwait "$JA"
    [ "$(jq -r .state "$W/job.json")" = exited ] && [ "$(jq -r .exit_code "$W/job.json")" = 0 ] \
        && ok "jobs: hull test . in a guest exited 0 ($JA)" || bad "jobs: test job" "$(cat "$W/job.json")"
    jout "$JA" stdout | grep -q '3/3 tests passed' && ok "jobs: its stdout came back over the guest's vsock stream" \
        || bad "jobs: test output" "$(jout "$JA" stdout | head -c 300)"
    r=$(japix "http://x/v1/jobs/$JA/events?after=0")
    [ "$(echo "$r" | jq -r '[.events[] | select(.type=="state" or .type=="end") | .state // .type] | join(" ")')" = "admitted starting running end" ] \
        && [ "$(echo "$r" | jq -r '.events | map(.seq) == [range(1; length + 1)]')" = true ] \
        && [ "$(echo "$r" | jq -r '[.events[] | select(.type=="output")] | length > 0')" = true ] \
        && ok "jobs: events: dense seqs, its states, output, one end" || bad "jobs: events" "$r"

    # hull build . with the built app as an export.
    JB=$(japix -d "$(jreq "kvm-job-build-$QOP" "$JIN" build "$L" '{exports:["app"]}')" http://x/v1/jobs | jq -r '.job // empty')
    jwait "$JB"
    a=$(jq -c '[.artifacts[] | [.name, .state]]' "$W/job.json")
    [ "$(jq -r .state "$W/job.json")" = exited ] && [ "$(jq -r .exit_code "$W/job.json")" = 0 ] && [ "$a" = '[["app","exported"]]' ] \
        && ok "jobs: hull build . in a guest exited 0; app exported from the guest's ext4 drive ($JB)" || bad "jobs: build job" "$(cat "$W/job.json")"
    japix -D "$W/ah.txt" -o "$W/job-app" "http://x/v1/jobs/$JB/artifacts/app"
    want=$(jq -r '.artifacts[0].sha256' "$W/job.json"); got=$(sha256_of "$W/job-app" 2>/dev/null)
    [ -n "$want" ] && [ "$got" = "$want" ] && grep -qi "^x-hull-vm-sha256: $want" "$W/ah.txt" \
        && [ "$(head -c 4 "$W/job-app" | od -An -c | tr -d ' ')" = '177ELF' ] \
        && [ "$(bytes_of "$W/job-app")" = "$(jq -r '.artifacts[0].bytes' "$W/job.json")" ] \
        && ok "jobs: the artifact route serves the built ELF, its SHA-256 equal to the listed one" || bad "jobs: artifact" "$(head -5 "$W/ah.txt")"

    # An output cap: the first byte over it stops the guest.
    LO='{"wall_ms":300000,"stdout_bytes":8,"stderr_bytes":8}'
    JIN2=$(jin "kvm-job-input-cap-$QOP" "$LO")
    JC=$(japix -d "$(jreq "kvm-job-cap-$QOP" "$JIN2" test "$LO")" http://x/v1/jobs | jq -r '.job // empty')
    jwait "$JC"
    [ "$(jq -r .state "$W/job.json")" = output_limited ] && [ "$(jout "$JC" stdout | wc -c | tr -d ' ')" -le 8 ] \
        && ok "jobs: over an 8-byte cap: output_limited ($(jq -r .reason "$W/job.json")), exactly the cap kept" || bad "jobs: output cap" "$(cat "$W/job.json")"

    # A cancel while the guest runs.
    JD=$(japix -d "$(jreq "kvm-job-cancel-$QOP" "$JIN" build "$L")" http://x/v1/jobs | jq -r '.job // empty')
    for _ in $(seq 120); do [ "$(japix "http://x/v1/jobs/$JD" | jq -r .state)" = running ] && break; sleep 0.5; done
    r=$(japix -X POST -d "$(jq -nc --arg op "kvm-job-cancel-op-$QOP" '{protocol:"hull-vm-jobs/1",op:$op}')" "http://x/v1/jobs/$JD/cancel")
    jwait "$JD"
    [ "$(jq -r .state "$W/job.json")" = cancelled ] && ok "jobs: cancelled while running: cancelled" || bad "jobs: cancel" "$r $(cat "$W/job.json")"

    [ "$(vmm_count)" = 0 ] && ok "jobs: no VMM left after the jobs" || bad "jobs: VMMs left" "$(vmm_count)"
    if [ "$TARGET" = linux-system ]; then jails_gone "jobs"; else
    left=0; for j in $JA $JB $JC $JD; do [ -e "$(vm_root "$j")" ] && left=1; done
    [ $left = 0 ] && ok "jobs: their VM roots removed ($(vm_root '<job>'))" || bad "jobs: VM roots left"; fi
}

if [ -n "${RESTART:-}" ]; then
    sec "runner restart: runs end, no grant survives"
    hvy run "$W/pkg" > "$W/run6.out" 2>/dev/null; R6=$(field run "$W/run6.out"); U6=$(field url "$W/run6.out")
    hv allow "$R6" https://example.com --ttl 10m >/dev/null
    runner_restart
    [ "$(vmm_count)" = 0 ] && ok "VMM gone after restart" || bad "VMM after restart"
    curl -s --max-time 2 "$U6" >/dev/null && bad "loopback after restart" || ok "loopback gone after restart"
    hv status "$R6" | grep -qE 'run_ended|^grants' && ! hv status "$R6" | grep -q ' active ' && ok "no grant active after restart" || bad "grants after restart"
fi

# Qualification drop-ins (runner/tests/qual-dropin.sh, installed root-owned by the
# operator; through qroot): always removed again when this script ends.
DROPINS=""
undrop() {
    [ -n "$DROPINS" ] || return 0
    qroot dropin reset >> "$LOG" 2>&1; qroot restart; up; DROPINS=""
}
[ "$TARGET" = linux-system ] && trap undrop EXIT
hook_gone() { # a macOS runner restarted without its test variables
    if [ "$TARGET" = macos-system ]; then
        cmp -s "$PLIST" "$W/plist.orig" && ! launchctl print "system/$LABEL" | grep -q HULL_VM_TEST \
            && ok "test hook removed again (the original plist, reloaded)" || bad "test hook still set"
    else
        ok "test hook removed again (the dev runner restarted without it)"
    fi
}
gone_checks() { # run url vmm-pids what
    local left=0 p
    for p in $3; do kill -0 "$p" 2>/dev/null && left=1; done
    [ $left = 0 ] && [ "$(vmm_count)" = 0 ] && ok "$4: VMM gone" || bad "$4: VMM left" "$(pgrep -x "$VMM" | tr '\n' ' ')"
    curl -s --max-time 2 "$2" >/dev/null && bad "$4: loopback still up" || ok "$4: loopback gone"
    if [ "$TARGET" = linux-system ]; then
        jails_gone "$4"
        [ "$(vm_cgroups)" = 0 ] && ok "$4: per-VM cgroup removed (none left under vms/)" || bad "$4: cgroup left" "$(ls "$VMSCG")"
        ledger_quiet "$4"
    else
        [ ! -e "$VMROOTS/$1" ] && ok "$4: VM work directory removed (backend-specific: vz)" || bad "$4: VM work directory left"
    fi
}

if [ -n "${GUEST_EXIT:-}" ]; then
    sec "the app exits on its own after the run is ready (test hook: the guest init SIGKILLs it)"
    GE=${GUEST_EXIT_S:-20}
    if [ "$TARGET" != linux-system ]; then
        runner_restart HULL_VM_TEST_GUEST_EXIT_S="$GE"; hooked=1
    elif qroot dropin guest-exit "$GE" >> "$LOG" 2>&1; then
        DROPINS=1; qroot restart; up; hooked=1
    else
        hooked=0
    fi
    if [ "$hooked" = 1 ]; then
        hvy run "$W/pkg" > "$W/run9.out" 2>/dev/null; R9=$(field run "$W/run9.out"); U9=$(field url "$W/run9.out")
        hv status "$R9" | grep -q '^status       ready' && fetch "$U9" | grep -q hull-vm-sample \
            && ok "run $R9 ready and answering before the app exits" || bad "run ready before exit"
        hv allow "$R9" https://example.com --ttl 10m >/dev/null
        vmm=$(pgrep -x "$VMM" | tr '\n' ' ')
        st=""; for _ in $(seq 1 $((GE + 40))); do
            st=$(hv status "$R9" 2>/dev/null | awk '$1=="status"{print $2}'); [ "$st" = exited ] && break; sleep 1
        done
        hv status "$R9" > "$W/ge-status.out" 2>&1
        [ "$st" = exited ] && grep -q guest_exited "$W/ge-status.out" && ok "the runner saw it: run exited (guest_exited)" \
            || bad "run state after the app exited" "$st"
        hv logs "$R9" --tail 80 > "$W/ge-log.out" 2>&1
        grep -q 'test hook: SIGKILL to the app' "$W/ge-log.out" && grep -q 'app killed signal=9' "$W/ge-log.out" \
            && grep -q 'powering off' "$W/ge-log.out" && ok "in the guest: the app ended, the init powered off" \
            || bad "guest log" "$(tail -3 "$W/ge-log.out")"
        sleep 2; gone_checks "$R9" "$U9" "$vmm" "after the app exited"
        ! grep -q ' active ' "$W/ge-status.out" && ok "after the app exited: grants ended with the run" || bad "grant after exit"
        if [ "$TARGET" = linux-system ]; then
            undrop
            systemctl show hull-vm-runner -p Environment | grep -q HULL_VM_TEST && bad "test hook still set" || ok "test hook removed again"
        else
            runner_restart; hook_gone
        fi
    else
        bad "guest-exit drop-in: $QD (or QUAL_ROOT) not allowed by sudo -n (docs/runbook.md \"Qualify\")"
    fi
fi

if [ -n "${DUP_LABEL:-}" ]; then
    sec "two drives claim one label: the guest init refuses to boot (test hook)"
    if [ "$TARGET" != linux-system ]; then
        mark=$(wc -l < "$RLOG")
        runner_restart HULL_VM_TEST_DUP_LABEL=1; hooked=1
        tail -n +"$((mark + 1))" "$RLOG" | grep -q 'TEST HOOK: run guests get two drives' \
            && ok "the runner announces the hook at startup" || bad "hook not announced"
    elif qroot dropin dup-label >> "$LOG" 2>&1; then
        t0=$(date '+%Y-%m-%d %H:%M:%S')
        DROPINS=1; qroot restart; up; hooked=1
        qroot journal "$t0" 2>/dev/null | grep -q 'TEST HOOK: run guests get two drives' \
            && ok "the runner announces the hook at startup" || bad "hook not announced"
    else
        hooked=0
    fi
    if [ "$hooked" = 1 ]; then
        failed_ids() { hv status --json | python3 -c 'import json,sys; print(" ".join(sorted(r["run_id"] for r in json.load(sys.stdin) if r.get("status")=="failed")))'; }
        before=$(failed_ids)
        hvy run "$W/pkg" > "$W/dup.out" 2>"$W/dup.err"; rc=$?
        cat "$W/dup.err" >> "$LOG"
        [ $rc = 12 ] && ok "launch refused (rc 12)" || bad "launch with a duplicate label" "rc=$rc"
        grep -q 'no single drive labelled data: File exists' "$W/dup.err" \
            && ok "in the guest: no single drive labelled data: File exists (EEXIST)" \
            || bad "guest log" "$(tail -3 "$W/dup.err")"
        grep -q 'fatal: run volumes' "$W/dup.err" && ok "the init powered off before mounting /data" \
            || bad "init fatal line" "$(tail -3 "$W/dup.err")"
        sleep 2
        [ "$(vmm_count)" = 0 ] && ok "after the refusal: VMM gone" || bad "VMM left after the refusal"
        RD=$(comm -13 <(tr ' ' '\n' <<<"$before" | sort) <(failed_ids | tr ' ' '\n' | sort) | head -1)
        [ -n "$RD" ] && ok "the runner recorded the run as failed ($RD)" || bad "no failed run recorded"
        if [ "$TARGET" = linux-system ]; then
            jails_gone "after the refusal"
            [ "$(vm_cgroups)" = 0 ] && ok "after the refusal: per-VM cgroup removed (none left under vms/)" \
                || bad "cgroup left" "$(ls "$VMSCG")"
            ledger_quiet "after the refusal"
            undrop
            systemctl show hull-vm-runner -p Environment | grep -q HULL_VM_TEST && bad "test hook still set" || ok "test hook removed again"
        else
            [ -n "$RD" ] && [ ! -e "$VMROOTS/$RD" ] && ok "after the refusal: VM work directory removed (backend-specific: vz)" \
                || bad "VM work directory left" "$RD"
            na "after the refusal: jail and per-VM cgroup removed" "Linux jailer only; on macOS the VM root removal is checked above"
            runner_restart; hook_gone
        fi
    else
        bad "dup-label drop-in: $QD (or QUAL_ROOT) not allowed by sudo -n (docs/runbook.md \"Qualify\")"
    fi
fi

if [ -n "${CRASH:-}" ]; then
    # Twice. 1) The shipped unit (KillMode=mixed): when the main process dies,
    # systemd kills the rest of the service cgroup (the VMM) before the restart.
    # 2) With KillMode=process (REAPER=1, a qualification drop-in): systemd
    # leaves the VMM running, and the restarted runner must kill it itself
    # (reap_stale: pid plus /proc start time) and clean up. In both cases the
    # run is aborted and no grant is revived.
    crash_case() { # name expect(systemd|runner) out
        sec "runner crash ($1): SIGKILL with a run live; the stale VMM is killed by $2, nothing revived"
        hvy run "$W/pkg" > "$W/$3.out" 2>/dev/null; local R U old vmm t0 new jr by p
        R=$(field run "$W/$3.out"); U=$(field url "$W/$3.out")
        hv allow "$R" https://example.com --ttl 10m >/dev/null
        old=$(svc_pid); vmm=$(pgrep -x firecracker | tr '\n' ' ')
        echo "runner pid $old, VMM pids $vmm, run $R" >> "$LOG"
        t0=$(date '+%Y-%m-%d %H:%M:%S')
        KILL="systemctl kill --kill-whom=main --signal=SIGKILL hull-vm-runner"
        start_gap
        if ! qroot crash 2>/dev/null; then
            echo "  >> operator: run now on this host:  sudo $KILL" | tee -a "$LOG"
        fi
        new=""; for _ in $(seq 1 "${CRASH_WAIT:-600}"); do
            new=$(svc_pid); [ -n "$new" ] && [ "$new" != "$old" ] && hv status >/dev/null 2>&1 && break
            new=""; sleep 1
        done
        [ -n "$new" ] && ok "runner SIGKILLed (pid $old) and restarted by systemd (pid $new)" || bad "runner did not restart"
        sleep 2
        jr=$(qroot journal "$t0" 2>/dev/null)
        by=runner; for p in $vmm; do echo "$jr" | grep -q "Killing process $p (firecracker)" && by=systemd; done
        echo "stale VMM killed by: $by" >> "$LOG"
        if [ "$2" = runner ]; then
            [ "$by" = runner ] && echo "$jr" | grep -q '"vmms_killed":1' \
                && ok "systemd left the VMM; the restarted runner killed it (vmms_killed 1)" || bad "reaper" "by=$by"
        else
            [ "$by" = systemd ] && echo "$jr" | grep -q 'ended runs left by a previous runner' \
                && ok "systemd killed the VMM; the restarted runner ended the stale run" || bad "systemd kill" "by=$by"
        fi
        gone_checks "$R" "$U" "$vmm" "after the crash"
        hv status "$R" > "$W/$3-status.out" 2>&1
        grep -q 'aborted' "$W/$3-status.out" && grep -q 'runner_restarted' "$W/$3-status.out" && ! grep -q ' active ' "$W/$3-status.out" \
            && ok "run aborted (runner_restarted), no grant revived" || bad "run state after crash" "$(head -5 "$W/$3-status.out")"
        echo "$jr" | grep -E 'SIGKILL|firecracker|Killing|left-over|previous runner' >> "$LOG"
    }
    dev_crash() { # the dev runner: SIGKILL it; the restarted runner must kill the stale VMM
        sec "runner crash (dev runner SIGKILL): SIGKILL with a run live; the stale VMM is killed by runner, nothing revived"
        hvy run "$W/pkg" > "$W/crash-dev.out" 2>/dev/null; local R U old vmm mark
        R=$(field run "$W/crash-dev.out"); U=$(field url "$W/crash-dev.out")
        hv allow "$R" https://example.com --ttl 10m >/dev/null
        old=$(cat "$W/runner.pid"); vmm=$(pgrep -x "$VMM" | tr '\n' ' ')
        echo "runner pid $old, VMM pids $vmm, run $R" >> "$LOG"
        kill -KILL "$old"; sleep 1
        mark=$(wc -l < "$W/runner.log")
        runner_start
        ok "runner SIGKILLed (pid $old) and started again (pid $(cat "$W/runner.pid"))"
        sleep 2
        tail -n +"$((mark + 1))" "$W/runner.log" | grep -q '"vmms_killed":1' \
            && ok "the restarted runner killed the stale VMM itself (vmms_killed 1)" || bad "reaper" "$(tail -3 "$W/runner.log")"
        gone_checks "$R" "$U" "$vmm" "after the crash"
        hv status "$R" > "$W/crash-dev-status.out" 2>&1
        grep -q 'aborted' "$W/crash-dev-status.out" && grep -q 'runner_restarted' "$W/crash-dev-status.out" && ! grep -q ' active ' "$W/crash-dev-status.out" \
            && ok "run aborted (runner_restarted), no grant revived" || bad "run state after crash" "$(head -5 "$W/crash-dev-status.out")"
    }
    launchd_crash() { # the LaunchDaemon: SIGKILL the runner; launchd restarts it
        sec "runner crash (launchd, SIGKILL): with a run live; the stale VMM is killed, nothing revived"
        hvy run "$W/pkg" > "$W/crash-ld.out" 2>/dev/null; local R U old vmm mark new by
        R=$(field run "$W/crash-ld.out"); U=$(field url "$W/crash-ld.out")
        hv allow "$R" https://example.com --ttl 10m >/dev/null
        old=$(svc_pid); vmm=$(pgrep -x "$VMM" | tr '\n' ' ')
        echo "runner pid $old, VMM pids $vmm, run $R" >> "$LOG"
        mark=$(wc -l < "$RLOG")
        launchctl kill SIGKILL "system/$LABEL"
        new=""; for _ in $(seq 1 120); do
            new=$(svc_pid); [ -n "$new" ] && [ "$new" != "$old" ] && hv status >/dev/null 2>&1 && break
            new=""; sleep 1
        done
        [ -n "$new" ] && ok "runner SIGKILLed (pid $old) and restarted by launchd (pid $new)" || bad "runner did not restart"
        sleep 2
        tail -n +"$((mark + 1))" "$RLOG" > "$W/crash-ld.log"; cat "$W/crash-ld.log" >> "$LOG"
        if grep -q '"vmms_killed":[1-9]' "$W/crash-ld.log"; then by=runner; else by=launchd; fi
        echo "stale VMM killed by: $by" >> "$LOG"
        grep -q 'ended runs left by a previous runner' "$W/crash-ld.log" \
            && ok "the restarted runner ended the stale run (stale VMM killed by $by)" || bad "stale run" "$(tail -3 "$W/crash-ld.log")"
        gone_checks "$R" "$U" "$vmm" "after the crash"
        hv status "$R" > "$W/crash-ld-status.out" 2>&1
        grep -q 'aborted' "$W/crash-ld-status.out" && grep -q 'runner_restarted' "$W/crash-ld-status.out" && ! grep -q ' active ' "$W/crash-ld-status.out" \
            && ok "run aborted (runner_restarted), no grant revived" || bad "run state after crash" "$(head -5 "$W/crash-ld-status.out")"
    }
    if [ "$TARGET" = macos-system ]; then
        launchd_crash
        na "runner crash under systemd (KillMode=mixed, KillMode=process)" "Linux system install only; launchd has no KillMode"
    elif [ "$TARGET" != linux-system ]; then
        dev_crash
        na "runner crash under systemd (KillMode=mixed, KillMode=process)" "Linux system install only"
    else
        crash_case "shipped unit, KillMode=mixed" systemd crash1
    fi
    if [ "$TARGET" = linux-system ] && [ -n "${REAPER:-}" ]; then
        if qroot dropin reaper >> "$LOG" 2>&1; then
            DROPINS=1
            crash_case "KillMode=process drop-in" runner crash2
            undrop
        else
            bad "reaper drop-in: $QD (or QUAL_ROOT) not allowed by sudo -n (docs/runbook.md \"Qualify\")"
        fi
    fi
    if [ "$TARGET" = linux-system ]; then
        sec "slot ledger: recovery run twice is the same (#74 item 2b)"
        # Two restarts with nothing live: each start reconciles the ledger again;
        # nothing migrates again, nothing is fenced, nothing is released twice.
        before=$(ledger '.ledger | {slot_count, used, ambiguous, fenced}')
        for i in 1 2; do
            t=$(date '+%Y-%m-%d %H:%M:%S'); t0=$(date +%s%N); qroot restart; up; el=$(( ($(date +%s%N) - t0) / 1000000 ))
            # The reconcile reads the process table once, not once per slot
            # (O(slots x processes) took 2-5 s here before it served).
            [ "$el" -le 3000 ] && ok "restart $i: serving $el ms after the restart (the ledger reconciled)" \
                || bad "restart $i: slow to serve" "$el ms"
            for _ in $(seq 1 30); do hv status >/dev/null 2>&1 && break; sleep 1; done
            lj=$(qroot journal "$t" 2>/dev/null | grep -E '"slot_count"' | tail -1)
            echo "restart $i: $lj" >> "$LOG"
            grep -q '"migrated":0' <<<"$lj" && grep -q '"ambiguous":0' <<<"$lj" \
                && ok "restart $i: the ledger reopened, no migration, nothing ambiguous" || bad "restart $i: ledger start" "$lj"
        done
        after=$(ledger '.ledger | {slot_count, used, ambiguous, fenced}')
        [ "$before" = "$after" ] && ok "recovery twice: the same ledger ($after)" || bad "recovery twice" "$before then $after"
        ledger_quiet "after two recoveries"
        na "slot ledger: the §9 rollback procedure and the ledger admin commands (drain, status --require-empty, release)" \
            "root-only in system mode, and qual-root.sh has no ledger command (adding one changes the hosts' root helper)"
        na "slot ledger: uncertain or failed termination, unavailable probes, stale completions, write failures" \
            "fault injection: test-only hooks, absent from a release build (unit tests and e2e_process.sh cover them)"
    fi
    # Jobs: the runner SIGKILLed with a job's result on its out drive, which is
    # in the job's VM root. The restarted runner keeps the drive from the sweep
    # (HvKeep) and recovers the result from it. A hold hook opens the window:
    # the qualification drop-in (linux-system), the plist (macos-system) or the
    # dev runner's environment.
    jhook_on() { # job-hold|export-hold
        local v=HULL_VM_TEST_JOB_HOLD_S; [ "$1" = export-hold ] && v=HULL_VM_TEST_EXPORT_HOLD_S
        if [ "$TARGET" = linux-system ]; then
            qroot dropin "$1" 40 >> "$LOG" 2>&1 || return 1
            DROPINS=1; qroot restart; up
        else
            runner_restart "$v=40"
        fi
    }
    jhook_off() {
        if [ "$TARGET" = linux-system ]; then
            undrop
            systemctl show hull-vm-runner -p Environment | grep -q HULL_VM_TEST && bad "test hook still set" || ok "test hook removed again"
        else
            runner_restart; hook_gone
        fi
    }
    jcrash() { # SIGKILL the runner; until a new one answers. Prints how it came back.
        local old new
        case "$TARGET" in
            linux-system)
                old=$(svc_pid); start_gap
                qroot crash 2>/dev/null || echo "  >> operator: run now on this host:  sudo systemctl kill --kill-whom=main --signal=SIGKILL hull-vm-runner" >> "$LOG" ;;
            macos-system) old=$(svc_pid); launchctl kill SIGKILL "system/$LABEL" ;;
            *) old=$(cat "$W/runner.pid"); kill -KILL "$old"; sleep 1; runner_start; echo "started again (pid $(cat "$W/runner.pid"))"; return 0 ;;
        esac
        for _ in $(seq 1 "${CRASH_WAIT:-600}"); do
            new=$(svc_pid); [ -n "$new" ] && [ "$new" != "$old" ] && hv status >/dev/null 2>&1 && { echo "restarted by the service manager (pid $old -> $new)"; return 0; }
            sleep 1
        done
        return 1
    }
    jlog_since() { # MARK: the runner's log since then (journal on Linux, the log file elsewhere)
        if [ "$TARGET" = linux-system ]; then qroot journal "$1" 2>/dev/null; else tail -n +"$1" "$RLOG"; fi
    }
    job_crash() { # hook(job-hold|export-hold) sub extra name
        sec "runner crash ($4): SIGKILL with a job's result on its drive; recovered from the kept drive"
        if ! jhook_on "$1"; then
            if [ "$TARGET" = linux-system ]; then
                bad "$1 drop-in: $QD (or QUAL_ROOT) not allowed, or too old (reinstall it: docs/runbook.md \"Qualify\")"
            else
                bad "$1 hook: the runner did not come back with it set"
            fi
            return
        fi
        local L='{"wall_ms":300000}' in id t0 jr s how want=running
        [ "$1" = export-hold ] && want=exporting
        in=$(jin "kvm-jc-in-$1-$QOP" "$L")
        id=$(japix -d "$(jreq "kvm-jc-$1-$QOP" "$in" "$2" "$L" "$3")" http://x/v1/jobs | jq -r '.job // empty')
        # Held: its VMM is gone, and for job-hold the guest has run (stdout
        # written): a job is running from the moment its wrapper starts,
        # before the VMM is exec'd, so "running, no VMM" alone can be a job
        # still starting. exporting comes only after the guest exited.
        local o=1
        for _ in $(seq 240); do
            japix "http://x/v1/jobs/$id" > "$W/jh.json"
            s=$(jq -r .state "$W/jh.json")
            [ "$want" = running ] && o=$(jq -r '.output.stdout.bytes // 0' "$W/jh.json")
            [ "$s" = "$want" ] && [ "$o" -gt 0 ] && [ "$(vmm_count)" = 0 ] && break
            sleep 0.5
        done
        [ "$s" = "$want" ] && [ "$o" -gt 0 ] && [ "$(vmm_count)" = 0 ] && ok "job $id held ($s, its guest exited, its VMM gone)" || bad "job not held" "$s"
        if [ "$TARGET" = linux-system ]; then t0=$(date '+%Y-%m-%d %H:%M:%S'); else t0=$(( $(wc -l < "$RLOG") + 1 )); fi
        how=$(jcrash) && ok "runner SIGKILLed and $how" || bad "runner did not restart"
        jwait "$id"
        if [ "$1" = job-hold ]; then
            [ "$(jq -r .state "$W/job.json")" = exited ] && [ "$(jq -r .exit_code "$W/job.json")" = 0 ] && [ "$(jq -r .recovered "$W/job.json")" = true ] \
                && ok "jobs: exited 0, recovered from the kept drive" || bad "jobs: recovered state" "$(cat "$W/job.json")"
        else
            [ "$(jq -r .state "$W/job.json")" = exited ] && [ "$(jq -r .recovered "$W/job.json")" = true ] \
                && [ "$(jq -c '[.artifacts[] | [.name, .state]]' "$W/job.json")" = '[["app","exported"]]' ] \
                && ok "jobs: exited, recovered, app exported by recovery" || bad "jobs: recovered exports" "$(cat "$W/job.json")"
            japix -o "$W/jc-app" "http://x/v1/jobs/$id/artifacts/app"
            [ "$(sha256_of "$W/jc-app")" = "$(jq -r '.artifacts[0].sha256' "$W/job.json")" ] \
                && [ "$(head -c 4 "$W/jc-app" | od -An -c | tr -d ' ')" = '177ELF' ] \
                && ok "jobs: the recovered artifact is the ELF, its SHA-256 the listed one" || bad "jobs: recovered artifact"
        fi
        jr=$(jlog_since "$t0")
        echo "$jr" | grep -q 'out drive was not kept' && bad "jobs: the runner logged a drive not kept" || ok "jobs: no drive left unkept"
        if [ "$TARGET" = linux-system ]; then
            [ "$(vmm_count)" = 0 ] && ok "jobs: no VMM" || bad "jobs: VMM left"; jails_gone "jobs (recovered)"
        else
            [ "$(vmm_count)" = 0 ] && [ ! -e "$(vm_root "$id")" ] && ok "jobs: no VMM, its VM root removed" || bad "jobs: VMM or VM root left"
        fi
        echo "$jr" | grep -E 'previous runner|out drive|result' >> "$LOG"
        jhook_off
    }
    job_crash job-hold test "" "job, before its result was recorded"
    job_crash export-hold build '{exports:["app"]}' "job, while exporting"
fi

if [ "$NA" -gt 0 ]; then echo "== $PASS passed, $FAIL failed, $NA not applicable to $TARGET" | tee -a "$LOG"
else echo "== $PASS passed, $FAIL failed" | tee -a "$LOG"; fi
[ "$FAIL" -eq 0 ]
