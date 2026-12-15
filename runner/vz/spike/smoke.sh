#!/usr/bin/env bash
# smoke.sh - SPIKE (Milestone 3, step 0): one VM's life under a given
# confinement of the hull-vm-vz helper, with a dev runner. Not production
# code: see docs/proposals/2026-12-15-macos-confinement.md.
#
# usage: smoke.sh PHASE
#   PHASE  dev-sbx   as the user: the helper under sandbox-exec and the profile
#          root-uid  as root: the helper as an accountless uid (hvsbx-0)
#          root-sbx  as root: that uid, and the profile (hvsbx-1)
#          acct-uid  as root: a hidden _hvspike* pool account (hvsbx-a0)
#          acct-sbx  as root: that account, and the profile (hvsbx-a1)
# Needs T, the spike directory:
#   dev-sbx:     T/sbx-dev.sh, T/probe, T/hvsbx.sb
#   root phases: T/sbin (root-owned): hvsbx-0, hvsbx-1, hvsbx-probe-0/1,
#                probe, hull-vm-vz, hvsbx.sb
#   T/w: a work dir prepared with e2e_kvm.sh SETUP_ONLY=1 on aarch64 Linux.
# And RUNNER, HELPER (logged), CLI, HULL, IMAGES, E2FS.
#
# Checks: boot (the app answers through ingress: host-initiated vsock), the
# broker (guest-initiated vsock: denied, granted, revoked), the live helper's
# uid and sandbox, the negative probes under the same confinement, stop
# (control port; the helper exits; the run root is removed). Sandbox denials
# seen during the phase are written to T/denials-PHASE.log.
# SPDX-License-Identifier: AGPL-3.0-or-later
set -u
PHASE=${1:?usage: smoke.sh dev-sbx|root-uid|root-sbx|acct-uid|acct-sbx}
T=${T:?}; RUNNER=${RUNNER:?}; HELPER=${HELPER:?}; CLI=${CLI:?}; HULL=${HULL:?}; IMAGES=${IMAGES:?}; E2FS=${E2FS:?}
W=$T/w; R=$T/run-$PHASE; LOG=$T/smoke-$PHASE.log
case "$PHASE" in
    dev-sbx)  [ "$(id -u)" != 0 ] || { echo "dev-sbx runs as the user"; exit 2; }
              VZBIN=$T/sbx-dev.sh; WANT_UID=$(id -u); WANT_SBX=1
              probe_confined() { local root=$1; shift
                  sandbox-exec -f "$T/hvsbx.sb" -D RUN_ROOT="$root" -D HELPER="$T/probe" "$T/probe" "$root/vz.json" "$@"; } ;;
    root-uid) [ "$(id -u)" = 0 ] || { echo "root-uid runs as root"; exit 2; }
              VZBIN=$T/sbin/hvsbx-0; WANT_UID=7100-7115; WANT_SBX=0
              probe_confined() { local root=$1; shift; "$T/sbin/hvsbx-probe-0" "$root/vz.json"; } ;;
    root-sbx) [ "$(id -u)" = 0 ] || { echo "root-sbx runs as root"; exit 2; }
              VZBIN=$T/sbin/hvsbx-1; WANT_UID=7100-7115; WANT_SBX=1
              probe_confined() { local root=$1; shift; "$T/sbin/hvsbx-probe-1" "$root/vz.json"; } ;;
    acct-uid) [ "$(id -u)" = 0 ] || { echo "acct-uid runs as root"; exit 2; }
              VZBIN=$T/sbin/hvsbx-a0; WANT_UID=7100-7115; WANT_SBX=0
              probe_confined() { local root=$1; shift; "$T/sbin/hvsbx-probe-a0" "$root/vz.json"; } ;;
    acct-sbx) [ "$(id -u)" = 0 ] || { echo "acct-sbx runs as root"; exit 2; }
              VZBIN=$T/sbin/hvsbx-a1; WANT_UID=7100-7115; WANT_SBX=1
              probe_confined() { local root=$1; shift; "$T/sbin/hvsbx-probe-a1" "$root/vz.json"; } ;;
    *) echo "unknown phase $PHASE"; exit 2 ;;
esac
# The root wrapper's argv is fixed (<root>/vz.json), so the probes read their
# arguments from <probe root>/probe-args there.
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  PASS: $1" | tee -a "$LOG"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL: $1 ${2:+(got: $2)}" | tee -a "$LOG"; }
note() { echo "  # $1" | tee -a "$LOG"; }
field() { awk -v k="$1" '$1==k{print $2}' "$2"; }
fetch() { curl -s --max-time 60 "$1"; }
# The CLI is a Hull app: its state directory must have no ancestor owned by
# another user (so it lives outside T, which the user owns) and must not
# contain ~/.hull (so HOME is a sibling). The same layout in every phase.
CB=/private/tmp/hvs-cli-$PHASE; CL=$CB/state
export HULL_STATE_DIR=$CL HULL_VM_RUNNER=dev HOME=$CB/home

rm -rf "$R" "$CB"; mkdir -p "$R" "$CL" "$CB/home"; chmod 700 "$CB" "$CL"
cp "$W/cli-state/dev.key" "$W/cli-state/dev.pub" "$CL/"
# A root runner trusts only root-owned host files (hv_check_host_file).
cp "$W/trust.json" "$R/trust.json"; chmod 644 "$R/trust.json"
: > "$LOG"
{ echo "# spike $PHASE $(date -u +%FT%TZ) macOS $(sw_vers -productVersion) $(uname -m) as uid $(id -u)"
  echo "# runner $(shasum -a 256 "$RUNNER" | cut -c1-16)  helper $(shasum -a 256 "$HELPER" | cut -c1-16)  vm.vz $VZBIN"
  echo "# profile $(shasum -a 256 "$( [ "$PHASE" = dev-sbx ] && echo "$T/hvsbx.sb" || echo "$T/sbin/hvsbx.sb")" | cut -c1-16)"
  ( cd "$IMAGES" && shasum -a 256 vmlinux rootfs.ext4 | cut -c1-16 | tr '\n' ' ' ); echo; } >> "$LOG"
printf '{"default_grant_ttl_s":300,"max_grant_ttl_s":3600,"deny_hosts":[],"allow_input":true}\n' > "$R/policy.json"
cat > "$R/runner.json" <<CFG
{"mode":"dev","state_dir":"$R/state","socket":"$CL/runner.sock","trust_file":"$R/trust.json",
 "policy_file":"$R/policy.json","hull":"$HULL",
 "vm":{"backend":"vz","isolation":"none","kernel":"$IMAGES/vmlinux","rootfs":"$IMAGES/rootfs.ext4",
       "build_rootfs":"$IMAGES/build-rootfs.ext4","boot_timeout_s":60,"vz":{"binary":"$VZBIN"},
       "ext4":{"mkfs":"$E2FS/mkfs.ext4","debugfs":"$E2FS/debugfs"}}}
CFG
log stream --style compact --predicate 'sender == "Sandbox"' > "$T/denials-$PHASE.raw" 2>&1 & LPID=$!
"$RUNNER" --config "$R/runner.json" serve >> "$R/runner.log" 2>&1 & RPID=$!
cleanup() { kill -TERM "$RPID" 2>/dev/null; for _ in $(seq 1 100); do kill -0 "$RPID" 2>/dev/null || break; sleep 0.1; done
            kill "$LPID" 2>/dev/null; [ -n "${LST:-}" ] && kill "$LST" 2>/dev/null; true; }
trap cleanup EXIT
for _ in $(seq 1 100); do curl -s --unix-socket "$CL/runner.sock" http://x/v1/health >/dev/null 2>&1 && break; sleep 0.1; done

echo "== boot and ingress (host-initiated vsock)" | tee -a "$LOG"
printf 'y\ny\n' | "$CLI" run "$W/pkg" > "$R/run.out" 2>"$R/run.err"
RUN=$(field run "$R/run.out"); U=$(field url "$R/run.out")
case "$U" in http://127.0.0.1:*) ok "launched $RUN at $U";;
    *) bad "launch" "$(tail -3 "$R/run.err"; tail -5 "$R/runner.log")"
       echo "== launch failed: the phase stops here; $PASS passed, $FAIL failed" | tee -a "$LOG"; exit 1;; esac
fetch "$U" | grep -q hull-vm-sample && ok "the app answers through ingress" || bad "app answers"
P=${U##*:}; P=${P%/}

echo "== the live helper" | tee -a "$LOG"
HP=$(pgrep -x hull-vm-vz | head -1)
HU=$(ps -o uid= -p "$HP" 2>/dev/null | tr -d ' ')
HS=$("$T/probe" --sandboxed "$HP" 2>/dev/null)
note "helper pid $HP uid $HU sandboxed $HS"
case "$WANT_UID" in *-*) [ "$HU" -ge 7100 ] && [ "$HU" -le 7115 ] && ok "helper runs as per-run uid $HU" || bad "helper uid" "$HU";;
    *) [ "$HU" = "$WANT_UID" ] && ok "helper runs as uid $HU" || bad "helper uid" "$HU";; esac
[ "$HS" = "$WANT_SBX" ] && ok "helper sandboxed: $HS (expected $WANT_SBX)" || bad "helper sandbox state" "$HS"
VR=$R/state/vms/$RUN
note "run root $(ls -ld "$VR" | awk '{print $1, $3, $4}')"

echo "== the broker (guest-initiated vsock)" | tee -a "$LOG"
F="${U}fetch?url=https://example.com/"
fetch "$F" | grep -q '"ok":false' && ok "denied before a grant" || bad "denied before grant"
"$CLI" allow "$RUN" https://example.com --ttl 5m >/dev/null && fetch "$F" | grep -q '"status":200' && ok "HTTPS through the broker during a grant" || bad "broker allowed" "$(fetch "$F" | head -c 300)"
"$CLI" revoke "$RUN" https://example.com >/dev/null && fetch "$F" | grep -q '"ok":false' && ok "denied after revoke" || bad "denied after revoke"

echo "== negative probes, under the same confinement" | tee -a "$LOG"
PR=$T/probe-root-$PHASE; rm -rf "$PR"; mkdir -p "$PR"; echo '{}' > "$PR/vz.json"
printf 'k' > "$PR/vmlinux"; printf 'r' > "$PR/rootfs.ext4"; chmod 644 "$PR/vmlinux" "$PR/rootfs.ext4"
echo "HOST-ONLY SECRET" > "$T/host-secret.txt"; chmod 644 "$T/host-secret.txt"
mkdir -p "$T/outside"; chmod 777 "$T/outside"
python3 -c 'import socket,sys,time; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(8); time.sleep(300)' "$PR/v.sock_1080" & LST=$!
sleep 0.5
ARGS=("$VR" "$T/host-secret.txt" "$T/outside" "$CL/runner.sock" "$P")
printf '%s\n' "${ARGS[@]}" > "$PR/probe-args"; chmod 644 "$PR/probe-args"
probe_confined "$PR" "${ARGS[@]}" > "$T/probe-$PHASE.out" 2>&1; prc=$?
cat "$T/probe-$PHASE.out" >> "$LOG"
if [ "$WANT_SBX" = 1 ]; then
    [ $prc = 0 ] && ok "every probe as expected ($(grep -c '^PASS' "$T/probe-$PHASE.out") checks)" || bad "probes" "$prc failed: $(grep '^FAIL' "$T/probe-$PHASE.out" | tr '\n' ';')"
else  # uid only: the probes' expectations are the sandbox's; record what the uid alone stops
    grep -q '^# probe uid=71[01][0-9] ' "$T/probe-$PHASE.out" && ok "probe ran as a per-run uid" || bad "probe uid" "$(head -1 "$T/probe-$PHASE.out")"
    note "uid only (information, not a check): $prc of the sandbox's expectations not met by the uid alone"
fi
kill "$LST" 2>/dev/null; LST=

echo "== stop" | tee -a "$LOG"
"$CLI" stop "$RUN" > /dev/null 2>&1
for _ in $(seq 1 150); do kill -0 "$HP" 2>/dev/null || break; sleep 0.2; done
kill -0 "$HP" 2>/dev/null && bad "helper still running 30 s after stop" || ok "helper exited after stop"
grep -q "\"run\":\"$RUN\".*\"stopped\"\|stopped.*$RUN" "$R/runner.log" && note "runner logged the stop"
for _ in $(seq 1 50); do [ -e "$VR" ] || break; sleep 0.2; done
[ -e "$VR" ] && bad "run root still present" || ok "run root removed"
[ -z "$(lsof -nP -iTCP:"$P" -sTCP:LISTEN 2>/dev/null)" ] && ok "ingress listener closed" || bad "ingress still listening"
if [ "$HU" != "$(id -u)" ] && [ -n "$HU" ]; then
    sleep 2
    left=$(ps -axo uid=,comm= | awk -v u="$HU" '$1==u{print $2}' | xargs -n1 basename 2>/dev/null | sort | tr '\n' ' ')
    note "after stop, still running as uid $HU: ${left:-nothing}"
    if [ "$(id -u)" = 0 ]; then
        launchctl bootout "user/$HU" >> "$LOG" 2>&1; sleep 2
        left=$(ps -axo uid=,comm= | awk -v u="$HU" '$1==u{print $2}' | tr '\n' ' ')
        [ -z "$left" ] && ok "launchctl bootout user/$HU: nothing left running as the uid" || bad "processes left after bootout" "$left"
    fi
fi

cleanup; trap - EXIT
grep -E 'hull-vm-vz|probe|sandbox-exec' "$T/denials-$PHASE.raw" | sed -E 's/^[0-9-]+ [0-9:.]+ +//' | sort | uniq -c | sort -rn > "$T/denials-$PHASE.log"
note "sandbox denials (helper and probe; counts): $(wc -l < "$T/denials-$PHASE.log" | tr -d ' ') distinct, in denials-$PHASE.log"
echo "== $PASS passed, $FAIL failed" | tee -a "$LOG"
exit $FAIL
