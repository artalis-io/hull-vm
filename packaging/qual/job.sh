#!/usr/bin/env bash
# job.sh - QUALIFICATION HOSTS ONLY: one automated KVM qualification, run as
# hvqual by .github/workflows/kvm-qual.yml on a just-in-time runner
# (docs/proposals/2026-12-18-kvm-qualification-automation.md, §2 and §5).
#
# usage: job.sh WORK     WORK/src: a checkout of the candidate commit;
#                        WORK/ctl: this workflow's own commit
#   env: RELEASE_RUN     the release workflow run that built the candidate
#        CANDIDATE_SHA   that run's commit
#        GH_TOKEN        the job's token (actions: read, attestations: read)
#
# The suite and sample come from the candidate when its suite has the QUAL_ROOT
# mode, else from the workflow's commit (older candidates); the summary says
# which. The binaries always come from the candidate's attested bundle.
#
# Everything it does is logged to the run's evidence directory on the host,
# /var/lib/hull-vm-qual/runs/<run>-<attempt>-<arch>/. Only the summary is
# printed, because job logs are public: it holds the commit, digests, counts
# and refs, nothing taken from the host, and the job fails if it would name the
# host or a home directory.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -uo pipefail
umask 022   # Hull refuses group-writable key, cache and build directories
exec </dev/null
export LC_ALL=C
W=${1:?usage: job.sh WORK}
: "${RELEASE_RUN:?}" "${CANDIDATE_SHA:?}" "${GH_TOKEN:?}" "${GITHUB_RUN_ID:?}" "${GITHUB_RUN_ATTEMPT:?}"
[[ "$RELEASE_RUN" =~ ^[0-9]{1,20}$ ]] && [[ "$CANDIDATE_SHA" =~ ^[0-9a-f]{40}$ ]] || { echo "bad inputs"; exit 2; }
QR=/usr/local/lib/hull-vm-qual/qual-root GH=/usr/local/lib/hull-vm-qual/gh
REPO=artalis-io/hull-vm A=$(uname -m)
E=/var/lib/hull-vm-qual/runs/$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT-$A
mkdir -p "$E" && chmod 700 "$E" || exit 1
HOSTNAME_REAL=$(cat /proc/sys/kernel/hostname 2>/dev/null; cat /etc/hostname 2>/dev/null)
exec 3>&1 >"$E/job.log" 2>&1
set -x
S=$E/summary; : > "$S"
sum() { printf '%s\n' "$*" >> "$S"; }
finish() { # RC
    set +x
    local rc=$1 h
    for h in $HOSTNAME_REAL; do
        [ -n "$h" ] && grep -qiF -- "$h" "$S" && { : > "$S"; sum "summary withheld: it named the host"; rc=1; }
    done
    grep -qF /home/ "$S" && { : > "$S"; sum "summary withheld: it named a home directory"; rc=1; }
    [ "$rc" = 0 ] && sum "RESULT: PASS" || sum "RESULT: FAIL"
    cat "$S" >&3
    exit "$rc"
}
fail() { sum "FAILED: $*"; finish 1; }
dig() { sha256sum "$1" | cut -d' ' -f1; }

sum "# hull-vm KVM qualification, linux-$A ($(uname -r | cut -d- -f1))"
sum "candidate $CANDIDATE_SHA (release run $RELEASE_RUN)"
[ "$(git -C "$W/src" rev-parse HEAD)" = "$CANDIDATE_SHA" ] || fail "the checkout is not the candidate"
# The suite's tree.
if grep -q 'QUAL_ROOT' "$W/src/runner/tests/e2e_kvm.sh"; then Q=$W/src; sum "suite from the candidate"
else Q=$W/ctl; sum "suite from $(git -C "$Q" rev-parse HEAD) (the candidate's has no QUAL_ROOT mode)"; fi
id -nG | tr ' ' '\n' | grep -qxE 'sudo|docker|adm|wheel' && fail "the runner account has a privileged group"

# 1. The release run's files and their attestation bundles.
"$GH" run download "$RELEASE_RUN" -R "$REPO" -p 'release-*' -D "$W/dl" || fail "download of the release run's files"
D=$(find "$W/dl" -mindepth 1 -maxdepth 1 -type d -name 'release-*' | head -1)
T=$(cd "$D" && ls hull-vm-*-linux-"$A".tar.gz 2>/dev/null | head -1)
[ -n "$T" ] || fail "no linux-$A bundle in the release run"
V=${T#hull-vm-}; V=${V%-linux-*}
mkdir -p "$W/in" && cp "$D/install.sh" "$D/SHA256SUMS" "$D/$T" "$W/in/" || fail "release files"
for f in install.sh "$T"; do
    (cd "$W/in" && "$GH" attestation download "$f" -R "$REPO" && mv "sha256:$(dig "$f").jsonl" "$f.sigstore.jsonl") \
        || fail "attestation of $f"
done
sum "version $V"

# 2. A development Hull at the pinned version, for the no-gethull.dev-layer checks.
HV=$(cat "$Q/HULL_VERSION")
[[ "$HV" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "HULL_VERSION"
git clone -q --depth 1 --branch "$HV" --recurse-submodules --shallow-submodules https://github.com/artalis-io/hull "$W/hull-dev" \
    && make -C "$W/hull-dev" -j"$(nproc)" > "$E/hull-dev.log" 2>&1 && make -C "$W/hull-dev" platform >> "$E/hull-dev.log" 2>&1 \
    || fail "development Hull $HV build"
sum "development hull $HV $(git -C "$W/hull-dev" rev-parse HEAD)"

# 3. Prepare the work directory unprivileged (keys, packages, the test trust file).
mkdir -p "$W/x" && tar -xzf "$W/in/$T" -C "$W/x" || fail "bundle extraction"
X=$W/x/hull-vm-$V-linux-$A
export HOME=$W/home; mkdir -p "$HOME"
(cd "$Q" && SAMPLE=$Q/sample CLI=$X/bin/hull-vm HULL=$X/images/hull SETUP_ONLY=1 HULL_DEV=$W/hull-dev \
    runner/tests/e2e_kvm.sh "$W/qual") > "$E/setup.log" 2>&1 || fail "SETUP_ONLY"
cp "$W/qual/trust.json" "$W/in/trust.json"

# 4. Stage, verify and install as root, through the one root door.
# shellcheck disable=SC2024 # the logs are the job's own, written as hvqual
sudo -n "$QR" stage "$W/in" > "$E/stage.log" 2>&1 || fail "stage: $(tail -1 "$E/stage.log")"
grep '^attested: ' "$E/stage.log" >> "$S"
grep -E '^[0-9a-f]{64}  ' "$E/stage.log" | sed 's/^/staged /' >> "$S"
T0=$(date '+%Y-%m-%d %H:%M:%S')
# shellcheck disable=SC2024
sudo -n "$QR" install > "$E/install.log" 2>&1 || fail "install: $(tail -1 "$E/install.log")"

# 5. The installed files against the bundle, and the unit's hardening.
L=/usr/local/lib/hull-vm IM=/var/lib/hull-vm/images n=0
for p in "$X/bin/hull-vm-runner $L/hull-vm-runner" "$X/images/firecracker $L/firecracker" "$X/images/jailer $L/jailer" \
         "$X/images/hull $L/hull" "$X/images/vmlinux $IM/vmlinux" "$X/images/rootfs.ext4 $IM/rootfs.ext4" \
         "$X/images/build-rootfs.ext4 $IM/build-rootfs.ext4" "$X/bin/hull-vm /usr/local/bin/hull-vm" \
         "$X/packaging/uninstall-system.sh $L/uninstall.sh" \
         "$X/packaging/systemd/hull-vm-runner.service /etc/systemd/system/hull-vm-runner.service" \
         "$W/qual/trust.json /etc/hull-vm/trust.json"; do
    # shellcheck disable=SC2086
    cmp $p && n=$((n + 1))
done
sum "installed files equal to the bundle: $n of 11"
sum "installed runner $(dig $L/hull-vm-runner)"
sum "installed cli    $(dig /usr/local/bin/hull-vm)"
u=$(systemctl show hull-vm-runner -p NoNewPrivileges -p ActiveState --value | tr '\n' ' ')
sum "unit: NoNewPrivileges ActiveState = $u"
systemctl show hull-vm-runner -p SystemCallFilter --value | grep -q . || fail "the unit has no syscall filter"
[ "$n" = 11 ] || fail "installed files differ from the bundle"

# 6. The full suite, every hook, against the installed runner.
(cd "$Q" && QUAL_ROOT=$QR CLI=/usr/local/bin/hull-vm HULL=$L/hull SAMPLE=$Q/sample \
    RESTART=1 CRASH=1 REAPER=1 GUEST_EXIT=1 DUP_LABEL=1 HULL_DEV=$W/hull-dev \
    runner/tests/e2e_kvm.sh "$W/qual") > "$E/suite.log" 2>&1
src=$?
sum "suite rc=$src: $(grep -E '^== [0-9]+ passed, [0-9]+ failed' "$E/suite.log" | tail -1 | sed 's/^== //')"
sum "suite N/A checks: $(grep -c 'N/A' "$E/suite.log")"
sum "suite failures: $(grep -cE '^ *FAIL' "$E/suite.log")"

# 7. No syscall denials since the install.
J=$(sudo -n "$QR" journal "$T0") || fail "journal"
sum "unit journal since install: $(wc -l <<<"$J") lines, SIGSYS/seccomp/status=31: $(grep -ciE 'SIGSYS|status=31|signal 31|seccomp' <<<"$J")"
K=$(sudo -n "$QR" kernel-denials "$T0" | head -1) || fail "kernel log"
sum "kernel: $K"
[ "$(git -C "$Q" status --porcelain --untracked-files=no | wc -l)" = 0 ] || fail "the suite changed tracked files"

[ "$src" = 0 ] || fail "the suite failed"
grep -q 'SIGSYS/seccomp/status=31: 0$' "$S" && grep -q 'seccomp audit records: 0$' "$S" || fail "syscall denials"
finish 0
