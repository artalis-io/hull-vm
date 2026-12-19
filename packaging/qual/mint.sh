#!/usr/bin/env bash
# mint.sh - QUALIFICATION HOSTS ONLY: the root-owned minter of the automated KVM
# qualification's just-in-time runners
# (docs/proposals/2026-12-18-kvm-qualification-automation.md, §4a and §9).
#
# Installed as /usr/local/lib/hull-vm-qual/mint and run by
# hull-vm-qual-mint.service. In a loop:
#   1. find a queued job that this host may take: workflow kvm-qual.yml, run from
#      `main` by workflow_dispatch (or by workflow_run, which always runs the
#      default branch's file), from this repository, carrying this host's label
#      and its run's label kvmq-<run id>-<attempt>. A job queues only after the
#      kvm-qualification environment's reviewer approved it;
#   2. register a one-time runner for that run's label (generate-jitconfig);
#   3. start it as hvqual in the transient unit hull-vm-qual-job;
#   4. check that the runner took that job, and stop it otherwise;
#   5. when the unit ends: deregister the runner, kill whatever hvqual left
#      running, remove what it wrote outside the evidence directory, loop.
# It takes nothing from the job but the ids it checks. The App key and tokens
# stay in root-only files and never appear on a command line.
#
# /etc/hull-vm-qual/mint.conf (root, 0600):  APP_ID=<digits>
#                                            INSTALLATION_ID=<digits>
# /etc/hull-vm-qual/app.pem   (root, 0400):  the GitHub App's private key
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
LIB=/usr/local/lib/hull-vm-qual ETC=/etc/hull-vm-qual Q=/var/lib/hull-vm-qual
R=$Q/runner RUNS=$Q/runs U=hvqual UNIT=hull-vm-qual-job
REPO=artalis-io/hull-vm WF=.github/workflows/kvm-qual.yml API=https://api.github.com
P=${RUNTIME_DIRECTORY:-/run/hull-vm-qual-mint}
log() { echo "mint: $*"; }
die() { echo "mint: $*" >&2; exit 10; }

[ "$(id -u)" = 0 ] || die "runs as root"
if [ "${1:-}" = start-runner ]; then # inside the job unit, in a fresh UTS namespace
    hostname localhost
    cd "$R"
    exec setpriv --reuid=$U --regid=$U --init-groups -- /usr/bin/env -i HOME="$R" \
        PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 \
        /bin/bash -c 'export ACTIONS_RUNNER_INPUT_JITCONFIG="$(cat .jit)"; rm -f .jit; exec ./run.sh'
fi
for f in "$ETC/mint.conf" "$ETC/app.pem"; do
    [ "$(stat -c '%u %a' "$f")" = "0 600" ] || [ "$(stat -c '%u %a' "$f")" = "0 400" ] || die "$f: must be root's, 0600 or 0400"
done
conf() { sed -n "s/^$1=\([0-9]\{1,12\}\)\$/\1/p" "$ETC/mint.conf"; }
APP_ID=$(conf APP_ID) INST=$(conf INSTALLATION_ID)
[ -n "$APP_ID" ] && [ -n "$INST" ] || die "$ETC/mint.conf needs APP_ID= and INSTALLATION_ID="
case "$(uname -m)" in x86_64) LABEL=kvm-x86_64 RA=X64 ;; aarch64) LABEL=kvm-aarch64 RA=ARM64 ;; *) die "unsupported host" ;; esac
[ -f "$LIB/actions-runner.tar.gz" ] || die "no runner tarball (run setup-host.sh)"
getent passwd $U >/dev/null || die "no account $U"
install -d -m 0700 "$P"

json() { perl -MJSON::PP -e "$1" "${@:2}"; }
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
# Headers go through root-only files (curl -H @file), so no token is on a command line.
TOK_EXP=0
token() {
    local now h p s
    now=$(date +%s)
    [ "$now" -lt "$TOK_EXP" ] && return 0
    h=$(printf '{"alg":"RS256","typ":"JWT"}' | b64url)
    p=$(printf '{"iat":%d,"exp":%d,"iss":"%s"}' $((now - 60)) $((now + 540)) "$APP_ID" | b64url)
    s=$(printf '%s.%s' "$h" "$p" | openssl dgst -sha256 -sign "$ETC/app.pem" -binary | b64url)
    printf 'Authorization: Bearer %s.%s.%s\n' "$h" "$p" "$s" > "$P/jwt.h"
    curl -fsS --max-time 30 -X POST -H @"$P/jwt.h" -H "Accept: application/vnd.github+json" \
        -d '{"repositories":["hull-vm"],"permissions":{"administration":"write","actions":"read"}}' \
        "$API/app/installations/$INST/access_tokens" > "$P/tok.json"
    rm -f "$P/jwt.h"
    json 'local $/; my $t = decode_json(<STDIN>)->{token} // die; print "Authorization: Bearer $t\n"' \
        < "$P/tok.json" > "$P/tok.h"
    rm -f "$P/tok.json"
    TOK_EXP=$((now + 45 * 60))
}
api() { # METHOD PATH [BODY]
    curl -fsS --max-time 30 -X "$1" -H @"$P/tok.h" -H "Accept: application/vnd.github+json" \
        -H "X-GitHub-Api-Version: 2022-11-28" ${3:+-d "$3"} "$API/repos/$REPO/$2"
}

# Print "RUN ATTEMPT JOB" for one queued job this host may take, or nothing.
find_job() {
    local st runs r j
    for st in queued in_progress; do
        runs=$(api GET "actions/workflows/kvm-qual.yml/runs?status=$st&per_page=20") || return 0
        for r in $(json 'local $/; for (@{decode_json(<STDIN>)->{workflow_runs}}) {
                next unless $_->{path} eq $ARGV[0] && $_->{head_repository}{full_name} eq $ARGV[1];
                next unless ($_->{event} eq "workflow_dispatch" && $_->{head_branch} eq "main")
                         || $_->{event} eq "workflow_run";
                print "$_->{id}:$_->{run_attempt}\n" }' "$WF" "$REPO" <<<"$runs"); do
            j=$(api GET "actions/runs/${r%:*}/attempts/${r#*:}/jobs?per_page=50" | json 'local $/;
                for (@{decode_json(<STDIN>)->{jobs}}) {
                    my %l = map { $_ => 1 } @{$_->{labels}};
                    next unless $_->{status} eq "queued" && $l{$ARGV[0]} && $l{"kvmq-$ARGV[1]-$ARGV[2]"};
                    print "$ARGV[1] $ARGV[2] $_->{id}\n"; exit }' "$LABEL" "${r%:*}" "${r#*:}") || continue
            [ -n "$j" ] && { echo "$j"; return 0; }
        done
    done
}

cleanup() { # after every job, and at start
    systemctl stop "$UNIT" 2>/dev/null || true
    systemctl reset-failed "$UNIT" 2>/dev/null || true
    loginctl disable-linger $U 2>/dev/null || true
    loginctl terminate-user $U 2>/dev/null || true
    pkill -KILL -u $U 2>/dev/null || true
    crontab -r -u $U 2>/dev/null || true
    rm -rf "$R"
    find /tmp /var/tmp /dev/shm -xdev -mindepth 1 -user $U -prune -exec rm -rf {} + 2>/dev/null || true
    local home; home=$(getent passwd $U | cut -d: -f6)
    [ -n "$home" ] && [ -d "$home" ] && find "$home" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
    install -d -o $U -g $U -m 0700 "$RUNS"
    find "$RUNS" -mindepth 1 -maxdepth 1 -mtime +30 -exec rm -rf {} + || true
}

run_job() { # RUN ATTEMPT JOB
    local run=$1 att=$2 job=$3 name rid body t0 state
    # Job logs are public: neither the runner's name nor the machine name it
    # reports carries the host's name.
    name="kvmq-$LABEL-$run-$att-$(od -An -N4 -tx4 /dev/urandom | tr -d ' ')"
    body=$(printf '{"name":"%s","runner_group_id":1,"labels":["self-hosted","Linux","%s","%s","kvmq-%s-%s"],"work_folder":"_work"}' \
        "$name" "$RA" "$LABEL" "$run" "$att")
    api POST actions/runners/generate-jitconfig "$body" > "$P/jit.json" || { log "generate-jitconfig failed for run $run"; return 0; }
    rid=$(json 'local $/; print decode_json(<STDIN>)->{runner}{id}' < "$P/jit.json")
    # The runner tree is root's while it is assembled, then handed to hvqual.
    rm -rf "$R"; install -d -m 0700 "$R"
    tar -xzf "$LIB/actions-runner.tar.gz" -C "$R" --no-same-owner
    json 'local $/; print decode_json(<STDIN>)->{encoded_jit_config}' < "$P/jit.json" > "$R/.jit"
    rm -f "$P/jit.json"
    chown -R $U:$U "$R"
    log "run $run attempt $att job $job: runner $rid ($name)"
    # In its own UTS namespace (named localhost), then as hvqual (start-runner, above).
    systemd-run --quiet --unit="$UNIT" -p KillMode=control-group -p RuntimeMaxSec=4h \
        /usr/bin/unshare --uts "$LIB/mint" start-runner
    # The runner must take the job it was minted for, within 10 minutes.
    t0=$(date +%s) state=waiting
    while systemctl is-active --quiet "$UNIT"; do
        token || { sleep 5; continue; }
        if [ "$state" = waiting ]; then
            case "$(api GET "actions/jobs/$job" | json 'local $/; my $j = decode_json(<STDIN>);
                        print(($j->{runner_name} // "") eq $ARGV[0] ? "ours" : $j->{status} eq "queued" ? "queued" : "other")' "$name")" in
                ours) state=confirmed; log "runner $rid took job $job" ;;
                other) [ "$(api GET "actions/runners/$rid" | json 'local $/; print decode_json(<STDIN>)->{busy} ? 1 : 0')" = 1 ] \
                           && { log "runner $rid took another job: stopping it"; break; } ;;
            esac
            [ "$state" = waiting ] && [ $(($(date +%s) - t0)) -gt 600 ] && { log "runner $rid idle for 10 minutes: stopping it"; break; }
        fi
        sleep 5
    done
    systemctl stop "$UNIT" 2>/dev/null || true
    token && api DELETE "actions/runners/$rid" >/dev/null 2>&1 || true
    cleanup
    log "run $run: done"
}

cleanup
log "label $LABEL, repository $REPO"
while :; do
    if token 2>/dev/null; then
        j=$(find_job 2>/dev/null || true)
        # shellcheck disable=SC2086
        [ -n "$j" ] && run_job $j
    else
        log "no App token (retrying)"
    fi
    sleep 15
done
