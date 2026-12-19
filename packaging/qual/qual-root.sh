#!/usr/bin/env bash
# qual-root.sh - QUALIFICATION HOSTS ONLY: the one root door of the automated
# KVM qualification (docs/proposals/2026-12-18-kvm-qualification-automation.md, §4).
#
# Installed root-owned as /usr/local/lib/hull-vm-qual/qual-root by
# packaging/qual/setup-host.sh; the qualification account may run it with
# `sudo -n` and nothing else. Every subcommand takes fixed, checked arguments.
# Files the caller provides are read with the caller's own identity, never
# opened by root by path.
#
# usage: qual-root stage DIR        copy a release's files from DIR into the
#                                   root-owned stage and verify them there
#        qual-root install          install.sh --from STAGE --trust STAGE/trust.json
#        qual-root uninstall        install.sh --uninstall
#        qual-root restart          systemctl restart hull-vm-runner
#        qual-root crash            SIGKILL the runner's main process
#        qual-root dropin ARGS...   qual-dropin.sh ARGS (its own checks apply)
#        qual-root journal SINCE    the unit's journal since "YYYY-MM-DD HH:MM:SS"
#        qual-root kernel-denials SINCE
#                                   seccomp audit records (type 1326) since then
#        qual-root as UID GID -- status | stop RUN | allow RUN URL
#                                   the installed CLI as another uid (no other
#                                   groups), for the caller-identity checks
#
# stage DIR expects exactly: install.sh, SHA256SUMS, one
# hull-vm-<version>-linux-<this arch>.tar.gz, trust.json, and the GitHub
# attestation bundles install.sh.sigstore.jsonl and <tarball>.sigstore.jsonl
# (`gh attestation download`). Both files must be attested by this
# repository's release workflow (checked offline with the pinned gh), match
# SHA256SUMS, and the tarball must be the digest install.sh embeds.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
# The pinned gh gets a root-only home of its own (its Sigstore trust cache) and
# no GitHub credentials: the attestation bundles come with the files.
unset GH_TOKEN GITHUB_TOKEN GH_ENTERPRISE_TOKEN GH_HOST
export HOME=/var/lib/hull-vm-qual/home GH_CONFIG_DIR=/var/lib/hull-vm-qual/home/gh
LIB=/usr/local/lib/hull-vm-qual
STAGE=/var/lib/hull-vm-qual/stage
REPO=artalis-io/hull-vm
SIGNER=artalis-io/hull-vm/.github/workflows/release.yml
die() { echo "qual-root: $*" >&2; exit "${2:-10}"; }
usage() { sed -n 's/^# usage: /usage: /p; s/^#        qual-root/       qual-root/p' "$0" >&2; exit 2; }

[ "$(id -u)" = 0 ] || die "run with sudo" 11
[ "$(cd "$(dirname "$0")" && pwd -P)" = "$LIB" ] || die "runs only from $LIB"
num() { [[ "$1" =~ ^[0-9]{1,5}$ ]]; }
CU=${SUDO_UID:-}; CG=${SUDO_GID:-}
num "$CU" && num "$CG" && [ "$CU" != 0 ] || die "run through sudo from the qualification account" 11
case "$(uname -m)" in x86_64) ARCH=x86_64 ;; aarch64) ARCH=aarch64 ;; *) die "unsupported host" ;; esac
since() { [[ "$1" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}\ [0-9]{2}:[0-9]{2}:[0-9]{2}$ ]] || usage; }
# Read a caller-provided file as the caller (O_NOFOLLOW is not available to
# cat; a regular file of at most 512 MiB, checked by the caller's own stat).
as_caller() { setpriv --reuid="$CU" --regid="$CG" --clear-groups -- "$@"; }
fetch() { # DIR NAME
    local f=$1/$2 sz
    as_caller test -f "$f" -a ! -L "$f" || die "$2: not a regular file in $1"
    sz=$(as_caller stat -c %s -- "$f") && [ "$sz" -le $((512 * 1024 * 1024)) ] || die "$2: too large"
    as_caller cat -- "$f" > "$STAGE/$2" 2>/dev/null || die "$2: not readable by the caller"
}
verify_attested() { # FILE: attested by this repository's release workflow
    local out ref
    out=$("$LIB/gh" attestation verify "$STAGE/$1" --bundle "$STAGE/$1.sigstore.jsonl" \
          --repo "$REPO" --signer-workflow "$SIGNER" --format json 2>"$STAGE/.verify.err") \
        || die "$1: provenance not verified: $(tail -1 "$STAGE/.verify.err")"
    ref=$(perl -MJSON::PP -e 'local $/; my $j = decode_json(<STDIN>);
        print $j->[0]{verificationResult}{signature}{certificate}{sourceRepositoryRef} // "?"' <<<"$out")
    echo "attested: $1 (release.yml, $ref)"
}

case "${1:-}" in
stage)
    [ $# = 2 ] && [[ "$2" == /* ]] || usage
    D=$2
    install -d -m 0755 /var/lib/hull-vm-qual; install -d -m 0700 "$HOME"
    rm -rf "$STAGE"; install -d -m 0700 "$STAGE"
    T=$(as_caller ls -1 -- "$D" | grep -E "^hull-vm-[0-9A-Za-z.+-]+-linux-$ARCH\.tar\.gz$") || die "no linux-$ARCH bundle in $D"
    [ "$(wc -l <<<"$T")" = 1 ] || die "more than one linux-$ARCH bundle in $D"
    for f in install.sh SHA256SUMS trust.json install.sh.sigstore.jsonl "$T" "$T.sigstore.jsonl"; do fetch "$D" "$f"; done
    verify_attested "$T"; verify_attested install.sh
    (cd "$STAGE" && grep -E "  (install\.sh|$T)\$" SHA256SUMS | sha256sum -c --quiet) || die "the files do not match SHA256SUMS"
    [ "$(grep -cE "  (install\.sh|$T)\$" "$STAGE/SHA256SUMS")" = 2 ] || die "SHA256SUMS does not list both files"
    key=SHA256_linux_$ARCH
    want=$(sed -n "s/^$key=\"\([0-9a-f]\{64\}\)\"\$/\1/p" "$STAGE/install.sh")
    [ "$(sha256sum "$STAGE/$T" | cut -d' ' -f1)" = "$want" ] || die "$T is not the bundle install.sh names"
    [ "$(stat -c %s "$STAGE/trust.json")" -le 65536 ] && perl -MJSON::PP -e 'local $/; decode_json(<STDIN>)' < "$STAGE/trust.json" \
        || die "trust.json is not a JSON file of at most 64 KiB"
    (cd "$STAGE" && sha256sum install.sh SHA256SUMS "$T" trust.json) | tee "$STAGE/STAGED"
    echo "staged" ;;
install)
    [ $# = 1 ] || usage
    [ -f "$STAGE/STAGED" ] || die "nothing staged"
    (cd "$STAGE" && sha256sum -c --quiet STAGED) || die "the stage changed since it was verified"
    bash "$STAGE/install.sh" --from "$STAGE" --trust "$STAGE/trust.json" ;;
uninstall)
    [ $# = 1 ] || usage
    [ -x /usr/local/lib/hull-vm/uninstall.sh ] || { echo "nothing installed"; exit 0; }
    T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
    cp /usr/local/lib/hull-vm/uninstall.sh "$T/u.sh"; bash "$T/u.sh" ;;
restart)
    [ $# = 1 ] || usage; systemctl restart hull-vm-runner ;;
crash)
    [ $# = 1 ] || usage; systemctl kill --kill-whom=main --signal=SIGKILL hull-vm-runner ;;
dropin)
    shift; exec "$LIB/qual-dropin.sh" "$@" ;;
journal)
    [ $# = 2 ] || usage; since "$2"
    journalctl -u hull-vm-runner --since "$2" --no-pager -o cat ;;
kernel-denials)
    [ $# = 2 ] || usage; since "$2"
    k=$(journalctl -k --since "$2" --no-pager -o cat) || die "kernel log not readable"
    echo "seccomp audit records: $(grep -c 'type=1326' <<<"$k" || true)"
    grep 'type=1326' <<<"$k" | head -5 || true ;;
as)
    [ $# -ge 5 ] && [ "$4" = -- ] || usage
    U=$2 G=$3; shift 4
    num "$U" && num "$G" && [ "$U" -ge 1000 ] && [ "$U" -le 65534 ] && [ "$G" != 0 ] || die "uid >= 1000 and a non-root gid"
    run='^[A-Za-z0-9_-]{1,64}$'
    case "$1:$#" in
        status:1) ;;
        stop:2) [[ "$2" =~ $run ]] || usage ;;
        allow:3) [[ "$2" =~ $run ]] && [[ "$3" =~ ^https://[A-Za-z0-9.-]{1,253}$ ]] || usage ;;
        *) usage ;;
    esac
    S=$(mktemp -d /tmp/hull-vm-qual-as.XXXXXX); trap 'rm -rf "$S"' EXIT
    chown "$U:$G" "$S"
    # From / with HOME=/ (as a container gives an unknown uid): the caller's
    # working directory is not readable to that uid, and a uid such as 12345 has
    # no user record to take a home from. Hull's startup fails on either (rc 1
    # instead of the runner's answer), and on HOME equal to the state directory.
    cd /
    set +e
    setpriv --reuid="$U" --regid="$G" --clear-groups -- env -i PATH=/usr/bin:/bin HOME=/ HULL_STATE_DIR="$S" /usr/local/bin/hull-vm "$@"
    echo "rc=$?" ;;
*) usage ;;
esac
