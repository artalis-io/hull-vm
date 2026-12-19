#!/usr/bin/env bash
# setup-host.sh - QUALIFICATION HOSTS ONLY: the one-time root setup of the
# automated KVM qualification on a Linux host
# (docs/proposals/2026-12-18-kvm-qualification-automation.md, §4 and §7).
#
# usage: sudo packaging/qual/setup-host.sh     (from a clean checkout of a reviewed commit)
#
#   - creates the account hvqual (no password; not in sudo, docker or adm);
#   - installs root-owned in /usr/local/lib/hull-vm-qual/: qual-root (from
#     packaging/qual/qual-root.sh), qual-dropin.sh (runner/tests/), and gh
#     (packaging/qual/gh.lock, checked by digest);
#   - allows hvqual exactly `sudo -n /usr/local/lib/hull-vm-qual/qual-root *`
#     (/etc/sudoers.d/hull-vm-qual, checked with visudo);
#   - prints the digests of everything it installed.
# Re-running it replaces the files with this checkout's. It does not remove
# the operator's own per-command qualification rules: do that by hand once the
# automated path is qualified.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 022
die() { echo "setup-host: $*" >&2; exit 10; }
[ "$(id -u)" = 0 ] || die "run with sudo"
here=$(cd "$(dirname "$0")" && pwd -P); repo=$(cd "$here/../.." && pwd -P)
case "$(uname -m)" in x86_64) A=x86_64 GA=amd64 ;; aarch64) A=aarch64 GA=arm64 ;; *) die "Linux x86-64 or ARM64 only" ;; esac
for t in curl sha256sum tar setpriv visudo useradd perl journalctl systemctl; do command -v $t >/dev/null || die "needs $t"; done
# shellcheck source=packaging/qual/gh.lock
. "$here/gh.lock"; want=GH_SHA256_$A; want=${!want}
LIB=/usr/local/lib/hull-vm-qual U=hvqual

if ! getent passwd $U >/dev/null; then
    useradd --create-home --shell /bin/bash --comment "Hull-VM automated qualification" $U
    passwd -l $U >/dev/null
fi
for g in sudo docker adm wheel; do
    id -nG $U | tr ' ' '\n' | grep -qx $g && die "$U is in group $g: remove it first (gpasswd -d $U $g)"
done
getent group hull-vm >/dev/null && usermod -aG hull-vm $U

install -d -o root -g root -m 0755 "$LIB"
install -o root -g root -m 0755 "$here/qual-root.sh" "$LIB/qual-root"
install -o root -g root -m 0755 "$repo/runner/tests/qual-dropin.sh" "$LIB/qual-dropin.sh"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
curl -fsSL -o "$T/gh.tgz" "https://github.com/cli/cli/releases/download/v$GH_VERSION/gh_${GH_VERSION}_linux_$GA.tar.gz"
[ "$(sha256sum "$T/gh.tgz" | cut -d' ' -f1)" = "$want" ] || die "gh $GH_VERSION does not match gh.lock"
tar -xzf "$T/gh.tgz" -C "$T"
install -o root -g root -m 0755 "$T/gh_${GH_VERSION}_linux_$GA/bin/gh" "$LIB/gh"

printf '%s ALL=(root) NOPASSWD: %s/qual-root *\n' $U "$LIB" > "$T/sudoers"
visudo -cqf "$T/sudoers" || die "the sudoers rule does not parse"
install -o root -g root -m 0440 "$T/sudoers" /etc/sudoers.d/hull-vm-qual

echo "account: $(id $U)"
echo "sudo rule: $(cat /etc/sudoers.d/hull-vm-qual)"
(cd "$LIB" && sha256sum qual-root qual-dropin.sh gh)
echo "gh: $("$LIB/gh" --version | head -1)"
echo "setup-host: done (commit $(git -C "$repo" rev-parse HEAD 2>/dev/null || echo unknown))"
