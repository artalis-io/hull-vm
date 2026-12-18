#!/usr/bin/env bash
# install.sh - install a Hull-VM release as a system service.
#
#   curl -fsSL https://github.com/artalis-io/hull-vm/releases/latest/download/install.sh | sudo bash
#
# or, to read it first:
#
#   curl -fsSLO https://github.com/artalis-io/hull-vm/releases/latest/download/install.sh
#   less install.sh && sudo bash install.sh [options]
#
# Options:
#   --user NAME     add NAME to group hull-vm, so they may use the CLI
#                   (default: the user who ran sudo)
#   --trust FILE    install FILE as /etc/hull-vm/trust.json, the signers you trust.
#                   Without it an existing trust file is kept, and a new install
#                   trusts no signer until you add one (docs/runbook.md).
#   --from DIR      use the release bundle in DIR instead of downloading it
#   --uninstall     remove Hull-VM again (the service, its files, the group, and
#                   on macOS the pool accounts); keeps nothing
#   --help
#
# macOS settings, passed through the environment (sudo env NAME=VALUE bash ...):
#   POOL_COUNT (most VMs at once, default 4), POOL_UID (default 7100),
#   VCPUS and MEM_MIB (each guest's cap, default 1 and 512).
#
# Platforms: Linux x86-64 and ARM64 with KVM, cgroup v2 and systemd >= 254;
# macOS on Apple silicon. The release bundle is checked against the SHA-256
# below, which this script carries for its own release; the bundle's install
# script then checks every image against the qualified digests before anything
# is changed. What the install changes is listed in the header of
# packaging/install-system.sh (Linux) and packaging/macos/install-system.sh.
#
# Exit codes: 0 installed; 2 unsupported host or usage; 10 a check failed
# (download, digest, prerequisites); 11 not root.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail

VERSION="@VERSION@"
BASE_URL="https://github.com/artalis-io/hull-vm/releases/download/v@VERSION@"
SHA256_linux_x86_64="@SHA256_linux-x86_64@"
SHA256_linux_aarch64="@SHA256_linux-aarch64@"
SHA256_darwin_arm64="@SHA256_darwin-arm64@"

say()  { printf 'hull-vm: %s\n' "$*"; }
die()  { printf 'hull-vm: %s\n' "$1" >&2; exit "${2:-10}"; }
usage() { sed -n '2,/^# SPDX/{/^# SPDX/d;s/^# \{0,1\}//;p;}' "$0" 2>/dev/null || true; }

USR=${SUDO_USER:-}; TRUST=; FROM=; UNINSTALL=
while [ $# -gt 0 ]; do
    case "$1" in
        --user)      USR=${2:?--user NAME}; shift 2 ;;
        --trust)     TRUST=${2:?--trust FILE}; shift 2 ;;
        --from)      FROM=${2:?--from DIR}; shift 2 ;;
        --uninstall) UNINSTALL=1; shift ;;
        -h|--help)   usage; exit 0 ;;
        *) die "unknown option $1 (see --help)" 2 ;;
    esac
done
case "$VERSION" in @*) die "this is the template in the source tree; use the install.sh attached to a release" 2 ;; esac

# ---- The host.
os=$(uname -s); arch=$(uname -m)
case "$os-$arch" in
    Linux-x86_64)          PLAT=linux-x86_64;  WANT=$SHA256_linux_x86_64 ;;
    Linux-aarch64)         PLAT=linux-aarch64; WANT=$SHA256_linux_aarch64 ;;
    Darwin-arm64)          PLAT=darwin-arm64;  WANT=$SHA256_darwin_arm64 ;;
    Darwin-x86_64)         die "macOS needs Apple silicon (an Intel Mac is not supported)" 2 ;;
    *)                     die "unsupported host $os $arch (Linux x86-64 or ARM64, macOS on Apple silicon)" 2 ;;
esac
[ "$(id -u)" = 0 ] || die "run as root: curl -fsSL .../install.sh | sudo bash" 11
if [ "$os" = Darwin ]; then LIB=/Library/Hull-VM; else LIB=/usr/local/lib/hull-vm; fi
CLI_DIR=/usr/local/bin

if [ -n "$UNINSTALL" ]; then
    [ -x "$LIB/uninstall.sh" ] || die "no Hull-VM install found ($LIB/uninstall.sh is missing)"
    # The script removes $LIB, its own directory: run a copy.
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/hull-vm-uninstall.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
    cp "$LIB/uninstall.sh" "$tmp/uninstall.sh"
    bash "$tmp/uninstall.sh"
    rm -f "$CLI_DIR/hull-vm"
    say "uninstalled"
    exit 0
fi

if command -v sha256sum >/dev/null 2>&1; then sha() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
else die "neither sha256sum nor shasum is installed: the download cannot be checked, so nothing is installed"; fi

missing=()
if [ "$os" = Linux ]; then
    [ -c /dev/kvm ] || missing+=("KVM (/dev/kvm is missing: enable virtualization, load kvm_intel or kvm_amd)")
    [ -f /sys/fs/cgroup/cgroup.controllers ] || missing+=("cgroup v2 (the unified hierarchy at /sys/fs/cgroup)")
    if command -v systemctl >/dev/null 2>&1; then
        sv=$(systemctl --version | awk 'NR==1{print $2}')
        case "$sv" in ''|*[!0-9]*) sv=0 ;; esac
        [ "$sv" -ge 254 ] || missing+=("systemd 254 or later (found ${sv})")
    else missing+=("systemd"); fi
    for t in mkfs.ext4 debugfs; do
        command -v "$t" >/dev/null 2>&1 || [ -x "/sbin/$t" ] || [ -x "/usr/sbin/$t" ] || missing+=("$t (e2fsprogs)")
    done
else
    [ "$(sysctl -n kern.hv_support 2>/dev/null)" = 1 ] || missing+=("Hypervisor.framework support (kern.hv_support)")
fi
[ -z "$FROM" ] && ! command -v curl >/dev/null 2>&1 && missing+=("curl")
if [ ${#missing[@]} -gt 0 ]; then
    say "this host is missing:"; for m in "${missing[@]}"; do printf '  - %s\n' "$m" >&2; done
    exit 10
fi
[ -z "$TRUST" ] || [ -f "$TRUST" ] || die "$TRUST is missing"
[ -z "$USR" ] || id "$USR" >/dev/null 2>&1 || die "no user $USR"
[ -n "$USR" ] || say "no --user and not run through sudo: no one is added to group hull-vm"

# ---- Fetch and check the bundle.
tmp=$(mktemp -d "${TMPDIR:-/tmp}/hull-vm-install.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
chmod 0700 "$tmp"
name=hull-vm-$VERSION-$PLAT
tgz=$tmp/$name.tar.gz
if [ -n "$FROM" ]; then
    [ -f "$FROM/$name.tar.gz" ] || die "$FROM/$name.tar.gz is missing"
    cp "$FROM/$name.tar.gz" "$tgz"
else
    say "downloading Hull-VM $VERSION for $PLAT"
    curl -fL --proto '=https' --tlsv1.2 --retry 3 --retry-all-errors -sS -o "$tgz" "$BASE_URL/$name.tar.gz" ||
        die "download failed: $BASE_URL/$name.tar.gz"
fi
got=$(sha "$tgz")
[ "$got" = "$WANT" ] || die "$name.tar.gz is $got, not the release's $WANT: nothing was installed"
say "checked $name.tar.gz (sha256 $got)"
tar -xzf "$tgz" -C "$tmp"
b=$tmp/$name
( cd "$b" && while read -r want f; do
      [ "$(sha "$f")" = "$want" ] || die "$f in the bundle does not match its SHA256SUMS"
  done < SHA256SUMS )
[ "$(cat "$b/VERSION")" = "$VERSION" ] || die "the bundle is not version $VERSION"
# Root runs the install scripts and installs these files: nothing in the
# unpacked tree may stay writable by anyone else.
chown -R 0:0 "$b"; chmod -R go-w "$b"

# ---- Install.
if [ "$os" = Linux ]; then
    bash "$b/packaging/install-system.sh" "$b/bin/hull-vm-runner" "$b/images" "$USR" "$TRUST"
    install -m 0755 "$b/packaging/uninstall-system.sh" "$LIB/uninstall.sh"
else
    bash "$b/packaging/macos/install-system.sh" "$b/bin" "$b/images" "$b/e2fsprogs" "$b/hull" "$USR" "$TRUST"
    install -o root -g wheel -m 0755 "$b/packaging/macos/uninstall-system.sh" "$LIB/uninstall.sh"
fi
install -d -m 0755 "$CLI_DIR"
install -m 0755 "$b/bin/hull-vm" "$CLI_DIR/hull-vm"

say "Hull-VM $VERSION installed: the runner is running, the CLI is $CLI_DIR/hull-vm"
# Without --trust an existing trust file is kept: point at it only when it names no signer.
if [ -z "$TRUST" ] && ! grep -q '"public_key"' /etc/hull-vm/trust.json 2>/dev/null; then
    say "next: add the signers you trust to /etc/hull-vm/trust.json (docs/runbook.md, \"Install\"); until then every package is refused"
fi
say "remove it again with: sudo bash install.sh --uninstall"
