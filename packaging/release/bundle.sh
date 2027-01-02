#!/usr/bin/env bash
# bundle.sh - assemble one platform's release bundle from a built tree.
#
# usage: packaging/release/bundle.sh PLATFORM VERSION OUT_DIR IMAGES_DIR [E2FS_DIR HULL_BIN]
#
#   PLATFORM    linux-x86_64, linux-aarch64 or darwin-arm64 (the host's own)
#   VERSION     the release version, without the "v"
#   IMAGES_DIR  output of guest/images/build-images.sh for the platform's
#               architecture; checked against packaging/release/linux-<arch>.sha256
#               (Linux) or packaging/macos/pinned.sha256 (macOS)
#   E2FS_DIR    macOS only: output of packaging/macos/build-e2fsprogs.sh
#   HULL_BIN    macOS only: hull-darwin-arm64 (checked against pinned.sha256)
#
# Expects the runner and the CLI (cli/hull-vm) built with the pinned toolchain:
# packaging/release/build-linux.sh or build-macos.sh (checked by their stamp,
# and on macOS the active toolchain too). Writes
# OUT_DIR/hull-vm-VERSION-PLATFORM.tar.gz, laid out as:
#   bin/        hull-vm (the CLI), hull-vm-runner [, hull-vm-vz, hull-vm-sandbox]
#   images/     the guest images [Linux: firecracker, jailer, hull, SHA256SUMS]
#   e2fsprogs/  macOS: sbin/{mke2fs,mkfs.ext4,debugfs}, SHA256SUMS
#   hull        macOS: the pinned verifier
#   packaging/  the platform's install and uninstall scripts
#   VERSION, SHA256SUMS (every file in the bundle)
# install.sh unpacks it and runs packaging/.../install-system.sh from it.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
usage="usage: bundle.sh PLATFORM VERSION OUT_DIR IMAGES_DIR [E2FS_DIR HULL_BIN]"
PLAT=${1:?$usage}; VER=${2:?$usage}; OUT=${3:?$usage}; IMG=${4:?$usage}
here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/../.." && pwd -P)
die() { echo "bundle: $*" >&2; exit 10; }
sha() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
check_pins() { # pin-file dir names...: each named file in dir matches its pinned digest
    local pins=$1 dir=$2 n want got; shift 2
    for n in "$@"; do
        want=$(awk -v n="$n" '$1!~/^#/ && $2==n{print $1}' "$pins")
        [ -n "$want" ] || die "$n has no digest in $pins"
        got=$(sha "$dir/$n" | cut -d' ' -f1)
        [ "$got" = "$want" ] || die "$dir/$n is $got, not the qualified $want ($pins)"
    done
}
case "$VER" in ''|*[!0-9A-Za-z.+-]*) die "bad version $VER" ;; esac

case "$PLAT" in
    linux-x86_64|linux-aarch64)
        [ "$(uname -s)-$(uname -m)" = "Linux-${PLAT#linux-}" ] || die "build $PLAT on $PLAT" ;;
    darwin-arm64)
        [ "$(uname -s)-$(uname -m)" = Darwin-arm64 ] || die "build $PLAT on $PLAT"
        E2FS=${5:?$usage}; HULLB=${6:?$usage} ;;
    *) die "unknown platform $PLAT" ;;
esac
build=$repo/runner/build/$PLAT
# Only binaries from the pinned toolchain are bundled.
case "$PLAT" in
    linux-x86_64)  lock=debs.lock ;;
    linux-aarch64) lock=debs.arm64.lock ;;
esac
case "$PLAT" in
    linux-*)
        [ "$(cat "$build/toolchain" 2>/dev/null)" = "$(grep '^tool' "$repo/guest/images/$lock" | sha | cut -d' ' -f1)" ] ||
            die "the runner and CLI were not built by packaging/release/build-linux.sh with the current toolchain lock"
        "$here/check-hardening.sh" "$build/hull-vm-runner" "$repo/cli/hull-vm" || die "a binary lacks its hardening" ;;
    darwin-arm64)
        "$here/check-macos-toolchain.sh" || die "not the pinned macOS toolchain"
        [ "$(cat "$build/toolchain" 2>/dev/null)" = "$(sha "$here/macos-toolchain" | cut -d' ' -f1)" ] ||
            die "the runner and CLI were not built by packaging/release/build-macos.sh" ;;
esac
# The runner carries no test-only fault hooks (hull-vm-runner-hooked is never bundled).
sh "$repo/runner/tests/check_fault_hooks.sh" "$build/hull-vm-runner" >/dev/null ||
    die "hull-vm-runner has test-only fault hooks"
# The build setting (runner/Makefile POOL_RECLAIM_AUTO): what the caller
# asks for (0 unless set), and 1 only in a dev build, never in a release.
PRA=${POOL_RECLAIM_AUTO:-0}
case "$PRA" in 0|1) ;; *) die "POOL_RECLAIM_AUTO is 0 or 1, not '$PRA'" ;; esac
[ "$("$build/hull-vm-runner" build-config)" = "pool_reclaim_auto=$PRA" ] ||
    die "hull-vm-runner reports '$("$build/hull-vm-runner" build-config)', not pool_reclaim_auto=$PRA"
case "$VER" in *-dev.*) ;; *) [ "$PRA" = 0 ] || die "automatic pool release is only for a dev qualification candidate, not $VER" ;; esac
# A release's binaries report its version (a dev build, X.Y.Z-dev.SHA, reports X.Y.Z).
base=${VER%%[-+]*}
[ "$("$build/hull-vm-runner" version)" = "hull-vm-runner $base" ] ||
    die "hull-vm-runner reports '$("$build/hull-vm-runner" version)', not $base"
[ "$("$repo/cli/hull-vm" --version)" = "hull-vm $base" ] ||
    die "the CLI reports '$("$repo/cli/hull-vm" --version)', not $base"

name=hull-vm-$VER-$PLAT
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd -P)
stage=$(mktemp -d "${TMPDIR:-/tmp}/hv-bundle.XXXXXX")
trap 'rm -rf "$stage"' EXIT
b=$stage/$name
mkdir -p "$b/bin" "$b/images" "$b/packaging"
install -m 0755 "$repo/cli/hull-vm" "$b/bin/hull-vm"
install -m 0755 "$build/hull-vm-runner" "$b/bin/hull-vm-runner"
case "$PLAT" in
    linux-*)
        check_pins "$here/$PLAT.sha256" "$IMG" firecracker jailer vmlinux rootfs.ext4 build-rootfs.ext4 hull
        for f in firecracker jailer hull; do install -m 0755 "$IMG/$f" "$b/images/$f"; done
        for f in vmlinux rootfs.ext4 build-rootfs.ext4; do install -m 0444 "$IMG/$f" "$b/images/$f"; done
        ( cd "$b/images" && sha firecracker jailer vmlinux hull rootfs.ext4 build-rootfs.ext4 > SHA256SUMS )
        cp "$repo/packaging/install-system.sh" "$repo/packaging/uninstall-system.sh" "$b/packaging/"
        cp -R "$repo/packaging/systemd" "$b/packaging/systemd" ;;
    darwin-arm64)
        check_pins "$repo/packaging/macos/pinned.sha256" "$IMG" vmlinux rootfs.ext4 build-rootfs.ext4
        [ "$(sha "$HULLB" | cut -d' ' -f1)" = "$(awk '$1!~/^#/ && $2=="hull-darwin-arm64"{print $1}' "$repo/packaging/macos/pinned.sha256")" ] ||
            die "$HULLB is not the pinned hull-darwin-arm64"
        for f in hull-vm-vz hull-vm-sandbox; do install -m 0755 "$build/$f" "$b/bin/$f"; done
        codesign -d --entitlements - "$b/bin/hull-vm-vz" 2>/dev/null | grep -q com.apple.security.virtualization ||
            die "hull-vm-vz lacks the virtualization entitlement"
        # Never the test build (runner/Makefile "test-helper"): its fault marker.
        ! grep -aq 'hull-vm-vz-test-fault' "$b/bin/hull-vm-vz" || die "hull-vm-vz is the test build (HV_TEST_LATE_START)"
        for f in vmlinux rootfs.ext4 build-rootfs.ext4; do install -m 0444 "$IMG/$f" "$b/images/$f"; done
        mkdir -p "$b/e2fsprogs/sbin"
        ( cd "$E2FS" && shasum -a 256 -c --quiet SHA256SUMS ) || die "$E2FS does not match its SHA256SUMS"
        for f in mke2fs mkfs.ext4 debugfs; do install -m 0755 "$E2FS/sbin/$f" "$b/e2fsprogs/sbin/$f"; done
        cp "$E2FS/SHA256SUMS" "$b/e2fsprogs/SHA256SUMS"
        install -m 0755 "$HULLB" "$b/hull"
        mkdir -p "$b/packaging/macos"
        cp "$repo/packaging/macos/install-system.sh" "$repo/packaging/macos/uninstall-system.sh" \
           "$repo/packaging/macos/io.artalis.hull-vm-runner.plist" "$repo/packaging/macos/pinned.sha256" \
           "$b/packaging/macos/" ;;
esac
echo "$VER" > "$b/VERSION"
( cd "$b" && find . -type f | LC_ALL=C sort | while read -r f; do sha "${f#./}"; done > "$stage/sums" )
mv "$stage/sums" "$b/SHA256SUMS"
# Owner and group are set at install; the archive carries none of the builder's.
tar_owner=(--owner=0 --group=0); tar --version 2>/dev/null | grep -q bsdtar && tar_owner=(--uid 0 --gid 0)
( cd "$stage" && COPYFILE_DISABLE=1 tar "${tar_owner[@]}" -czf "$OUT/$name.tar.gz" "$name" )
( cd "$OUT" && sha "$name.tar.gz" )
