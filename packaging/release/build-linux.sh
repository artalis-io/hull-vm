#!/usr/bin/env bash
# build-linux.sh - build the release runner and CLI with the locked toolchain.
#
# usage: packaging/release/build-linux.sh HULL_BIN
#
#   HULL_BIN  the pinned hull for this platform (its digest must match the
#             `hull` line of packaging/release/linux-<arch>.sha256)
#
# On Linux x86-64 or ARM64 with docker. The build runs
# in the pinned BASE_IMAGE (guest/images/deps.lock) with the toolchain locked
# in the `tool` rows of guest/images/debs.lock or debs.arm64.lock, without a
# network, as the calling user: `make clean`, the runner and its tests, then
# `hull build` of the CLI (which links with the same toolchain). libhull is
# fetched and verified on the host first (`make deps`). The same commit then
# gives the same runner and CLI bytes on any host: the release workflow and the
# qualification hosts both build this way.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
HULLB=${1:?usage: build-linux.sh HULL_BIN}
here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/../.." && pwd -P)
die() { echo "build-linux: $*" >&2; exit 10; }

# The build setting (runner/Makefile POOL_RECLAIM_AUTO): 0 unless a
# qualification candidate asks for 1; the runner must report what was asked.
PRA=${POOL_RECLAIM_AUTO:-0}
case "$PRA" in 0|1) ;; *) die "POOL_RECLAIM_AUTO is 0 or 1, not '$PRA'" ;; esac
# shellcheck source=guest/images/deps.lock
. "$repo/guest/images/deps.lock"
case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)        PLAT=linux-x86_64;  LOCK=debs.lock ;;
    Linux-aarch64)       PLAT=linux-aarch64; LOCK=debs.arm64.lock ;;
    *) die "build on Linux x86-64 or ARM64" ;;
esac
HULLB=$(cd "$(dirname "$HULLB")" && pwd -P)/$(basename "$HULLB")
want=$(awk '$1!~/^#/ && $2=="hull"{print $1}' "$here/$PLAT.sha256")
[ "$(sha256sum "$HULLB" | cut -d' ' -f1)" = "$want" ] || die "$HULLB is not the pinned hull ($want)"

make -C "$repo/runner" deps HULL="$HULLB"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
"$repo/guest/images/fetch-toolchain.sh" "$tmp/tool"

docker run --rm --network=none -e U="$(id -u)" -e G="$(id -g)" -e PRA="$PRA" \
    -v "$repo:/src" -v "$tmp/tool:/tool:ro" -v "$HULLB:/usr/local/bin/hull:ro" \
    "$BASE_IMAGE" bash -euc '
  dpkg -i /tool/*.deb >/dev/null
  exec setpriv --reuid="$U" --regid="$G" --clear-groups env HOME=/tmp bash -euc "
    cd /src
    cc --version | head -1; ld --version | head -1
    make -s -C runner clean && make -s -C runner/vendor/keel clean
    make -s -C runner -j\$(nproc) HULL=hull POOL_RECLAIM_AUTO=\$PRA
    make -s -C runner test HULL=hull POOL_RECLAIM_AUTO=\$PRA | grep -E \"PASSED|FAILED\"
    cd cli && hull build -o hull-vm . >/dev/null"'
# What built them, for bundle.sh: the digest of the locked toolchain rows.
grep '^tool' "$repo/guest/images/$LOCK" | sha256sum | cut -d' ' -f1 > "$repo/runner/build/$PLAT/toolchain"
[ "$("$repo/runner/build/$PLAT/hull-vm-runner" build-config)" = "pool_reclaim_auto=$PRA" ] ||
    die "hull-vm-runner reports '$("$repo/runner/build/$PLAT/hull-vm-runner" build-config)', not pool_reclaim_auto=$PRA"
echo "build config: pool_reclaim_auto=$PRA"
( cd "$repo" && sha256sum "runner/build/$PLAT/hull-vm-runner" cli/hull-vm )
