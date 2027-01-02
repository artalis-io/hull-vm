#!/usr/bin/env bash
# build-macos.sh - build the release runner, VMM helper, sandbox wrapper and CLI
# with the pinned toolchain.
#
# usage: packaging/release/build-macos.sh HULL_BIN
#
#   HULL_BIN  the pinned hull-darwin-arm64 (packaging/macos/pinned.sha256)
#
# On a Mac on Apple silicon whose active developer tools (xcode-select, or
# DEVELOPER_DIR) are the ones in packaging/release/macos-toolchain. Builds from
# clean with the deployment target runner/Makefile states (the CLI's `hull
# build` link gets it too), runs the unit tests, and stamps the toolchain for
# bundle.sh. The release workflow and a qualifying Mac both build this way.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
HULLB=${1:?usage: build-macos.sh HULL_BIN}
here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/../.." && pwd -P)
die() { echo "build-macos: $*" >&2; exit 10; }

# The build setting (runner/Makefile POOL_RECLAIM_AUTO): 0 unless a
# qualification candidate asks for 1; the runner must report what was asked.
PRA=${POOL_RECLAIM_AUTO:-0}
case "$PRA" in 0|1) ;; *) die "POOL_RECLAIM_AUTO is 0 or 1, not '$PRA'" ;; esac
[ "$(uname -s)-$(uname -m)" = Darwin-arm64 ] || die "build on macOS on Apple silicon"
want=$(awk '$1!~/^#/ && $2=="hull-darwin-arm64"{print $1}' "$repo/packaging/macos/pinned.sha256")
[ "$(shasum -a 256 "$HULLB" | cut -d' ' -f1)" = "$want" ] || die "$HULLB is not the pinned hull ($want)"
"$here/check-macos-toolchain.sh"
MACOSX_DEPLOYMENT_TARGET=$(sed -n 's/^ *export MACOSX_DEPLOYMENT_TARGET := *//p' "$repo/runner/Makefile")
export MACOSX_DEPLOYMENT_TARGET
[ -n "$MACOSX_DEPLOYMENT_TARGET" ] || die "runner/Makefile states no deployment target"
make -s -C "$repo/runner" clean && make -s -C "$repo/runner/vendor/keel" clean
make -s -C "$repo/runner" -j"$(sysctl -n hw.ncpu)" HULL="$HULLB" POOL_RECLAIM_AUTO="$PRA"
make -s -C "$repo/runner" test HULL="$HULLB" POOL_RECLAIM_AUTO="$PRA" | grep -E "PASSED|FAILED"
( cd "$repo/cli" && "$HULLB" build -o hull-vm . >/dev/null )
build=$repo/runner/build/darwin-arm64
for b in hull-vm-runner hull-vm-runner-hooked; do
    [ "$("$build/$b" build-config)" = "pool_reclaim_auto=$PRA" ] || die "$b reports '$("$build/$b" build-config)', not pool_reclaim_auto=$PRA"
done
echo "build config: pool_reclaim_auto=$PRA"
# What built them, for bundle.sh: the pinned toolchain file's digest.
shasum -a 256 "$here/macos-toolchain" | cut -d' ' -f1 > "$build/toolchain"
echo "deployment target $MACOSX_DEPLOYMENT_TARGET"
( cd "$repo" && shasum -a 256 runner/build/darwin-arm64/hull-vm-runner runner/build/darwin-arm64/hull-vm-vz \
      runner/build/darwin-arm64/hull-vm-sandbox cli/hull-vm )
# TEST ONLY, not bundled: the runner with the pool fault hooks, for the macOS
# system-mode qualification's fault cases (built by `make test` above).
( cd "$repo" && shasum -a 256 runner/build/darwin-arm64/hull-vm-runner-hooked )
