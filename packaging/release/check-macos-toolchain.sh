#!/usr/bin/env bash
# check-macos-toolchain.sh - refuse a compiler, Swift or SDK other than the pinned one.
#
# usage: packaging/release/check-macos-toolchain.sh
#
# Compares the active developer tools (xcode-select, or DEVELOPER_DIR) with
# packaging/release/macos-toolchain. Prints what it found; exit 10 on a mismatch.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd -P)
want() { awk -v k="$1" '$1==k{print $2}' "$here/macos-toolchain"; }
clang=$(xcrun clang --version | sed -n 's/.*(\(clang-[0-9.]*\)).*/\1/p' | head -1)
swift=$(xcrun swiftc --version 2>&1 | sed -n 's/.*Apple Swift version \([0-9.]*\).*/\1/p' | head -1)
sdk=$(xcrun --show-sdk-version)
echo "toolchain: $(xcode-select -p) clang $clang, swift $swift, sdk $sdk"
bad=0
[ "$clang" = "$(want clang)" ] || { echo "clang is $clang, not $(want clang)" >&2; bad=1; }
[ "$swift" = "$(want swift)" ] || { echo "swift is $swift, not $(want swift)" >&2; bad=1; }
[ "$sdk" = "$(want sdk)" ]     || { echo "the SDK is $sdk, not $(want sdk)" >&2; bad=1; }
[ "$bad" = 0 ] || { echo "not the pinned macOS toolchain (packaging/release/macos-toolchain)" >&2; exit 10; }
