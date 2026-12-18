#!/usr/bin/env bash
# fetch-toolchain.sh - fetch the locked host build toolchain into DIR.
#
# usage: guest/images/fetch-toolchain.sh DIR
#
# The `tool` rows of debs.lock (x86-64) or debs.arm64.lock (ARM64), for the
# host's architecture: each .deb is fetched from UBUNTU_PORTS_FILES (Launchpad)
# by its pool file name and checked against its SHA-256. `dpkg -i DIR/*.deb` in
# BASE_IMAGE then gives the pinned gcc, binutils, libc6-dev and make.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd -P)
OUT=${1:?usage: fetch-toolchain.sh DIR}
# shellcheck source=guest/images/deps.lock
. "$here/deps.lock"
case "$(uname -m)" in
    x86_64)        LOCK=$here/debs.lock ;;
    aarch64|arm64) LOCK=$here/debs.arm64.lock ;;
    *) echo "fetch-toolchain: unsupported host $(uname -m)" >&2; exit 1 ;;
esac
mkdir -p "$OUT"
n=0
while read -r img pkg _ sha path; do
    [ "$img" = tool ] || continue
    f=$OUT/${path##*/}
    if ! { [ -f "$f" ] && echo "$sha  $f" | sha256sum -c --quiet - 2>/dev/null; }; then
        curl -fsSL --retry 5 -o "$f.part" "$UBUNTU_PORTS_FILES/${path##*/}"
        echo "$sha  $f.part" | sha256sum -c --quiet - || { echo "fetch-toolchain: $pkg does not match its SHA-256" >&2; exit 1; }
        mv "$f.part" "$f"
    fi
    n=$((n + 1))
done < "$LOCK"
[ "$n" -gt 0 ] || { echo "fetch-toolchain: no tool rows in $LOCK" >&2; exit 1; }
