#!/usr/bin/env bash
# lock-toolchain.sh - resolve the pinned build toolchain and print its `tool` rows.
#
# usage: guest/images/lock-toolchain.sh > rows    (on an x86-64 or ARM64 Linux host, with docker)
#
# The release binaries (runner, CLI link) and the guest init are compiled in
# BASE_IMAGE with exactly these packages: gcc, libc6-dev and make, with every
# dependency the base image lacks. apt resolves them inside BASE_IMAGE against
# the current Ubuntu archive (ports on arm64), so both architectures lock the
# same versions. Each file is then fetched from Launchpad, which keeps every
# published package at a permanent URL (UBUNTU_PORTS_FILES; for amd64 too), and
# checked against the SHA-256 in apt's signed index before it is printed. Replace the `tool` rows of debs.lock or debs.arm64.lock with the
# output; packaging/release/build-linux.sh and build-images.sh install them.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=guest/images/deps.lock
. "$here/deps.lock"
case "$(uname -m)" in
    x86_64|aarch64|arm64) ;;
    *) echo "lock-toolchain: unsupported host $(uname -m)" >&2; exit 1 ;;
esac
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
docker run --rm "$BASE_IMAGE" bash -euc '
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -qq --no-install-recommends --print-uris gcc libc6-dev make | tr -d "\047" | grep "^http" |
  while read -r url file _; do
      name=${file%%_*}; ver=${file#*_}; ver=${ver%_*}; ver=${ver//%3a/:}
      # The SHA-256 from the signed index, for exactly this version.
      sha=$(apt-cache show --no-all-versions "$name=$ver" | sed -n "s/^SHA256: //p" | head -1)
      echo "$url $file $name $ver $sha"
  done' > "$tmp/uris"
[ -s "$tmp/uris" ] || { echo "lock-toolchain: apt resolved nothing" >&2; exit 1; }
while read -r url file name ver want; do
    [ -n "$want" ] || { echo "lock-toolchain: $file: no SHA-256 in the index" >&2; exit 1; }
    path=pool/${url#*/pool/}
    # By the pool's file name (apt's local name for a file also carries the epoch).
    src="$UBUNTU_PORTS_FILES/${path##*/}"
    curl -fsSL --retry 5 -o "$tmp/f.deb" "$src" || { echo "lock-toolchain: cannot fetch $src ($url)" >&2; exit 1; }
    got=$(sha256sum "$tmp/f.deb" | cut -d' ' -f1)
    [ "$got" = "$want" ] || { echo "lock-toolchain: $src does not match the signed index" >&2; exit 1; }
    printf 'tool  %-26s %-24s %s %s\n' "$name" "$ver" "$got" "$path"
done < "$tmp/uris"
