#!/usr/bin/env bash
# build-e2fsprogs.sh - build the runner's mkfs.ext4 and debugfs for the macOS
# system install, from the source tarball pinned in guest/images/deps.lock.
#
# usage: packaging/macos/build-e2fsprogs.sh OUT_DIR
#
# Unprivileged. Downloads E2FSPROGS_URL, checks it against E2FSPROGS_SHA256,
# builds it in a temporary directory and writes OUT_DIR/sbin/{mke2fs,
# mkfs.ext4,debugfs} and OUT_DIR/SHA256SUMS. install-system.sh copies them to
# /Library/Hull-VM/e2fsprogs. Nothing outside OUT_DIR is changed.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
OUT=${1:?usage: build-e2fsprogs.sh OUT_DIR}
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=../../guest/images/deps.lock
. "$here/../../guest/images/deps.lock"
[ "$(uname -s)" = Darwin ] || { echo "macOS only (Linux hosts use the distribution's e2fsprogs)"; exit 2; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/hv-e2fs.XXXXXX")
trap 'chmod -R u+w "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT
tar=$tmp/${E2FSPROGS_URL##*/}
curl -fsSL --proto '=https' -o "$tar" "$E2FSPROGS_URL"
got=$(shasum -a 256 "$tar" | cut -d' ' -f1)
[ "$got" = "$E2FSPROGS_SHA256" ] || { echo "e2fsprogs: checksum mismatch ($got)"; exit 10; }

mkdir "$tmp/src"
tar -xJf "$tar" -C "$tmp/src" --strip-components=1
cd "$tmp/src"
# Only the two tools the runner uses. No NLS, no FUSE, no shared libraries,
# so the binaries depend on nothing outside the macOS system libraries.
# Reproducible: the deployment target the runner states (runner/Makefile), no
# build path in the debug map or the objects, and no archive member times.
# Hardened as the runner: debugfs reads guest-written drives (as the VM's account).
export MACOSX_DEPLOYMENT_TARGET=15.0 ZERO_AR_DATE=1
./configure --quiet --disable-nls --disable-fuse2fs --disable-defrag \
    --disable-imager --disable-resizer --disable-e2initrd-helper --disable-uuidd \
    --disable-tdb --disable-backtrace \
    CFLAGS="-O2 -ffile-prefix-map=$tmp/src=. -fstack-protector-strong -D_FORTIFY_SOURCE=3 -ftrivial-auto-var-init=zero" LDFLAGS="-Wl,-oso_prefix,$tmp/src/" >"$tmp/configure.log" 2>&1 ||
    { tail -20 "$tmp/configure.log"; exit 1; }
make -j"$(sysctl -n hw.ncpu)" libs >"$tmp/make.log" 2>&1 || { tail -30 "$tmp/make.log"; exit 1; }
make -C misc mke2fs >>"$tmp/make.log" 2>&1 || { tail -30 "$tmp/make.log"; exit 1; }
make -C debugfs debugfs >>"$tmp/make.log" 2>&1 || { tail -30 "$tmp/make.log"; exit 1; }

mkdir -p "$OUT/sbin"
install -m 0755 misc/mke2fs "$OUT/sbin/mke2fs"
install -m 0755 misc/mke2fs "$OUT/sbin/mkfs.ext4"   # mke2fs picks ext4 from its name
install -m 0755 debugfs/debugfs "$OUT/sbin/debugfs"
# mke2fs reads mke2fs.conf for the ext4 feature set; without one it uses its
# built-in defaults, which already describe ext4.
otool -L "$OUT/sbin/mke2fs" "$OUT/sbin/debugfs" | grep -v -e ':$' -e '/usr/lib/' -e '/System/' &&
    { echo "unexpected non-system library dependency"; exit 1; }
( cd "$OUT" && shasum -a 256 sbin/mke2fs sbin/mkfs.ext4 sbin/debugfs > SHA256SUMS && cat SHA256SUMS )
"$OUT/sbin/mke2fs" -V 2>&1 | head -1
