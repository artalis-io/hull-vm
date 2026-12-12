#!/usr/bin/env bash
# build-images.sh - build the pinned VMM artifacts and guest images.
#
# usage: guest/images/build-images.sh OUT_DIR
#
# Produces in OUT_DIR:
#   firecracker, jailer               from the pinned release (SHA-256 checked)
#   vmlinux                           guest kernel built by build-kernel.sh (Landlock on)
#   rootfs.ext4                       run guest: base + /sbin/hull-vm-init
#   build-rootfs.ext4                 build guest: + gcc/binutils/libc6-dev + hull + build script
#   hull                              the pinned hull (also the runner's verifier)
#   *.packages, SHA256SUMS            what went in, and the digests of what came out
#
# Needs: curl, sha256sum, docker (only to assemble root filesystems from the
# pinned base image; ext4 images are made with mkfs.ext4 -d INSIDE a throwaway
# container so file ownership is root's, as in the base image). Runs as an
# unprivileged user in the docker group; nothing here needs root on the host.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/../.." && pwd -P)
OUT=${1:?usage: build-images.sh OUT_DIR}
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd -P)
# shellcheck source=deps.lock
. "$here/deps.lock"
HULL_VERSION=$(cat "$repo/HULL_VERSION")
tmp=$(mktemp -d); trap 'rm -rf "$tmp"; docker rm -f hvm-img-base hvm-img-build >/dev/null 2>&1 || true' EXIT

fetch() { # url sha256 dest
    curl -fsSL --retry 5 -o "$3.part" "$1"
    echo "$2  $3.part" | sha256sum -c --quiet - || { echo "checksum mismatch: $1" >&2; exit 1; }
    mv "$3.part" "$3"
}

echo "== firecracker $FIRECRACKER_VERSION"
fetch "$FIRECRACKER_URL" "$FIRECRACKER_SHA256" "$tmp/fc.tgz"
tar -xzf "$tmp/fc.tgz" -C "$tmp"
rel="$tmp/release-$FIRECRACKER_VERSION-x86_64"
( cd "$rel" && sha256sum -c --quiet SHA256SUMS 2>/dev/null || true )
install -m 0755 "$rel/firecracker-$FIRECRACKER_VERSION-x86_64" "$OUT/firecracker"
install -m 0755 "$rel/jailer-$FIRECRACKER_VERSION-x86_64" "$OUT/jailer"

echo "== kernel (kernel.org 6.1.155 + Firecracker CI config + Landlock)"
"$here/build-kernel.sh" "$OUT"

echo "== hull $HULL_VERSION"
mkdir -p "$tmp/hull"
curl -fsSL https://gethull.dev/install.sh | HULL_VERSION="$HULL_VERSION" HULL_PREFIX="$tmp/hull" HULL_FORCE=1 sh >/dev/null
install -m 0755 "$tmp/hull/hull" "$OUT/hull"
"$OUT/hull" version

echo "== guest init (static, compiled in the pinned base)"
mkdir -p "$tmp/init"
cp "$repo/guest/init/hull-vm-init.c" "$tmp/init/"
docker run --rm --network=bridge -v "$tmp/init:/w" "$BASE_IMAGE" bash -euc '
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq && apt-get install -y -qq --no-install-recommends gcc libc6-dev >/dev/null
  gcc -static -O2 -Wall -Wextra -o /w/hull-vm-init /w/hull-vm-init.c
  chown '"$(id -u):$(id -g)"' /w/hull-vm-init'

echo "== run rootfs"
docker rm -f hvm-img-base >/dev/null 2>&1 || true
docker create --name hvm-img-base "$BASE_IMAGE" /bin/true >/dev/null
docker export hvm-img-base > "$tmp/base.tar"
echo "== build rootfs (gcc/binutils from the signed Ubuntu archive)"
docker rm -f hvm-img-build >/dev/null 2>&1 || true
docker run --name hvm-img-build "$BASE_IMAGE" bash -euc "
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq && apt-get install -y -qq --no-install-recommends $BUILD_PACKAGES >/dev/null
  apt-get clean && rm -rf /var/lib/apt/lists/*
  dpkg-query -W -f='\${Package} \${Version}\n' > /build-rootfs.packages"
docker export hvm-img-build > "$tmp/build.tar"
cp "$repo/guest/build/hull-vm-build.sh" "$tmp/hull-vm-build.sh"
cp "$tmp/hull/hull" "$tmp/hull-bin"

# Assemble both images as root inside a throwaway container, so ownership and
# modes are the base image's. The run image gets the guest's resolver (every
# name -> the guest-local egress forwarder) and a marked /etc/hosts.
docker run --rm -v "$tmp:/w" -v "$OUT:/out" "$BASE_IMAGE" bash -euc '
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq && apt-get install -y -qq --no-install-recommends e2fsprogs >/dev/null
  mk() { # tar image size_mib extra...
    d=$(mktemp -d); tar -xpf "$1" -C "$d"
    rm -f "$d/.dockerenv"; mkdir -p "$d/proc" "$d/sys" "$d/dev" "$d/tmp" "$d/run" "$d/pkg" "$d/data" "$d/src" "$d/out"
    install -m 0755 -o 0 -g 0 /w/init/hull-vm-init "$d/sbin/hull-vm-init"
    printf "nameserver 127.0.0.1\noptions ndots:0 attempts:2 timeout:2\n" > "$d/etc/resolv.conf"
    printf "127.0.0.1 localhost\n# hull-vm guest: this is the guest image, not the host\n" > "$d/etc/hosts"
    echo hull-vm-guest > "$d/etc/hostname"
    if [ "$4" = build ]; then
      install -m 0755 -o 0 -g 0 /w/hull-bin "$d/usr/local/bin/hull"
      mkdir -p "$d/usr/local/lib/hull-vm"
      install -m 0755 -o 0 -g 0 /w/hull-vm-build.sh "$d/usr/local/lib/hull-vm/hull-vm-build.sh"
      cp "$d/build-rootfs.packages" /out/build-rootfs.packages
    fi
    truncate -s "$3M" "$2"
    mkfs.ext4 -q -F -L rootfs -d "$d" "$2"
    chown '"$(id -u):$(id -g)"' "$2"; rm -rf "$d"
  }
  mk /w/base.tar /out/rootfs.ext4 512 run
  mk /w/build.tar /out/build-rootfs.ext4 2048 build
  chown '"$(id -u):$(id -g)"' /out/build-rootfs.packages'
docker run --rm "$BASE_IMAGE" dpkg-query -W -f='${Package} ${Version}\n' > "$OUT/rootfs.packages"
chmod 0444 "$OUT/rootfs.ext4" "$OUT/build-rootfs.ext4"
( cd "$OUT" && sha256sum firecracker jailer vmlinux hull rootfs.ext4 build-rootfs.ext4 > SHA256SUMS && cat SHA256SUMS )
echo "== done: $OUT"
