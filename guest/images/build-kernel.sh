#!/usr/bin/env bash
# build-kernel.sh - the guest kernel: Firecracker's CI configuration for
# 6.1.155 plus Landlock.
#
# Hull's runtime refuses to report a full sandbox (and an app refuses to start)
# without Landlock filesystem confinement; Firecracker's CI kernel is built
# without it (# CONFIG_SECURITY_LANDLOCK is not set). Rather than run the app
# with --allow-degraded-sandbox, the guest gets a kernel that has it, so Hull's
# own in-guest sandbox stays fully in force as a second layer inside the VM.
#
# usage: guest/images/build-kernel.sh OUT_DIR
# Produces OUT_DIR/vmlinux (and vmlinux.config) for the host's architecture:
# on x86_64 the ELF vmlinux, on aarch64 the arm64 Image (the format Firecracker
# boots there), under the same file name. Needs docker, curl, sha256sum.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd -P)
OUT=${1:?usage: build-kernel.sh OUT_DIR}
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd -P)
. "$here/deps.lock"
# Override for experiments: KERNEL_SRC_URL / KERNEL_SRC_SHA256 in the environment.
KERNEL_SRC_URL=${HVM_KERNEL_SRC_URL:-$KERNEL_SRC_URL}
KERNEL_SRC_SHA256=${HVM_KERNEL_SRC_SHA256:-$KERNEL_SRC_SHA256}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
case "$(uname -m)" in
    x86_64)        KARCH=x86;   KTARGET=vmlinux; KOUT=vmlinux;                 cfg=x86_64 ;;
    aarch64|arm64) KARCH=arm64; KTARGET=Image;   KOUT=arch/arm64/boot/Image;   cfg=aarch64 ;;
    *) echo "build-kernel: unsupported host architecture $(uname -m)" >&2; exit 1 ;;
esac
cu=KERNEL_CONFIG_URL_$cfg; cs=KERNEL_CONFIG_SHA256_$cfg
KERNEL_CONFIG_URL=${!cu}; KERNEL_CONFIG_SHA256=${!cs}

fetch() {
    curl -fsSL --retry 5 -o "$3.part" "$1"
    echo "$2  $3.part" | sha256sum -c --quiet - || { echo "checksum mismatch: $1" >&2; exit 1; }
    mv "$3.part" "$3"
}
fetch "$KERNEL_SRC_URL" "$KERNEL_SRC_SHA256" "$tmp/linux.tar.xz"
fetch "$KERNEL_CONFIG_URL" "$KERNEL_CONFIG_SHA256" "$tmp/fc.config"

docker run --rm -v "$tmp:/w" "$BASE_IMAGE" bash -euc '
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends build-essential bc bison flex libelf-dev libssl-dev xz-utils python3 >/dev/null
  cd /w && tar -xJf linux.tar.xz && cd linux-*/
  cp /w/fc.config .config
  ./scripts/config --enable SECURITY_LANDLOCK \
                   --set-str LSM "landlock,lockdown,yama,loadpin,safesetid,integrity,selinux,smack,tomoyo,apparmor,bpf"
  make ARCH='"$KARCH"' olddefconfig >/dev/null
  grep -q "^CONFIG_SECURITY_LANDLOCK=y" .config
  # No build time, user, host or build count in the image (reproducible builds).
  export KBUILD_BUILD_TIMESTAMP="2026-01-01 00:00:00 UTC" KBUILD_BUILD_USER=hull-vm \
         KBUILD_BUILD_HOST=hull-vm KBUILD_BUILD_VERSION=1
  make ARCH='"$KARCH"' -j"$(nproc)" '"$KTARGET"' >/dev/null
  cp '"$KOUT"' /w/vmlinux && cp .config /w/vmlinux.config
  cd /w && rm -rf linux-*/
  chown '"$(id -u):$(id -g)"' /w/vmlinux /w/vmlinux.config'
install -m 0444 "$tmp/vmlinux" "$OUT/vmlinux"
install -m 0444 "$tmp/vmlinux.config" "$OUT/vmlinux.config"
grep -E '^CONFIG_SECURITY_LANDLOCK=|^CONFIG_LSM=|^CONFIG_VIRTIO_VSOCKETS=' "$OUT/vmlinux.config"
sha256sum "$OUT/vmlinux"
