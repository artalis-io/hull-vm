#!/usr/bin/env bash
# build-images.sh - build the pinned VMM artifacts and guest images.
#
# usage: guest/images/build-images.sh OUT_DIR
#
# Images are built natively, for the architecture of the host that builds them
# (x86_64 or aarch64): the guest runs on the same architecture as its host.
#
# Produces in OUT_DIR:
#   firecracker, jailer      from the pinned release (SHA-256 checked)
#   vmlinux                  guest kernel built by build-kernel.sh (Landlock on);
#                            on aarch64 the arm64 Image format Firecracker boots
#   rootfs.ext4              run guest: /sbin/hull-vm-init + glibc, nothing else
#   build-rootfs.ext4        build guest: the run guest + hull + the link toolchain
#   hull                     the pinned hull (also the runner's verifier)
#   *.packages, SHA256SUMS   what went in, and the digests of what came out
#
# The guests have no distribution (guest/images/debs.lock says why that is
# enough): the root filesystems are assembled here from pinned, checksummed
# packages unpacked without dpkg, made into ext4 with mkfs.ext4 -d, and given
# root ownership with debugfs. No container is involved in that.
#
# Needs: curl, sha256sum, ar, zstd, tar, readelf, mkfs.ext4 + debugfs
# (e2fsprogs >= 1.43), and docker only to compile the kernel and the static
# init in the pinned base image. Runs as an unprivileged user; nothing here
# needs root on the host.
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
case "$(uname -m)" in
    x86_64)        ARCH=x86_64;  LOCK="$here/debs.lock";       DEB_BASE=$UBUNTU_SNAPSHOT ;;
    aarch64|arm64) ARCH=aarch64; LOCK="$here/debs.arm64.lock"; DEB_BASE=$UBUNTU_PORTS_FILES ;;
    *) echo "build-images: unsupported host architecture $(uname -m)" >&2; exit 1 ;;
esac
TRIPLET=$ARCH-linux-gnu
fc_sha=FIRECRACKER_SHA256_$ARCH
for t in curl sha256sum ar zstd tar readelf mkfs.ext4 debugfs docker; do
    command -v "$t" >/dev/null || PATH=$PATH:/sbin:/usr/sbin command -v "$t" >/dev/null \
        || { echo "build-images: needs $t" >&2; exit 1; }
done
export PATH=$PATH:/sbin:/usr/sbin
# The staging trees inherit the umask, and mkfs.ext4 -d copies their modes into
# the images: fix it, or the image bytes (and the guest's directory modes)
# depend on who builds them.
umask 022
tmp=$(mktemp -d); trap 'chmod -R u+w "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT
# Fixed times and identifiers, so the same inputs give the same image bytes.
EPOCH=${SOURCE_DATE_EPOCH:-1767225600}   # 2026-01-01T00:00:00Z

fetch() { # url sha256 dest
    curl -fsSL --retry 5 -o "$3.part" "$1"
    echo "$2  $3.part" | sha256sum -c --quiet - || { echo "checksum mismatch: $1" >&2; exit 1; }
    mv "$3.part" "$3"
}

echo "== firecracker $FIRECRACKER_VERSION ($ARCH)"
fetch "$FIRECRACKER_RELEASES/$FIRECRACKER_VERSION/firecracker-$FIRECRACKER_VERSION-$ARCH.tgz" \
      "${!fc_sha}" "$tmp/fc.tgz"
tar -xzf "$tmp/fc.tgz" -C "$tmp"
rel="$tmp/release-$FIRECRACKER_VERSION-$ARCH"
( cd "$rel" && sha256sum -c --quiet SHA256SUMS 2>/dev/null || true )
install -m 0755 "$rel/firecracker-$FIRECRACKER_VERSION-$ARCH" "$OUT/firecracker"
install -m 0755 "$rel/jailer-$FIRECRACKER_VERSION-$ARCH" "$OUT/jailer"

echo "== kernel"
"$here/build-kernel.sh" "$OUT"

echo "== hull $HULL_VERSION"
mkdir -p "$tmp/hull"
curl -fsSL https://gethull.dev/install.sh | HULL_VERSION="$HULL_VERSION" HULL_PREFIX="$tmp/hull" HULL_FORCE=1 sh >/dev/null
install -m 0755 "$tmp/hull/hull" "$OUT/hull"
"$OUT/hull" version

echo "== guest init (static, compiled in the pinned base image with the locked toolchain)"
mkdir -p "$tmp/init" "$tmp/tool"
"$here/fetch-toolchain.sh" "$tmp/tool"
# Hardened as the runner (runner/Makefile HARDEN), and a static PIE: PID 1 in
# every guest gets ASLR too. CET on x86-64, BTI and PAC on ARM64.
case "$ARCH" in x86_64) cf=-fcf-protection=full ;; aarch64) cf=-mbranch-protection=standard ;; esac
docker run --rm --network=none -e CF="$cf" -v "$repo/guest:/g:ro" -v "$tmp/init:/w" -v "$tmp/tool:/tool:ro" "$BASE_IMAGE" bash -euc '
  dpkg -i /tool/*.deb >/dev/null
  gcc -std=c11 -static-pie -fPIE -O2 -Wall -Wextra -Wshadow -Wformat=2 -Werror \
      -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fstack-clash-protection -ftrivial-auto-var-init=zero \
      -fzero-call-used-regs=used-gpr "$CF" -Wl,-z,relro,-z,now,-z,noexecstack,-z,separate-code \
      -o /w/hull-vm-init /g/init/hull-vm-init.c
  chown '"$(id -u):$(id -g)"' /w/hull-vm-init'
"$repo/packaging/release/check-hardening.sh" "$tmp/init/hull-vm-init"

echo "== packages ($(basename "$LOCK"), $DEB_BASE)"
mkdir -p "$tmp/debs"
: > "$tmp/run.packages"; : > "$tmp/build.packages"
while read -r img pkg ver sha path; do
    case "$img" in run|build) ;; *) continue ;; esac
    case "$ARCH" in
        x86_64)  url="$DEB_BASE/$path" ;;             # the archive snapshot's pool
        aarch64) url="$DEB_BASE/${path##*/}" ;;       # Launchpad keeps every published file
    esac
    fetch "$url" "$sha" "$tmp/debs/$pkg.deb"
    echo "$pkg $ver $sha" >> "$tmp/build.packages"
    [ "$img" = run ] && echo "$pkg $ver $sha" >> "$tmp/run.packages"
done < "$LOCK"

unpack() { # deb dir: the data member only (no maintainer scripts run), minus usr/share
    local m; m=$(ar t "$1" | grep '^data\.tar') || { echo "no data member in $1" >&2; exit 1; }
    case "$m" in
        data.tar.zst) ar p "$1" "$m" | zstd -dcq ;;
        data.tar.xz)  ar p "$1" "$m" | xz -dc ;;
        *) echo "unsupported $m in $1" >&2; exit 1 ;;
    esac | tar -x -p --keep-directory-symlink -C "$2" --exclude='./usr/share' --exclude='./usr/share/*'
}

skeleton() { # dir
    local d=$1
    mkdir -p "$d"/usr/{bin,sbin,lib,lib64} "$d"/etc
    ln -s usr/bin "$d/bin"; ln -s usr/sbin "$d/sbin"; ln -s usr/lib "$d/lib"; ln -s usr/lib64 "$d/lib64"
    mkdir -p "$d"/{proc,sys,dev,tmp,run,pkg,data,src,out}
    install -m 0755 "$tmp/init/hull-vm-init" "$d/usr/sbin/hull-vm-init"
    # The guest's resolver: every name -> the guest-local egress forwarder.
    printf "nameserver 127.0.0.1\noptions ndots:0 attempts:2 timeout:2\n" > "$d/etc/resolv.conf"
    printf "127.0.0.1 localhost\n# hull-vm guest: this is the guest image, not the host\n" > "$d/etc/hosts"
    echo hull-vm-guest > "$d/etc/hostname"
    printf "root:x:0:0::/:/nonexistent\napp:x:1000:1000::/data/home:/nonexistent\nnobody:x:65534:65534::/nonexistent:/nonexistent\n" > "$d/etc/passwd"
    printf "root:x:0:\napp:x:1000:\nnogroup:x:65534:\n" > "$d/etc/group"
    printf "passwd: files\ngroup: files\nhosts: files dns\n" > "$d/etc/nsswitch.conf"
}

# Every program the guest runs must find its loader and libraries in the image.
closure() { # root file...
    local root=$1; shift
    local queue=("$@") seen=" " f n lib found missing=0
    while [ ${#queue[@]} -gt 0 ]; do
        f=${queue[0]}; queue=("${queue[@]:1}")
        case "$seen" in *" $f "*) continue ;; esac; seen="$seen$f "
        [ -e "$root$f" ] || { echo "  missing in image: $f" >&2; missing=1; continue; }
        n=$(readelf -l "$root$f" 2>/dev/null | sed -n 's/.*Requesting program interpreter: \(.*\)]/\1/p')
        [ -n "$n" ] && queue+=("$n")
        for lib in $(readelf -d "$root$f" 2>/dev/null | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
            found=""
            for dir in /usr/lib/$TRIPLET /usr/lib64 /usr/lib; do
                [ -e "$root$dir/$lib" ] && { found=$dir/$lib; break; }
            done
            if [ -n "$found" ]; then queue+=("$found"); else echo "  $f needs $lib: not in the image" >&2; missing=1; fi
        done
    done
    return $missing
}

mkimage() { # dir out.ext4 size_mib
    find "$1" -exec touch -h -d "@$EPOCH" {} +
    rm -f "$2"; truncate -s "$3M" "$2"
    E2FSPROGS_FAKE_TIME=$EPOCH mkfs.ext4 -q -F -L rootfs -U 6c0e4f0e-4f6b-4b52-9a63-68756c6c766d \
        -E root_owner=0:0,hash_seed=6c0e4f0e-4f6b-4b52-9a63-68756c6c766d -d "$1" "$2"
    # mkfs.ext4 -d copies the builder's uid/gid; everything in a guest image is root's.
    # sif stamps the inode's ctime with the real time, so ctime is set back after.
    ( cd "$1" && find . -mindepth 1 | sed 's|^\.||' | LC_ALL=C sort ) \
        | awk -v e="$EPOCH" '{print "sif \"" $0 "\" uid 0"; print "sif \"" $0 "\" gid 0"; print "sif \"" $0 "\" ctime @" e}' > "$tmp/own.cmds"
    E2FSPROGS_FAKE_TIME=$EPOCH debugfs -w -f "$tmp/own.cmds" "$2" >/dev/null 2>"$tmp/own.err"
    if grep -v '^debugfs' "$tmp/own.err" | grep -q .; then cat "$tmp/own.err" >&2; exit 1; fi
    e2fsck -fn "$2" >/dev/null || { echo "e2fsck failed on $2" >&2; exit 1; }
    local p
    for p in / /usr/sbin/hull-vm-init /usr/lib/$TRIPLET/libc.so.6 /etc/passwd; do
        debugfs -R "stat \"$p\"" "$2" 2>/dev/null | grep -Eq 'User: +0 +Group: +0' \
            || { echo "$p in $2 is not root-owned" >&2; exit 1; }
    done
}

echo "== run rootfs: init + glibc"
R=$tmp/run; mkdir -p "$R"; skeleton "$R"
while read -r pkg _; do unpack "$tmp/debs/$pkg.deb" "$R"; done < "$tmp/run.packages"
# A Hull app needs what the pinned hull needs (both are built the same way).
cp "$OUT/hull" "$tmp/probe-hull"
mkdir -p "$R/.probe"; cp "$tmp/probe-hull" "$R/.probe/hull"
closure "$R" /.probe/hull /usr/sbin/hull-vm-init || { echo "run rootfs is missing libraries" >&2; exit 1; }
rm -rf "$R/.probe"
mkimage "$R" "$OUT/rootfs.ext4" 64

echo "== build rootfs: + hull + the link toolchain (no compiler)"
B=$tmp/build; mkdir -p "$B"; skeleton "$B"
while read -r pkg _; do unpack "$tmp/debs/$pkg.deb" "$B"; done < "$tmp/build.packages"
mkdir -p "$B/usr/local/bin"; install -m 0755 "$OUT/hull" "$B/usr/local/bin/hull"
# What the Debian alternatives and meta packages would have linked.
ln -sf "$TRIPLET-gcc-13" "$B/usr/bin/cc"; ln -sf "$TRIPLET-gcc-13" "$B/usr/bin/gcc"
for t in ld ld.bfd nm strip ar ranlib objcopy objdump readelf; do
    [ -e "$B/usr/bin/$TRIPLET-$t" ] && ln -sf "$TRIPLET-$t" "$B/usr/bin/$t"
done
# hull build emits its own object file: the compilers proper are not needed,
# and are left out rather than shipped unrunnable.
rm -f "$B"/usr/libexec/gcc/$TRIPLET/13/{cc1,lto1,cc1plus,cc1obj}
closure "$B" /usr/local/bin/hull /usr/sbin/hull-vm-init /usr/bin/$TRIPLET-gcc-13 \
    /usr/libexec/gcc/$TRIPLET/13/collect2 /usr/libexec/gcc/$TRIPLET/13/lto-wrapper \
    /usr/libexec/gcc/$TRIPLET/13/liblto_plugin.so \
    /usr/bin/$TRIPLET-ld.bfd /usr/bin/$TRIPLET-nm /usr/bin/$TRIPLET-strip \
    || { echo "build rootfs is missing libraries" >&2; exit 1; }
for f in Scrt1.o crti.o crtn.o libc.so libm.so libc_nonshared.a libpthread.a; do
    [ -e "$B/usr/lib/$TRIPLET/$f" ] || { echo "build rootfs lacks $f" >&2; exit 1; }
done
mkimage "$B" "$OUT/build-rootfs.ext4" 384

cp "$tmp/run.packages" "$OUT/rootfs.packages"; cp "$tmp/build.packages" "$OUT/build-rootfs.packages"
chmod 0444 "$OUT/rootfs.ext4" "$OUT/build-rootfs.ext4"
( cd "$OUT" && sha256sum firecracker jailer vmlinux hull rootfs.ext4 build-rootfs.ext4 > SHA256SUMS && cat SHA256SUMS )
echo "== done: $OUT"
