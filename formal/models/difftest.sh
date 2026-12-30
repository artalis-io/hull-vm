#!/bin/sh
# formal/models/difftest.sh - the libc models against glibc (difftest.c).
#
#   formal/models/difftest.sh [--guest-libc DIR] [-- difftest args: --seed N --random N]
#
# Authoritative only on Linux with glibc 2.39, the guest's C library
# (guest/images/deps.lock). Elsewhere (macOS) it only builds the test.
#
# Builds and runs difftest.c three ways:
#   plain        -D_FORTIFY_SOURCE=0, dynamic: the code as the CBMC harnesses
#                see it (tools/formal.py builds with -D_FORTIFY_SOURCE=0);
#   guest-flags  -static-pie -D_FORTIFY_SOURCE=3 -fstack-protector-strong
#                against the host's libc.a: as the guest init is built
#                (guest/images/build-images.sh);
#   guest-libc   (--guest-libc DIR) the same flags, linked against the exact
#                libc.a the guest init is built with: libc6-dev from
#                guest/images/debs.lock, fetched into DIR and checked against
#                its SHA-256 there.
# Each build also runs builtins/props.c: the properties the proofs need from
# CBMC's own strlen, strchr, strcmp, strncmp, memcpy and memset models
# (builtins/cbmc.sh proves them of the models), here tested of glibc over
# every input in a small alphabet; and the plain build checks that
# builtins/mutants.c, wrong versions of those functions, break them.
# Then, if mkfs.ext4 is installed (no root needed), checks the ext4
# superblock layout drive-label's pread stub assumes on real images.
# Any mismatch fails the script.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
guest_libc=
while [ $# -gt 0 ]; do
    case $1 in
        --guest-libc) guest_libc=$2; shift 2 ;;
        --) shift; break ;;
        *) echo "usage: $0 [--guest-libc DIR] [-- --seed N --random N]" >&2; exit 2 ;;
    esac
done

CC=${CC:-cc}
WARN="-std=c11 -O2 -Wall -Wextra -Wshadow -Wformat=2 -Werror -fno-builtin"
GUEST="-static-pie -fPIE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-protector-strong"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

echo "== environment"
echo "tree:   $(git -C "$repo" rev-parse HEAD 2>/dev/null || echo unknown)$(git -C "$repo" status --porcelain -- formal/models 2>/dev/null | grep -q . && echo ' (formal/models modified)' || true)"
echo "kernel: $(uname -srm)"
echo "cc:     $($CC --version | head -n 1)"
for f in libc_models.h libc_models.c difftest.c builtins/props.c builtins/mutants.c; do
    echo "sha256: $( (sha256sum "$here/$f" 2>/dev/null || shasum -a 256 "$here/$f") | cut -d' ' -f1)  formal/models/$f"
done

echo "== build: plain (as the CBMC harnesses see the code)"
# shellcheck disable=SC2086
$CC $WARN -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -o "$out/difftest-plain" "$here/difftest.c"
# shellcheck disable=SC2086
$CC $WARN -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -DPROPS_NATIVE -o "$out/props-plain" "$here/builtins/props.c"
for m in STRCMP STRNCMP STRCHR MEMCPY MEMSET; do
    # shellcheck disable=SC2086
    $CC $WARN -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -DPROPS_NATIVE -DBAD_$m -I "$here/builtins" \
        -o "$out/mutant-$m" "$here/builtins/mutants.c"
done

if [ "$(uname -s)" != Linux ] || ! ldd --version 2>&1 | grep -qi 'glibc\|gnu libc'; then
    echo "not Linux with glibc: built only. The authoritative run is on glibc 2.39 (formal/README.md)."
    exit 0
fi
echo "libc:   $(ldd --version | head -n 1)"
echo "strtol: $(nm -D --undefined-only "$out/difftest-plain" | grep -o '[_a-z0-9]*strtol[_a-z0-9]*' | sort -u | tr '\n' ' ')"

status=0
run() {
    echo "== run: $1"
    shift
    "$@" || status=1
}
run plain "$out/difftest-plain" "$@"
run "plain: builtins/props.c" "$out/props-plain"
for m in STRCMP STRNCMP STRCHR MEMCPY MEMSET; do
    echo "== run: plain: builtins/mutants.c BAD_$m (must break a property)"
    if "$out/mutant-$m" >"$out/mutant.log" 2>&1; then
        echo "FAIL: BAD_$m breaks no property"
        status=1
    else
        grep -v 'failures 0$' "$out/mutant.log" | grep -v '^FAIL ' || true
    fi
done

echo "== build: guest-flags (static PIE, _FORTIFY_SOURCE=3, the host's libc.a)"
# shellcheck disable=SC2086
if $CC $WARN $GUEST -o "$out/difftest-guest-flags" "$here/difftest.c" &&
    $CC $WARN $GUEST -DPROPS_NATIVE -o "$out/props-guest-flags" "$here/builtins/props.c"; then
    run guest-flags "$out/difftest-guest-flags" "$@"
    run "guest-flags: builtins/props.c" "$out/props-guest-flags"
else
    echo "FAIL: no static libc (libc6-dev)"
    status=1
fi

if [ -n "$guest_libc" ]; then
    case $(uname -m) in
        x86_64) lock=debs.lock; base=$(sed -n 's/^UBUNTU_SNAPSHOT=//p' "$repo/guest/images/deps.lock") ;;
        aarch64) lock=debs.arm64.lock; base=$(sed -n 's/^UBUNTU_PORTS_FILES=//p' "$repo/guest/images/deps.lock") ;;
        *) echo "FAIL: no guest libc for $(uname -m)"; exit 1 ;;
    esac
    set -- $(awk '$1 == "build" && $2 == "libc6-dev" { print $3, $4, $5 }' "$repo/guest/images/$lock") "$@"
    version=$1 sha=$2 path=$3
    shift 3
    case $lock in debs.lock) url=$base/$path ;; *) url=$base/${path##*/} ;; esac
    echo "== build: guest-libc (libc6-dev $version from guest/images/$lock)"
    mkdir -p "$guest_libc"
    deb=$guest_libc/${path##*/}
    if [ ! -f "$deb" ] || [ "$(sha256sum "$deb" | cut -d' ' -f1)" != "$sha" ]; then
        curl -fsSL --retry 5 -o "$deb.part" "$url"
        mv "$deb.part" "$deb"
    fi
    if [ "$(sha256sum "$deb" | cut -d' ' -f1)" != "$sha" ]; then
        echo "FAIL: $deb does not match guest/images/$lock"
        exit 1
    fi
    echo "sha256: $sha  ${path##*/} (as pinned)"
    root=$guest_libc/root
    rm -rf "$root"
    mkdir -p "$root"
    dpkg-deb -x "$deb" "$root"
    lib=$root/usr/lib/$(uname -m)-linux-gnu
    inc=$root/usr/include
    # The guest's headers and libc.a (and crt files) first; gcc's own
    # headers, then the host's kernel headers for what libc6-dev leaves out.
    # shellcheck disable=SC2086
    $CC $WARN $GUEST -nostdinc -isystem "$($CC -print-file-name=include)" \
        -isystem "$inc/$(uname -m)-linux-gnu" -isystem "$inc" \
        -isystem "/usr/include/$(uname -m)-linux-gnu" -isystem /usr/include \
        -B"$lib/" -L"$lib" -Wl,--trace -o "$out/difftest-guest-libc" "$here/difftest.c" >"$out/trace"
    grep -q "^$lib/libc.a" "$out/trace" || { echo "FAIL: not linked against $lib/libc.a"; exit 1; }
    # shellcheck disable=SC2086
    $CC $WARN $GUEST -DPROPS_NATIVE -nostdinc -isystem "$($CC -print-file-name=include)" \
        -isystem "$inc/$(uname -m)-linux-gnu" -isystem "$inc" \
        -isystem "/usr/include/$(uname -m)-linux-gnu" -isystem /usr/include \
        -B"$lib/" -L"$lib" -Wl,--trace -o "$out/props-guest-libc" "$here/builtins/props.c" >"$out/trace"
    grep -q "^$lib/libc.a" "$out/trace" || { echo "FAIL: props not linked against $lib/libc.a"; exit 1; }
    echo "linked: $lib/libc.a"
    run guest-libc "$out/difftest-guest-libc" "$@"
    run "guest-libc: builtins/props.c" "$out/props-guest-libc"
fi

if command -v mkfs.ext4 >/dev/null 2>&1 || [ -x /sbin/mkfs.ext4 ]; then
    mkfs=$(command -v mkfs.ext4 || echo /sbin/mkfs.ext4)
    echo "== ext4 superblock layout (drive-label's pread stub), $($mkfs -V 2>&1 | head -n 1)"
    for label in data pkg "" abcdefghijklmnop; do
        rm -f "$out/img"
        truncate -s 4M "$out/img"
        "$mkfs" -q -F -L "$label" "$out/img" >/dev/null 2>&1 || { echo "FAIL: mkfs.ext4 -L '$label'"; status=1; continue; }
        "$out/difftest-plain" --ext4 "$out/img" "$label" || status=1
    done
else
    echo "== ext4 superblock layout: skipped (no mkfs.ext4)"
fi

[ $status = 0 ] && echo "== difftest: passed" || echo "== difftest: FAILED"
exit $status
