#!/usr/bin/env bash
# check-hardening.sh - check Linux release binaries for the hardening they are built with.
#
# usage: packaging/release/check-hardening.sh FILE...
#
# For each ELF file: position-independent (ET_DYN, a PIE or a static PIE), full
# RELRO (PT_GNU_RELRO and BIND_NOW), a non-executable stack (PT_GNU_STACK
# without X), the stack protector (__stack_chk_fail) and _FORTIFY_SOURCE
# (a __*_chk function), from the symbol tables. The control-flow property
# notes (x86-64 IBT and SHSTK, ARM64 BTI and PAC) are printed, not required:
# the linker keeps them only when every object has them, the C library's and
# libhull's included. Prints one line per file; exit 10 if any check fails.
# The flags: runner/Makefile (HARDEN), guest/images/build-images.sh (the init).
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
[ $# -gt 0 ] || { echo "usage: check-hardening.sh FILE..." >&2; exit 2; }
command -v readelf >/dev/null || { echo "check-hardening: needs readelf (binutils)" >&2; exit 2; }
bad=0
for f in "$@"; do
    miss=()
    h=$(readelf -hW "$f") || { echo "$f: not an ELF file"; bad=1; continue; }
    l=$(readelf -lW "$f"); d=$(readelf -dW "$f" 2>/dev/null || true)
    # Symbol names without their version (__stack_chk_fail@GLIBC_2.4).
    syms=$( { readelf --dyn-syms -W "$f"; readelf -sW "$f"; } 2>/dev/null | awk '{sub(/@.*/, "", $8); print $8}')
    grep -q 'Type:[[:space:]]*DYN' <<<"$h" || miss+=("PIE")
    grep -q 'GNU_RELRO' <<<"$l" || miss+=("RELRO")
    # A static PIE has no dynamic section to say BIND_NOW: its RELRO is applied
    # by the static start code before main.
    if grep -q 'DYNAMIC' <<<"$l" && grep -q 'INTERP' <<<"$l"; then
        grep -qE 'BIND_NOW|FLAGS_1.*NOW' <<<"$d" || miss+=("BIND_NOW")
    fi
    grep -E 'GNU_STACK' <<<"$l" | grep -q 'RWE' && miss+=("non-executable stack")
    grep -qx '__stack_chk_fail' <<<"$syms" || miss+=("stack protector")
    grep -qE '^__[a-z0-9_]+_chk$' <<<"$syms" || miss+=("FORTIFY")
    cfi=$(readelf -nW "$f" 2>/dev/null | sed -n 's/.*\(x86 feature\|AArch64 feature\): *//p' | head -1)
    if [ ${#miss[@]} -eq 0 ]; then
        echo "$f: PIE, RELRO, BIND_NOW, NX stack, stack protector, FORTIFY; control flow: ${cfi:-none}"
    else
        echo "$f: MISSING ${miss[*]}"; bad=1
    fi
done
[ "$bad" = 0 ] || exit 10
