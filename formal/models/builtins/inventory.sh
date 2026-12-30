#!/bin/sh
# formal/models/builtins/inventory.sh - which of CBMC's own library models
# each formal check loads.
#
#   HV_CBMC=/path/to/cbmc formal/models/builtins/inventory.sh [AREA ...]
#
# Builds each area's harness as tools/formal.py does (-D_GNU_SOURCE
# -D_FORTIFY_SOURCE=0, the same include paths, the check's HV_CBMC_LEN), then,
# for every check in checks.json, lists the functions the check reaches
# (--drop-unused-functions) that have no body without CBMC's library
# (--no-library) but have one with it. Those bodies come from CBMC's library
# (src/ansi-c/library). Linux only: the guest init needs Linux headers.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
cbmc=${HV_CBMC:-$(command -v cbmc)}
bin=$(dirname "$cbmc")
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cd "$repo"
if [ $# -eq 0 ]; then
    for a in formal/*/checks.json; do
        a=${a#formal/}
        set -- "$@" "${a%/checks.json}"
    done
fi

bodiless() { sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\) \/\*.*, body not available \*\/$/\1/p' | sort -u; }

echo "cbmc: $("$cbmc" --version) ($cbmc)"
for area in "$@"; do
    python3 -I -c 'import json, sys
for c in json.load(open(sys.argv[1]))["cbmc"]["checks"]: print(c["function"], c["length"])' \
        "formal/$area/checks.json" > "$out/checks"
    while read -r fn len; do
        gb=$out/$area-$len.gb
        if [ ! -f "$gb" ]; then
            "$bin/goto-cc" -D_GNU_SOURCE -D_FORTIFY_SOURCE=0 -I runner/src \
                -I runner/third_party/hull/include -I runner/vendor/keel/include \
                -I guest/init -I guest/build -DHV_CBMC_LEN="$len" \
                -c "formal/$area/harness.c" -o "$out/$area-$len.o" 2>/dev/null
            "$bin/goto-cc" "$out/$area-$len.o" -o "$gb"
        fi
        "$cbmc" "$gb" --function "$fn" --drop-unused-functions --no-library \
            --list-goto-functions 2>/dev/null | bodiless > "$out/own"
        "$cbmc" "$gb" --function "$fn" --drop-unused-functions --list-goto-functions 2>/dev/null |
            bodiless > "$out/loaded"
        lib=$(comm -23 "$out/own" "$out/loaded" | grep -v '^__CPROVER_' | tr '\n' ' ' || true)
        echo "$area $fn: ${lib:-(none)}"
    done < "$out/checks"
done
