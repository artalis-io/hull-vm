#!/bin/sh
# formal/models/builtins/cbmc.sh - CBMC's own models of strlen, strchr,
# strcmp, strncmp, memcpy and memset, against the properties the proofs need.
#
#   HV_CBMC=/path/to/cbmc formal/models/builtins/cbmc.sh [--quick]
#
# With the areas' flags (formal/*/checks.json) and no --no-simplify:
#   props.c     every prop_* must verify: the property holds of CBMC's model
#               for every input within the bound (PROP_LEN 4 and 8; with
#               the host architecture's char, signed on x86_64, and with
#               --unsigned-char, as on aarch64);
#   mutants.c   each wrong version must fail its property (not vacuous);
#   oob.c       flag_* must fail, every failure naming the libc function
#               (the read or write glibc's contract forbids is reported);
#               ok_* must verify; edge_* are recorded;
#   context.c   the models on strtok-cut tokens (parse_cmdline, hvj_parse);
#   drive-label with HVM_MODEL_STRNCMP and with CBMC's own strncmp instead
#               (Linux only): check_find_label_0, _1 and _2 recorded for
#               both, and the label-no-skip-loop mutant must be rejected with
#               CBMC's own.
# The native half (glibc against props.c) is ../difftest.sh. --quick: PROP_LEN 4 only.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
cbmc=${HV_CBMC:-$(command -v cbmc)}
quick=0
[ "${1:-}" = --quick ] && quick=1
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

FLAGS="--bounds-check --pointer-check --pointer-overflow-check --unsigned-overflow-check
--signed-overflow-check --pointer-primitive-check --memory-leak-check --unwinding-assertions
--no-standard-checks --drop-unused-functions -D_GNU_SOURCE -D_FORTIFY_SOURCE=0"

echo "== environment"
echo "tree:   $(git -C "$repo" rev-parse HEAD 2>/dev/null || echo unknown)$(git -C "$repo" status --porcelain -- formal/models 2>/dev/null | grep -q . && echo ' (formal/models modified)' || true)"
echo "host:   $(uname -srm)"
echo "cbmc:   $("$cbmc" --version) ($cbmc)"
for f in props.c mutants.c oob.c context.c; do
    echo "sha256: $( (sha256sum "$here/$f" 2>/dev/null || shasum -a 256 "$here/$f") | cut -d' ' -f1)  formal/models/builtins/$f"
done

status=0
# run NAME EXPECT FILE FUNCTION [cbmc args...]
#   EXPECT: ok | fail:REGEX (every FAILURE line matches REGEX) | record
run() {
    name=$1 expect=$2 file=$3 fn=$4
    shift 4
    start=$(date +%s)
    case $file in /*) ;; *) file=$here/$file ;; esac
    # shellcheck disable=SC2086
    "$cbmc" "$file" --function "$fn" $FLAGS "$@" >"$out/log" 2>&1 && code=0 || code=$?
    secs=$(($(date +%s) - start))
    fails=$(grep ': FAILURE$' "$out/log" || true)
    case $code in
        0) verdict=verified ;;
        10) verdict=failed ;;
        *) verdict="error ($code)" ;;
    esac
    result=MISMATCH
    case $expect in
        ok) [ "$verdict" = verified ] && result=as-expected ;;
        fail:*)
            re=${expect#fail:}
            # Every failure names the function, and one is the access
            # itself (not only an unwinding assertion).
            if [ "$verdict" = failed ] && ! printf '%s\n' "$fails" | grep -Evq "$re" &&
                printf '%s\n' "$fails" | grep -Ev '\.unwind\.' | grep -q .; then
                result=as-expected
            fi ;;
        record) result=recorded ;;
    esac
    printf '%-48s %-10s %-12s %4ss  %s\n' "$name" "$expect" "$verdict" "$secs" "$result"
    if [ "$result" != as-expected ] && [ -n "$fails" ]; then printf '%s\n' "$fails" | sed 's/^/    /'; fi
    if [ "$result" = MISMATCH ]; then
        status=1
        tail -n 20 "$out/log" | sed 's/^/    | /'
    fi
}

PROPS="prop_strlen prop_strlen_plain prop_strchr prop_strcmp prop_strcmp_literal prop_strcmp_volume
prop_strncmp prop_strncmp_prefix prop_memcpy prop_memset"

lens="4 8"
[ $quick = 1 ] && lens=4
echo "== props.c: each property of CBMC's model (must verify)"
for len in $lens; do
    for char in default unsigned; do
        extra=
        [ $char = unsigned ] && extra=--unsigned-char
        for p in $PROPS; do
            # shellcheck disable=SC2086
            run "$p len=$len char=$char" ok props.c "$p" -DPROP_LEN=$len --unwind $((2 * len + 3)) $extra
        done
    done
done

echo "== mutants.c: a wrong version must fail its property"
run "BAD_STRCMP prop_strcmp" fail:assertion mutants.c prop_strcmp -DBAD_STRCMP --unwind 7
run "BAD_STRNCMP prop_strncmp" fail:assertion mutants.c prop_strncmp -DBAD_STRNCMP --unwind 7
run "BAD_STRCHR prop_strchr" fail:assertion mutants.c prop_strchr -DBAD_STRCHR --unwind 7
run "BAD_MEMCPY prop_memcpy" fail:assertion mutants.c prop_memcpy -DBAD_MEMCPY --unwind 11
run "BAD_MEMSET prop_memset" fail:assertion mutants.c prop_memset -DBAD_MEMSET --unwind 11

echo "== oob.c: outside the contract reported, inside it not"
# shellcheck disable=SC2013
for fn in $(grep -oE '^void (flag|ok|edge)_[a-z0-9_]+' "$here/oob.c" | cut -d' ' -f2); do
    lib=$(echo "$fn" | sed 's/^[a-z]*_\([a-z]*\)_.*/\1/')
    case $fn in
        flag_*) run "$fn" "fail:$lib" oob.c "$fn" --unwind 140 ;;
        ok_*) run "$fn" ok oob.c "$fn" --unwind 140 ;;
        edge_*) run "$fn" record oob.c "$fn" --unwind 140 ;;
    esac
done

echo "== context.c: on tokens cut by the strtok models (must verify)"
run "ctx_parse_cmdline" ok context.c ctx_parse_cmdline --unwind 13
run "ctx_hvj_parse" ok context.c ctx_hvj_parse --unwind 13

if [ "$(uname -s)" = Linux ]; then
    echo "== drive-label: HVM_MODEL_STRNCMP against CBMC's own strncmp (recorded)"
    bin=$(dirname "$cbmc")
    # The harness as committed, and without its strncmp model; each next to a
    # link to formal/models (it includes ../models/libc_models.c), built as
    # tools/formal.py does. check_find_label_2 is not in checks.json (the
    # CBMC fault in formal/README.md, "Known tool issues"): recorded for both.
    # The mutant label-no-skip-loop must still be rejected with CBMC's own.
    grep -q '^#define HVM_MODEL_STRNCMP$' "$repo/formal/drive-label/harness.c"
    mkdir -p "$out/mut/guest/init"
    python3 -I -c 'import sys
s = open(sys.argv[1]).read()
a = "!strncmp(de->d_name, \"loop\", 4) || "
assert s.count(a) == 1
open(sys.argv[2], "w").write(s.replace(a, ""))' "$repo/guest/init/hull-vm-init.c" "$out/mut/guest/init/hull-vm-init.c"
    for v in model builtin mutant; do
        mkdir -p "$out/$v/formal/drive-label"
        ln -s "$repo/formal/models" "$out/$v/formal/models"
        init=$repo/guest/init
        case $v in
            model) cp "$repo/formal/drive-label/harness.c" "$out/$v/formal/drive-label/harness.c" ;;
            *) sed '/^#define HVM_MODEL_STRNCMP$/d' "$repo/formal/drive-label/harness.c" >"$out/$v/formal/drive-label/harness.c" ;;
        esac
        [ $v = mutant ] && init=$out/mut/guest/init
        "$bin/goto-cc" -D_GNU_SOURCE -D_FORTIFY_SOURCE=0 -I "$repo/runner/src" -I "$init" \
            -I "$repo/guest/build" -DHV_CBMC_LEN=4 -c "$out/$v/formal/drive-label/harness.c" -o "$out/$v.o" 2>/dev/null
        "$bin/goto-cc" "$out/$v.o" -o "$out/$v.gb"
    done
    for fn in check_find_label_0 check_find_label_1 check_find_label_2; do
        run "drive-label $fn, HVM_MODEL_STRNCMP" record "$out/model.gb" "$fn" --unwind 18
        run "drive-label $fn, CBMC's strncmp" record "$out/builtin.gb" "$fn" --unwind 18
    done
    run "drive-label label-no-skip-loop, CBMC's strncmp" fail:assertion "$out/mutant.gb" check_find_label_1 --unwind 18
fi

[ $status = 0 ] && echo "== builtins (CBMC): every result as expected" || echo "== builtins (CBMC): MISMATCH"
exit $status
