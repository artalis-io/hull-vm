#!/bin/sh
# build.sh - SPIKE: build the root-phase wrappers and the probe into OUT, for
# installation (root-owned) at T/sbin. usage: build.sh T OUT HELPER_BIN
set -eu
T=$1; OUT=$2; HB=$3
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT"
W="-std=c11 -Wall -Wextra -Wshadow -Wformat=2 -O2"
for m in 0 1; do
    cc $W -DSANDBOX=$m -DSPIKE_TOP="\"$T\"" -DPROFILE="\"$T/sbin/hvsbx.sb\"" \
        -DHELPER="\"$T/sbin/hull-vm-vz\"" -o "$OUT/hvsbx-$m" "$here/hvsbx.c"
    cc $W -DSANDBOX=$m -DSPIKE_TOP="\"$T\"" -DPROFILE="\"$T/sbin/hvsbx.sb\"" \
        -DHELPER="\"$T/sbin/probe\"" -o "$OUT/hvsbx-probe-$m" "$here/hvsbx.c"
done
for m in 0 1; do   # the role-account pool (ACCOUNTS=1): hvsbx-a0/a1, hvsbx-probe-a0/a1
    cc $W -DACCOUNTS=1 -DSANDBOX=$m -DSPIKE_TOP="\"$T\"" -DPROFILE="\"$T/sbin/hvsbx.sb\"" \
        -DHELPER="\"$T/sbin/hull-vm-vz\"" -o "$OUT/hvsbx-a$m" "$here/hvsbx.c"
    cc $W -DACCOUNTS=1 -DSANDBOX=$m -DSPIKE_TOP="\"$T\"" -DPROFILE="\"$T/sbin/hvsbx.sb\"" \
        -DHELPER="\"$T/sbin/probe\"" -o "$OUT/hvsbx-probe-a$m" "$here/hvsbx.c"
done
cc $W -o "$OUT/probe" "$here/probe.c"
cp "$HB" "$OUT/hull-vm-vz"
cp "$here/hvsbx.sb" "$here/smoke.sh" "$OUT/"
