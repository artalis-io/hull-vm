#!/bin/sh
# check_sandbox_ports.sh - the macOS sandbox profile (vz/hull-vm-sandbox.c)
# lets the helper reach the runner's listener for every guest-initiated port
# of the guest contract (HV_PORT_* in src/hv.h), and no other. The wrapper is
# built without Keel, so it cannot include hv.h: this keeps the two in step.
# A missing port shows only under the sandbox (macos-system), as a guest that
# cannot open its stream.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
cd "$(dirname "$0")/.."
want=$(sed -n 's/^#define HV_PORT_[A-Z_]* \([0-9][0-9]*\)$/\1/p' src/hv.h | sort -n | tr '\n' ' ')
have=$(grep -o 'v\.sock_[0-9]*' vz/hull-vm-sandbox.c | sed 's/v\.sock_//' | sort -n | tr '\n' ' ')
if [ -z "$want" ] || [ "$want" != "$have" ]; then
    echo "check_sandbox_ports: hv.h ports [$want] != sandbox profile [$have] (vz/hull-vm-sandbox.c)" >&2
    exit 1
fi
echo "check_sandbox_ports: ok ($want)"
