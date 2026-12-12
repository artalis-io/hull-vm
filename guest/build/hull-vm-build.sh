#!/bin/sh
# hull-vm-build.sh - runs inside the disposable build guest as uid 1000.
#
# Hull's normal packaging workflow on a copy of the staged source:
#   hull keygen ephemeral                   (a key that never leaves this guest)
#   hull sign-platform --dir keys/ keys/ephemeral
#   hull build --sign keys/ephemeral.key --platform-sig keys/platform.sig
#
# `hull build` executes app code (manifest extraction), which is why it runs
# here: no network device, no host directory, no grants, discarded afterwards.
#
# The ephemeral signature only lets the host check that the package.sig the
# build wrote describes the staged sources and the built binary, and lets the
# host-side signer prove its canonical encoding matches Hull's. The package is
# then re-signed on the host with the configured local developer identity; the
# ephemeral key is discarded with the guest.
#
# Inputs (environment): SRC (read-only source), OUT (writable), HULL.
# Outputs: $OUT/pkg/ (app, package.sig, sources), $OUT/result.json.
#
# SPDX-License-Identifier: AGPL-3.0-or-later

set -u
W=${TMPDIR:-/tmp}/hull-vm-build.$$
result() {
    printf '{"status":"%s","step":"%s"}\n' "$1" "$2" > "$OUT/result.json"
    echo "hull-vm-build: $1 ($2)"
}
fail() { result failed "$1"; exit 1; }

mkdir -p "$W/keys" "$W/app" "$HOME" || fail workspace
( cd "$SRC" && tar --exclude=./lost+found -cf - . ) | ( cd "$W/app" && tar -xf - ) || fail copy
chmod -R u+w "$W/app"
echo "hull-vm-build: $("$HULL" version)"
( cd "$W/keys" && "$HULL" keygen ephemeral >/dev/null ) || fail keygen
"$HULL" sign-platform --dir "$W/keys/" "$W/keys/ephemeral" || fail sign-platform
if ! ( cd "$W" && "$HULL" build --verbose --sign "$W/keys/ephemeral.key" \
      --platform-sig "$W/keys/platform.sig" -o "$W/app/app" "$W/app" ); then
    echo "hull-vm-build: kernel $(uname -r); landlock: $(cat /sys/kernel/security/lsm 2>/dev/null)"
    fail build
fi
mkdir -p "$OUT/pkg" || fail copy-out
cp -R "$W/app/." "$OUT/pkg/" || fail copy-out
rm -rf "$W/keys"
result ok done
