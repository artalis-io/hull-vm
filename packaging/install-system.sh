#!/usr/bin/env bash
# install-system.sh - install hull-vm-runner in system mode (root + jailer).
#
# usage: sudo packaging/install-system.sh RUNNER_BIN IMAGES_DIR [USER] [TRUST_JSON]
#
#   RUNNER_BIN  runner/build/linux-x86_64/hull-vm-runner
#   IMAGES_DIR  output of guest/images/build-images.sh (firecracker, jailer,
#               vmlinux, rootfs.ext4, build-rootfs.ext4, hull, SHA256SUMS)
#   USER        added to group hull-vm (may use /run/hull-vm/runner.sock)
#   TRUST_JSON  initial /etc/hull-vm/trust.json (default: no trusted signer)
#
# What it changes, and nothing else:
#   group hull-vm (+ USER)            who may talk to the runner
#   /usr/local/lib/hull-vm/           runner, firecracker, jailer, hull (root, 0755)
#   /var/lib/hull-vm/images/          vmlinux, rootfs.ext4, build-rootfs.ext4 (root, 0444)
#   /var/lib/hull-vm/, /srv/hull-vm/jail/   state and jails (0711)
#   /etc/hull-vm/{runner,trust,policy}.json  root-owned, 0644 / 0600
#   /etc/systemd/system/hull-vm-runner.service, enabled and started
# Undo with packaging/uninstall-system.sh.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 11; }
RUNNER=${1:?usage: install-system.sh RUNNER_BIN IMAGES_DIR [USER] [TRUST_JSON]}
IMG=${2:?usage}
USR=${3:-${SUDO_USER:-}}
TRUST=${4:-}
here=$(cd "$(dirname "$0")" && pwd -P)

( cd "$IMG" && sha256sum -c --quiet SHA256SUMS ) || { echo "images do not match their SHA256SUMS"; exit 10; }
# Root runs and boots what is installed here: every directory on the way must
# be root's and not writable by group or others (the runner refuses to start
# otherwise; checking first changes nothing on a host where it would fail).
for d in / /usr /usr/local /usr/local/lib /var /var/lib /etc; do
    read -r o m < <(stat -L -c '%u %a' "$d") || { echo "cannot stat $d"; exit 10; }
    [ "$o" = 0 ] && [ $((8#$m & 8#022)) = 0 ] || { echo "$d must be root's and not writable by group or others"; exit 10; }
done
getent group hull-vm >/dev/null || groupadd --system hull-vm
[ -n "$USR" ] && usermod -aG hull-vm "$USR"

install -d -m 0755 /usr/local/lib/hull-vm
install -m 0755 "$RUNNER" /usr/local/lib/hull-vm/hull-vm-runner
for f in firecracker jailer hull; do install -m 0755 "$IMG/$f" "/usr/local/lib/hull-vm/$f"; done
install -d -m 0711 /var/lib/hull-vm /srv/hull-vm /srv/hull-vm/jail
install -d -m 0755 /var/lib/hull-vm/images
for f in vmlinux rootfs.ext4 build-rootfs.ext4; do install -m 0444 "$IMG/$f" "/var/lib/hull-vm/images/$f"; done

install -d -m 0755 /etc/hull-vm
HULL_SHA=$(sha256sum /usr/local/lib/hull-vm/hull | cut -d' ' -f1)
# The build image's pin: its line in the SHA256SUMS checked above. The runner
# verifies the installed image against it before any job's VM (image_pin.c).
BUILD_SHA=$(awk '$2=="build-rootfs.ext4"{print $1}' "$IMG/SHA256SUMS")
[[ "$BUILD_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo "SHA256SUMS lists no build-rootfs.ext4"; exit 10; }
cat > /etc/hull-vm/runner.json <<EOF
{
  "mode": "system",
  "hull_sha256": "$HULL_SHA",
  "helper_user": "nobody",
  "vm": { "isolation": "jailer", "vcpus": 1, "mem_mib": 512, "boot_timeout_s": 60,
          "build_rootfs_sha256": "$BUILD_SHA" }
}
EOF
chmod 0644 /etc/hull-vm/runner.json
if [ -n "$TRUST" ]; then install -m 0644 "$TRUST" /etc/hull-vm/trust.json
elif [ ! -e /etc/hull-vm/trust.json ]; then echo '{"signers":[]}' > /etc/hull-vm/trust.json; chmod 0644 /etc/hull-vm/trust.json; fi
[ -e /etc/hull-vm/policy.json ] || { echo '{"default_grant_ttl_s":300,"max_grant_ttl_s":3600,"deny_hosts":[],"allow_input":true}' > /etc/hull-vm/policy.json; chmod 0644 /etc/hull-vm/policy.json; }

/usr/local/lib/hull-vm/hull-vm-runner --config /etc/hull-vm/runner.json check-config
install -m 0644 "$here/systemd/hull-vm-runner.service" /etc/systemd/system/hull-vm-runner.service
systemctl daemon-reload
systemctl enable hull-vm-runner.service
systemctl restart hull-vm-runner.service   # a reinstall must run the new binary
sleep 1
systemctl --no-pager --lines=5 status hull-vm-runner.service || true
echo "installed. $USR must log in again (or use 'sg hull-vm') for the group to apply."
