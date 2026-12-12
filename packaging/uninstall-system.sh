#!/usr/bin/env bash
# uninstall-system.sh - undo install-system.sh. Stops the runner (which ends
# every run and grant), removes its files, state and jails, and the group.
# usage: sudo packaging/uninstall-system.sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -u
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 11; }
systemctl disable --now hull-vm-runner.service 2>/dev/null
rm -f /etc/systemd/system/hull-vm-runner.service
systemctl daemon-reload
rm -rf /usr/local/lib/hull-vm /var/lib/hull-vm /srv/hull-vm /etc/hull-vm /run/hull-vm
rmdir /sys/fs/cgroup/firecracker/* /sys/fs/cgroup/firecracker 2>/dev/null
getent group hull-vm >/dev/null && groupdel hull-vm
echo "removed"
