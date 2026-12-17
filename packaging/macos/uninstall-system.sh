#!/usr/bin/env bash
# uninstall-system.sh - undo packaging/macos/install-system.sh. Stops the runner
# (which ends every run and grant), ends the pool accounts' launchd user domains
# and anything left running as them, deletes the pool accounts and the group,
# and removes the runner's files (both /Library/Hull-VM and the earlier
# /usr/local/lib/hull-vm), state, VM roots and log.
# usage: sudo packaging/macos/uninstall-system.sh
# The pool range is read from /etc/hull-vm/runner.json; only accounts that are
# exactly pool accounts (_hullvm*, shell /usr/bin/false, gid = uid) are deleted.
# SPDX-License-Identifier: AGPL-3.0-or-later
set -u
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 11; }
LABEL=io.artalis.hull-vm-runner
base=7100; count=4
if [ -f /etc/hull-vm/runner.json ]; then
    b=$(plutil -extract vm.sandbox.uid_base raw /etc/hull-vm/runner.json 2>/dev/null) && base=$b
    c=$(plutil -extract vm.sandbox.uid_count raw /etc/hull-vm/runner.json 2>/dev/null) && count=$c
fi
launchctl bootout "system/$LABEL" 2>/dev/null
rm -f "/Library/LaunchDaemons/$LABEL.plist"
for i in $(seq 0 $((count - 1))); do
    u=$((base + i)); n=$(printf '_hullvm%02d' "$i")
    [ "$(dscl . -read "/Users/$n" UniqueID 2>/dev/null | awk '{print $2}')" = "$u" ] || continue
    [ "$(dscl . -read "/Users/$n" UserShell 2>/dev/null | awk '{print $2}')" = /usr/bin/false ] || continue
    [ "$(dscl . -read "/Users/$n" PrimaryGroupID 2>/dev/null | awk '{print $2}')" = "$u" ] || continue
    launchctl bootout "user/$u" 2>/dev/null
    pkill -9 -U "$u" 2>/dev/null
    dscl . -delete "/Users/$n"
done
rm -rf /Library/Hull-VM /usr/local/lib/hull-vm /var/lib/hull-vm /etc/hull-vm /var/run/hull-vm /var/log/hull-vm
dscl . -read /Groups/hull-vm >/dev/null 2>&1 && dseditgroup -o delete hull-vm
echo "removed"
