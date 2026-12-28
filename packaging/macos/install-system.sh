#!/usr/bin/env bash
# install-system.sh - install hull-vm-runner on macOS in system mode: root,
# Virtualization.framework (vm.backend "vz"), each VMM confined by the
# "sandbox" provider as one of a pool of hidden role accounts.
#
# usage: sudo packaging/macos/install-system.sh BIN_DIR IMAGES_DIR E2FS_DIR HULL_BIN \
#            [USER] [TRUST_JSON]
#
#   BIN_DIR     runner/build/darwin-arm64: hull-vm-runner, hull-vm-vz (signed
#               ad hoc with the virtualization entitlement), hull-vm-sandbox
#   IMAGES_DIR  the Linux-built arm64 set: vmlinux, rootfs.ext4, build-rootfs.ext4
#   E2FS_DIR    output of packaging/macos/build-e2fsprogs.sh (sbin/, SHA256SUMS)
#   HULL_BIN    hull v0.30.3 for darwin-arm64 (the verifier)
#   USER        added to group hull-vm (may use /private/var/lib/hull-vm/run/runner.sock)
#   TRUST_JSON  initial /etc/hull-vm/trust.json (default: no trusted signer)
#
# Environment: POOL_UID (first pool uid, default 7100), POOL_COUNT (pool size =
# the host's cap on concurrent VMs, default 4), VCPUS and MEM_MIB (per-VM
# guest caps, default 1 and 512).
#
# The images and Hull must match packaging/macos/pinned.sha256 (the qualified
# set): anything else is refused before a file is changed.
#
# What it changes, and nothing else:
#   group hull-vm (+ USER)                   who may talk to the runner
#   users _hullvm00.._hullvmNN (uids POOL_UID..): hidden role accounts, no shell,
#                                            no password, home /var/empty, no group record
#   /Library/Hull-VM/                        runner, hull-vm-vz, hull-vm-sandbox, hull,
#                                            e2fsprogs/ (root, 0755; every directory on
#                                            the way is root's: checked first)
#   /var/lib/hull-vm/images/                 vmlinux, rootfs.ext4, build-rootfs.ext4 (root, 0444)
#   /var/lib/hull-vm/                        state and VM roots (0711)
#   /var/log/hull-vm/runner.log              the runner's log (root, 0700 directory)
#   /etc/hull-vm/{runner,trust,policy}.json  root-owned, 0644
#   /Library/LaunchDaemons/io.artalis.hull-vm-runner.plist, loaded and started
# Upgrade: an install of the earlier layout (binaries in /usr/local/lib/hull-vm,
# a directory often writable by an admin user) is stopped, replaced, and that
# directory removed; the script then checks that nothing refers to it.
# Undo with packaging/macos/uninstall-system.sh.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
usage="usage: install-system.sh BIN_DIR IMAGES_DIR E2FS_DIR HULL_BIN [USER] [TRUST_JSON]"
[ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ] || { echo "macOS on Apple silicon only"; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 11; }
BIN=${1:?$usage}; IMG=${2:?$usage}; E2FS=${3:?$usage}; HULLB=${4:?$usage}
USR=${5:-${SUDO_USER:-}}
TRUST=${6:-}
POOL_UID=${POOL_UID:-7100}; POOL_COUNT=${POOL_COUNT:-4}
VCPUS=${VCPUS:-1}; MEM_MIB=${MEM_MIB:-512}
here=$(cd "$(dirname "$0")" && pwd -P)
LIB=/Library/Hull-VM
OLD_LIB=/usr/local/lib/hull-vm      # the earlier layout
LABEL=io.artalis.hull-vm-runner
PLIST=/Library/LaunchDaemons/$LABEL.plist
die() { echo "install-system: $*" >&2; exit 10; }

# ---- 1. Check everything before changing anything.
num() { case "$1" in ''|*[!0-9]*) return 1 ;; esac; }
num "$POOL_UID" && num "$POOL_COUNT" && num "$VCPUS" && num "$MEM_MIB" || die "POOL_UID, POOL_COUNT, VCPUS and MEM_MIB are numbers"
[ "$POOL_UID" -ge 500 ] && [ "$POOL_COUNT" -ge 1 ] && [ "$POOL_COUNT" -le 100 ] || die "POOL_UID >= 500, POOL_COUNT 1..100"
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
pinned() { awk -v n="$1" '$1!~/^#/ && $2==n{print $1}' "$here/pinned.sha256"; }
for f in vmlinux rootfs.ext4 build-rootfs.ext4; do
    [ -f "$IMG/$f" ] || die "$IMG/$f is missing"
    [ "$(sha "$IMG/$f")" = "$(pinned "$f")" ] || die "$IMG/$f does not match pinned.sha256"
done
[ "$(sha "$HULLB")" = "$(pinned hull-darwin-arm64)" ] || die "$HULLB is not the pinned hull-darwin-arm64"
for f in hull-vm-runner hull-vm-vz hull-vm-sandbox; do [ -f "$BIN/$f" ] || die "$BIN/$f is missing"; done
codesign -d --entitlements - "$BIN/hull-vm-vz" 2>/dev/null | grep -q com.apple.security.virtualization ||
    die "$BIN/hull-vm-vz lacks the com.apple.security.virtualization entitlement"
( cd "$E2FS" && shasum -a 256 -c --quiet SHA256SUMS ) || die "$E2FS does not match its SHA256SUMS"
"$E2FS/sbin/mke2fs" -V 2>&1 | grep -q '^mke2fs 1\.47\.4 ' || die "$E2FS is not the pinned e2fsprogs 1.47.4"
[ -z "$TRUST" ] || [ -f "$TRUST" ] || die "$TRUST is missing"
[ -z "$USR" ] || id "$USR" >/dev/null 2>&1 || die "no user $USR"
# Root runs what is installed under $LIB: every directory on the way must be
# root's and not writable by group or others (the runner refuses to start
# otherwise). /Library is, on a stock macOS.
safe_dir() { local o m; o=$(stat -f %u "$1") && m=$(stat -f %Lp "$1") || return 1
    [ "$o" = 0 ] && [ $((8#$m & 8#022)) = 0 ] && [ ! -L "$1" ]; }
for d in / /Library; do safe_dir "$d" || die "$d must be root's and not writable by group or others"; done
[ ! -e "$LIB" ] || safe_dir "$LIB" || die "$LIB exists and is not root's, or is writable by group or others"

# The pool: each uid in the range is free, or is already our pool account
# (a reinstall). Nothing else may hold a uid or a gid there.
acct() { printf '_hullvm%02d' "$1"; }
ours() { # uid name: an existing account that is exactly a pool account
    local sh home gid
    sh=$(dscl . -read "/Users/$2" UserShell 2>/dev/null | awk '{print $2}')
    home=$(dscl . -read "/Users/$2" NFSHomeDirectory 2>/dev/null | awk '{print $2}')
    gid=$(dscl . -read "/Users/$2" PrimaryGroupID 2>/dev/null | awk '{print $2}')
    [ "$sh" = /usr/bin/false ] && [ "$home" = /var/empty ] && [ "$gid" = "$1" ]
}
users=$(dscl . -list /Users UniqueID)
groups=$(dscl . -list /Groups PrimaryGroupID)
for i in $(seq 0 $((POOL_COUNT - 1))); do
    u=$((POOL_UID + i)); n=$(acct "$i")
    holder=$(echo "$users" | awk -v u="$u" '$2==u{print $1}')
    [ -z "$holder" ] || { [ "$holder" = "$n" ] && ours "$u" "$n"; } || die "uid $u is held by $holder"
    named=$(echo "$users" | awk -v n="$n" '$1==n{print $2}')
    [ -z "$named" ] || [ "$named" = "$u" ] || die "account $n exists with uid $named"
    g=$(echo "$groups" | awk -v u="$u" '$2==u{print $1}')
    [ -z "$g" ] || die "gid $u is held by group $g"
done

# ---- 2. Stop a running install (a reinstall must run the new binaries).
launchctl bootout "system/$LABEL" 2>/dev/null || true

# ---- 3. Group and pool accounts.
if ! dscl . -read /Groups/hull-vm >/dev/null 2>&1; then
    dseditgroup -o create -r "Hull-VM runner socket" hull-vm
fi
[ -n "$USR" ] && dseditgroup -o edit -a "$USR" -t user hull-vm
for i in $(seq 0 $((POOL_COUNT - 1))); do
    u=$((POOL_UID + i)); n=$(acct "$i")
    if ! dscl . -read "/Users/$n" >/dev/null 2>&1; then
        dscl . -create "/Users/$n"
        dscl . -create "/Users/$n" UniqueID "$u"
        dscl . -create "/Users/$n" PrimaryGroupID "$u"
        dscl . -create "/Users/$n" UserShell /usr/bin/false
        dscl . -create "/Users/$n" NFSHomeDirectory /var/empty
        dscl . -create "/Users/$n" RealName "Hull-VM VMM pool $i"
        dscl . -create "/Users/$n" IsHidden 1
        dscl . -create "/Users/$n" Password '*'
    fi
done

# ---- 4. Files.
install -d -o root -g wheel -m 0755 "$LIB" "$LIB/e2fsprogs"
chown root:wheel "$LIB" "$LIB/e2fsprogs"; chmod 0755 "$LIB" "$LIB/e2fsprogs"
for f in hull-vm-runner hull-vm-vz hull-vm-sandbox; do
    install -o root -g wheel -m 0755 "$BIN/$f" "$LIB/$f"
done
codesign --verify "$LIB/hull-vm-vz" || die "the installed hull-vm-vz does not verify"
install -o root -g wheel -m 0755 "$HULLB" "$LIB/hull"
for f in mke2fs mkfs.ext4 debugfs; do install -o root -g wheel -m 0755 "$E2FS/sbin/$f" "$LIB/e2fsprogs/$f"; done
install -d -o root -g wheel -m 0711 /var/lib/hull-vm
install -d -o root -g wheel -m 0755 /var/lib/hull-vm/images
for f in vmlinux rootfs.ext4 build-rootfs.ext4; do
    install -o root -g wheel -m 0444 "$IMG/$f" "/var/lib/hull-vm/images/$f"
done
install -d -o root -g wheel -m 0700 /var/log/hull-vm
install -d -o root -g wheel -m 0755 /etc/hull-vm
HULL_SHA=$(sha "$LIB/hull")
# Canonical paths: /var is a link to /private/var. The runner binds its socket
# by walking each component without following links, and the sandbox profile
# matches resolved paths, so neither works through /var. The socket is not
# under /var/run: that is writable by group daemon (not sticky), and the
# runner refuses a socket parent anyone but root could change.
cat > /etc/hull-vm/runner.json <<EOF
{
  "mode": "system",
  "state_dir": "/private/var/lib/hull-vm",
  "socket": "/private/var/lib/hull-vm/run/runner.sock",
  "hull_sha256": "$HULL_SHA",
  "hull": "$LIB/hull",
  "helper_user": "nobody",
  "vm": {
    "backend": "vz",
    "isolation": "sandbox",
    "vcpus": $VCPUS,
    "mem_mib": $MEM_MIB,
    "boot_timeout_s": 60,
    "ext4": { "mkfs": "$LIB/e2fsprogs/mkfs.ext4", "debugfs": "$LIB/e2fsprogs/debugfs" },
    "kernel": "/private/var/lib/hull-vm/images/vmlinux",
    "rootfs": "/private/var/lib/hull-vm/images/rootfs.ext4",
    "build_rootfs": "/private/var/lib/hull-vm/images/build-rootfs.ext4",
    "build_rootfs_sha256": "$(pinned build-rootfs.ext4)",
    "vz": { "binary": "$LIB/hull-vm-vz" },
    "sandbox": { "binary": "$LIB/hull-vm-sandbox", "base": "/private/var/lib/hull-vm/sandbox",
                 "uid_base": $POOL_UID, "uid_count": $POOL_COUNT }
  }
}
EOF
chown root:wheel /etc/hull-vm/runner.json; chmod 0644 /etc/hull-vm/runner.json
if [ -n "$TRUST" ]; then install -o root -g wheel -m 0644 "$TRUST" /etc/hull-vm/trust.json
elif [ ! -e /etc/hull-vm/trust.json ]; then
    echo '{"signers":[]}' > /etc/hull-vm/trust.json; chown root:wheel /etc/hull-vm/trust.json; chmod 0644 /etc/hull-vm/trust.json
fi
if [ ! -e /etc/hull-vm/policy.json ]; then
    echo '{"default_grant_ttl_s":300,"max_grant_ttl_s":3600,"deny_hosts":[],"allow_input":true}' > /etc/hull-vm/policy.json
    chown root:wheel /etc/hull-vm/policy.json; chmod 0644 /etc/hull-vm/policy.json
fi

# ---- 5. Check the configuration (the runner checks every path it trusts),
# retire the earlier layout, then start the runner under launchd.
"$LIB/hull-vm-runner" --config /etc/hull-vm/runner.json check-config
install -o root -g wheel -m 0644 "$here/io.artalis.hull-vm-runner.plist" "$PLIST"
plutil -lint -s "$PLIST"
if [ -e "$OLD_LIB" ] || [ -L "$OLD_LIB" ]; then
    echo "install-system: removing the earlier layout $OLD_LIB"
    rm -rf "$OLD_LIB"
fi
# Nothing may still refer to it: the job or the configuration.
! grep -rqs "$OLD_LIB" "$PLIST" /etc/hull-vm || die "$PLIST or /etc/hull-vm still refers to $OLD_LIB"
[ ! -e "$OLD_LIB" ] || die "$OLD_LIB is still there"
launchctl bootstrap system "$PLIST"
# Up to 60 s: on a loaded Mac (load average about 140) the runner took over
# 10 s to listen after launchd started it.
for _ in $(seq 1 300); do [ -S /private/var/lib/hull-vm/run/runner.sock ] && break; sleep 0.2; done
launchctl print "system/$LABEL" | grep -E '^\s*(state|pid|last exit code) =' || true
tail -3 /var/log/hull-vm/runner.log 2>/dev/null || true
[ -S /private/var/lib/hull-vm/run/runner.sock ] || die "the runner did not start: see /var/log/hull-vm/runner.log"
job=$(launchctl print "system/$LABEL")
! grep -q "$OLD_LIB" <<<"$job" || die "the launchd job still refers to $OLD_LIB"
grep -q "$LIB/hull-vm-runner" <<<"$job" || die "the launchd job does not run $LIB/hull-vm-runner"
echo "installed. macOS resolves group membership when it is checked: ${USR:-a member of hull-vm} needs no new login."
