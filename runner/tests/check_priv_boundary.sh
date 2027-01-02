#!/bin/sh
# check_priv_boundary.sh - the core reaches privileged operations only through
# priv.c (docs/proposals/2026-12-19-runner-privilege-split.md, step 2).
#
# The core files below hold the API, the broker, ingress, policy and logs:
# everything the privilege split moves into the unprivileged front. None of
# them may run a worker as another uid, drive the backend or confinement, or
# signal or chown on its own. They call hv_priv_* instead. drive_from_tree is
# allowed: building an image from a tree the front owns needs no root.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
cd "$(dirname "$0")/../src"
CORE="manager.c jobs.c op_lifecycle.c ingress.c verify.c broker.c relay.c policy.c logsink.c sni.c slots.c"
PAT='hv_run\(|\b(l|f)?chown\(|\bkill\(|set(e|re|res)?[ug]id\(|setgroups\(|confiner->|hv_cgroup_'
PAT="$PAT"'|be->(prepare|start|stream_listen|stream_connect|request_stop|kill|cleanup|disk_extract|reap_stale|sweep|ready|meta_json)\b'
PAT="$PAT"'|hv_copy_in(_capped)?\(|hv_stage_read_frames[a-z_]*\(|hv_parse_untrusted\(|hv_hull_verify_run\(|hv_seal_tree\('
# shellcheck disable=SC2086
if grep -nE "$PAT" $CORE; then
    echo "check_priv_boundary: the core calls a privileged operation directly (use priv.c)" >&2
    exit 1
fi
echo "check_priv_boundary: ok ($CORE)"
