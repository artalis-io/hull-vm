#!/usr/bin/env bash
# e2e_process.sh - the runner end to end with the TEST-ONLY process backend
# (no VM, no isolation): signature matrix, review binding, lifecycle,
# teardown and restart recovery, through the runner's real local API.
#
# What it does NOT cover (needs KVM; see docs/qualification.md): the guest
# boundary itself (no host files, no route but the broker), vsock, jailer.
#
# usage: tests/e2e_process.sh [RUNNER] [HULL]
#   RUNNER  default build/<platform>/hull-vm-runner
#   HULL    default `hull` on PATH (the pinned toolchain in CI)
# Needs: curl, jq. KEEP=1 keeps the work directory.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
set -u
here=$(cd "$(dirname "$0")/.." && pwd -P)
plat=$( [ "$(uname -s)" = Darwin ] && echo "darwin-$(uname -m)" || echo "linux-$(uname -m)")
RUNNER=${1:-$here/build/$plat/hull-vm-runner}
HULL=${2:-$(command -v hull)}
SAMPLE=$here/../sample
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  PASS: $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL: $1 ${2:+(got: $2)}"; }
need() { command -v "$1" >/dev/null || { echo "SKIP: needs $1"; exit 0; }; }
need curl; need jq

# A real (non-symlinked) short directory: Unix socket paths are short, and the
# runner refuses symbolic links in staged paths.
W=$(mktemp -d /tmp/hve2e.XXXXXX); W=$(cd "$W" && pwd -P); chmod 700 "$W"
RPID=""
cleanup() {
    [ -n "$RPID" ] && kill "$RPID" 2>/dev/null && wait "$RPID" 2>/dev/null
    pkill -f "$W/" 2>/dev/null
    if [ -n "${KEEP:-}" ]; then echo "kept $W"; else chmod -R u+w "$W" 2>/dev/null; rm -rf "$W"; fi
}
trap cleanup EXIT

S=$W/r.sock
api() { curl -s --max-time 120 --unix-socket "$S" "$@"; }
start_runner() {
    "$RUNNER" --config "$W/runner.json" serve >>"$W/runner.out" 2>&1 &
    RPID=$!
    for _ in $(seq 50); do [ -S "$S" ] && api http://x/v1/health >/dev/null && return 0; sleep 0.1; done
    echo "runner did not start:"; cat "$W/runner.out"; exit 1
}
stage() {   # stage DIR [INPUT] -> stage json in $W/st.json
    local body
    if [ -n "${2:-}" ]; then body=$(jq -nc --arg p "$1" --arg i "$2" '{path:$p,input:$i}')
    else body=$(jq -nc --arg p "$1" '{path:$p}'); fi
    api -d "$body" http://x/v1/stage > "$W/st.json"
}
launch() {  # launch [DIGEST] -> run json in $W/run.json
    local sid rd
    sid=$(jq -r .stage_id "$W/st.json"); rd=${1:-$(jq -r .review_digest "$W/st.json")}
    api -d "$(jq -nc --arg s "$sid" --arg r "$rd" '{stage_id:$s,review_digest:$r}')" http://x/v1/runs > "$W/run.json"
}
build_pkg() {  # build_pkg DIR KEY  (a signed copy of the sample, or of DIR's app.ts)
    "$HULL" build --sign "$W/keys/$2.key" --platform-sig "$W/keys/platform.sig" -o "$1/app" "$1" >"$W/build.out" 2>&1 \
        || { echo "hull build failed:"; tail -5 "$W/build.out"; exit 1; }
}

echo "== setup ($W)"
mkdir -p "$W/keys" "$W/state"
( cd "$W/keys" && "$HULL" keygen dev >/dev/null && "$HULL" keygen other >/dev/null )
"$HULL" sign-platform --dir "$W/keys/" "$W/keys/dev" >/dev/null 2>&1
mkdir -p "$W/pkg" && cp "$SAMPLE/app.ts" "$W/pkg/" && build_pkg "$W/pkg" dev
printf 'id,amount\n1,10\n2,32\n' > "$W/data.csv"
echo "host secret" > "$W/host-secret.txt"
cat > "$W/trust.json" <<EOF
{"signers":[{"name":"e2e-dev","public_key":"$(cat "$W/keys/dev.pub")","kind":"publisher"}]}
EOF
echo '{"default_grant_ttl_s":300,"max_grant_ttl_s":600}' > "$W/policy.json"
cat > "$W/runner.json" <<EOF
{"mode":"dev","state_dir":"$W/state","socket":"$S","trust_file":"$W/trust.json",
 "policy_file":"$W/policy.json","hull":"$HULL",
 "vm":{"backend":"process","isolation":"none","boot_timeout_s":20,"stop_grace_s":2,
       "build_rootfs":"$W/no-build-image"},
 "limits":{"max_runs_per_user":2,"max_stages_per_user":200}}
EOF
# build_rootfs: not the host's own install (the double boots no image; "the build image pin" below)
chmod 600 "$W"/*.json
start_runner

echo "== trusted package: review, launch, loopback, input"
stage "$W/pkg" "$W/data.csv"
[ "$(jq -r .signature.status "$W/st.json")" = trusted ] && ok "trusted signature" || bad "trusted signature" "$(jq -c .signature "$W/st.json")"
[ "$(jq -r .review.launchable "$W/st.json")" = true ] && ok "launchable" || bad "launchable" "$(jq -c .review.problems "$W/st.json")"
launch
URL=$(jq -r '.run.url // empty' "$W/run.json"); RID=$(jq -r '.run.run_id // .run_id' "$W/run.json")
[ -n "$URL" ] && curl -s "$URL" | grep -q hull-vm-sample && ok "app answers at $URL" || bad "app answers" "$(cat "$W/run.json")"
curl -s "${URL}read?name=data.csv" | grep -q 'id,amount' && ok "selected input readable" || bad "selected input readable"
curl -s "${URL}read?name=host-secret.txt" | grep -q not_found && ok "other host file absent from input/" || bad "other host file absent"

echo "== grants"
g=$(api -d '{"origin":"https://example.com","ttl_s":300}' "http://x/v1/runs/$RID/grants")
[ "$(echo "$g" | jq -r .grant.state)" = active ] && ok "grant active" || bad "grant" "$g"
g=$(api -d '{"origin":"https://evil.example"}' "http://x/v1/runs/$RID/grants")
[ "$(echo "$g" | jq -r .reason)" = not_requested ] && ok "unrequested origin refused" || bad "unrequested origin" "$g"
g=$(api -d '{"origin":"https://example.com"}' "http://x/v1/runs/$RID/revoke")
[ "$(echo "$g" | jq -r .grant.state)" = revoked ] && ok "revoked" || bad "revoke" "$g"

echo "== stop: teardown"
s=$(api -X POST -d '{}' "http://x/v1/runs/$RID/stop")
[ "$(echo "$s" | jq -r .run.status)" = stopped ] && ok "stopped" || bad "stop" "$s"
curl -s --max-time 2 "$URL" >/dev/null && bad "loopback listener closed" || ok "loopback listener closed"
[ -z "$(ls "$W/state/vms")" ] && ok "workspace removed" || bad "workspace removed" "$(ls "$W/state/vms")"
[ "$(echo "$s" | jq -r '.run.grants[0].state')" = revoked ] && ok "grants ended" || bad "grants ended"

echo "== staging path walk"
# A directory on the way with search permission only (a 0711 state directory,
# as the re-staging of build output in system mode crosses): staged on every
# platform (O_PATH on Linux, O_SEARCH on macOS). A symbolic link on the way:
# refused.
mkdir -p "$W/so/sub" && cp -R "$W/pkg" "$W/so/sub/" && ln -s sub "$W/so/lnk" && chmod 0311 "$W/so"
stage "$W/so/sub/pkg"
[ "$(jq -r .signature.status "$W/st.json")" = trusted ] && ok "staged through a search-only directory" || bad "search-only directory" "$(jq -c . "$W/st.json")"
stage "$W/so/lnk/pkg"
jq -r .detail "$W/st.json" | grep -q 'symbolic link in path' && ok "symbolic link on the way refused" || bad "symlink on the way" "$(jq -c . "$W/st.json")"
chmod 0755 "$W/so"

echo "== signature matrix"
mkdir -p "$W/missing" && cp "$W/pkg/app" "$W/pkg/app.ts" "$W/missing/"
stage "$W/missing"
[ "$(jq -r .signature.status "$W/st.json")" = missing ] && ok "missing signature reported" || bad "missing" "$(jq -c '.signature // .' "$W/st.json")"
launch; [ "$(jq -r .ok "$W/run.json")" = false ] && ok "missing: launch refused ($(jq -r .reason "$W/run.json"))" || bad "missing launch refused"

mkdir -p "$W/other" && cp "$SAMPLE/app.ts" "$W/other/" && build_pkg "$W/other" other
stage "$W/other"
[ "$(jq -r .signature.status "$W/st.json")" = untrusted ] && ok "unknown signer reported untrusted" || bad "untrusted" "$(jq -c .signature "$W/st.json")"
launch; [ "$(jq -r .reason "$W/run.json")" = signature_refused ] && ok "untrusted: launch refused" || bad "untrusted launch" "$(jq -c . "$W/run.json")"

mkdir -p "$W/tman" && cp -R "$W/pkg/." "$W/tman/"
jq -c '.manifest.hosts += ["attacker.example"]' "$W/pkg/package.sig" > "$W/tman/package.sig"
stage "$W/tman"
[ "$(jq -r .signature.status "$W/st.json")" = invalid ] && ok "tampered manifest: invalid" || bad "tampered manifest" "$(jq -c .signature "$W/st.json")"

mkdir -p "$W/tbin" && cp -R "$W/pkg/." "$W/tbin/" && printf 'x' >> "$W/tbin/app"
stage "$W/tbin"
[ "$(jq -r .signature.reason "$W/st.json")" = binary_modified ] && ok "tampered payload: invalid (binary_modified)" || bad "tampered payload" "$(jq -c .signature "$W/st.json")"

# The gethull layer is inside the signed payload: stripping it from a release
# build is tampering, and must not pass for a development build.
mkdir -p "$W/tgh" && cp -R "$W/pkg/." "$W/tgh/"
jq -c 'del(.platform.gethull)' "$W/pkg/package.sig" > "$W/tgh/package.sig"
stage "$W/tgh"
[ "$(jq -r .signature.reason "$W/st.json")" = signature_invalid ] && ok "gethull layer stripped: invalid (signature_invalid)" || bad "gethull stripped" "$(jq -c .signature "$W/st.json")"

# HULL_DEV=<hull source tree, after `make && make platform`>: a package built
# by a development Hull (no gethull.dev layer) is refused with its own reason.
if [ -n "${HULL_DEV:-}" ]; then
    mkdir -p "$W/devh/keys" "$W/devh/pkg" "$W/devh/home"; chmod 700 "$W/devh" "$W/devh/home"; cp "$SAMPLE/app.ts" "$W/devh/pkg/"
    ( export HOME=$W/devh/home HULL_CACHE_DIR=$W/devh/home/cache
      cd "$W/devh/keys" && "$HULL_DEV/build/hull" keygen dev >/dev/null 2>&1 \
      && "$HULL_DEV/build/hull" sign-platform --dir "$W/devh/keys/" "$W/devh/keys/dev" >/dev/null 2>&1 \
      || "$HULL_DEV/build/hull" sign-platform --dir "$HULL_DEV/build/" "$W/devh/keys/dev" >/dev/null 2>&1
      ps=$W/devh/keys/platform.sig; [ -f "$ps" ] || ps=$HULL_DEV/build/platform.sig
      "$HULL_DEV/build/hull" build --no-verify-platform --sign "$W/devh/keys/dev.key" --platform-sig "$ps" \
          -o "$W/devh/pkg/app" "$W/devh/pkg" >"$W/devh/build.out" 2>&1 )
    if [ -f "$W/devh/pkg/package.sig" ] && [ "$(jq -r '.platform.gethull // "none"' "$W/devh/pkg/package.sig")" = none ]; then
        printf '{"signers":[{"name":"e2e-dev","public_key":"%s","kind":"publisher"},{"name":"e2e-devhull","public_key":"%s","kind":"publisher"}]}\n' \
            "$(cat "$W/keys/dev.pub")" "$(cut -c1-64 "$W/devh/keys/dev.pub")" > "$W/trust.json"
        stage "$W/devh/pkg"
        [ "$(jq -r .signature.status "$W/st.json")/$(jq -r .signature.reason "$W/st.json")" = invalid/dev_hull_build ] \
            && ok "development-Hull build (trusted key): invalid (dev_hull_build)" || bad "dev hull build" "$(jq -c .signature "$W/st.json")"
        echo "    report: $(jq -c '.signature | {status, reason, detail}' "$W/st.json")"
        launch; [ "$(jq -r .ok "$W/run.json")" = false ] && ok "development-Hull build: launch refused ($(jq -r .reason "$W/run.json"))" || bad "dev hull launch"
    else
        bad "dev hull package not built" "$(tail -3 "$W/devh/build.out")"
    fi
fi

echo "== review binding"
stage "$W/pkg"
SID=$(jq -r .stage_id "$W/st.json")
chmod u+w "$W/state/stages/$SID/pkg" "$W/state/stages/$SID/pkg/app.ts"
echo "// changed after review" >> "$W/state/stages/$SID/pkg/app.ts"
launch; [ "$(jq -r .reason "$W/run.json")" = artifact_changed ] && ok "staged artifact changed after review: refused" || bad "artifact changed" "$(jq -c . "$W/run.json")"

stage "$W/pkg"
echo '{"default_grant_ttl_s":300,"max_grant_ttl_s":60}' > "$W/policy.json"
launch; [ "$(jq -r .reason "$W/run.json")" = review_stale ] && ok "policy changed after review: review_stale" || bad "policy changed" "$(jq -c . "$W/run.json")"
echo '{"default_grant_ttl_s":300,"max_grant_ttl_s":600}' > "$W/policy.json"

stage "$W/pkg"
cp "$W/trust.json" "$W/trust.saved"; echo '{"signers":[]}' > "$W/trust.json"
launch; [ "$(jq -r .reason "$W/run.json")" = signature_refused ] && ok "trust removed after review: refused" || bad "trust removed" "$(jq -c . "$W/run.json")"
cp "$W/trust.saved" "$W/trust.json"

stage "$W/pkg"
launch "sha256:0000000000000000000000000000000000000000000000000000000000000000"
[ "$(jq -r .reason "$W/run.json")" = review_stale ] && ok "unapproved digest: refused" || bad "unapproved digest" "$(jq -c . "$W/run.json")"

echo "== guest exit and failed startup"
stage "$W/pkg"; launch
RID=$(jq -r .run.run_id "$W/run.json")
pid=$(jq -r .backend.pid "$W/state/runs/$RID/state.json")
kill -9 "$pid" 2>/dev/null
for _ in $(seq 50); do st=$(api "http://x/v1/runs/$RID" | jq -r .run.status); [ "$st" = exited ] && break; sleep 0.1; done
[ "$st" = exited ] && ok "guest exit: run exited" || bad "guest exit" "$st"
[ -z "$(ls "$W/state/vms")" ] && ok "guest exit: workspace removed" || bad "guest exit workspace"

mkdir -p "$W/crash" && printf 'import { app } from "hull:app";\napp.manifest({ modules: ["hull/http-server@1"] });\nthrow new Error("boom at startup");\n' > "$W/crash/app.ts"
if "$HULL" build --sign "$W/keys/dev.key" --platform-sig "$W/keys/platform.sig" -o "$W/crash/app" "$W/crash" >"$W/build.out" 2>&1; then
    stage "$W/crash"; launch
    [ "$(jq -r .ok "$W/run.json")" = false ] && [ "$(jq -r '.log_tail|length' "$W/run.json")" -gt 0 ] \
        && ok "failed startup: refused with log tail ($(jq -r .reason "$W/run.json"))" || bad "failed startup" "$(jq -c . "$W/run.json")"
    [ -z "$(ls "$W/state/vms")" ] && ok "failed startup: workspace removed" || bad "failed startup workspace"
else
    ok "failed startup: hull build refuses an app that throws at load (no package to launch)"
fi

echo "== quotas"
stage "$W/pkg"; launch; QA=$(jq -r .run.run_id "$W/run.json")
stage "$W/pkg"; launch; QB=$(jq -r .run.run_id "$W/run.json")
stage "$W/pkg"; launch
[ "$(jq -r .reason "$W/run.json")" = quota_runs ] && ok "third active run refused (max_runs_per_user 2)" || bad "run quota" "$(jq -c . "$W/run.json")"
api -X POST -d '{}' "http://x/v1/runs/$QA/stop" >/dev/null; api -X POST -d '{}' "http://x/v1/runs/$QB/stop" >/dev/null
stage "$W/pkg"; launch
[ "$(jq -r '.run.status // empty' "$W/run.json")" = ready ] && ok "after stopping, a run starts again" || bad "run after quota" "$(jq -c . "$W/run.json")"
api -X POST -d '{}' "http://x/v1/runs/$(jq -r .run.run_id "$W/run.json")/stop" >/dev/null

echo "== stop during startup"
stage "$W/pkg"; launch &
LPID=$!
SR=""
for _ in $(seq 100); do
    SR=$(api http://x/v1/runs | jq -r '[.runs[] | select(.status=="starting")][0].run_id // empty')
    [ -n "$SR" ] && break; sleep 0.05
done
if [ -n "$SR" ]; then
    api -X POST -d '{}' "http://x/v1/runs/$SR/stop" > "$W/stop.json"
    wait $LPID
    st=$(api "http://x/v1/runs/$SR" | jq -r .run.status)
    [ "$st" = failed ] || [ "$st" = stopped ] && ok "stopped during startup: $st ($(jq -r '.reason // .run.reason' "$W/run.json"))" || bad "stop during startup" "$st"
    left=$(ls "$W/state/vms" 2>/dev/null | wc -l | tr -d ' ')
    [ "$left" = 0 ] && ok "no VM state left" || bad "vm state left" "$left"
    stage "$W/pkg"; launch
    [ "$(jq -r '.run.status // empty' "$W/run.json")" = ready ] && ok "a run starts after a stop during startup" || bad "run after early stop" "$(jq -c . "$W/run.json")"
    api -X POST -d '{}' "http://x/v1/runs/$(jq -r .run.run_id "$W/run.json")/stop" >/dev/null
else
    wait $LPID; ok "(startup too fast to interrupt; skipped)"
    api -X POST -d '{}' "http://x/v1/runs/$(jq -r .run.run_id "$W/run.json")/stop" >/dev/null
fi

echo "== source build: intermediates removed, only built/ kept"
mkdir -p "$W/src" && cp "$SAMPLE/app.ts" "$W/src/"
stage "$W/src"
b=$(api -d "$(jq -nc --arg s "$(jq -r .stage_id "$W/st.json")" --arg r "$(jq -r .review_digest "$W/st.json")" '{stage_id:$s,review_digest:$r}')" http://x/v1/builds)
BID=$(echo "$b" | jq -r '.build_id // empty')
if [ -n "$BID" ]; then
    left=$(cd "$W/state/builds/$BID" && ls | tr '\n' ' ')
    [ "$left" = "build.log built " ] && ok "build $BID keeps only built/ and build.log" || bad "build intermediates" "$left"
else
    bad "source build" "$(echo "$b" | jq -c '{reason,detail,log_tail}')"
fi

echo "== runner restart"
stage "$W/pkg"; launch
RID=$(jq -r .run.run_id "$W/run.json"); URL=$(jq -r .run.url "$W/run.json")
api -d '{"origin":"https://example.com"}' "http://x/v1/runs/$RID/grants" >/dev/null
pid=$(jq -r .backend.pid "$W/state/runs/$RID/state.json")
kill -9 "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
start_runner
r=$(api "http://x/v1/runs/$RID")
[ "$(echo "$r" | jq -r .run.status)" = aborted ] && ok "restart: run aborted" || bad "restart status" "$r"
[ "$(echo "$r" | jq -r '.run.grants|length')" = 0 ] && ok "restart: no grant revived" || bad "restart grants" "$r"
kill -0 "$pid" 2>/dev/null && bad "restart: stale guest killed" || ok "restart: stale guest killed"
grep 'previous runner' "$W/runner.out" | tail -1 | grep -q '"vmms_killed":1' && ok "restart: the runner reports it killed the stale guest" \
    || bad "restart: reaper report" "$(grep 'previous runner' "$W/runner.out" | tail -1)"
curl -s --max-time 2 "$URL" >/dev/null && bad "restart: loopback gone" || ok "restart: loopback gone"

echo "== hull-vm-jobs/1: capabilities, operations, inputs (docs/jobs.md)"
JH="Hull-VM-Protocol: hull-vm-jobs/1"
japi() { api -H "$JH" "$@"; }
r=$(api http://x/v1/jobs/capabilities)
[ "$(echo "$r" | jq -r .reason)" = unsupported_protocol ] && ok "jobs: no protocol header: unsupported_protocol" || bad "jobs: no header" "$r"
r=$(api -H "Hull-VM-Protocol: hull-vm-jobs/2" http://x/v1/jobs/capabilities)
[ "$(echo "$r" | jq -r .reason)" = unsupported_protocol ] && ok "jobs: unknown major refused" || bad "jobs: major 2" "$r"
r=$(japi -D "$W/jh.txt" http://x/v1/jobs/capabilities)
grep -qi '^Hull-VM-Protocol: hull-vm-jobs/1' "$W/jh.txt" && ok "jobs: the reply names its protocol" || bad "jobs: reply header" "$(cat "$W/jh.txt")"
[ "$(echo "$r" | jq -r '.limits.wall_ms.enforcement')" = host ] && [ "$(echo "$r" | jq -r '.limits.mem_mib.enforcement')" = unsupported ] \
    && [ "$(echo "$r" | jq -r '.limits.vmm_cpu.enforcement')" = unsupported ] \
    && ok "jobs: capabilities report the process backend's real enforcement (no VM, no VMM caps)" || bad "jobs: enforcement" "$(echo "$r" | jq -c .limits)"
[ "$(echo "$r" | jq -r '.profiles[0].name')" = hull-build-test-v1 ] && [ "$(echo "$r" | jq -c '.profiles[0].programs[0].argv')" = '[["test","."],["build","."]]' ] \
    && ok "jobs: the profile's program table" || bad "jobs: profiles" "$(echo "$r" | jq -c .profiles)"
r=$(japi "http://x/v1/jobs/capabilities?x=1")
[ "$(echo "$r" | jq -r .reason)" = bad_query ] && ok "jobs: unknown query parameters refused" || bad "jobs: query" "$r"

mkdir -p "$W/fixture/src" && cp "$SAMPLE/app.ts" "$W/fixture/" && echo 'x' > "$W/fixture/src/a.txt"
OP1=e2e-input-000000001
b1=$(jq -nc --arg p "$W/fixture" --arg op "$OP1" '{protocol:"hull-vm-jobs/1",op:$op,path:$p,profile:"hull-build-test-v1",limits:{wall_ms:300000},mandatory:["wall_ms","stdout_bytes"]}')
r=$(japi -d "$b1" http://x/v1/inputs)
IN1=$(echo "$r" | jq -r '.input // empty')
[ -n "$IN1" ] && [ "$(echo "$r" | jq -r .files)" = 2 ] && [ "$(echo "$r" | jq -r .limits.disk_mib)" = 1024 ] \
    && [ "$(echo "$r" | jq -r .limits.wall_ms)" = 300000 ] && [ "$(echo "$r" | jq -r .enforcement.wall_ms)" = host ] \
    && ok "jobs: input staged with effective limits and enforcement ($IN1)" || bad "jobs: input" "$r"
[ -f "$W/state/inputs/$IN1/tree/app.ts" ] && cmp -s "$W/state/inputs/$IN1/tree/app.ts" "$W/fixture/app.ts" \
    && ok "jobs: the input holds the caller's files" || bad "jobs: input files" "$(ls -R "$W/state/inputs" 2>&1 | head)"
[ "$(stat -c %a "$W/state/ops/$(id -u)/$OP1.json" 2>/dev/null || stat -f %Lp "$W/state/ops/$(id -u)/$OP1.json")" = 600 ] \
    && ok "jobs: the operation record is private" || bad "jobs: record mode"
# The same request with its keys reordered and spaced: the same operation.
b1r=$(echo "$b1" | jq -S . )
r=$(japi -d "$b1r" http://x/v1/inputs)
[ "$(echo "$r" | jq -r .input)" = "$IN1" ] && [ "$(echo "$r" | jq -r .cleaned_up)" = false ] \
    && ok "jobs: a replay (canonically equal) returns the original receipt, cleaned_up false" || bad "jobs: replay" "$r"
[ "$(ls "$W/state/inputs" | wc -l | tr -d ' ')" = 1 ] && ok "jobs: the replay staged nothing" || bad "jobs: replay staged" "$(ls "$W/state/inputs")"
r=$(japi -d "$(echo "$b1" | jq -c '.limits.wall_ms=1000')" http://x/v1/inputs)
[ "$(echo "$r" | jq -r .reason)" = op_conflict ] && ok "jobs: the same op with another payload: op_conflict" || bad "jobs: conflict" "$r"
r=$(japi "http://x/v1/operations/$OP1")
[ "$(echo "$r" | jq -r .state)" = done ] && [ "$(echo "$r" | jq -r .object)" = "$IN1" ] && [ "$(echo "$r" | jq -r .receipt.input)" = "$IN1" ] \
    && ok "jobs: GET /v1/operations resolves the op" || bad "jobs: operation" "$r"
r=$(japi "http://x/v1/operations/e2e-never-sent-000001")
[ "$(echo "$r" | jq -r .reason)" = not_found ] && ok "jobs: an unknown op: not_found" || bad "jobs: unknown op" "$r"

jreq() { jq -nc --arg p "$W/fixture" --arg op "$1" "{protocol:\"hull-vm-jobs/1\",op:\$op,path:\$p,profile:\"hull-build-test-v1\"} + $2"; }
r=$(japi -d "$(jreq e2e-input-mandatory-01 '{mandatory:["vcpus"]}')" http://x/v1/inputs)
[ "$(echo "$r" | jq -r .reason)" = limit_not_enforceable ] && ok "jobs: a mandatory limit this host cannot enforce: refused before staging" || bad "jobs: not enforceable" "$r"
r=$(japi "http://x/v1/operations/e2e-input-mandatory-01")
[ "$(echo "$r" | jq -r .state)" = failed ] && [ "$(echo "$r" | jq -r .receipt.reason)" = limit_not_enforceable ] \
    && ok "jobs: the refusal is the operation's recorded outcome" || bad "jobs: failed op" "$r"
r=$(japi -d "$(jreq e2e-input-mandatory-01 '{mandatory:["vcpus"]}')" http://x/v1/inputs)
[ "$(echo "$r" | jq -r .reason)" = limit_not_enforceable ] && ok "jobs: its replay returns the same refusal" || bad "jobs: failed replay" "$r"
r=$(japi -d "$(jreq e2e-input-ceiling-001 '{limits:{wall_ms:3600001}}')" http://x/v1/inputs)
[ "$(echo "$r" | jq -r .reason)" = limit_over_ceiling ] && ok "jobs: a limit over its ceiling refused" || bad "jobs: ceiling" "$r"
r=$(japi -d "$(jreq e2e-input-unknown-01 '{network:true}')" http://x/v1/inputs)
[ "$(echo "$r" | jq -r .reason)" = bad_field ] && ok "jobs: unknown fields refused, not ignored" || bad "jobs: unknown field" "$r"
r=$(japi -d "$(jreq e2e-input-profile-01 '{profile:"general-v1"}')" http://x/v1/inputs)
[ "$(echo "$r" | jq -r .reason)" = unsupported_profile ] && ok "jobs: an unknown profile refused" || bad "jobs: profile" "$r"
r=$(japi -d "$(jreq e2e-input-proto-0001 '{protocol:"hull-vm-jobs/1.4"}')" http://x/v1/inputs)
[ "$(echo "$r" | jq -r .reason)" = unsupported_protocol ] && ok "jobs: the body's protocol must match the header" || bad "jobs: body protocol" "$r"
r=$(japi -d "$(jreq short '{}')" http://x/v1/inputs)
[ "$(echo "$r" | jq -r .reason)" = bad_field ] && ok "jobs: an op id outside 16..64 [A-Za-z0-9_-] refused" || bad "jobs: op id" "$r"
# The import cap is min(profile, disk_mib): 1 MiB here. The read stops and nothing stays.
mkdir -p "$W/big" && dd if=/dev/zero of="$W/big/blob" bs=1048576 count=2 2>/dev/null
r=$(api -H "$JH" -d "$(jq -nc --arg p "$W/big" '{protocol:"hull-vm-jobs/1",op:"e2e-input-toolarge-1",path:$p,profile:"hull-build-test-v1",limits:{disk_mib:1}}')" http://x/v1/inputs)
OBJ=$(japi "http://x/v1/operations/e2e-input-toolarge-1" | jq -r '.receipt.reason')
[ "$(echo "$r" | jq -r .reason)" = too_large ] && [ "$OBJ" = too_large ] && [ "$(ls "$W/state/inputs" | wc -l | tr -d ' ')" = 1 ] \
    && ok "jobs: over the import cap: the read stops, nothing is kept" || bad "jobs: import cap" "$r $(ls "$W/state/inputs")"

echo "== hull-vm-jobs/1: a crash between J1 and J2"
kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
export HULL_VM_TEST_INPUT_HOLD_S=5
start_runner
unset HULL_VM_TEST_INPUT_HOLD_S
OPC=e2e-input-crash-00001
japi -d "$(jreq "$OPC" '{}')" http://x/v1/inputs >/dev/null 2>&1 &
for _ in $(seq 30); do [ "$(japi "http://x/v1/operations/$OPC" | jq -r .state)" = pending ] && break; sleep 0.1; done
r=$(japi "http://x/v1/operations/$OPC")
[ "$(echo "$r" | jq -r .state)" = pending ] && ok "jobs: J1 recorded before staging (pending)" || bad "jobs: pending" "$r"
for _ in $(seq 30); do [ -n "$(ls "$W/state/inputs")" ] && break; sleep 0.1; done
[ -n "$(ls "$W/state/inputs")" ] && ok "jobs: the input's directory exists when the runner dies" || bad "jobs: partial input"
kill -9 "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
start_runner
r=$(japi "http://x/v1/operations/$OPC")
[ "$(echo "$r" | jq -r .state)" = failed ] && [ "$(echo "$r" | jq -r .receipt.reason)" = runner_restarted_before_admission ] \
    && ok "jobs: after the restart the operation failed: runner_restarted_before_admission" || bad "jobs: J1 recovery" "$r"
r=$(japi -d "$(jreq "$OPC" '{}')" http://x/v1/inputs)
[ "$(echo "$r" | jq -r .reason)" = runner_restarted_before_admission ] && ok "jobs: a retry with that op returns the failure; nothing is staged again" \
    || bad "jobs: retry after J1 crash" "$r"
[ -z "$(ls "$W/state/inputs")" ] && ok "jobs: nothing the operation began remains (no input survives a restart)" || bad "jobs: inputs after restart" "$(ls "$W/state/inputs")"
r=$(japi "http://x/v1/operations/$OP1")
[ "$(echo "$r" | jq -r .receipt.input)" = "$IN1" ] && [ "$(echo "$r" | jq -r .cleanup.reason)" = runner_restarted ] \
    && [ "$(echo "$r" | jq -r .cleaned_up)" = true ] \
    && ok "jobs: lookup after restart: the original receipt, cleaned_up true" || bad "jobs: done after restart" "$r"
# The client contract: a replayed success after a restart says cleaned_up; the
# client stages the input again under a fresh op and gets a new input.
r=$(japi -d "$b1" http://x/v1/inputs)
[ "$(echo "$r" | jq -r .input)" = "$IN1" ] && [ "$(echo "$r" | jq -r .ok)" = true ] && [ "$(echo "$r" | jq -r .cleaned_up)" = true ] \
    && [ "$(echo "$r" | jq -r .cleanup.reason)" = runner_restarted ] \
    && ok "jobs: retry after restart: the original result, cleaned_up true (not an available input)" || bad "jobs: retry cleaned" "$r"
[ ! -e "$W/state/inputs/$IN1" ] && ok "jobs: and that input is really gone" || bad "jobs: input still present"
r=$(japi -d "$(echo "$b1" | jq -c '.op="e2e-input-restage-0001"')" http://x/v1/inputs)
IN2=$(echo "$r" | jq -r '.input // empty')
[ -n "$IN2" ] && [ "$IN2" != "$IN1" ] && [ "$(echo "$r" | jq -r .cleaned_up)" = false ] && [ -f "$W/state/inputs/$IN2/tree/app.ts" ] \
    && ok "jobs: staged again under a fresh op: a new, available input ($IN2)" || bad "jobs: restage" "$r"
grep -q '"operations":1' "$W/runner.out" && ok "jobs: the runner reports the failed operation at startup" || bad "jobs: startup report"

echo "== hull-vm-jobs/1: jobs (admission, outcomes, cancel, delete)"
# The runner's Hull, behind a wrapper that counts starts and can be made slow:
# a job's VMM starting twice would show here.
cat > "$W/jobhull" <<EOF
#!/bin/sh
echo start >> "$W/job-starts"
[ -f "$W/job-slow" ] && sleep 30
# A test's own job body instead of Hull (the output tests).
if [ -f "$W/job-script" ]; then . "$W/job-script"; exit 0; fi
exec "$HULL" "\$@"
EOF
chmod 755 "$W/jobhull"
jq --arg h "$W/jobhull" '.hull=$h' "$W/runner.json" > "$W/runner.json.new" && mv "$W/runner.json.new" "$W/runner.json" && chmod 600 "$W/runner.json"
kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
start_runner
mkdir -p "$W/jfx" && cp -R "$SAMPLE/app.ts" "$SAMPLE/tests" "$W/jfx/"
jinput() {  # jinput OP DIR LIMITS -> input id
    japi -d "$(jq -nc --arg p "$2" --arg op "$1" --argjson l "$3" \
        '{protocol:"hull-vm-jobs/1",op:$op,path:$p,profile:"hull-build-test-v1",limits:$l,mandatory:["wall_ms"]}')" \
        http://x/v1/inputs | jq -r '.input // empty'
}
jobreq() {  # jobreq OP INPUT SUB LIMITS [EXTRA]
    local extra='{}'
    [ -n "${5:-}" ] && extra=$5
    jq -nc --arg op "$1" --arg in "$2" --arg sub "$3" --argjson l "$4" \
        "{protocol:\"hull-vm-jobs/1\",op:\$op,profile:\"hull-build-test-v1\",input:\$in,program:\"hull\",argv:[\$sub,\".\"],
          env:{LANG:\"C.UTF-8\"},limits:\$l,mandatory:[\"wall_ms\"],on_output_limit:\"stop\",exports:[\"app\"]} + $extra"
}
wait_job() {  # wait_job ID -> final job json in $W/job.json
    for _ in $(seq 300); do
        japi "http://x/v1/jobs/$1" > "$W/job.json"
        [ "$(jq -r .terminal "$W/job.json")" = true ] && return 0
        sleep 0.2
    done
    return 1
}
wait_state() {  # wait_state ID STATE
    for _ in $(seq 100); do [ "$(japi "http://x/v1/jobs/$1" | jq -r .state)" = "$2" ] && return 0; sleep 0.1; done
    return 1
}
L='{"wall_ms":300000}'
JIN=$(jinput e2e-job-input-000001 "$W/jfx" "$L")
[ -n "$JIN" ] && ok "jobs: input for the jobs ($JIN)" || bad "jobs: input for the jobs"

r=$(japi -d "$(jobreq e2e-job-binding-0001 "$JIN" test '{"wall_ms":200000}')" http://x/v1/jobs)
[ "$(echo "$r" | jq -r .reason)" = input_binding ] && ok "jobs: limits that differ from the input's binding: refused" || bad "jobs: binding" "$r"
r=$(japi -d "$(jobreq e2e-job-argv-000001 "$JIN" run "$L")" http://x/v1/jobs)
[ "$(echo "$r" | jq -r .reason)" = bad_argv ] && ok "jobs: argv outside the profile's rules: refused" || bad "jobs: argv" "$r"
r=$(japi -d "$(jobreq e2e-job-env-0000001 "$JIN" test "$L" '{env:{PATH:"/tmp"}}')" http://x/v1/jobs)
[ "$(echo "$r" | jq -r .reason)" = bad_env ] && ok "jobs: an env key the profile does not allow: refused" || bad "jobs: env" "$r"
r=$(japi -d "$(jobreq e2e-job-export-00001 "$JIN" test "$L" '{exports:["../x"]}')" http://x/v1/jobs)
[ "$(echo "$r" | jq -r .reason)" = bad_field ] && ok "jobs: an export outside /work: refused" || bad "jobs: export" "$r"
r=$(japi -d "$(jobreq e2e-job-noinput-0001 i-000000000000 test "$L")" http://x/v1/jobs)
[ "$(echo "$r" | jq -r .reason)" = not_found ] && ok "jobs: an unknown input: not_found" || bad "jobs: no input" "$r"
r=$(japi -d "$(jobreq e2e-job-network-0001 "$JIN" test "$L" '{network:"none"}')" http://x/v1/jobs)
[ "$(echo "$r" | jq -r .reason)" = bad_field ] && ok "jobs: network is not a v1 field: refused" || bad "jobs: network" "$r"
[ -z "$(ls "$W/state/jobs")" ] && ok "jobs: no refusal allocated anything" || bad "jobs: refusals allocated" "$(ls "$W/state/jobs")"

# Job A: hull test . on the input.
rm -f "$W/job-starts"
JA_OP=e2e-job-test-0000001
r=$(japi -D "$W/jh.txt" -d "$(jobreq $JA_OP "$JIN" test "$L")" http://x/v1/jobs)
JA=$(echo "$r" | jq -r '.job // empty')
grep -q '^HTTP/1.1 202' "$W/jh.txt" && [ -n "$JA" ] && [ "$(echo "$r" | jq -r .state)" = admitted ] \
    && [ "$(echo "$r" | jq -r .limits.wall_ms)" = 300000 ] && [ "$(echo "$r" | jq -r .enforcement.wall_ms)" = host ] \
    && ok "jobs: admitted with 202, effective limits and enforcement ($JA)" || bad "jobs: admit" "$r $(head -1 "$W/jh.txt")"
r=$(japi -d "$(jobreq $JA_OP "$JIN" test "$L")" http://x/v1/jobs)
[ "$(echo "$r" | jq -r .job)" = "$JA" ] && ok "jobs: a retry with the same op returns the same job" || bad "jobs: replay" "$r"
r=$(japi -d "$(jobreq $JA_OP "$JIN" build "$L")" http://x/v1/jobs)
[ "$(echo "$r" | jq -r .reason)" = op_conflict ] && ok "jobs: the same op for another job: op_conflict" || bad "jobs: conflict" "$r"
wait_job "$JA"
[ "$(jq -r .state "$W/job.json")" = exited ] && [ "$(jq -r .exit_code "$W/job.json")" = 0 ] && [ "$(jq -r .recovered "$W/job.json")" = false ] \
    && ok "jobs: hull test . exited 0" || bad "jobs: job A" "$(cat "$W/job.json")"
jout() {  # jout ID STREAM [OFFSET] [MAX] -> the output route's json
    japi "http://x/v1/jobs/$1/output/$2?offset=${3:-0}&max=${4:-262144}"
}
b64d() { if base64 --help 2>&1 | grep -q -- '-d'; then base64 -d; else base64 -D; fi; }
{ jout "$JA" stdout | jq -r .data | b64d; jout "$JA" stderr | jq -r .data | b64d; } | grep -q 'tests passed' \
    && ok "jobs: its output arrives on its streams" || bad "jobs: job A output" "$(jout "$JA" stdout)"
[ ! -e "$W/state/jobs/$JA/drives" ] && ok "jobs: its drives are gone once it ended" || bad "jobs: drives left" "$(ls "$W/state/jobs/$JA")"
[ "$(stat -c %a "$W/state/jobs/$JA/job.json" 2>/dev/null || stat -f %Lp "$W/state/jobs/$JA/job.json")" = 600 ] \
    && ok "jobs: the journal is private" || bad "jobs: journal mode"
# Traverse only whatever the runner's umask: in system mode a job's drive is
# extracted as the VM's slot uid, which must reach jobs/<id>/ (and an input's
# stage worker inputs/<id>/).
m=""; for d in jobs inputs; do m="$m $(stat -c %a "$W/state/$d" 2>/dev/null || stat -f %Lp "$W/state/$d")"; done
[ "$m" = " 711 711" ] && ok "jobs: jobs/ and inputs/ are traverse-only (0711)" || bad "jobs: state dir modes" "$m"
r=$(japi "http://x/v1/operations/$JA_OP")
[ "$(echo "$r" | jq -r .state)" = done ] && [ "$(echo "$r" | jq -r .job)" = "$JA" ] && ok "jobs: the operation resolves to the job" || bad "jobs: job op" "$r"

# Job B: hull build . on the same input, as an independent job.
JB=$(japi -d "$(jobreq e2e-job-build-000001 "$JIN" build "$L")" http://x/v1/jobs | jq -r '.job // empty')
wait_job "$JB"
[ "$(jq -r .state "$W/job.json")" = exited ] && [ "$(jq -r .exit_code "$W/job.json")" = 0 ] \
    && ok "jobs: hull build . on the same input exited 0" || bad "jobs: job B" "$(cat "$W/job.json")"
[ ! -e "$W/state/inputs/$JIN/tree/app" ] && ok "jobs: the build wrote only its private copy; the input is unchanged" || bad "jobs: input written"
[ "$(wc -l < "$W/job-starts" | tr -d ' ')" = 2 ] && ok "jobs: one VMM start per job" || bad "jobs: starts" "$(wc -l < "$W/job-starts")"

# A job whose program fails: its exit status, not a runner failure.
mkdir -p "$W/jfx2" && cp "$SAMPLE/app.ts" "$W/jfx2/"
JIN2=$(jinput e2e-job-input-000002 "$W/jfx2" "$L")
JC=$(japi -d "$(jobreq e2e-job-notests-0001 "$JIN2" test "$L")" http://x/v1/jobs | jq -r '.job // empty')
wait_job "$JC"
[ "$(jq -r .state "$W/job.json")" = exited ] && [ "$(jq -r .exit_code "$W/job.json")" = 1 ] \
    && ok "jobs: hull test . with no tests: exited 1" || bad "jobs: job C" "$(cat "$W/job.json")"

# Delete with a receipt; idempotent.
r=$(japi -X DELETE -d '{"protocol":"hull-vm-jobs/1","op":"e2e-job-delete-00001"}' "http://x/v1/jobs/$JA")
[ "$(echo "$r" | jq -r .ok)" = true ] && [ "$(echo "$r" | jq -r .cleanup.drives_removed)" = 2 ] && [ "$(echo "$r" | jq -r .cleanup.slot)" = freed ] \
    && [ "$(echo "$r" | jq -r '.cleanup.bytes_reclaimed > 0')" = true ] \
    && ok "jobs: DELETE returns the cleanup receipt" || bad "jobs: delete" "$r"
[ "$(ls "$W/state/jobs/$JA")" = job.json ] && ok "jobs: only the journal stays" || bad "jobs: after delete" "$(ls "$W/state/jobs/$JA")"
r2=$(japi -X DELETE -d '{"protocol":"hull-vm-jobs/1","op":"e2e-job-delete-00001"}' "http://x/v1/jobs/$JA")
[ "$(echo "$r2" | jq -c .cleanup)" = "$(echo "$r" | jq -c .cleanup)" ] && ok "jobs: a repeated DELETE (same op) returns the same receipt" || bad "jobs: delete replay" "$r2"
r=$(japi "http://x/v1/jobs/$JA")
[ "$(echo "$r" | jq -r .state)" = exited ] && [ "$(echo "$r" | jq -r .cleaned_up)" = true ] && ok "jobs: a deleted job still reports its outcome, cleaned_up true" || bad "jobs: deleted get" "$r"
r=$(japi "http://x/v1/operations/$JA_OP")
[ "$(echo "$r" | jq -r .cleaned_up)" = true ] && [ "$(echo "$r" | jq -r .cleanup.reason)" = deleted ] && ok "jobs: its admission's record says cleaned_up" || bad "jobs: op after delete" "$r"
r=$(japi -X DELETE -d '{"protocol":"hull-vm-jobs/1","op":"e2e-job-delete-00002","x":1}' "http://x/v1/jobs/$JB")
[ "$(echo "$r" | jq -r .reason)" = bad_field ] && ok "jobs: a delete with unknown fields: refused" || bad "jobs: delete fields" "$r"

# Slow jobs: one active job per user, cancel, the deadline, delete while running.
touch "$W/job-slow"
JS=$(japi -d "$(jobreq e2e-job-slow-0000001 "$JIN" test "$L")" http://x/v1/jobs | jq -r '.job // empty')
wait_state "$JS" running && ok "jobs: a slow job is running" || bad "jobs: slow running" "$(japi "http://x/v1/jobs/$JS")"
r=$(japi -d "$(jobreq e2e-job-second-00001 "$JIN" test "$L")" http://x/v1/jobs)
[ "$(echo "$r" | jq -r .reason)" = over_quota ] && ok "jobs: a second active job for the user: over_quota" || bad "jobs: active quota" "$r"
r=$(japi -d '{"protocol":"hull-vm-jobs/1","op":"e2e-job-cancel-00001"}' "http://x/v1/jobs/$JS/cancel")
[ "$(echo "$r" | jq -r .cancel)" = requested ] && ok "jobs: cancel recorded" || bad "jobs: cancel" "$r"
wait_job "$JS"
[ "$(jq -r .state "$W/job.json")" = cancelled ] && ok "jobs: the job ended cancelled" || bad "jobs: cancelled" "$(cat "$W/job.json")"
r=$(japi -d '{"protocol":"hull-vm-jobs/1","op":"e2e-job-cancel-00002"}' "http://x/v1/jobs/$JS/cancel")
[ "$(echo "$r" | jq -r .cancel)" = already_terminal ] && ok "jobs: a later cancel: already_terminal, one terminal state" || bad "jobs: cancel again" "$r"
pgrep -f "$W/jobhull" >/dev/null && bad "jobs: no orphan after cancel" "$(pgrep -fl "$W/jobhull")" || ok "jobs: no orphan after cancel"

JTIN=$(jinput e2e-job-input-000003 "$W/jfx" '{"wall_ms":1500}')
JT=$(japi -d "$(jobreq e2e-job-deadline-001 "$JTIN" test '{"wall_ms":1500}')" http://x/v1/jobs | jq -r '.job // empty')
wait_job "$JT"
[ "$(jq -r .state "$W/job.json")" = timed_out ] && [ "$(jq -r .reason "$W/job.json")" = wall_ms ] \
    && ok "jobs: over its wall_ms: timed_out" || bad "jobs: deadline" "$(cat "$W/job.json")"

JD=$(japi -d "$(jobreq e2e-job-delrun-00001 "$JIN" test "$L")" http://x/v1/jobs | jq -r '.job // empty')
wait_state "$JD" running
r=$(japi -X DELETE -d '{"protocol":"hull-vm-jobs/1","op":"e2e-job-delete-00003"}' "http://x/v1/jobs/$JD")
[ "$(echo "$r" | jq -r .state)" = cancelled ] && [ "$(echo "$r" | jq -r .cleanup.vm)" = reaped ] \
    && ok "jobs: DELETE of a running job cancels it and returns once it is cleaned" || bad "jobs: delete running" "$r"


echo "== hull-vm-jobs/1: job output (caps, offsets, races)"
rm -f "$W/job-slow"           # the jobs here run at their own pace
# Each stream has its own cap. A job body (job-script) writes exact sizes.
OL='{"wall_ms":300000,"stdout_bytes":1000,"stderr_bytes":500}'
OIN=$(jinput e2e-job-input-out-001 "$W/jfx" "$OL")
ojob() {  # ojob OP SCRIPT -> job id; waits for the end
    printf '%s\n' "$2" > "$W/job-script"
    local id
    id=$(japi -d "$(jobreq "$1" "$OIN" test "$OL")" http://x/v1/jobs | jq -r '.job // empty')
    wait_job "$id"
    rm -f "$W/job-script"
    echo "$id"
}
ended_once() {  # ended_once ID: one J5 and at most one cleanup in the runner's log
    [ "$(grep -c "\"a job ended\".*\"job\":\"$1\"" "$W/runner.out")" = 1 ] \
        && [ "$(grep -c "\"a job was cleaned up\".*\"job\":\"$1\"" "$W/runner.out")" -le 1 ]
}

# Exactly at the caps: everything kept, the job's own outcome.
JO1=$(ojob e2e-job-out-exact-001 'head -c 1000 /dev/zero | tr "\0" a; head -c 500 /dev/zero | tr "\0" b >&2; exit 0')
[ "$(jq -r .state "$W/job.json")" = exited ] && [ "$(jq -c .output "$W/job.json")" = '{"stdout":{"bytes":1000,"truncated":0},"stderr":{"bytes":500,"truncated":0}}' ] \
    && ok "output: exactly at both caps: all kept, exited" || bad "output: exact" "$(cat "$W/job.json")"
r=$(jout "$JO1" stdout)
[ "$(echo "$r" | jq -r .data | b64d | tr -d a | wc -c | tr -d ' ')" = 0 ] && [ "$(echo "$r" | jq -r '.next, .complete' | tr '\n' ' ')" = "1000 true " ] \
    && ok "output: read after the job ended, with no reader attached while it ran: all 1000 bytes" || bad "output: exact read" "$(echo "$r" | jq -c 'del(.data)')"

# One byte over the stdout cap: the cap kept, the job stopped, output_limited.
JO2=$(ojob e2e-job-out-over-0001 'head -c 1001 /dev/zero | tr "\0" a; exit 0')
[ "$(jq -r .state "$W/job.json")" = output_limited ] && [ "$(jq -r .reason "$W/job.json")" = stdout_bytes ] \
    && [ "$(jq -r .output.stdout.bytes "$W/job.json")" = 1000 ] && [ "$(jq -r '.output.stdout.truncated >= 1' "$W/job.json")" = true ] \
    && [ "$(jq -r .exit_code "$W/job.json")" = null ] \
    && ok "output: one byte over stdout_bytes: output_limited, 1000 kept, the rest counted" || bad "output: over" "$(cat "$W/job.json")"
[ "$(jout "$JO2" stdout | jq -r .data | b64d | wc -c | tr -d ' ')" = 1000 ] && ok "output: exactly the cap is retained" || bad "output: over read"
ended_once "$JO2" && ok "output: one J5" || bad "output: J5 count" "$(grep "$JO2" "$W/runner.out")"
r=$(japi -X DELETE -d '{"protocol":"hull-vm-jobs/1","op":"e2e-job-out-delete-01"}' "http://x/v1/jobs/$JO2")
r2=$(japi "http://x/v1/jobs/$JO2")
[ "$(echo "$r" | jq -r .state)" = output_limited ] && [ "$(echo "$r2" | jq -r '.state, .reason, .cleaned_up' | tr '\n' ' ')" = "output_limited stdout_bytes true " ] \
    && [ "$(echo "$r2" | jq -r .output.stdout.bytes)" = 1000 ] \
    && ok "output: output_limited is kept through cleanup" || bad "output: after cleanup" "$r2"
[ "$(jout "$JO2" stdout | jq -r .reason)" = cursor_expired ] && ok "output: after cleanup the output is gone: cursor_expired" || bad "output: read cleaned" "$(jout "$JO2" stdout)"
japi -X DELETE -d '{"protocol":"hull-vm-jobs/1","op":"e2e-job-out-delete-02"}' "http://x/v1/jobs/$JO2" >/dev/null
ended_once "$JO2" && ok "output: one cleanup, however many deletes" || bad "output: cleanup count" "$(grep "$JO2" "$W/runner.out")"

# Over the stderr cap while the job would go on: stopped at once, stderr's reason.
t0=$(date +%s)
JO3=$(ojob e2e-job-out-err-00001 'echo fine; head -c 2000 /dev/zero | tr "\0" b >&2; sleep 30; exit 0')
[ "$(jq -r '.state, .reason' "$W/job.json" | tr '\n' ' ')" = "output_limited stderr_bytes " ] && [ $(( $(date +%s) - t0 )) -lt 20 ] \
    && [ "$(jq -r .output.stdout.bytes "$W/job.json")" = 5 ] && [ "$(jq -r .output.stderr.bytes "$W/job.json")" = 500 ] \
    && ok "output: over stderr_bytes: stopped without waiting, the other stream intact" || bad "output: stderr over" "$(cat "$W/job.json")"
pgrep -f "$W/jobhull" >/dev/null && bad "output: nothing left running" "$(pgrep -fl "$W/jobhull")" || ok "output: nothing left running"

# A reader that keeps resuming from `next` while the job writes in pieces:
# the concatenation is the output, with no gap and nothing twice.
BIG='{"wall_ms":300000,"stdout_bytes":100000,"stderr_bytes":500}'
BIN=$(jinput e2e-job-input-out-002 "$W/jfx" "$BIG")
printf '%s\n' 'i=0; while [ $i -lt 20 ]; do seq $((i*100+1)) $((i*100+100)); i=$((i+1)); sleep 0.05; done; exit 0' > "$W/job-script"
JO4=$(japi -d "$(jobreq e2e-job-out-resume-01 "$BIN" test "$BIG")" http://x/v1/jobs | jq -r '.job // empty')
: > "$W/got"; off=0; reads=0; done=""
for _ in $(seq 600); do
    r=$(jout "$JO4" stdout "$off" 333)
    [ "$(echo "$r" | jq -r .ok)" = true ] || { sleep 0.05; continue; }
    echo "$r" | jq -r .data | b64d >> "$W/got"
    [ "$(echo "$r" | jq -r .offset)" = "$off" ] || { bad "output: resume offset" "$r"; break; }
    off=$(echo "$r" | jq -r .next); reads=$((reads+1))
    [ "$(echo "$r" | jq -r .complete)" = true ] && [ "$off" = "$(echo "$r" | jq -r .bytes)" ] && { done=1; break; }
    sleep 0.02
done
rm -f "$W/job-script"
wait_job "$JO4"       # its stream is complete before the job ends (exporting); one active job per user
seq 1 2000 > "$W/want"
[ -n "$done" ] && cmp -s "$W/got" "$W/want" && [ "$reads" -gt 2 ] \
    && ok "output: resuming at each next returns all of it, no gap or duplicate ($reads reads)" || bad "output: resume" "reads=$reads off=$off $(wc -c < "$W/got")"
r=$(jout "$JO4" stdout 8000 100)
[ "$(echo "$r" | jq -r .data | b64d)" = "$(tail -c +8001 "$W/want" | head -c 100)" ] && ok "output: a reconnect at an earlier offset returns the same bytes" || bad "output: reread" "$r"
r=$(jout "$JO4" stdout 99999)
[ "$(echo "$r" | jq -r .reason)" = bad_offset ] && ok "output: an offset past what was kept: bad_offset (no gaps)" || bad "output: bad offset" "$r"
r=$(japi "http://x/v1/jobs/$JO4/output/stdout?offset=1&offset=2")
[ "$(echo "$r" | jq -r .reason)" = bad_query ] && ok "output: a malformed query: bad_query" || bad "output: bad query" "$r"
r=$(japi "http://x/v1/jobs/$JO4/output/console")
[ "$(echo "$r" | jq -r .reason)" = not_found ] && ok "output: only stdout and stderr" || bad "output: stream name" "$r"

# Races: the first stop recorded is the outcome.
# A cancel first: cancelled, nothing truncated.
printf '%s\n' 'sleep 30; exit 0' > "$W/job-script"
JO5=$(japi -d "$(jobreq e2e-job-out-cancel-01 "$OIN" test "$OL")" http://x/v1/jobs | jq -r '.job // empty')
wait_state "$JO5" running
japi -d '{"protocol":"hull-vm-jobs/1","op":"e2e-job-out-cancel-c1"}' "http://x/v1/jobs/$JO5/cancel" >/dev/null
wait_job "$JO5"; rm -f "$W/job-script"
[ "$(jq -r '.state, .reason' "$W/job.json" | tr '\n' ' ')" = "cancelled cancelled " ] && ended_once "$JO5" \
    && ok "races: cancel first: cancelled, one J5" || bad "races: cancel" "$(cat "$W/job.json")"
# The output limit first, then a cancel and the deadline: still output_limited.
printf '%s\n' 'head -c 5000 /dev/zero | tr "\0" a; sleep 30; exit 0' > "$W/job-script"
JO6=$(japi -d "$(jobreq e2e-job-out-race-0001 "$OIN" test "$OL")" http://x/v1/jobs | jq -r '.job // empty')
for _ in $(seq 100); do [ "$(japi "http://x/v1/jobs/$JO6" | jq -r .output.stdout.truncated)" != 0 ] && break; sleep 0.05; done
japi -d '{"protocol":"hull-vm-jobs/1","op":"e2e-job-out-race-c001"}' "http://x/v1/jobs/$JO6/cancel" >/dev/null
wait_job "$JO6"; rm -f "$W/job-script"
r1=$(jq -c '{state,reason,exit_code,output}' "$W/job.json")
sleep 0.5
r2=$(japi "http://x/v1/jobs/$JO6" | jq -c '{state,reason,exit_code,output}')
[ "$(jq -r '.state, .reason' "$W/job.json" | tr '\n' ' ')" = "output_limited stdout_bytes " ] && [ "$r1" = "$r2" ] && ended_once "$JO6" \
    && ok "races: output limit, then cancel: output_limited, stable, one J5" || bad "races: limit then cancel" "$r1 / $r2"
# The guest exits with a byte over the cap still in flight: output_limited, not exited.
JO7=$(ojob e2e-job-out-exit-0001 'head -c 1001 /dev/zero | tr "\0" a; exit 0')
[ "$(jq -r .state "$W/job.json")" = output_limited ] && ended_once "$JO7" \
    && ok "races: exit with the excess still unread: output_limited" || bad "races: exit vs limit" "$(cat "$W/job.json")"
grep -q '"stopping":null' "$W/state/jobs/$JO1/job.json" && grep -q '"stopping":"output_limited"' "$W/state/jobs/$JO7/job.json" \
    && ok "races: the recorded stop is in the journal" || bad "races: journal stopping" "$(cat "$W/state/jobs/$JO7/job.json")"

echo "== hull-vm-jobs/1: job events (cursors, long-poll, the end)"
now_ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time*1000'; }
jev() {  # jev ID AFTER [WAIT_MS] -> the events route's json
    japi "http://x/v1/jobs/$1/events?after=$2${3:+&wait_ms=$3}"
}
allev() {  # allev ID -> every event, one per line, following `next` to the end; $W/ev-pages counts replies
    local after=0 r n=0
    : > "$W/ev-all"
    while :; do
        r=$(jev "$1" "$after")
        n=$((n+1))
        echo "$r" | jq -c '.events[]' >> "$W/ev-all"
        after=$(echo "$r" | jq -r .next)
        [ "$(echo "$r" | jq -r .more)" = false ] && break
        [ "$n" -gt 200 ] && break
    done
    echo "$n" > "$W/ev-pages"
    cat "$W/ev-all"
}
evbytes() {  # evbytes FD < events -> the bytes of that fd's output events, in order
    jq -r --argjson fd "$1" 'select(.type=="output" and .fd==$fd) | .data' | while read -r d; do printf '%s' "$d" | b64d; done
}
evcheck() {  # evcheck < events: seq 1..n with no gap, offsets contiguous per fd, the last event the end, at final_seq
    jq -s -e '
      def n: (.data | length) as $l | ($l / 4 * 3) - (if (.data | endswith("==")) then 2 elif (.data | endswith("=")) then 1 else 0 end);
      (map(.seq) == [range(1; length + 1)])
      and ([.[] | select(.type=="output" and .fd==1)] | . as $o | [range(0; length)] | all(. as $i | $o[$i].offset == ([$o[:$i][] | n] | add // 0)))
      and ([.[] | select(.type=="output" and .fd==2)] | . as $o | [range(0; length)] | all(. as $i | $o[$i].offset == ([$o[:$i][] | n] | add // 0)))
      and (last.type == "end") and (last.final_seq == length)
      and ([.[] | select(.type=="end")] | length == 1)' >/dev/null
}

# A job that ended, read from the start: admitted, starting, running, its
# output, the end; every kept byte once, in order.
allev "$JO1" > "$W/ev1"
[ "$(jq -r 'select(.type=="state") | .state' "$W/ev1" | tr '\n' ' ')" = "admitted starting running exporting " ] && evcheck < "$W/ev1" \
    && [ "$(jq -s -r '[.[] | select(.type=="output" or (.type=="state" and .state=="exporting"))] | last | .type' "$W/ev1")" = state ] \
    && [ "$(tail -1 "$W/ev1" | jq -r '.outcome, .exit_code' | tr '\n' ' ')" = "exited 0 " ] \
    && ok "events: states in order, then output, then one end at final_seq (exited 0)" || bad "events: shape" "$(cut -c1-200 "$W/ev1")"
[ "$(evbytes 1 < "$W/ev1" | tr -d a | wc -c | tr -d ' ')" = 0 ] && [ "$(evbytes 1 < "$W/ev1" | wc -c | tr -d ' ')" = 1000 ] \
    && [ "$(evbytes 2 < "$W/ev1" | wc -c | tr -d ' ')" = 500 ] \
    && ok "events: their output is exactly what each stream kept (1000 + 500 bytes)" || bad "events: bytes" "$(evbytes 1 < "$W/ev1" | wc -c)"
n=$(tail -1 "$W/ev1" | jq -r .seq)
[ "$(japi "http://x/v1/jobs/$JO1" | jq -r '.final_seq, .events' | tr '\n' ' ')" = "$n $n " ] \
    && ok "events: GET /v1/jobs/{j} reports the final sequence ($n)" || bad "events: final_seq" "$(japi "http://x/v1/jobs/$JO1" | jq -c '{final_seq,events}')"
[ "$(jev "$JO1" 0)" = "$(jev "$JO1" 0)" ] && [ "$(jev "$JO1" 2)" = "$(jev "$JO1" 2)" ] \
    && [ "$(jev "$JO1" 2 | jq -c '.events')" = "$(jev "$JO1" 0 | jq -c '.events[2:]')" ] \
    && ok "events: the same cursor returns the same events, byte for byte, while they are kept" || bad "events: replay"
# Three views of one job agree: the events, the output route, the job's status.
[ "$(evbytes 1 < "$W/ev1" | od -An -tx1 | tr -d ' \n')" = "$(jout "$JO1" stdout | jq -r .data | b64d | od -An -tx1 | tr -d ' \n')" ] \
    && [ "$(evbytes 2 < "$W/ev1" | od -An -tx1 | tr -d ' \n')" = "$(jout "$JO1" stderr | jq -r .data | b64d | od -An -tx1 | tr -d ' \n')" ] \
    && [ "$(tail -1 "$W/ev1" | jq -c '[.outcome, .reason, .exit_code, .signal, .truncated.stdout, .truncated.stderr]')" \
         = "$(japi "http://x/v1/jobs/$JO1" | jq -c '[.state, .reason, .exit_code, .signal, .output.stdout.truncated, .output.stderr.truncated]')" ] \
    && ok "events: their bytes equal the output route's, and the end equals the job's status" || bad "events: cross-interface"
t0=$(now_ms); r=$(jev "$JO1" "$n" 20000); t1=$(now_ms)
[ "$(echo "$r" | jq -c '[.events, .next, .more, .final_seq]')" = "[[],$n,false,$n]" ] && [ $((t1 - t0)) -lt 2000 ] \
    && ok "events: a wait after the end returns at once, with nothing" || bad "events: wait after end" "$r $((t1 - t0))ms"
r=$(jev "$JO1" $((n + 1)))
[ "$(echo "$r" | jq -r .reason)" = bad_cursor ] && ok "events: a cursor past the last event: bad_cursor" || bad "events: past end" "$r"
r=$(japi "http://x/v1/jobs/$JO1/events?after=1&after=2")
[ "$(echo "$r" | jq -r .reason)" = bad_query ] && ok "events: a malformed query: bad_query" || bad "events: query" "$r"
r=$(jev "$JO2" 0)
[ "$(echo "$r" | jq -r '.reason, .earliest' | tr '\n' ' ')" = "cursor_expired null " ] \
    && ok "events: after cleanup: cursor_expired (earliest null)" || bad "events: cleaned" "$r"

# output_limited: the end says so, and the events carry exactly the cap.
allev "$JO7" > "$W/ev7"
evcheck < "$W/ev7" && [ "$(tail -1 "$W/ev7" | jq -r '.outcome, .reason, (.truncated.stdout >= 1)' | tr '\n' ' ')" = "output_limited stdout_bytes true " ] \
    && [ "$(evbytes 1 < "$W/ev7" | wc -c | tr -d ' ')" = 1000 ] \
    && ok "events: an output_limited job ends with it, and its events hold exactly the cap" || bad "events: limited" "$(tail -1 "$W/ev7")"

# More output than one reply holds: following `next` gives every byte once.
EL='{"wall_ms":300000,"stdout_bytes":1048576,"stderr_bytes":1000}'
OIN=$(jinput e2e-job-input-ev-0001 "$W/jfx" "$EL")
OL=$EL
JE1=$(ojob e2e-job-ev-pages-0001 'i=0; while [ $i -lt 30 ]; do head -c 20000 /dev/zero | tr "\0" x; i=$((i+1)); sleep 0.02; done; exit 0')
allev "$JE1" > "$W/ev-p"
evcheck < "$W/ev-p" && [ "$(evbytes 1 < "$W/ev-p" | wc -c | tr -d ' ')" = 600000 ] && [ "$(evbytes 1 < "$W/ev-p" | tr -d x | wc -c | tr -d ' ')" = 0 ] \
    && [ "$(cat "$W/ev-pages")" -ge 3 ] && [ "$(jq -r 'select(.type=="output") | (.data | length) <= 87384' "$W/ev-p" | sort -u)" = true ] \
    && ok "events: 600000 bytes over $(cat "$W/ev-pages") replies, no gap and nothing twice, no event over 64 KiB" \
    || bad "events: pages" "$(cat "$W/ev-pages") pages, $(evbytes 1 < "$W/ev-p" | wc -c) bytes"

# Saturation: 70 waits on a running job. 64 are held, the rest answered at
# once; the job, its status and its cancel are unaffected; the end wakes all.
printf '%s\n' 'sleep 30; exit 0' > "$W/job-script"
JE4=$(japi -d "$(jobreq e2e-job-ev-satur-0001 "$OIN" test "$OL")" http://x/v1/jobs | jq -r '.job // empty')
wait_state "$JE4" running
n=$(jev "$JE4" 0 | jq -r .next)
mkdir -p "$W/sat"; rm -f "$W/sat"/*
spids=""
for i in $(seq 1 70); do jev "$JE4" "$n" 30000 > "$W/sat/$i" & spids="$spids $!"; done
sleep 2
early=$(for f in "$W/sat"/*; do [ -s "$f" ] && jq -c .events "$f"; done | grep -c '^\[\]$')
t0=$(now_ms); st=$(japi "http://x/v1/jobs/$JE4" | jq -r .state); t1=$(now_ms)
[ "$early" = 6 ] && [ "$st" = running ] && [ $((t1 - t0)) -lt 2000 ] \
    && ok "events: 64 waits held, the 6 past that answered at once; status still answers ($((t1 - t0)) ms)" || bad "events: saturation" "early=$early state=$st $((t1 - t0))ms"
r=$(japi -d '{"protocol":"hull-vm-jobs/1","op":"e2e-job-ev-satur-cncl"}' "http://x/v1/jobs/$JE4/cancel")
for p in $spids; do wait "$p"; done
rm -f "$W/job-script"
woke=$(cat "$W/sat"/* | jq -r '.events[-1].outcome // empty' | grep -c '^cancelled$')
[ "$(echo "$r" | jq -r .ok)" = true ] && [ "$woke" = 64 ] && [ "$(japi "http://x/v1/jobs/$JE4" | jq -r .state)" = cancelled ] && ended_once "$JE4" \
    && ok "events: cancel works under saturation, and its end wakes all 64 waits" || bad "events: saturation cancel" "woke=$woke $r"

# Finished jobs hold no descriptors: the runner's count does not grow with them.
nfds() { if [ -d "/proc/$RPID/fd" ]; then ls "/proc/$RPID/fd" | wc -l; else lsof -p "$RPID" 2>/dev/null | wc -l; fi | tr -d ' '; }
f0=$(nfds)
for i in $(seq 10 29); do ojob "e2e-job-ev-fds-000$i" 'echo x; exit 0' >/dev/null; done
f1=$(nfds)
[ $((f1 - f0)) -lt 5 ] && ok "events: 20 more finished jobs, descriptors $f0 -> $f1" || bad "events: descriptors grow with finished jobs" "$f0 -> $f1"

# Long-poll on a running job: a client that goes away changes nothing; a
# wait with nothing new returns empty when it is over; a wait returns as
# soon as there is output.
printf '%s\n' 'sleep 6; echo late; exit 0' > "$W/job-script"
JE2=$(japi -d "$(jobreq e2e-job-ev-wait-00001 "$OIN" test "$OL")" http://x/v1/jobs | jq -r '.job // empty')
wait_state "$JE2" running
n=$(jev "$JE2" 0 | jq -r .next)
api -H "$JH" --max-time 1 "http://x/v1/jobs/$JE2/events?after=$n&wait_ms=20000" >/dev/null 2>&1
t0=$(now_ms); r=$(jev "$JE2" "$n" 500); t1=$(now_ms)
[ "$(echo "$r" | jq -c '[.events, .next, .more, .final_seq, .state]')" = "[[],$n,false,null,\"running\"]" ] && [ $((t1 - t0)) -ge 400 ] \
    && ok "events: a wait with nothing new returns empty when it is over ($((t1 - t0)) ms)" || bad "events: empty wait" "$r $((t1 - t0))ms"
t0=$(now_ms); r=$(jev "$JE2" "$n" 20000); t1=$(now_ms)
[ "$(echo "$r" | jq -r '.events[0].type')" = output ] && [ "$(echo "$r" | jq -r '.events[0].data' | b64d)" = late ] && [ $((t1 - t0)) -lt 10000 ] \
    && ok "events: a waiting client gets the output when it comes ($((t1 - t0)) ms)" || bad "events: long-poll" "$r $((t1 - t0))ms"
wait_job "$JE2"; rm -f "$W/job-script"
[ "$(jq -r .state "$W/job.json")" = exited ] && allev "$JE2" | evcheck \
    && ok "events: the client that hung up did not cancel the job; its events end exited" || bad "events: hangup" "$(cat "$W/job.json")"
# A wait that ends with the job: the end event wakes it.
printf '%s\n' 'sleep 3; exit 3' > "$W/job-script"
JE3=$(japi -d "$(jobreq e2e-job-ev-wait-00002 "$OIN" test "$OL")" http://x/v1/jobs | jq -r '.job // empty')
wait_state "$JE3" running
n=$(jev "$JE3" 0 | jq -r .next)
r=$(jev "$JE3" "$n" 20000)
# Woken by each new event (exporting, then the end): follow until the end.
for _ in 1 2 3; do
    [ "$(echo "$r" | jq -r '.events[-1].type')" = end ] && break
    r=$(jev "$JE3" "$(echo "$r" | jq -r .next)" 20000)
done
rm -f "$W/job-script"
[ "$(echo "$r" | jq -r '.events[-1].type, .events[-1].outcome, .events[-1].exit_code' | tr '\n' ' ')" = "end exited 3 " ] \
    && ok "events: a waiting client is woken by the end (exited 3)" || bad "events: wake on end" "$r"
ended_once "$JE3" && ok "events: one J5" || bad "events: J5 count"

echo "== hull-vm-jobs/1: artifacts (exports)"
sha256() { if command -v sha256sum >/dev/null; then sha256sum | cut -d' ' -f1; else shasum -a 256 | cut -d' ' -f1; fi; }
jart() {  # jart ID NAME [CURL ARGS] -> the artifact route (NAME already percent-encoded)
    local id=$1 nm=$2; shift 2
    japi "$@" "http://x/v1/jobs/$id/artifacts/$nm"
}
AX='{exports:["out/report.json","bin/app","missing.txt","link.txt","dir","lnk/f","etc2/passwd"]}'
printf '%s\n' 'mkdir -p out bin real dir; printf "{\"ok\":true}" > out/report.json; head -c 3000 /dev/zero | tr "\0" z > bin/app
ln -s /etc/passwd link.txt; echo secret > real/f; ln -s real lnk; ln -s /etc etc2; exit 0' > "$W/job-script"
JA1=$(japi -d "$(jobreq e2e-job-art-00000001 "$OIN" test "$OL" "$AX")" http://x/v1/jobs | jq -r '.job // empty')
wait_job "$JA1"; rm -f "$W/job-script"
a=$(jq -c '[.artifacts[] | [.name, .state, (.bytes // .reason)]]' "$W/job.json")
[ "$(jq -r .state "$W/job.json")" = exited ] && [ "$a" = '[["out/report.json","exported",11],["bin/app","exported",3000],["missing.txt","missing",null],["link.txt","refused","not_a_file"],["dir","refused","not_a_file"],["lnk/f","refused","not_a_file"],["etc2/passwd","refused","not_a_file"]]' ] \
    && ok "artifacts: files exported; absent missing; a link, a directory, a path through a link: refused" || bad "artifacts: list" "$a"
jart "$JA1" out%2Freport.json -D "$W/ah.txt" -o "$W/a1.bin"
[ "$(cat "$W/a1.bin")" = '{"ok":true}' ] && grep -qi "^x-hull-vm-sha256: $(sha256 < "$W/a1.bin")" "$W/ah.txt" \
    && grep -qi '^content-length: 11' "$W/ah.txt" && [ "$(jq -r '.artifacts[0].sha256' "$W/job.json")" = "$(sha256 < "$W/a1.bin")" ] \
    && ok "artifacts: bytes with Content-Length and X-Hull-VM-SHA256, equal to the listed sha256" || bad "artifacts: fetch" "$(cat "$W/ah.txt")"
[ "$(jart "$JA1" bin%2Fapp | tr -d z | wc -c | tr -d ' ')" = 0 ] && [ "$(jart "$JA1" bin%2Fapp | wc -c | tr -d ' ')" = 3000 ] \
    && ok "artifacts: a 3000-byte binary, intact" || bad "artifacts: binary"
[ "$(jart "$JA1" missing.txt | jq -r .reason)" = not_exported ] && [ "$(jart "$JA1" lnk%2Ff | jq -r .reason)" = not_exported ] \
    && [ "$(jart "$JA1" undeclared | jq -r .reason)" = not_found ] && [ "$(jart "$JA1" %zz | jq -r .reason)" = not_found ] \
    && ok "artifacts: missing or refused: not_exported; undeclared or malformed: not_found" || bad "artifacts: refusals" "$(jart "$JA1" lnk%2Ff)"
allev "$JA1" > "$W/eva"
evcheck < "$W/eva" && [ "$(jq -r 'select(.type=="state" or .type=="end") | .state // .type' "$W/eva" | tr '\n' ' ')" = "admitted starting running exporting end " ] \
    && ok "artifacts: the job passed through exporting before its end" || bad "artifacts: exporting state" "$(cat "$W/eva")"
r=$(japi -X DELETE -d '{"protocol":"hull-vm-jobs/1","op":"e2e-job-art-delete-01"}' "http://x/v1/jobs/$JA1")
[ "$(echo "$r" | jq -r .cleanup.artifacts_removed)" = 2 ] && [ "$(jart "$JA1" out%2Freport.json | jq -r .reason)" = artifact_removed ] \
    && [ ! -e "$W/state/jobs/$JA1/artifacts" ] \
    && ok "artifacts: delete removes them (artifacts_removed 2); then artifact_removed" || bad "artifacts: delete" "$r"

# export_bytes bounds them all together, in the order declared: what does not
# fit what is left is refused; a later one that fits is still exported.
XL='{"wall_ms":300000,"export_bytes":5000}'
XIN=$(jinput e2e-job-input-art-001 "$W/jfx" "$XL")
printf '%s\n' 'head -c 3000 /dev/zero > a; head -c 3000 /dev/zero > b; head -c 1000 /dev/zero > c; exit 0' > "$W/job-script"
JA2=$(japi -d "$(jobreq e2e-job-art-00000002 "$XIN" test "$XL" '{exports:["a","b","c"]}')" http://x/v1/jobs | jq -r '.job // empty')
wait_job "$JA2"; rm -f "$W/job-script"
a=$(jq -c '[.artifacts[] | [.name, .state, (.bytes // .reason)]]' "$W/job.json")
[ "$a" = '[["a","exported",3000],["b","refused","export_bytes"],["c","exported",1000]]' ] && [ "$(jq -r .state "$W/job.json")" = exited ] \
    && ok "artifacts: export_bytes over all of them, in order (3000 kept, 3000 refused, 1000 kept); the outcome unchanged" || bad "artifacts: cap" "$a"

# Exports are collected only when the program ended on its own.
printf '%s\n' 'echo x > out.txt; sleep 30; exit 0' > "$W/job-script"
JA3=$(japi -d "$(jobreq e2e-job-art-00000003 "$OIN" test "$OL" '{exports:["out.txt"]}')" http://x/v1/jobs | jq -r '.job // empty')
wait_state "$JA3" running
japi -d '{"protocol":"hull-vm-jobs/1","op":"e2e-job-art-cancel-01"}' "http://x/v1/jobs/$JA3/cancel" >/dev/null
wait_job "$JA3"; rm -f "$W/job-script"
[ "$(jq -c '[.state, .artifacts]' "$W/job.json")" = '["cancelled",[]]' ] && [ "$(jart "$JA3" out.txt | jq -r .reason)" = not_exported ] \
    && [ "$(japi "http://x/v1/jobs/$JO7" | jq -c .artifacts)" = '[]' ] \
    && ok "artifacts: none for a cancelled or output_limited job" || bad "artifacts: forced" "$(cat "$W/job.json")"

touch "$W/job-slow"           # (a) below needs a job still working

echo "== hull-vm-jobs/1: the crash window (J4 to J5)"
# (a) The guest is still working when the runner dies: aborted, its VMM reaped,
# and a retry with the same op returns the same job without a second start.
JK_OP=e2e-job-crash-a-0001
starts=$(( $(wc -l < "$W/job-starts" | tr -d ' ') + 1 ))     # this job's start, once
JK=$(japi -d "$(jobreq $JK_OP "$JIN" test "$L")" http://x/v1/jobs | jq -r '.job // empty')
wait_state "$JK" running
# "running" can be reported before the guest stand-in records its start.
for _ in $(seq 1 100); do [ "$(wc -l < "$W/job-starts" | tr -d ' ')" -ge "$starts" ] && break; sleep 0.1; done
kpid=$(jq -r .backend.pid "$W/state/jobs/$JK/job.json")
kill -9 "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
start_runner
r=$(japi "http://x/v1/jobs/$JK")
[ "$(echo "$r" | jq -r .state)" = aborted ] && [ "$(echo "$r" | jq -r .reason)" = runner_restarted ] && [ "$(echo "$r" | jq -r .recovered)" = false ] \
    && ok "jobs: (a) a job still working when the runner died: aborted (runner_restarted)" || bad "jobs: crash a" "$r"
kill -0 "$kpid" 2>/dev/null && bad "jobs: (a) its VMM reaped" || ok "jobs: (a) its VMM reaped"
r=$(japi -d "$(jobreq $JK_OP "$JIN" test "$L")" http://x/v1/jobs)
[ "$(echo "$r" | jq -r .job)" = "$JK" ] && ok "jobs: (a) a retry with the same op returns the same job" || bad "jobs: crash a retry" "$r"
sleep 1
[ "$(wc -l < "$W/job-starts" | tr -d ' ')" = "$starts" ] && ok "jobs: (a) no second VMM started" || bad "jobs: crash a starts" "$(wc -l < "$W/job-starts")"
[ ! -e "$W/state/jobs/$JK/drives" ] && ok "jobs: (a) its drives reclaimed" || bad "jobs: crash a drives"
allev "$JK" > "$W/evk"
evcheck < "$W/evk" && [ "$(jq -r 'select(.type=="state") | .state' "$W/evk" | tr '\n' ' ')" = "admitted starting running " ] \
    && [ "$(tail -1 "$W/evk" | jq -r '.outcome, .reason' | tr '\n' ' ')" = "aborted runner_restarted " ] \
    && ok "events: (a) the events before the crash stay; recovery adds the end (aborted)" || bad "events: crash a" "$(cat "$W/evk")"
grep -q '"jobs":1' "$W/runner.out" && ok "jobs: (a) the runner reports the job it ended" || bad "jobs: crash a report"

# (b) The guest wrote result.json but the host had not recorded it (the hook
# holds J5): the outcome is established, recovered true.
rm -f "$W/job-slow"
kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
export HULL_VM_TEST_JOB_HOLD_S=10
start_runner
unset HULL_VM_TEST_JOB_HOLD_S
JIN3=$(jinput e2e-job-input-000004 "$W/jfx" "$L")
JR_OP=e2e-job-crash-b-0001
JR=$(japi -d "$(jobreq $JR_OP "$JIN3" test "$L")" http://x/v1/jobs | jq -r '.job // empty')
for _ in $(seq 100); do [ -n "$(find "$W/state/jobs/$JR/drives" -name result.json 2>/dev/null)" ] && break; sleep 0.1; done
[ -n "$(find "$W/state/jobs/$JR/drives" -name result.json 2>/dev/null)" ] && [ "$(japi "http://x/v1/jobs/$JR" | jq -r .state)" = running ] \
    && ok "jobs: (b) the guest wrote its result; the job is not yet recorded" || bad "jobs: crash b setup" "$(japi "http://x/v1/jobs/$JR")"
r=$(japi -d '{"protocol":"hull-vm-jobs/1","op":"e2e-job-crash-b-cncl"}' "http://x/v1/jobs/$JR/cancel")
[ "$(echo "$r" | jq -r .ok)" = true ] && ok "races: a cancel after the guest exited is accepted" || bad "races: late cancel" "$r"
starts=$(wc -l < "$W/job-starts" | tr -d ' ')
kill -9 "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
start_runner
r=$(japi "http://x/v1/jobs/$JR")
[ "$(echo "$r" | jq -r .state)" = exited ] && [ "$(echo "$r" | jq -r .exit_code)" = 0 ] && [ "$(echo "$r" | jq -r .recovered)" = true ] \
    && ok "jobs: (b) the outcome is established from its result: exited 0, recovered true (a cancel after the exit changed nothing)" || bad "jobs: crash b" "$r"
[ "$(echo "$r" | jq -c '.artifacts')" = '[{"name":"app","state":"missing"}]' ] \
    && ok "artifacts: (b) recovery collects the exports of a job that ended on its own" || bad "artifacts: crash b" "$(echo "$r" | jq -c .artifacts)"
allev "$JR" > "$W/evr"
evcheck < "$W/evr" && [ "$(tail -1 "$W/evr" | jq -r '.outcome, .exit_code, .recovered' | tr '\n' ' ')" = "exited 0 true " ] \
    && grep -q 'tests passed' <(evbytes 1 < "$W/evr"; evbytes 2 < "$W/evr") \
    && ok "events: (b) recovery turns the output into events and ends them (exited 0, recovered)" || bad "events: crash b" "$(tail -2 "$W/evr")"
kill -9 "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
start_runner
kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
start_runner
allev "$JR" > "$W/evr2"
cmp -s "$W/evr" "$W/evr2" && ok "events: (b) two more restarts, one of them a crash: the same events, nothing added twice" || bad "events: recovery idempotence" "$(diff "$W/evr" "$W/evr2" | head -5)"
r=$(japi -d "$(jobreq $JR_OP "$JIN3" test "$L")" http://x/v1/jobs)
[ "$(echo "$r" | jq -r .job)" = "$JR" ] && [ "$(wc -l < "$W/job-starts" | tr -d ' ')" = "$starts" ] \
    && ok "jobs: (b) the same op returns the same job; no second VMM" || bad "jobs: crash b retry" "$r"
r=$(japi -X DELETE -d '{"protocol":"hull-vm-jobs/1","op":"e2e-job-delete-00004"}' "http://x/v1/jobs/$JR")
[ "$(echo "$r" | jq -r .cleanup.slot)" = freed ] && ok "jobs: a recovered job deletes with a receipt" || bad "jobs: recovered delete" "$r"
JN=$(japi -d "$(jobreq e2e-job-after-crash1 "$JIN3" test "$L")" http://x/v1/jobs | jq -r '.job // empty')
[ -z "$JN" ] && ok "jobs: inputs do not survive the restart either (the job's input is gone)" || bad "jobs: input after crash" "$JN"

# (c) The runner dies while a job is exporting (the hook holds it there):
# recovery establishes the outcome from its result and collects its exports.
kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
export HULL_VM_TEST_EXPORT_HOLD_S=10
start_runner
unset HULL_VM_TEST_EXPORT_HOLD_S
JIN5=$(jinput e2e-job-input-000005 "$W/jfx" "$L")
printf '%s\n' 'echo report-body > report.txt; echo done; exit 0' > "$W/job-script"
JX=$(japi -d "$(jobreq e2e-job-crash-c-0001 "$JIN5" test "$L" '{exports:["report.txt"]}')" http://x/v1/jobs | jq -r '.job // empty')
wait_state "$JX" exporting && ok "jobs: (c) a job held in exporting" || bad "jobs: crash c setup" "$(japi "http://x/v1/jobs/$JX")"
kill -9 "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
rm -f "$W/job-script"
start_runner
r=$(japi "http://x/v1/jobs/$JX")
[ "$(echo "$r" | jq -c '[.state, .exit_code, .recovered, [.artifacts[] | [.name, .state, .bytes]]]')" = '["exited",0,true,[["report.txt","exported",12]]]' ] \
    && [ "$(jart "$JX" report.txt)" = report-body ] \
    && ok "artifacts: (c) a crash while exporting: exited 0, recovered, its export collected by recovery" || bad "artifacts: crash c" "$r"
allev "$JX" > "$W/evx"
evcheck < "$W/evx" && [ "$(jq -r 'select(.type=="state" or .type=="end") | .state // .type' "$W/evx" | tr '\n' ' ')" = "admitted starting running exporting end " ] \
    && ok "events: (c) exporting, then the end recovery added" || bad "events: crash c" "$(cat "$W/evx")"

echo "== the build image pin (vm.build_rootfs_sha256; image_pin.c)"
# The runner never hashes the image before it serves: the pin is advertised
# at once and verified on a worker, and each job's VM is prepared only after
# the image passed its check. A mismatch refuses jobs until a restart.
sha_of() { if command -v sha256sum >/dev/null; then sha256sum < "$1"; else shasum -a 256 < "$1"; fi | cut -d' ' -f1; }
cfg_image() {  # cfg_image PATH PIN ("" = unpinned)
    jq --arg b "$1" --arg p "$2" '.vm.build_rootfs=$b | if $p == "" then del(.vm.build_rootfs_sha256) else .vm.build_rootfs_sha256=$p end' \
        "$W/runner.json" > "$W/runner.json.new" && mv "$W/runner.json.new" "$W/runner.json" && chmod 600 "$W/runner.json"
}
caps_image() { japi http://x/v1/jobs/capabilities | jq -r '[.profiles[0].jobs, .profiles[0].image.sha256] | map(tostring) | join(" ")'; }
printf 'the pinned build image\n' > "$W/build-img"
PIN=$(sha_of "$W/build-img")
kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
cfg_image "$W/build-img" "$PIN"
start_runner
[ "$(caps_image)" = "true $PIN" ] && ok "pin: capabilities advertise the pin as soon as the runner serves" || bad "pin: capabilities" "$(caps_image)"
PI1=$(jinput e2e-pin-input-0000001 "$W/jfx" "$L")
J=$(japi -d "$(jobreq e2e-pin-job-00000001 "$PI1" test "$L")" http://x/v1/jobs | jq -r '.job // empty')
wait_job "$J" && [ "$(jq -r '[.state, .exit_code] | join(" ")' "$W/job.json")" = "exited 0" ] \
    && ok "pin: a job runs on the pinned image" || bad "pin: job on the pinned image" "$(cat "$W/job.json")"
# Replaced (a new file over it): the next job's check hashes it again.
printf 'another image\n' > "$W/build-img.new" && mv "$W/build-img.new" "$W/build-img"
PI2=$(jinput e2e-pin-input-0000002 "$W/jfx" "$L")
J=$(japi -d "$(jobreq e2e-pin-job-00000002 "$PI2" test "$L")" http://x/v1/jobs | jq -r '.job // empty')
wait_job "$J" && [ "$(jq -r '[.state, .reason] | join(" ")' "$W/job.json")" = "aborted image_mismatch" ] \
    && ok "pin: a replaced image: the job is aborted (image_mismatch) before its VM is prepared" || bad "pin: replaced image" "$(cat "$W/job.json")"
[ "$(caps_image)" = "false $PIN" ] && ok "pin: then capabilities say jobs: false" || bad "pin: capabilities after mismatch" "$(caps_image)"
PI3=$(jinput e2e-pin-input-0000003 "$W/jfx" "$L")
r=$(japi -d "$(jobreq e2e-pin-job-00000003 "$PI3" test "$L")" http://x/v1/jobs)
[ "$(echo "$r" | jq -r .reason)" = unsupported_profile ] && ok "pin: and new jobs are refused (unsupported_profile)" || bad "pin: refusal after mismatch" "$r"
grep -q 'the build image failed its check' "$W/runner.out" && ok "pin: the runner logged why" || bad "pin: log" ""
# Corrupt at startup: the worker's check refuses jobs, the API still serves.
kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
start_runner
for _ in $(seq 50); do [ "$(caps_image)" = "false $PIN" ] && break; sleep 0.1; done
[ "$(caps_image)" = "false $PIN" ] && ok "pin: a mismatched image at startup: found by the startup check, jobs: false" || bad "pin: startup mismatch" "$(caps_image)"
api http://x/v1/health | jq -e .ok >/dev/null && ok "pin: and the runner serves meanwhile" || bad "pin: health"
# Restored and restarted: jobs again.
printf 'the pinned build image\n' > "$W/build-img.new" && mv "$W/build-img.new" "$W/build-img"
kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
start_runner
PI4=$(jinput e2e-pin-input-0000004 "$W/jfx" "$L")
J=$(japi -d "$(jobreq e2e-pin-job-00000004 "$PI4" test "$L")" http://x/v1/jobs | jq -r '.job // empty')
wait_job "$J" && [ "$(jq -r .state "$W/job.json")" = exited ] && [ "$(caps_image)" = "true $PIN" ] \
    && ok "pin: restored and restarted: jobs run again" || bad "pin: restored" "$(cat "$W/job.json")"
# Unpinned (dev): the digest is advertised once the worker has hashed it.
kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
cfg_image "$W/build-img" ""
start_runner
for _ in $(seq 50); do [ "$(caps_image)" = "true $PIN" ] && break; sleep 0.1; done
[ "$(caps_image)" = "true $PIN" ] && ok "pin: unpinned (dev): the image's digest, once hashed off the loop" || bad "pin: unpinned" "$(caps_image)"
kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
cfg_image "$W/no-build-image" ""
start_runner

# Every run's persisted state is valid JSON, finished runs included (their VM
# was removed before the last write): recovery and listings read these files.
nbad=0
for f in "$W"/state/runs/*/state.json; do
    jq -e '.backend | type == "object" or type == "null"' "$f" >/dev/null 2>&1 || { nbad=$((nbad+1)); echo "    bad: $f"; }
done
[ "$nbad" = 0 ] && ok "state: every run's state.json parses, with a backend record or null" \
    || bad "state: $nbad state.json files do not parse" ""

echo "== hull-vm-jobs/1: operation lifecycle, historical recovery and quota bounds (#76)"
# Fresh operation & job state with reduced test quota (8: 6 admit + 2 cleanup
# reserve) and 2s retention window (dev-only test hooks, refused in system mode).
kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
rm -rf "$W/state/ops" "$W/state/jobs" "$W/state/inputs"
export HULL_VM_TEST_OPS_PER_USER=8
export HULL_VM_TEST_RECORD_KEEP_S=2
start_runner

r=$(japi http://x/v1/jobs/capabilities)
[ "$(echo "$r" | jq -r '[.quotas.operations_per_user, .quotas.operations_accounting, .retention.operation_s_after_cleanup] | join(" ")')" = "8 obligation_aware 2" ] \
    && ok "op-lifecycle: capabilities advertise obligation-aware quota (8) and retention (2s)" \
    || bad "op-lifecycle: capabilities" "$r"

# 1. Successful job deletion: receipt replays before expiration, then GC reaps both delete and job ops.
OL_IN=$(jinput op76-input-00000001 "$W/jfx" "$L")
OL_J1=$(japi -d "$(jobreq op76-job-0000000001 "$OL_IN" test "$L")" http://x/v1/jobs | jq -r '.job // empty')
wait_job "$OL_J1" >/dev/null
r=$(japi -X DELETE -d '{"protocol":"hull-vm-jobs/1","op":"op76-del-0000000001"}' "http://x/v1/jobs/$OL_J1")
[ "$(echo "$r" | jq -r .ok)" = true ] && ok "op-lifecycle: DELETE succeeds ($OL_J1)" || bad "op-lifecycle: DELETE" "$r"
r2=$(japi -X DELETE -d '{"protocol":"hull-vm-jobs/1","op":"op76-del-0000000001"}' "http://x/v1/jobs/$OL_J1")
[ "$(echo "$r2" | jq -r .cleanup.reason)" = deleted ] && ok "op-lifecycle: DELETE receipt replays before expiration" || bad "op-lifecycle: DELETE replay" "$r2"
for _ in $(seq 30); do
    [ "$(japi "http://x/v1/operations/op76-del-0000000001" | jq -r .reason)" = not_found ] && break
    sleep 0.2
done
[ "$(japi "http://x/v1/operations/op76-del-0000000001" | jq -r .reason)" = not_found ] \
    && [ "$(japi "http://x/v1/operations/op76-job-0000000001" | jq -r .reason)" = not_found ] \
    && ok "op-lifecycle: DELETE and POST /v1/jobs records expire after retention window" \
    || bad "op-lifecycle: DELETE/job expiry" "$(japi "http://x/v1/operations/op76-del-0000000001") $(japi "http://x/v1/operations/op76-job-0000000001")"

# 2. Cancel on an active job: cleaned NOT set prematurely while job is uncleaned;
#    once job is deleted, cancel op expires cleanly after retention window.
printf '%s\n' 'sleep 10' > "$W/job-script"
OL_J2=$(japi -d "$(jobreq op76-job-0000000002 "$OL_IN" test "$L")" http://x/v1/jobs | jq -r '.job // empty')
wait_state "$OL_J2" running >/dev/null || true
r=$(japi -d '{"protocol":"hull-vm-jobs/1","op":"op76-cancel-0000001"}' "http://x/v1/jobs/$OL_J2/cancel")
[ "$(echo "$r" | jq -r .ok)" = true ] && ok "op-lifecycle: cancel on running job succeeds" || bad "op-lifecycle: cancel" "$r"
wait_job "$OL_J2" >/dev/null
rm -f "$W/job-script"
sleep 2.5
r=$(japi "http://x/v1/operations/op76-cancel-0000001")
[ "$(echo "$r" | jq -r '[.state, .cleaned_up] | join(" ")')" = "done false" ] \
    && ok "op-lifecycle: cancel record stays uncleaned and is NOT prematurely expired while job exists" \
    || bad "op-lifecycle: premature cancel expiry" "$r"
japi -X DELETE -d '{"protocol":"hull-vm-jobs/1","op":"op76-del-0000000002"}' "http://x/v1/jobs/$OL_J2" >/dev/null
[ "$(japi "http://x/v1/operations/op76-cancel-0000001" | jq -r .cleaned_up)" = true ] \
    && ok "op-lifecycle: after DELETE, cancel op reflects cleaned_up=true" \
    || bad "op-lifecycle: cancel cleaned_up" "$(japi "http://x/v1/operations/op76-cancel-0000001")"
for _ in $(seq 30); do
    [ "$(japi "http://x/v1/operations/op76-cancel-0000001" | jq -r .reason)" = not_found ] && break
    sleep 0.2
done
[ "$(japi "http://x/v1/operations/op76-cancel-0000001" | jq -r .reason)" = not_found ] \
    && ok "op-lifecycle: cancel record expires cleanly after job cleanup + retention" \
    || bad "op-lifecycle: cancel expiry" "$(japi "http://x/v1/operations/op76-cancel-0000001")"

# 3. Historical leaked terminal records (0002a4c format with cleaned: 0.000):
#    - expired leaked DELETE (finished 100s ago) is reconciled and reaped immediately on restart;
#    - recent leaked DELETE (finished now) is reconciled, retained for replay, then expires;
#    - leaked CANCEL whose job is gone is retained conservatively from recovery time (not fabricated).
kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
rm -rf "$W/state/ops" "$W/state/jobs" "$W/state/inputs"
UDIR="$W/state/ops/$(id -u)"
mkdir -p "$UDIR" && chmod 700 "$UDIR"
NOW_S=$(date +%s)
OLD_S=$((NOW_S - 100))
export HULL_VM_TEST_RECORD_KEEP_S=4
cat > "$UDIR/op76-hist-del-old01.json" <<EOF
{"op":"op76-hist-del-old01","uid":$(id -u),"verb":"DELETE /v1/jobs/j-dead00000001","object":"j-dead00000001","request_digest":"sha256:1111","state":"done","status":200,"created":${OLD_S}.000,"finished":${OLD_S}.000,"cleaned":0.000,"receipt":{"ok":true,"op":"op76-hist-del-old01","job":"j-dead00000001","state":"exited","cleanup":{"reason":"deleted"}},"cleanup":null}
EOF
cat > "$UDIR/op76-hist-del-new01.json" <<EOF
{"op":"op76-hist-del-new01","uid":$(id -u),"verb":"DELETE /v1/jobs/j-dead00000002","object":"j-dead00000002","request_digest":"sha256:2222","state":"done","status":200,"created":${NOW_S}.000,"finished":${NOW_S}.000,"cleaned":0.000,"receipt":{"ok":true,"op":"op76-hist-del-new01","job":"j-dead00000002","state":"exited","cleanup":{"reason":"deleted"}},"cleanup":null}
EOF
cat > "$UDIR/op76-hist-can-old01.json" <<EOF
{"op":"op76-hist-can-old01","uid":$(id -u),"verb":"POST /v1/jobs/j-dead00000003/cancel","object":"j-dead00000003","request_digest":"sha256:3333","state":"done","status":202,"created":${OLD_S}.000,"finished":${OLD_S}.000,"cleaned":0.000,"receipt":{"ok":true,"op":"op76-hist-can-old01","job":"j-dead00000003","cancel":"requested"},"cleanup":null}
EOF
chmod 600 "$UDIR"/op76-hist-*.json
start_runner
[ "$(japi "http://x/v1/operations/op76-hist-del-old01" | jq -r .reason)" = not_found ] \
    && ok "op-lifecycle: historical leaked DELETE past retention is reconciled and reaped at startup" \
    || bad "op-lifecycle: hist old delete" "$(japi "http://x/v1/operations/op76-hist-del-old01")"
[ "$(japi "http://x/v1/operations/op76-hist-del-new01" | jq -r .state)" = done ] \
    && [ "$(jq -r '.cleaned > 0' "$UDIR/op76-hist-del-new01.json")" = true ] \
    && ok "op-lifecycle: recent historical leaked DELETE is reconciled and retained for replay" \
    || bad "op-lifecycle: hist new delete" "$(japi "http://x/v1/operations/op76-hist-del-new01")"
[ "$(japi "http://x/v1/operations/op76-hist-can-old01" | jq -r .state)" = done ] \
    && ok "op-lifecycle: historical leaked CANCEL with missing job uses conservative retention (not prematurely dropped)" \
    || bad "op-lifecycle: hist old cancel" "$(japi "http://x/v1/operations/op76-hist-can-old01")"
# Restart again immediately: reconciliation is strictly idempotent (cleaned timestamp unchanged).
C_BEFORE=$(jq -r .cleaned "$UDIR/op76-hist-can-old01.json")
kill -9 "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
start_runner
C_AFTER=$(jq -r .cleaned "$UDIR/op76-hist-can-old01.json")
[ "$C_BEFORE" = "$C_AFTER" ] \
    && ok "op-lifecycle: restart reconciliation is idempotent across crash/restart ($C_AFTER)" \
    || bad "op-lifecycle: reconciliation idempotence" "before=$C_BEFORE after=$C_AFTER"

# 4. Worst-case multi-job obligation saturation under ops_limit=8:
#    1 input + 2 uncleaned terminal jobs + 1 active running job => ops=4, obligations=4 (4+4=8).
#    Ordinary admission (input/job) is refused, unknown/foreign DELETE consumes 0 slots,
#    and ALL 3 jobs retire cleanly with 4 distinct durable receipts (cancel + 3 deletes => 8/8),
#    while hard ceiling 8/8 refuses redundant DELETE and idempotent replay still works.
kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
rm -rf "$W/state/ops" "$W/state/jobs" "$W/state/inputs"
export HULL_VM_TEST_OPS_PER_USER=8
export HULL_VM_TEST_RECORD_KEEP_S=60
start_runner
Q_IN=$(jinput op76-q-input-000001 "$W/jfx" "$L")
Q_J1=$(japi -d "$(jobreq op76-q-job-00000001 "$Q_IN" test "$L")" http://x/v1/jobs | jq -r '.job // empty')
wait_job "$Q_J1" >/dev/null
Q_J2=$(japi -d "$(jobreq op76-q-job-00000002 "$Q_IN" test "$L")" http://x/v1/jobs | jq -r '.job // empty')
wait_job "$Q_J2" >/dev/null
printf '%s\n' 'sleep 15' > "$W/job-script"
Q_J3=$(japi -d "$(jobreq op76-q-job-00000003 "$Q_IN" test "$L")" http://x/v1/jobs | jq -r '.job // empty')
wait_state "$Q_J3" running >/dev/null || true
# Now ops=4, obligations=4 (Q_J1:1, Q_J2:1, Q_J3:2) => headroom=0.
r=$(japi -d "$(jq -nc --arg p "$W/jfx" '{protocol:"hull-vm-jobs/1",op:"op76-q-over-0000001",path:$p,profile:"hull-build-test-v1",limits:{wall_ms:300000}}')" http://x/v1/inputs)
[ "$(echo "$r" | jq -r .reason)" = over_quota ] \
    && ok "op-lifecycle: ordinary admission refused at obligation saturation (ops=4, obl=4, limit=8)" \
    || bad "op-lifecycle: obligation saturation refusal" "$r"
# Unauthorized/unknown job DELETE at saturation: 404 not_found, consumes 0 slots!
r=$(japi -X DELETE -d '{"protocol":"hull-vm-jobs/1","op":"op76-q-unauth-00001"}' "http://x/v1/jobs/j-deadbeef0001")
[ "$(echo "$r" | jq -r .reason)" = not_found ] \
    && [ "$(japi "http://x/v1/operations/op76-q-unauth-00001" | jq -r .reason)" = not_found ] \
    && ok "op-lifecycle: unknown/foreign DELETE at saturation refused (not_found) without consuming slots" \
    || bad "op-lifecycle: unauth delete at saturation" "$r"
# Retire ALL 3 jobs with 4 distinct durable receipts (5/8, 6/8, 7/8, 8/8):
r=$(japi -d '{"protocol":"hull-vm-jobs/1","op":"op76-q-cancel-00003"}' "http://x/v1/jobs/$Q_J3/cancel")
[ "$(echo "$r" | jq -r .ok)" = true ] \
    && ok "op-lifecycle: authorized cancel of active Q_J3 succeeds at saturation (5/8)" \
    || bad "op-lifecycle: reserve cancel" "$r"
wait_job "$Q_J3" >/dev/null
rm -f "$W/job-script"
r3=$(japi -X DELETE -d '{"protocol":"hull-vm-jobs/1","op":"op76-q-delete-00003"}' "http://x/v1/jobs/$Q_J3")
r2=$(japi -X DELETE -d '{"protocol":"hull-vm-jobs/1","op":"op76-q-delete-00002"}' "http://x/v1/jobs/$Q_J2")
r1=$(japi -X DELETE -d '{"protocol":"hull-vm-jobs/1","op":"op76-q-delete-00001"}' "http://x/v1/jobs/$Q_J1")
[ "$(echo "$r3" | jq -r .cleanup.reason)" = deleted ] && [ "$(echo "$r2" | jq -r .cleanup.reason)" = deleted ] \
    && [ "$(echo "$r1" | jq -r .cleanup.reason)" = deleted ] \
    && ok "op-lifecycle: all 3 uncleaned jobs retired cleanly with distinct durable receipts (6/8, 7/8, 8/8)" \
    || bad "op-lifecycle: multi-job retirement" "$r3 $r2 $r1"
# Hard ceiling 8/8: redundant DELETE refused over_quota (bounded), while replay still works!
r=$(japi -X DELETE -d '{"protocol":"hull-vm-jobs/1","op":"op76-q-delete-00004"}' "http://x/v1/jobs/$Q_J1")
[ "$(echo "$r" | jq -r .reason)" = over_quota ] \
    && ok "op-lifecycle: hard ceiling (8/8) refuses redundant DELETE (bounded)" \
    || bad "op-lifecycle: hard ceiling" "$r"
r=$(japi -X DELETE -d '{"protocol":"hull-vm-jobs/1","op":"op76-q-delete-00001"}' "http://x/v1/jobs/$Q_J1")
[ "$(echo "$r" | jq -r .ok)" = true ] && [ "$(echo "$r" | jq -r .cleanup.reason)" = deleted ] \
    && ok "op-lifecycle: idempotent replay still works at hard ceiling (8/8)" \
    || bad "op-lifecycle: replay at hard ceiling" "$r"

# 4b. Reconciliation persistence failure rollback: if ops/<uid> is unwritable, failed op_write()
#     must NOT leave an uncommitted reconciled timestamp in memory or prematurely reap the record.
if [ "$(id -u)" != 0 ]; then
    kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
    rm -rf "$W/state/ops" "$W/state/jobs" "$W/state/inputs"
    UDIR="$W/state/ops/$(id -u)"
    mkdir -p "$UDIR" && chmod 700 "$UDIR"
    OLD_S=$(($(date +%s) - 100))
    cat > "$UDIR/op76-ro-del-0000001.json" <<EOF
{"op":"op76-ro-del-0000001","uid":$(id -u),"verb":"DELETE /v1/jobs/j-dead00000099","object":"j-dead00000099","request_digest":"sha256:9999","state":"done","status":200,"created":${OLD_S}.000,"finished":${OLD_S}.000,"cleaned":0.000,"receipt":{"ok":true,"op":"op76-ro-del-0000001","job":"j-dead00000099","state":"exited","cleanup":{"reason":"deleted"}},"cleanup":null}
EOF
    chmod 600 "$UDIR/op76-ro-del-0000001.json"
    chmod 500 "$UDIR"
    export HULL_VM_TEST_RECORD_KEEP_S=2
    start_runner
    [ "$(japi "http://x/v1/operations/op76-ro-del-0000001" | jq -r .state)" = done ] \
        && [ "$(jq -r '.cleaned == 0' "$UDIR/op76-ro-del-0000001.json")" = true ] \
        && ok "op-lifecycle: failed reconciliation write rolls back in-memory state (not prematurely reaped)" \
        || bad "op-lifecycle: persistence failure rollback" "$(japi "http://x/v1/operations/op76-ro-del-0000001")"
    chmod 700 "$UDIR"
    kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
    start_runner
    [ "$(japi "http://x/v1/operations/op76-ro-del-0000001" | jq -r .reason)" = not_found ] \
        && ok "op-lifecycle: after writeability restored, restart reconciles and reaps cleanly" \
        || bad "op-lifecycle: post-ro recovery" "$(japi "http://x/v1/operations/op76-ro-del-0000001")"
fi

# 5. Recovered pending cancel across restart + mid-reconciliation crash state +
#    bounded operation-record consumption over repeated live job lifecycles.
kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
rm -rf "$W/state/ops" "$W/state/jobs" "$W/state/inputs"
export HULL_VM_TEST_OPS_PER_USER=8
export HULL_VM_TEST_RECORD_KEEP_S=2
start_runner
# Create an uncleaned terminal job, then stop runner and plant a pending cancel op
# on disk (simulating crash between J1 and J2 of POST /v1/jobs/{j}/cancel) plus
# a mid-reconciliation crash state (one reconciled record with cleaned>0, one
# still-unreconciled leaked record with cleaned=0.000).
RC_IN=$(jinput op76-rec-in-0000001 "$W/jfx" "$L")
RC_J=$(japi -d "$(jobreq op76-rec-job-0000001 "$RC_IN" test "$L")" http://x/v1/jobs | jq -r '.job // empty')
wait_job "$RC_J" >/dev/null
kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
UDIR="$W/state/ops/$(id -u)"
NOW_S=$(date +%s)
RECON_TS="$((NOW_S - 1)).123"
cat > "$UDIR/op76-rec-can-000001.json" <<EOF
{"op":"op76-rec-can-000001","uid":$(id -u),"verb":"POST /v1/jobs/${RC_J}/cancel","object":"${RC_J}","request_digest":"sha256:aaaa","state":"pending","status":0,"created":${NOW_S}.000,"finished":0.000,"cleaned":0.000,"receipt":null,"cleanup":null}
EOF
cat > "$UDIR/op76-mid-done-00001.json" <<EOF
{"op":"op76-mid-done-00001","uid":$(id -u),"verb":"DELETE /v1/jobs/j-dead00000011","object":"j-dead00000011","request_digest":"sha256:bbbb","state":"done","status":200,"created":${NOW_S}.000,"finished":${NOW_S}.000,"cleaned":${RECON_TS},"receipt":{"ok":true},"cleanup":null}
EOF
cat > "$UDIR/op76-mid-leak-00001.json" <<EOF
{"op":"op76-mid-leak-00001","uid":$(id -u),"verb":"DELETE /v1/jobs/j-dead00000012","object":"j-dead00000012","request_digest":"sha256:cccc","state":"done","status":200,"created":${NOW_S}.000,"finished":${NOW_S}.000,"cleaned":0.000,"receipt":{"ok":true},"cleanup":null}
EOF
chmod 600 "$UDIR"/op76-rec-can-000001.json "$UDIR"/op76-mid-*.json
export HULL_VM_TEST_RECORD_KEEP_S=4
start_runner
[ "$(japi "http://x/v1/operations/op76-rec-can-000001" | jq -r '[.state, .cleaned_up] | join(" ")')" = "done false" ] \
    && [ "$(jq -r .cleaned "$UDIR/op76-mid-done-00001.json")" = "$RECON_TS" ] \
    && [ "$(jq -r '.cleaned > 0' "$UDIR/op76-mid-leak-00001.json")" = true ] \
    && ok "op-lifecycle: pending cancel recovered (uncleaned) and mid-reconciliation crash state completed idempotently" \
    || bad "op-lifecycle: recovered cancel / mid-reconcile" "$(japi "http://x/v1/operations/op76-rec-can-000001") $(cat "$UDIR/op76-mid-done-00001.json") $(cat "$UDIR/op76-mid-leak-00001.json")"
japi -X DELETE -d '{"protocol":"hull-vm-jobs/1","op":"op76-rec-del-000001"}' "http://x/v1/jobs/$RC_J" >/dev/null
export HULL_VM_TEST_RECORD_KEEP_S=1
kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
start_runner
for _ in $(seq 30); do
    [ "$(japi "http://x/v1/operations/op76-rec-can-000001" | jq -r .reason)" = not_found ] && break
    sleep 0.2
done
[ "$(japi "http://x/v1/operations/op76-rec-can-000001" | jq -r .reason)" = not_found ] \
    && ok "op-lifecycle: recovered cancel record expires cleanly after job delete + retention" \
    || bad "op-lifecycle: recovered cancel expiry" "$(japi "http://x/v1/operations/op76-rec-can-000001")"

# Bounded consumption over 4 repeated live job lifecycles (12+ ops total) under ops_limit=8:
kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
rm -rf "$W/state/ops" "$W/state/jobs" "$W/state/inputs"
export HULL_VM_TEST_OPS_PER_USER=8
export HULL_VM_TEST_RECORD_KEEP_S=1
start_runner
CYC_IN=$(jinput op76-cyc-in-0000001 "$W/jfx" "$L")
cyc_ok=1
for c in 1 2 3 4; do
    CJ=$(japi -d "$(jobreq "op76-cyc-job-00000$c" "$CYC_IN" test "$L")" http://x/v1/jobs | jq -r '.job // empty')
    [ -n "$CJ" ] || { cyc_ok=0; break; }
    wait_job "$CJ" >/dev/null
    DR=$(japi -X DELETE -d "{\"protocol\":\"hull-vm-jobs/1\",\"op\":\"op76-cyc-del-00000$c\"}" "http://x/v1/jobs/$CJ")
    [ "$(echo "$DR" | jq -r .ok)" = true ] || { cyc_ok=0; break; }
    # Wait for job+delete records to expire so quota stays bounded below 8 across all 4 cycles.
    for _ in $(seq 30); do
        [ "$(japi "http://x/v1/operations/op76-cyc-del-00000$c" | jq -r .reason)" = not_found ] && break
        sleep 0.2
    done
done
[ "$cyc_ok" = 1 ] && [ "$(ls "$W/state/ops/$(id -u)" | wc -l | tr -d ' ')" -le 2 ] \
    && ok "op-lifecycle: 4 repeated live job lifecycles (>8 ops) stay strictly bounded under ops_limit=8" \
    || bad "op-lifecycle: bounded repeated lifecycles" "cyc_ok=$cyc_ok files=$(ls "$W/state/ops/$(id -u)" | wc -l)"

# 6. Concurrent in-flight admission + GC tick: pending op survives GC while expired ops are reaped.
kill "$RPID"; wait "$RPID" 2>/dev/null; RPID=""
rm -rf "$W/state/ops" "$W/state/jobs" "$W/state/inputs"
export HULL_VM_TEST_OPS_PER_USER=8
export HULL_VM_TEST_RECORD_KEEP_S=2
export HULL_VM_TEST_INPUT_HOLD_S=3
start_runner
unset HULL_VM_TEST_INPUT_HOLD_S
# Stage a failing op (expires in 2s) and start a slow in-flight input op (pending for 3s).
japi -d "$(jreq op76-conc-fail-0001 '{mandatory:["vcpus"]}')" http://x/v1/inputs >/dev/null
japi -d "$(jreq op76-conc-slow-0001 '{}')" http://x/v1/inputs > "$W/conc.out" 2>&1 &
CPID=$!
for _ in $(seq 30); do [ "$(japi "http://x/v1/operations/op76-conc-slow-0001" | jq -r .state)" = pending ] && break; sleep 0.1; done
[ "$(japi "http://x/v1/operations/op76-conc-slow-0001" | jq -r .state)" = pending ] \
    && ok "op-lifecycle: concurrent pending op recorded while expiring op awaits GC" \
    || bad "op-lifecycle: concurrent pending setup" "$(japi "http://x/v1/operations/op76-conc-slow-0001")"
wait "$CPID"
[ "$(jq -r .ok "$W/conc.out")" = true ] \
    && [ "$(japi "http://x/v1/operations/op76-conc-fail-0001" | jq -r .reason)" = not_found ] \
    && ok "op-lifecycle: pending op completes cleanly across GC tick that reaped expired ops" \
    || bad "op-lifecycle: concurrent gc" "$(cat "$W/conc.out") $(japi "http://x/v1/operations/op76-conc-fail-0001")"

# 6. Dev-only test hooks must be refused in system mode.
cat > "$W/sys-check.json" <<EOF
{"mode":"system","state_dir":"/var/lib/hull-vm","socket":"/var/lib/hull-vm/run/runner.sock","hull":"/usr/bin/true","hull_sha256":"$(printf '0%.0s' $(seq 1 64))","vm":{"backend":"process","isolation":"none"}}
EOF
HULL_VM_TEST_OPS_PER_USER=8 "$RUNNER" --config "$W/sys-check.json" check-config >/dev/null 2>&1 \
    && bad "op-lifecycle: system mode must refuse HULL_VM_TEST_OPS_PER_USER" "" \
    || ok "op-lifecycle: system mode refuses HULL_VM_TEST_OPS_PER_USER"
HULL_VM_TEST_RECORD_KEEP_S=2 "$RUNNER" --config "$W/sys-check.json" check-config >/dev/null 2>&1 \
    && bad "op-lifecycle: system mode must refuse HULL_VM_TEST_RECORD_KEEP_S" "" \
    || ok "op-lifecycle: system mode refuses HULL_VM_TEST_RECORD_KEEP_S"

unset HULL_VM_TEST_OPS_PER_USER HULL_VM_TEST_RECORD_KEEP_S

echo "== $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
