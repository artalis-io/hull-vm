# Spike: confining the macOS VMM helper (Milestone 3, step 0)

Throwaway code to answer the open questions in
`docs/proposals/2026-12-15-macos-confinement.md` before any provider is designed. It is not
built by the Makefile, not installed, and not used by the runner.

| File | What it is |
|---|---|
| `hvsbx.sb` | The sandbox profile, minimal, found by denials. Deny by default; parameters `RUN_ROOT` and `HELPER`. |
| `hvsbx.c` | The exec wrapper a root runner would use. It drops to an accountless per-run uid, applies the profile, sets rlimits and execs the helper, failing closed (status 125) at any step. |
| `probe.c` | Negative and positive probes, run under the same confinement as a helper. |
| `smoke.sh` | One VM's life under a confinement: boot, ingress, the broker, the live helper's uid and sandbox, the probes, stop. |
| `sbx-dev.sh` | `vm.vz.binary` for the unprivileged phase (`sandbox-exec`). |
| `build.sh` | Builds the root-phase binaries. |

## Phases

| Phase | Runs as | The helper | Answers |
|---|---|---|---|
| `dev-sbx` | the user | the profile, via `sandbox-exec`, as the user | What Virtualization.framework needs from the profile |
| `root-uid` | root | an accountless uid (7100–7115), no sandbox | Can an accountless uid run a VM? (question 1) |
| `root-sbx` | root | that uid and the profile | The proposed confinement, end to end |

## Root phases: the commands

Run these in a terminal; they need `sudo`. Nothing is installed outside `/private/tmp/hvs`. No
account, group or launchd job is created.

```sh
T=/private/tmp/hvs
# 1. The spike binaries, root-owned (a root runner execs them).
sudo install -d -o root -g wheel -m 0755 $T/sbin
sudo install -o root -g wheel -m 0755 $T/stage/hvsbx-0 $T/stage/hvsbx-1 \
    $T/stage/hvsbx-probe-0 $T/stage/hvsbx-probe-1 $T/stage/probe $T/stage/hull-vm-vz \
    $T/stage/smoke.sh $T/sbin/
sudo install -o root -g wheel -m 0644 $T/stage/hvsbx.sb $T/sbin/
# 2. The uid range must have no accounts or groups (both print nothing).
dscl . -list /Users UniqueID | awk '$2>=7100 && $2<7116'
dscl . -list /Groups PrimaryGroupID | awk '$2>=7100 && $2<7116'
# 3. Phase root-uid, then root-sbx (about 2 minutes each).
# (each variable written out: zsh does not word-split an unquoted $E)
for p in root-uid root-sbx; do
  sudo env T=$T RUNNER=<runner> HELPER=$T/sbin/hull-vm-vz CLI=<cli> HULL=<hull> \
      IMAGES=<images> E2FS=<e2fs sbin> $T/sbin/smoke.sh $p
done
```

Afterwards, clean up (once the logs have been read):

```sh
for u in $(seq 7100 7115); do sudo pkill -9 -U $u; done
sudo rm -rf /private/tmp/hvs /private/tmp/hvs-cli-*
```

Results go to `$T/smoke-<phase>.log`, `$T/probe-<phase>.out`, `$T/denials-<phase>.log` and
`$T/hvsbx.log`, the wrapper's own log.
