# Qualification

| Milestone | Status | Commit |
|---|---|---|
| 1. Linux x86-64, KVM, Firecracker | **qualified**; regression-qualified again at `f23f697` and `044ccab`; release `v0.4.0` qualified through its installer (see "Release 0.4.0") | `0896ca9`, `f23f697`, `044ccab`, `a047b62` |
| 2. Linux ARM64, KVM, Firecracker | **qualified** on DGX Spark GB10 with the vendor 7.0 kernel (see "Milestone 2"); re-qualified at `044ccab`; release `v0.4.0` qualified through its installer | `f23f697`, `044ccab`, `a047b62` |
| 3. macOS ARM64, Virtualization.framework | **qualified** for a single-operator launchd install on an M1 Max, macOS 26.6.2: re-qualified at `77349d1` after the 2026-12-17 audit (fresh install and upgrade, 103/0/3 each; see "Milestone 3"). The install at `057416f` is superseded and must be upgraded. Release `v0.4.0` qualified through its installer | `77349d1`, `a047b62` (`057416f` superseded) |
| 4. Windows 11 x86-64 | not started | |

VM qualification means `runner/tests/e2e_kvm.sh` on real KVM hardware, against a system install.
The `process` backend's results (`e2e_process.sh`, CI) are development evidence; they are listed
separately and are never VM qualification.

## Milestone 1: Linux x86-64, KVM, Firecracker

**Status: QUALIFIED on 2026-12-13, at commit `0896ca97ad80a07d5dc3d149895ce9d4b43255f5`**
(see "Re-qualification at db02e48, then 0896ca9" at the end). Earlier qualifications:
2026-12-12 at `63ced59`, and 2026-12-13 at `553f810`, `0991910` and `db02e48`; the first run,
below, was on the pre-commit tree. The runner was in system mode (root, Firecracker jailer)
on a real KVM host. Every check went through the normal CLI.

### What was tested

| | |
|---|---|
| Host | core-1: x86-64, 128 cores, Pop!_OS 24.04, kernel 7.2.15, KVM (kvm_amd) |
| Source tree | digest `ada54892a0b29bbf9b142e48a1a2fdd5bb5e46e0d7d7ef98c4d241d9cdbe8321`: sha256 over `sha256sum` of every file, 1049 files, sorted with `LC_ALL=C` (submodule build output excluded) |
| Runner binary | `9bdc0b83ec8f1e06118abb4eea1701c40cfd2a553fbe3e24c72a046e571c87a5`, built from that tree |
| CLI binary | `2b5dc92ca97b3fdd6e41b5e0531cc7dc7e83cda40fbd699c0ac3a9a8c9128e2c`, built from that tree with Hull v0.30.3 |
| Firecracker, jailer | v1.18.0 (`b33f46cd…`, `ddadbaa1…`) |
| Guest kernel | 7.2.15 with Landlock (`98f31efe…`), built by `guest/images/build-kernel.sh` |
| rootfs / build-rootfs | `40abe574…` / `68c6c759…` |
| Hull in the guests and as the verifier | v0.30.3 (`af87efae…`) |

The tree was shipped clean. Everything above was built from it with no edits, installed, and
checked byte-for-byte against the build. The qualification ran once on that install. The full
log, with every command and result, is kept on the qualification host (not published: it
holds host names and paths).

Command: `RESTART=1 runner/tests/e2e_kvm.sh WORK` (see `docs/runbook.md`). **Result: 39 passed, 0 failed.**

| Area | Observed |
|---|---|
| Signed package | `check`: trusted, launchable, rc 0. `run`: booted, published at `http://127.0.0.1:<port>/`, the app answered there. Nothing listened beyond loopback. |
| Host resources | The selected input was readable at `input/data.csv`. A sibling host file was not present. The app's `/etc/hosts` was the guest image's. |
| HTTPS broker (real origin, end-to-end TLS) | Denied before a grant. Allowed during a 5 min grant. Denied after `revoke` from a second terminal. Allowed inside a 10 s grant, denied after it expired. Refused an origin the manifest does not request (rc 5). |
| Cross-run | Run A granted and run B denied, for the same origin at the same time. |
| Live streams | `revoke` cut an in-flight 1 GB download at 5012 ms (`io_error` in the app). Expiry cut one at 7995 ms of an 8 s grant. The broker logged `expired, cancelled_streams 1`. |
| Signature and trust | Untrusted signer, missing signature, tampered manifest, tampered binary: `check` rc 10 with distinct reports, `run` refused with rc 10, nothing booted. |
| Approval binding | A package re-signed after approval was refused by the CLI. The runner independently returned `review_stale` to a raw API call with the stale digest. An input changed after approval was refused. |
| Source tree | Built in a disposable build guest (no network). Signed with the host-side local developer key. Reviewed as `local-dev` with the provenance note, launched, and answered. |
| Teardown | Failed startup: rc 12 with the app's own error in the log tail. `stop`: the guest app received SIGTERM and the guest powered off. No VMM, listener or jail remained, and grants ended with the run. |
| Callers | A uid outside `hull-vm` was refused by the socket (rc 6). A uid with the socket's gid but not a member was refused by the runner's SO_PEERCRED check (rc 11). Another member could not see, stop or grant on the run (not_found), and the run was untouched. |
| Runner restart | After `systemctl restart`: no VMM, no loopback listener, no active grant. |

### Also run on this tree

- `runner`: `make test` gave 11/11 unit and 6/6 broker on Linux. The broker tests run a real
  Keel loop with a fixture origin and the expiry boundary at 1 s. The same suites passed on macOS.
- `runner/tests/e2e_process.sh` (the test-only process backend: the full runner API without a VM)
  gave 30/30 on macOS during development. It covers the signature matrix, review binding, teardown
  after stop, guest exit and failed startup, and **crash recovery**: the runner is SIGKILLed with
  a run live, the stale guest is reaped on restart, and no grant is revived.
- `cli`: `hull check --types .` passes, 7/7 tests. They show the re-signing encoder reproduces the
  exact bytes Hull signs, on a real `package.sig`.
- `sample`: `hull check .` passes, 3/3 tests.

### Not verified, and why

- **Runner crash recovery on KVM.** Reaping a stale *Firecracker* VMM after the runner is killed
  (SIGKILL, not a stop) was not run: the qualification host's sudo rule allows `systemctl
  restart` (a graceful stop) but not killing a root process. The code path (`reap_stale`: pid
  plus `/proc` start time, then jail removal) is exercised only by the process backend.
  Verified at 553f810 (systemd kills the VMM) and at 0991910 (the runner itself kills it).
- **A guest that exits on its own after it is ready.** Hull v0.30.3 gives an app no way to end
  its own process (H8). The guest-exit path (app exit → init powers off → VMM exits → teardown) was
  exercised through `stop` and through failed startup, which share it. Verified at 0991910
  with a test hook (the init kills the app; see there).
- **Resource limits.** The jailer runs with `--cgroup-version 2` and no `--cgroup` limits. A VM
  is bounded by its vCPU and memory configuration, not by cgroup quotas (`vm.jailer_args` takes
  them). Since added: per-VM cgroups with limits, capped logs and per-user quotas; verified
  at 553f810.
- **Milestones 2 to 4** (Linux ARM64, macOS ARM64, Windows 11 x86-64): not started
  (docs/backends.md).

### Issues found after this run (fixed since; see "Re-qualification" below)

- After a successful source build, the build's intermediates stayed under
  `/var/lib/hull-vm/builds/<id>/` until the runner restarted: the source tree, the src/out
  images and the extracted output. Build records had no TTL. Fixed: intermediates are removed once
  the output is staged, and build records expire with the stage TTL. Checked by `e2e_process.sh`
  and `e2e_kvm.sh`.
- `install-system.sh` did not restart a running service on reinstall. Fixed: it now runs
  `enable` and then `restart`. The copy installed on core-1 under `/usr/local/lib/hull-vm-qual/`
  predates the fix.

### Findings

Hull (v0.30.3). To report upstream; none blocks hull-vm:

- **H1.** No detached signing. `hull build --sign` is the only signer. hull-vm re-signs in the CLI
  and proves byte equality against the build's own signatures (docs/design.md §11.1).
- **H2.** `hull build --target=x86_64-linux-musl --linker=zig` and `--linker=zig` fail to link an
  HTTP app: duplicate mbedTLS / `hl_tls_*` / `hl_static_*` symbols between the platform and
  feature archives.
- **H3.** `httpClient.async.request` resolves `undefined` on a transport failure. Its `.d.ts` says
  it rejects. The sample treats `undefined` as a connection failure.
- **H4.** `http.unix_sockets` takes no `$VAR`. The CLI therefore declares two fixed sockets.
- **H5.** In a built binary the runtime flags are `--hull-*`, and `--hull-verify-sig` reads
  `package.sig` from the working directory. The guest bind-mounts it read-only there.
- **H6.** `hull build`'s ts-erase plugin dies inside a Firecracker guest on kernels 6.1.155 and
  6.12.121. It works on 7.2.15, and works in a container on the 7.2 host. The plugin child's
  stderr is `/dev/null`, so the only symptom is `plugin_protocol (protocol)`. The probable cause
  is a sandbox feature the plugin requires from a newer kernel. hull-vm therefore builds its
  guest kernel from 7.2.15. Needs a root cause in Hull, which should surface the child's error.
- **H7.** Hull refuses to start an app without Landlock (correct). Firecracker's CI guest kernels
  have none, so the guest kernel is built here (`build-kernel.sh`).
- **H8.** A Hull app cannot end its own process once it serves. Checked on v0.30.3: a handler
  that grows a string fails with `InternalError: string too long`, and one that grows the heap
  fails with `InternalError: out of memory` (QuickJS is capped near 64 MiB RSS). Both become a
  500 response and the process keeps serving. So a guest exiting on its own after readiness can be
  tested on KVM only through a test hook, and the process backend covers the runner's side (the
  guest process is killed after `ready`; `e2e_process.sh` "guest exit").

- **H9.** `hull deploy dockerfile` writes `FROM scratch` by default (`--distroless` gives
  `distroless/static-debian12`), with the app from a default `hull build`. That app is
  dynamically linked against glibc (`/lib64/ld-linux-x86-64.so.2`, `libc.so.6`, `libm.so.6`), and
  neither base has them: checked on v0.30.3, the sample in a `FROM scratch` image fails with `exec
  /app: no such file or directory`. Such images work only for a static build
  (`--linker=lld-static`). It confirms what hull-vm's run guest carries: the loader and glibc,
  nothing else.

Firecracker:

- **F1.** A host-initiated vsock connection closed early (the readiness probe) logs `vsock: error
  reading from backing stream`. This is cosmetic.
- **F2.** Guest kernels newer than 6.1 are not in Firecracker's CI matrix. 7.2.15 with the 6.1 CI
  config through `olddefconfig` boots and passes everything above.

## Re-qualification at 63ced59

The fixes for the two issues above changed code, which voided the first run. (The commit was
pushed and qualified as `212b423`. History was rewritten afterwards only to drop the run logs and
the host name from the repository, which gives it the hash below. Its code tree is identical,
so the logs on the qualification host refer to it as 212b423.) The repository was
then published, and the pushed commit was qualified on its own:

- **Source:** a fresh `git clone` of `artalis-io/hull-vm` at
  `63ced593db18a555316b6ffad6d6d7af8b4136bd` (cloned as `212b423`: the same code, plus one log file and the host name in this document) on core-1, with the Keel submodule at `bedc7c63`.
- **Build:** everything was built from that clone, with no edits:
  - runner `cffff8a5a8b89526b4d5e644d28f9f147fce2476d8d1ab91c3ef4aa80619a6ea`
  - CLI `2b5dc92ca97b3fdd6e41b5e0531cc7dc7e83cda40fbd699c0ac3a9a8c9128e2c`
  - images `vmlinux` `79c0fb94…`, `rootfs.ext4` `66584e14…`, `build-rootfs.ext4` `bcf3dce6…`;
    Firecracker, jailer and hull as above
  - `make test`: 11/11 and 6/6
- **Install:** checked byte-for-byte against that build.
- **Run:** `RESTART=1 runner/tests/e2e_kvm.sh`, once. **40 passed, 0 failed**: the 39 checks
  above, plus "build intermediates removed, `built/` kept".

The log is kept on the qualification host, as above. On the same commit,
`runner/tests/e2e_process.sh` passed 31/31 on macOS.

"Not verified" above still applies, unchanged.

## Re-qualification at 553f810

Changed since 63ced59, and covered by this run:
- per-VM cgroups with limits, capped logs, per-user quotas, periodic GC;
- the security-review fixes;
- packages built by a development Hull reported as `dev_hull_build`;
- guest images without a distribution (docs/design.md §7 "Images"), with the build steps in C,
  built reproducibly;
- runner crash recovery on KVM (the qualification host's sudo rule now allows the kill).

**Source:** a fresh `git clone` of `artalis-io/hull-vm` (branch `hardening`) at
`553f810f2fea54a2a56e62963135388821804229` on core-1, with the Keel submodule at `bedc7c63`.
Nothing in the clone was edited.

**Build** (everything from that clone):

| | |
|---|---|
| runner | `e7a15490cda739a2e1f56f798f5954fe4e808f626c318af4261220bb1c16bd39`; `make test` 11/11, 6/6, 2/2 |
| CLI | `2b5dc92ca97b3fdd6e41b5e0531cc7dc7e83cda40fbd699c0ac3a9a8c9128e2c` (unchanged) |
| `vmlinux` | `8c29c59b43ee4c4f741626f96f91dc9de7c8361ae828b045281f786e2cc142d6` (7.2.15, Landlock) |
| `rootfs.ext4` | `b12dfb0fe12d33c63e195c7dcf94f10ee928f78e0ac49edeceafaa58e2828bfc` |
| `build-rootfs.ext4` | `338ce641dd3fbbe9609afa0c78df766346dae86e215fcb0b865ae5b4989199b6` |
| Firecracker, jailer, hull | v1.18.0 (`b33f46cd…`, `ddadbaa1…`), Hull v0.30.3 (`af87efae…`) |

The three image hashes were also produced by two earlier, independent builds of the same
tree: the images are reproducible. The runner binary embeds its build directory, so its hash
holds for a build from the same path.

**Install:** with the installer and systemd unit from the same clone. Every installed file
(runner, Firecracker, jailer, hull, images, `trust.json`, the unit) was checked byte-for-byte
against the build. The live unit had `Delegate=yes` and `KillMode=mixed`.

**Run:** `RESTART=1 CRASH=1 HULL_DEV=<Hull v0.30.3 built from source> runner/tests/e2e_kvm.sh`,
once. **51 passed, 0 failed.** Beyond the 40 checks of the previous qualification:

| Area | Observed |
|---|---|
| Per-VM cgroup | Each VMM in its own cgroup under the runner's unit, with `memory.max` 640 MiB, `cpu.max` one CPU, `pids.max` 256. Removed at teardown. |
| Development Hull | A package built by a source-built Hull (no gethull.dev layer) and signed by a trusted publisher: `check` reports `invalid` / `dev_hull_build` with the reason in words; rc 10, launch refused. |
| Runner crash | SIGKILL to the runner (`systemctl kill --kill-whom=main`) with a run live and a grant active. systemd restarted it. The stale VMM, the loopback listener, the jail and the per-VM cgroup were gone; the run was aborted with `runner_restarted`, and no grant was revived. |

Who removed what in the crash: the unit has `KillMode=mixed`, so when the main process dies,
systemd SIGKILLs the rest of the service cgroup (the VMM) before the restart. The restarted runner
ended the stale run and removed the jail and the cgroup. So under the shipped unit the runner's
own kill of a live stale VMM (`reap_stale`: pid plus `/proc` start time) is a fallback that KVM
does not reach; the process backend covers it.

On the same commit, `runner/tests/e2e_process.sh` passed 39/39 on core-1 (with the
development-Hull case) and 37/37 on macOS. The log is kept on the qualification host, as above.

### Not verified at 553f810

- **The runner's own reaping of a live Firecracker VMM** after a crash (see above): systemd does
  it first under the shipped unit. Verified at 0991910.
- **A guest that exits on its own after it is ready** (H8). Verified at 0991910.
- **Milestones 2 to 4** (Linux ARM64, macOS ARM64, Windows 11 x86-64): not started.

## Re-qualification at 0991910

Changed since 553f810:
- **Builds:** the runner is built with `-ffile-prefix-map`, so its hash no longer depends on
  the build directory.
- **Unit:** it has `DelegateSubgroup=runner` (see "Issue found" below).
- **Reaper report:** the reaper says whether it killed a live VMM; the runner logs
  `vmms_killed`.
- **Guest-exit test hook:** root-only (docs/design.md §7 "Qualification hook").
- **Tests:** a second crash case with `KillMode=process`, and a guest-exit case.

**Source:** a fresh `git clone` of `artalis-io/hull-vm` (branch `hardening`) at
`0991910c9f1b27c5f0953cd61458bfb0af8b6cf2` on core-1, with the Keel submodule at `bedc7c63`.
Nothing in the clone was edited.

**Build** (everything from that clone; `make test` 11/11, 6/6, 2/2):

| | |
|---|---|
| runner | `429bda9af2fa46f1db93e93cdce2ff4fa4cbd9556b61c25b44f35cfcd3e8e18f` |
| CLI | `2b5dc92ca97b3fdd6e41b5e0531cc7dc7e83cda40fbd699c0ac3a9a8c9128e2c` (unchanged) |
| `vmlinux` | `8c29c59b43ee4c4f741626f96f91dc9de7c8361ae828b045281f786e2cc142d6` (unchanged) |
| `rootfs.ext4` | `3c088cb971a469bae3aed17e8667ca13c5883a43aa2f7e08dab5fca2dbc5a63d` |
| `build-rootfs.ext4` | `4e6aedd226448d3e389b17ce792e9b8b9a51bacce3414fa68729e739e53b3054` |
| Firecracker, jailer, hull | as at 553f810 |

**Reproducible:**
- The runner is byte-identical to a development build of the same code made in a different
  directory.
- The images are identical to that development build's images.

**Install:**
- The installer, the systemd unit and the qualification helper (`runner/tests/qual-dropin.sh`)
  were root-owned copies identical to the clone's.
- Every installed file was checked byte-for-byte against the build.
- The live unit had `Delegate=yes`, `DelegateSubgroup=runner` and `KillMode=mixed`, with the
  runner in `<unit>/runner` and no drop-ins.

**Run:** `RESTART=1 CRASH=1 REAPER=1 GUEST_EXIT=1 HULL_DEV=<Hull v0.30.3 built from source>
runner/tests/e2e_kvm.sh`, once. **67 passed, 0 failed.** Beyond the checks at 553f810:

| Area | Observed |
|---|---|
| App exits on its own (test hook) | The run was ready and answering. The init SIGKILLed the app 20 s after starting it; the guest logged `app killed signal=9` and `powering off`. The runner recorded `exited` / `guest_exited`. The VMM, the loopback listener, the jail and the per-VM cgroup were gone, and the active grant ended with the run. The hook was removed again afterwards. |
| Runner crash, the runner reaps | `KillMode=process` (a runtime drop-in). The runner was SIGKILLed with a run live and a grant active. The journal shows systemd leaving the VMM running ("remains running after unit stopped", "Found left-over process"). The restarted runner logged `vmms_killed 1`. The VMM, the loopback listener, the jail and the per-VM cgroup were gone. The run was aborted with `runner_restarted`, and no grant was revived. |
| Runner crash, shipped unit | As at 553f810: systemd killed the VMM (`vmms_killed 0`), and the runner ended the run and cleaned up. |

The PIDs the test recorded match the main PIDs systemd logged for both kills.

On the same commit, `runner/tests/e2e_process.sh` passed:
- 40/40 on core-1 (with the development-Hull case);
- 38/38 on macOS.

Both now include "the runner reports it killed the stale guest". The log is kept on the
qualification host.

### Issue found by this run's tests (fixed in 0991910)

- **A surviving VMM stopped the runner from starting again.** Found while developing the reaper
  test, before the qualification run.
  - With `Delegate=yes` alone, systemd started the runner in the unit's top cgroup. The runner
    had enabled controllers there for `vms/`.
  - If a VMM outlived the runner, that cgroup stayed alive with controllers enabled. cgroup v2
    then refused the new runner there (`status=219/CGROUP`, on every restart), so the reaper
    could never run.
  - The shipped `KillMode=mixed` avoids it (systemd kills the VMM first), but nothing else did.
  - Fix: `DelegateSubgroup=runner` (systemd 254+). It starts the runner in `<unit>/runner`,
    where it had moved itself anyway.

### Not verified at 0991910

- **An app that exits through its own decision.** Hull v0.30.3 has no API for that (H8). The test
  hook covers the rest of the path: the process ends, then the init, VMM and runner react.
- **systemd older than 254.** There the unit's `DelegateSubgroup` is ignored and the runner moves
  itself, as before 0991910. The 219/CGROUP case above then applies to a setup that does not use
  `KillMode=mixed`.
- **Milestones 2 to 4** (Linux ARM64, macOS ARM64, Windows 11 x86-64): not started.

## Re-qualification at db02e48, then 0896ca9

Changed since 0991910 (branch `architecture`):
- **The audits' fixes** (`docs/audits/2026-12-13-*.md`):
  - the sealed parse worker for untrusted JSON;
  - bounded build-output extraction;
  - bounded helper reaping and resolver use;
  - recovery by recorded backend, with a startup sweep;
  - builds tracked and reaped;
  - no blocking VM work on the event loop;
  - hardening flags.
- **The VM interface split along its axes** (`docs/architecture.md`):
  - transport (`stream_connect`, `stream_listen`);
  - confinement (`confine.c`);
  - disk extraction;
  - the hypervisor probe;
  - backend state hidden.
- **Per-axis config objects.** The old flat keys are still read, with a warning.
- **The guest contract:**
  - a stop over a vsock control port, with the VMM's stop as the fallback;
  - `hullvm.exit`;
  - drives found by label;
  - checked argument parsing and forks in the init.

**Source:** a fresh `git clone` of `artalis-io/hull-vm` (branch `architecture`) at
`db02e4809b7d5324d31b1a74da62c6c40612c9c7` on core-1, with the Keel submodule at `bedc7c63`.
Nothing in the clone was edited.

**Build** (everything from that clone; `make test` 14/14, 6/6, 2/2):

| | |
|---|---|
| runner | `b1250a99235875fef9ee08f2c30634ba561183f5e3f8a1bcd063a983643898ec` |
| CLI | `2b5dc92ca97b3fdd6e41b5e0531cc7dc7e83cda40fbd699c0ac3a9a8c9128e2c` (unchanged) |
| `vmlinux` | `8c29c59b43ee4c4f741626f96f91dc9de7c8361ae828b045281f786e2cc142d6` (unchanged) |
| `rootfs.ext4` | `db305d72027d46b8ad6a7c112e5a037ee8b95220af1c648f35c5369fd853606e` |
| `build-rootfs.ext4` | `d590b72ecd561f84e03f1ded216caddfe8d0bc48d666f75962ad6725e516ca99` |
| Firecracker, jailer, hull | as at 553f810 |

The runner and both images are byte-identical to a development build of the same code made in
another directory.

**Install:**
- The installer, the unit and the qualification helper were root-owned copies identical to the
  clone's.
- Every installed file was checked byte-for-byte against the build.
- The live unit had `Delegate=yes`, `DelegateSubgroup=runner` and `KillMode=mixed`, with no
  drop-ins.

**Run:** `RESTART=1 CRASH=1 REAPER=1 GUEST_EXIT=1 HULL_DEV=<Hull v0.30.3 built from source>
runner/tests/e2e_kvm.sh`, once. **68 passed, 0 failed.** The one new check: a `stop` was
delivered through the guest contract's control port, not the VMM's own stop.

On the same commit, `runner/tests/e2e_process.sh` passed:
- 40/40 on core-1 (with the development-Hull case);
- 38/38 on macOS.

The log is kept on the qualification host.

Found while preparing this run, before it (all fixed in db02e48; listed in
`docs/audits/2026-12-13-c-audit.md`):
- the parse worker's directory under `UMask=0077`;
- NSS modules loaded after the pledge for uids without a passwd entry;
- the built app's execute bit lost by `debugfs dump`.

**Then 0896ca9.** CI's sanitizer job found a leak in the new config unit tests, and gcc a false
`-Wrestrict` in the test-only process backend. The fix (`0896ca9`) changes the runner binary, so
the run was repeated from a fresh clone of `0896ca97ad80a07d5dc3d149895ce9d4b43255f5`, with the
same build, install checks and command:
- runner `4a403043d228ca63463a4433c7902bf5854805f9ca55efd2924a1d9f0f53d305`;
- images byte-identical to db02e48's;
- **68 passed, 0 failed**;
- `e2e_process.sh`: 40/40 on core-1, 38/38 on macOS;
- `make asan`: clean on Linux.

### Not verified at 0896ca9

- **An app that exits through its own decision** (H8): the test hook covers the rest of the path.
- **systemd older than 254** (`DelegateSubgroup`).
- **A VMM other than Firecracker:** the interface is now neutral, but only Firecracker and the
  test double implement it.
- **Milestones 2 to 4:** not started.

## Milestone 2: Linux ARM64, KVM, Firecracker

**Status: QUALIFIED on 2026-12-13, at commit `f23f697d3255d001112034f2627c83eb8450111d`**
(branch `arm64`), on real ARM64 hardware with KVM. The same commit was regression-qualified on
the Linux x86-64 host.

### What changed for ARM64

There is no separate ARM64 runner. Architecture-specific behaviour is in three places:
- **The image builders.** They build for the host's architecture: the Firecracker release, the
  compiler triplet, the package lock (`debs.arm64.lock`), and the kernel. On aarch64 the kernel
  is the arm64 `Image`, from Firecracker's aarch64 CI config with Landlock added.
- **The pins.** `deps.lock` pins both architectures.
- **The Firecracker driver's boot arguments, chosen at compile time.**
  - aarch64 has no `reboot=k`; the init powers off with PSCI `SYSTEM_OFF`, and Firecracker exits.
  - aarch64 has no Ctrl-Alt-Del. The guest contract's vsock control port is the stop.

The runner core, the guest init's source, the CLI and the security properties are the same code
on both architectures.

### What was tested

| | |
|---|---|
| Host | spark-3eb0: NVIDIA DGX Spark (GB10: Cortex-X925 + A725, 20 cores), aarch64, Ubuntu 24.04, kernel 7.0.0-1024-nvidia, KVM, systemd 255 |
| Source | a fresh `git clone` of `artalis-io/hull-vm` (branch `arm64`) at `f23f697d3255d001112034f2627c83eb8450111d`, Keel `bedc7c63`; nothing edited |
| runner | `a7f091b113b24ba8e17d96ec9668c93827f9cbe8eac45bdba5af8c488452bcba` (linux-aarch64); `make test` 14/14, 6/6, 2/2 |
| CLI | `070bae2f682b614a8dc8a57437375a0bb8404e6905248b7475c655569e6fa330` (linux-aarch64) |
| `vmlinux` (arm64 Image) | `b634dacec09d4eece8a1ed71269faa94ef6001a1f24eb84da16cf23bae180aad` (7.2.15, Landlock, vsock) |
| `rootfs.ext4` | `49564d1a9b5561633f22820b90cbb054a860cb6152e7656134840e8edfc6956f` |
| `build-rootfs.ext4` | `f68ac3bb5049aa2b639bd4230476997f1156ce59812acacdc5d455a24919e160` |
| Firecracker, jailer | v1.18.0 aarch64 (`6f9e08df…`, `7ea8f46a…`) |
| Hull | v0.30.3 `hull-linux-aarch64` (`5759cf61…`, as in the release's signed manifest) |

**Reproducible:** the three images were byte-identical to an earlier build of the same tree on
the same host.

**Install:**
- The installer, the systemd unit and the qualification helper were root-owned copies identical
  to the clone's.
- Every installed file was checked byte-for-byte against the build.
- The live unit had `Delegate=yes`, `DelegateSubgroup=runner` and `KillMode=mixed`, with no
  drop-ins.

**Run:** `RESTART=1 CRASH=1 REAPER=1 GUEST_EXIT=1 HULL_DEV=<Hull v0.30.3 built from source on
aarch64> runner/tests/e2e_kvm.sh`, once. **68 passed, 0 failed.** These are the same 68 checks as
on x86-64:

| Area | Observed on aarch64 |
|---|---|
| Signed packages | Launch, loopback-only publication, input, host files absent, the guest's `/etc/hosts` |
| Per-VM cgroups | Limits (`memory.max`, `cpu.max`, `pids.max`) and removal |
| Broker | HTTPS to a real origin; grants, revoke, expiry; unrequested origins refused; cross-run isolation; live streams cut by revoke and by expiry |
| Signature failures | Untrusted, missing, tampered manifest and binary, all refused. A development-Hull package refused as `dev_hull_build`. |
| Approval binding | A re-signed change, a stale approval and a changed input, all refused |
| Source tree | Built in the disposable build guest, signed locally, launched |
| Teardown | Failed startup. Stop delivered through the guest contract's control port. PSCI power-off, then the VMM exits. No VMM, listener, jail or cgroup left. Grants end. |
| Callers | Outside the group refused by the socket. The group's gid without membership refused by the runner. Another member (uid 65534 here: the host has no other account) cannot see, stop or grant. |
| Restart, crash | Restart ends runs. Crash under the shipped unit: systemd kills the VMM. Crash with `KillMode=process`: the restarted runner kills the VMM itself (`vmms_killed 1`). Both: jail and cgroup removed, no grant revived. |
| Guest exit | The test hook kills the app. The guest powers off, and the runner records `exited` / `guest_exited`. |

On the same clone, `runner/tests/e2e_process.sh` passed 40/40, with the development-Hull case
(process backend: development evidence, not VM qualification).

### Linux x86-64 regression at f23f697

A fresh clone of the same commit on the Milestone 1 host:
- all six image artifacts (Firecracker, jailer, `vmlinux`, hull, both root filesystems) were
  byte-identical to the images qualified at `0896ca9`;
- runner `524167f498fe91779696cb9e54e67c1b2e14e329b55272820cd61e907851a634`;
- the same command passed **68 of 68**;
- `e2e_process.sh` passed 40/40.

### CI

At `f23f697`, CI ran the runner, sanitizer (ASan + UBSan) and guest-init jobs on `ubuntu-24.04`
(x86-64) and `ubuntu-24.04-arm`, plus macOS, fuzzing, the CLI and the sample. These are build,
unit and process-backend results, not VM qualification.

### Not verified, or limited, for ARM64

- **One ARM64 platform:** the DGX Spark (GB10, which mixes two core types), with its vendor
  kernel 7.0.0-1024-nvidia.
  - Other ARM64 hosts are not qualified. That includes AWS Graviton, the platform Firecracker
    itself tests on, and other host kernels.
  - Firecracker's upstream support matrix does not list GB10. Here it worked for every check, with
    no CPU template.
- **Images are built natively.** aarch64 images on an aarch64 host; cross-building is not
  supported.
- **ARM64 packages are pinned by hash, fetched from Launchpad.** Not from the archive snapshot,
  which does not carry the ports archive.
- Carried over from Milestone 1:
  - an app ending its own process through a Hull API (Hull v0.30.3 has none; the test hook covers
    the rest of that path);
  - systemd older than 254;
  - any VMM other than Firecracker. Separating the interface is not qualifying another VMM.

## Re-qualification at 044ccab, both architectures

**`044ccab` is the Linux qualification baseline for the corrected guest image permissions.** Both
architectures passed 77/77 from that tree, including duplicate-label refusal. Earlier x86-64
qualifications used images with group-writable (`0775`) top-level directories (see "Why").

**Status: QUALIFIED on 2026-12-14, at commit `044ccab70ab599d13ec01a4112a861d47a7d8c6e`**
(branch `cbmc`), on both qualification hosts. That commit was the branch head, and CI was green
on it.

### Why

The CBMC follow-up changed runtime, image and test inputs:
- **The init.** `parse_cmdline` was split from `read_cmdline` (`cc0f9a1`), and `logf_` got a
  format attribute (`c685d54`). On both architectures the compiled `/sbin/hull-vm-init` is
  byte-identical to the previous one: gcc inlines `parse_cmdline` back, and an attribute
  generates no code.
- **A test hook in the runner** (`HULL_VM_TEST_DUP_LABEL`), the qualification helper's
  `dup-label` mode, and the `DUP_LABEL=1` test (`cc21682`).
- **The image builder** sets `umask 022` (`044ccab`). Image bytes had depended on the builder's
  umask:
  - Under umask 0002, the x86-64 root image's top-level directories were `0775`. Every earlier
    x86-64 qualification had used such images (the init and every file were the same).
  - Under 0022 they are `0755`. Both hosts now build `0755` under their default umask of 0002.
  - The ARM64 images were always built under 0022, so they are unchanged.

### What was tested

| | x86-64 | ARM64 |
|---|---|---|
| Host | rtx-85b4 (core-1), kernel 7.2.15, KVM | spark-3eb0 (DGX Spark GB10), kernel 7.0.0-1024-nvidia, KVM |
| Source | fresh clone at `044ccab`, Keel `bedc7c63`; nothing edited; tree clean before and after | same |
| Builder's umask | 0002 | 0002 |
| runner | `a4217609…` (`make test` 14/14, 6/6, 2/2) | `ab15e806…` (14/14, 6/6, 2/2) |
| CLI | `c39e13a5…` | `070bae2f…` |
| `vmlinux` | `8c29c59b…` (unchanged) | `b634dace…` (unchanged) |
| `rootfs.ext4` | `de2e32d9…` (new: `0755` directories) | `49564d1a…` (unchanged) |
| `build-rootfs.ext4` | `ba035607…` (new: `0755` directories) | `f68ac3bb…` (unchanged) |
| Firecracker | v1.18.0 | v1.18.0 |

**Reproducible:** the x86-64 images were byte-identical to a build of `f3d2926` made under umask
0022.

**Install:**
- The installer, unit and qualification helper were root-owned copies identical to the clone's.
- Every installed file was checked byte-for-byte.
- The live unit had `DelegateSubgroup=runner` and `KillMode=mixed`, with no drop-ins.

**Run:** `RESTART=1 CRASH=1 REAPER=1 GUEST_EXIT=1 DUP_LABEL=1 HULL_DEV=<Hull v0.30.3 built from
source> runner/tests/e2e_kvm.sh`, once per host. **77 passed, 0 failed on each.** These are the
68 checks of the previous runs, plus the 9 of the new duplicate-label test:

| Duplicate-label check | x86-64 | ARM64 |
|---|---|---|
| The runner announces the hook at startup | pass | pass |
| Launch refused (rc 12) | pass | pass |
| Guest: `no single drive labelled data: File exists` (`EEXIST`) | pass | pass |
| Guest: `fatal: run volumes`, powered off before mounting `/data` | pass | pass |
| VMM gone | pass | pass |
| Run recorded as failed | pass | pass |
| Jail removed | pass | pass |
| Per-VM cgroup removed | pass | pass |
| Hook removed again | pass | pass |

`runner/tests/e2e_process.sh` passed 40/40 on both hosts.

### Formal checks (manual, not CI)

CI does not run `tools/formal.py` (`formal/README.md`, "Evidence"). This run was separate:
- tree: the same `044ccab` clone, untouched;
- tool: CBMC 6.11.0, pinned in `formal/tools.json`;
- host: core-1, 2026-12-14 16:54 to 18:15 UTC.

| Area | Checks (properties) | Mutants |
|---|---|---|
| `parse-worker` | 6 (66, 177, 79, 79, 79, 134); the three 79s are the `count_nodes` checks, provisional (they depend on `--no-simplify`; `formal/README.md`) | 5 of 5 rejected |
| `guest-args` | 11 (149, 405, 8 × 435, 388) | 5 of 5 rejected |
| `drive-label` | 2 (391, 393) | 4 of 4 rejected |

The bounds, the stubs and what is outside the proofs are in `formal/README.md`. The two parts
outside the bounded proofs have test coverage at this commit:
- `read_cmdline`, by every boot above;
- duplicate-label refusal, by the `DUP_LABEL=1` test above.

### CI

At `044ccab`, all 10 jobs passed. GitHub left the macOS job without a runner twice; its third
attempt passed.

### Not verified at 044ccab

- **The `macos` branch** (Virtualization.framework, development only). It is not part of this
  tree and needs a rebase onto it.

## Merge candidates after 044ccab

Each runtime change after `044ccab` was qualified against its exact merge candidate before
`main` fast-forwarded to it. Every run used fresh clones under the default umask 0002, and the
full Linux suite (`RESTART=1 CRASH=1 REAPER=1 GUEST_EXIT=1 DUP_LABEL=1`). The images were
byte-identical to the 044ccab baseline throughout, and trees were clean before and after.

| Merge | Candidate | x86-64 (core-1) | ARM64 (spark-3eb0) | macOS VZ (dev mode) |
|---|---|---|---|---|
| #1: admission accounting moved to `admission.c` | `afd13e7` | **77/77**; runner `047f4d63…` | **77/77**; runner `6b12d220…` | (before the macOS merge) |
| macOS backend (development only), rebased after #1 | `68ec38f` (record `c3f8801`) | **77/77**; runner `cf1c1c26…` | **77/77**; runner `20135815…` | **60/0/4**; runner `63d369bb…` |
| #3: slot accounting moved to `slots.c` (replaces #2) | `2355648` (`main` merged into the branch) | **77/77**; runner `3d992aa3…` | **77/77**; runner `bdf91ed4…` | **60/0/4**; runner `daf2f83a…` |
| #4: slot-release decisions moved to `slots.c` | `861e7d1` | **77/77**; runner `3f2c2e78…` | **77/77**; runner `5a6ea4b3…` | **60/0/4**; runner `d1cffd25…` |
| #5: build admission moved to `admission.c` | `3791207` (`main` merged into the branch) | **77/77**; runner `da0933f3…` | **77/77**; runner `7b9ab7f3…` | **60/0/4**; runner `84ebfedb…` |

In every run `e2e_process.sh` passed 40/40 on both Linux hosts, and `make test` passed on every
host (17 tests at #1, 19 at #3, 20 at #4, 21 at #5). CI was green at each candidate before the fast-forward. GitHub
left the macOS CI job without a runner on several attempts; each merge waited for a fully green
run.

The four refactors were reviewed as behaviour-preserving before these runs (#1, #3, #4, #5).
Their proof harnesses (CBMC target 5) are recorded below, apart from these runs.

## CBMC target 5: admission and slot accounting (manual, not CI)

Proof harnesses for the production functions that #1, #3, #4 and #5 extracted. Like every formal
result here, this run is separate from CI and from the KVM runs above (`formal/README.md`,
"Evidence"). The harnesses add no runtime code.

- **Tree:** `2ecd97b` (branch `cbmc-target5`): the merged `main` at `3791207`, plus
  `formal/` and `tools/`, and nothing under `runner/` or `guest/`. A fresh clone was clean before
  and after (0 changes).
- **Tool:** CBMC 6.11.0, pinned in `formal/tools.json`. `admission` uses `--sat-solver cadical`
  (built into the same binary). With the default MiniSat, `check_inflight_add` took 27 minutes,
  and one mutant hit the one-hour limit (the incomplete run was at `7348a6e`, with identical
  harnesses). With CaDiCaL, the check took 214 s, with the same formula and verdicts.
- **Host:** core-1, 2026-12-15, 05:33 to 07:13 UTC. That is the run for all five areas. The three
  earlier areas gave the same results as at `044ccab`, and the `count_nodes` checks stay
  provisional.

Every check runs with `--unwinding-assertions`. Each "holds" therefore also proves that its
unwind bound is enough: no loop runs past it within the stated bounds.

### Admission (`runner/src/admission.c`)

| Check | What it proves | Bound | Unwind | Properties |
|---|---|---|---|---|
| `check_admit_run` | runs: `USER_LIMIT` exactly when `mine >= max_per_user`, whatever the host count; then `HOST_LIMIT`; else OK | any ints | 2 | 4 hold |
| `check_admit_build` | builds: `HOST_LIMIT` exactly when `all >= max_total`, whatever the owner count; then `USER_LIMIT`; else OK | any ints | 2 | 4 hold |
| `check_inflight_add` | only the owner's entry changes, by ±1. A new owner takes the first free entry. A refused add (full table) or a release by an absent owner changes nothing. The invariant (counts ≥ 0, ≤ 1 live entry per owner) holds again afterwards. | the whole 64-entry table | 66 | 266 hold |
| `check_inflight_count_total` | the owner's count and the host total are exact | the whole 64-entry table | 66 | 163 hold |
| `check_lifecycle` | over any sequence of acquisitions and releases, each owner's count equals its outstanding acquisitions after every step, and the table is empty once each is released once | 3 owners, 6 operations | 66 | 229 hold |

| Mutant | Rejected by |
|---|---|
| `admit-owner-off-by-one` (`>` for `>=`) | `check_admit_run.assertion.1` (owner limit) |
| `admit-host-first` (runs check the host first) | `check_admit_run.assertion.1` |
| `build-owner-first` (builds check the owner first) | `check_admit_build.assertion.1` (host limit) |
| `build-host-off-by-one` | `check_admit_build.assertion.1` |
| `add-absent-release-claims` (a release by an absent owner takes an entry) | `check_inflight_add.assertion.3` (the release returns 0), `.7` (other entries unchanged), `.8` (invariant) |
| `add-full-table-accepted` | `check_inflight_add.assertion.6` (a full table is refused) |
| `add-matches-free-entry` (a free entry with the owner's old uid counts as live) | `check_inflight_add.assertion.2` (the owner's entry), `.5` (the new entry), `.7`, `.8` |
| `count-ignores-owner` | `check_inflight_count_total.assertion.1` |

### Slots (`runner/src/slots.c`, through the manager's release transitions)

| Check | What it proves | Bound | Unwind | Properties |
|---|---|---|---|---|
| `check_alloc` | the lowest free index, and only it, is marked; with none free, -1 and nothing changes | any table of ≤ 4 entries | 6 | 31 hold |
| `check_free` | an in-range slot is freed and nothing else changes; an out-of-range one changes nothing | ≤ 4 entries, any index | 6 | 24 hold |
| `check_no_shared_slot` | no two holders share a slot, and in-use slots and holders correspond exactly | 4 slots, 3 holders, 8 operations | 10 | 62 hold |
| `check_release_lifecycle` | the production release decisions (`hv_slot_release_at_finalize`, `hv_slot_release_at_exit`), driven as `finalize` and `on_vm_exit` drive them. After every event: a live VMM's slot is in use and held by no other run (assertion.1), no two runs share a slot and every in-use slot has one holder (.2, .3). At every quiescent state reached: every slot is free and no run holds one (.4, .5). | 1–2 slots, 3 runs, 8 events (launch, start, start fails, finalize, exit) | 10 | 203 hold |
| `witness_finalize_then_exit_reuse` | reachable: finalize while the VMM is alive, then the VMM exits, then a later launch is given the released slot | same | 10 | refuted as required |
| `witness_exit_then_finalize_reuse` | reachable: the VMM exits before finalize, then a later launch is given the released slot | same | 10 | refuted as required |

The witnesses show that both event orders, and the reuse after each, occur within the 8-event
bound. The lifecycle assertions therefore hold on runs that exercise reuse, not only vacuously.

| Mutant | Rejected by |
|---|---|
| `alloc-no-mark` | `check_no_shared_slot.assertion.1`, `.2` |
| `alloc-ignores-in-use` | `check_no_shared_slot.assertion.1`, `.2`, `.3` |
| `alloc-past-end` | `hv_slot_alloc.pointer_dereference.5`, `check_alloc.assertion.1` |
| `free-no-upper-bound` | `hv_slot_free.pointer_arithmetic.5`, `.pointer_dereference.5`, `check_free.assertion.1` |
| `release-finalize-while-alive` (finalize frees while the VMM lives) | `lifecycle.assertion.1` (SAFETY) |
| `release-finalize-keeps-after-exit` | `lifecycle.assertion.4`, `.5` (NO LEAK) |
| `release-exit-never` | `lifecycle.assertion.4`, `.5` (NO LEAK) |
| `release-exit-keeps-index` (frees, but the run keeps the index) | `lifecycle.assertion.2`, `.3`, `.5` (exclusivity, NO LEAK) |

### Assumptions outside the harnesses

- **Event-loop ownership.** The counters and the slot table are unsynchronized. Every caller
  runs on the manager's event loop thread, so the sequential model is the only interleaving.
  That is established by review, not proved.
- **Each in-flight acquisition is released exactly once** (staging and building), and nothing
  is released that was not acquired. `check_lifecycle` proves the counters exact under that
  discipline. That `manager.c` follows it was established by review (#1, #5).
- **`vm_gone` is set only when the VMM is not alive.** The harness tracks liveness separately
  (a ghost variable) and sets `vm_gone` only after a modelled exit, or when no process was
  started. The slot result is conditional on the runner doing the same. It was audited at every
  production site at `861e7d1` and re-checked at `3791207`:
  - `on_vm_exit`;
  - the `launch_done` failures before `be->start`;
  - `be->start` failure, which happens before or at fork in the fc, vz and proc backends.

  `formal/slots/source-map.json` pins `manager.c` and the three backends, so any change there
  requires this audit again.
- **Runner shutdown is outside the claim.** `hv_manager_shutdown` may finalize after a bounded
  wait whether or not the VMM was reaped. The runner is exiting and its slot table goes with it,
  so the dying runner cannot hand the slot to another run. A restarted runner starts with an
  empty table, and its recovery kills stale VMMs (identified by pid and start time) before
  serving.
- **Liveness is not claimed:** neither that a VMM eventually exits nor that its exit event is
  delivered. The no-leak property holds at the quiescent states reached once those events have
  occurred.
- **Bounds:** the production slot table has `vm.jailer.uid_count` entries (default 1000). The
  proof covers 4 entries for single steps, and 1–2 for the lifecycle, where reuse is forced.

## Milestone 3: macOS ARM64, Virtualization.framework

**Status: QUALIFIED at `77349d1`** for a single-operator launchd install (`packaging/macos`)
on an Apple M1 Max with macOS 26.6.2. It was first qualified at `057416f`. The C audit of
2026-12-17 (`docs/audits/2026-12-17-c-audit.md`, H1) then found that root ran binaries from
`/usr/local/lib/hull-vm`, whose parent directory a non-root user could change on that host, so
that install is superseded: upgrade it with the installer at `77349d1` or later. The fix, the
re-qualification (a fresh install, an upgrade from the old layout, the new negative tests, and
both Linux KVM suites) and its limits are in "Re-qualification at `77349d1`" at the end of this
section. The subsections before it record the steps on the way, in order.

**Sanitizers on macOS:** blocked. The ASan runtime of the installed Command Line Tools deadlocks
during its own start-up on macOS 26.6.2, before any test code runs, so `make -C runner asan`
cannot complete on this Mac. The ASan + UBSan results on Linux (CI, and `make asan` on the KVM
hosts) stand.

**The first step, below: development mode only** (`mode: "dev"`, `isolation: "none"`): no
confinement provider and no system install yet. Those results established that the runner
contract holds on the new backend, not isolation.

**The contract test.** The existing VM interface needed no change for Virtualization.framework:

| Contract | Firecracker | Virtualization.framework |
|---|---|---|
| Boot | `vm.json`, the jailer | `hull-vm-vz` (Swift): `VZLinuxBootLoader`, raw ext4 drives, virtio console; the same arm64 kernel and images as Milestone 2 |
| Guest control | the control port, then Ctrl-Alt-Del (x86) | the control port, then `requestStop` |
| Host brokering | hybrid vsock over UDS (`CONNECT`/`OK`, `<uds>_<port>`) | the helper speaks the same transport over `VZVirtioSocketDevice` |
| Teardown | VMM exit on guest reboot/power-off; SIGKILL | the helper exits when the guest stops; SIGKILL |
| Recovery | pid + `/proc` start time | pid + `sysctl` start time |

**Acceptance run** (`HV_TARGET=macos-dev runner/tests/e2e_kvm.sh`, `RESTART=1 CRASH=1
GUEST_EXIT=1 DUP_LABEL=1`, packages built and signed on the aarch64 Linux host from the same
commit):

| | |
|---|---|
| Host | MacBook Pro, Apple M1 Max, macOS 26.6.2, Hypervisor.framework (`kern.hv_support` 1) |
| Source | branch `macos-m3` at `68ec38f`: the macOS work rebased onto `main` after the admission refactor (#1) merged, built on the Mac; tree clean before and after. The packages were set up from a fresh clone of the same commit. |
| runner, helper | `63d369bb…` (darwin-arm64), `hull-vm-vz` `75fd3237…` |
| Guest images | the arm64 set qualified at `044ccab`, byte-identical (`vmlinux` `b634dace…`, `rootfs.ext4` `49564d1a…`, `build-rootfs.ext4` `f68ac3bb…`) |
| Result | **60 passed, 0 failed, 4 not applicable** (2026-12-14), the same as at `1ce95b5` before the admission change was integrated. Earlier, without the duplicate-label test: 52/0/3 |

Every user-visible check of the Linux suite passed:
- signed launch, loopback only, input and host isolation;
- the broker, including cross-run isolation and cutting live streams;
- signature failures and development Hull;
- approval binding;
- the source build in the build guest;
- failed startup;
- stop through the control port;
- restart;
- guest exit;
- crash recovery: the restarted runner kills the stale VMM itself;
- duplicate-label refusal: with two drives labelled `data`, the guest init refuses to boot
  (`EEXIST`), and the run is recorded as failed and torn down.

Backend-specific checks were recorded as such (VM work directories removed). Four checks do not
apply, and are logged as N/A with the reason:
- per-VM cgroups: a Linux jailer feature;
- caller identity through the socket group: system mode only;
- the systemd crash variants;
- the jail and cgroup removal after the duplicate-label refusal: a Linux jailer feature.

Found and fixed during this work:
- **Shutdown left a VM behind.** It killed one VMM at a time, waiting for each. A second SIGTERM
  during shutdown left later VMs running on macOS; systemd's cgroup hid this on Linux. Every
  VMM is now killed before any is waited for.
- **The suite's live-stream test hung.** It waited for every background job, which hangs when
  the suite itself starts a dev runner.

**Linux regression for the shared runtime changes.** The macOS work changes runner code that
Linux runs too:
- `disk_ext4.c`, split out of the Firecracker driver;
- the shutdown order;
- host and backend selection.

So the merge candidate `68ec38f` ran the full Linux suite on both qualification hosts:
`RESTART=1 CRASH=1 REAPER=1 GUEST_EXIT=1 DUP_LABEL=1`, from fresh clones, under the default umask.

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| runner | `cf1c1c26…` | `20135815…` |
| Images | the 044ccab baseline (`rootfs.ext4` `de2e32d9…`) | the 044ccab baseline (`rootfs.ext4` `49564d1a…`) |
| KVM suite | **77 passed, 0 failed** | **77 passed, 0 failed** |
| `e2e_process.sh` | 40/40 | 40/40 |

The installed files and the qualification helper matched the clones byte-for-byte, and both trees
were clean after the runs.

**Remaining before Milestone 3 can be qualified** (revised in the Milestone 3 proposal, #6):
1. ~~A confinement provider for the helper~~: done, the `sandbox` provider (below).
2. ~~A system-mode install through launchd~~: done, `packaging/macos` (below, "The launchd
   system install").
3. ~~The images~~: the Linux-built arm64 set, verified against `packaging/macos/pinned.sha256`
   at install. They are not built on macOS (decided in #6).
4. ~~A qualification run on the system install~~: done at `057416f`, 92/0/3 with the confinement
   checks from inside a helper (below, "Qualification run").

The runner changes of this work (`disk_ext4.c` moved out of the Firecracker driver, the shutdown
order, host and backend selection) need the Linux x86-64 and ARM64 hosts re-qualified before the
branch is merged.

### The `sandbox` confinement provider

Each VM's `hull-vm-vz` helper runs as one of a pool of hidden role accounts (`_hullvm*`). It runs
under a deny-by-default sandbox profile, applied by the exec wrapper `hull-vm-sandbox`, in a root
of its own. `docs/backends.md` has the design. The step 0 spike is on branch
`spike-macos-sandbox`. It found:
- Virtualization.framework refuses accountless uids;
- the profile must allow the disk-image service;
- a pool account's launchd user domain must be ended before the account is reused.

**macOS acceptance under the provider** (`HV_TARGET=macos-sandbox runner/tests/e2e_kvm.sh`,
`RESTART=1 CRASH=1 GUEST_EXIT=1 DUP_LABEL=1`, packages from the #5 candidate's setup):

| | |
|---|---|
| Host | MacBook Pro, Apple M1 Max, macOS 26.6.2 |
| Source | branch `sandbox-provider` at `dfa3ebe`, built on the Mac. `b39a1e4` and `824a384` change only a unit test and an N/A message, so the binaries are the same. |
| runner, helper, wrapper | `b3dc5f56…`, `hull-vm-vz` `75fd3237…`, `hull-vm-sandbox` `91da5a0a…` (the helper and wrapper root-owned) |
| Runner | dev mode as root, `vm.isolation: "sandbox"`, a pool of 4 hidden accounts (uids 7100–7103, created for the run and deleted after) |
| Guest images | the arm64 set qualified at `044ccab` (`rootfs.ext4` `49564d1a…`) |
| Result | **63 passed, 0 failed, 4 not applicable** (2026-12-15) |

**What the result covers:**
- Every check of the dev-mode run (60) passed with the VMM confined.
- There are 3 checks of the provider itself:
  - the VMM runs as a pool account (`_hullvm00`);
  - its root is owned by that account with mode 0700;
  - two live runs run as two accounts (7100, 7101).
- The source build ran confined; its output was extracted as the pool account.
- The crash recovery's startup sweep removed the stale VM's root.

**The 4 not applicable:**
- per-VM cgroups: on macOS the VMM caps guest memory and vCPUs, and the helper itself has no hard
  cap;
- caller identity through the socket group (system mode only);
- the jail and cgroup removal after the duplicate-label refusal (Linux jailer);
- the systemd crash variants.

**The same branch in dev mode** (`vm.isolation: "none"`, as the user): **60/0/4** at `dfa3ebe`, the
same as before the change.

**Not established:** a system install (launchd), the socket group, and qualification itself. The
negative probes (what a confined helper cannot reach) ran in the spike, not in this suite.

**Linux regression for the shared runner changes.** This change touches runner code that Linux
runs:
- the slot table is sized by the confinement provider's pool;
- backend selection checks the provider supports the VMM;
- config validation accepts `sandbox`.

So the candidate `824a384` ran the full Linux suite on both qualification hosts:
`RESTART=1 CRASH=1 REAPER=1 GUEST_EXIT=1 DUP_LABEL=1`, from fresh clones, under the default umask.

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| runner | `712b3f84…` | `7d70224e…` |
| Images | the 044ccab baseline (`rootfs.ext4` `de2e32d9…`) | the 044ccab baseline (`rootfs.ext4` `49564d1a…`) |
| KVM suite | **77 passed, 0 failed** | **77 passed, 0 failed** |
| `e2e_process.sh` | 40/40 | 40/40 |

The installed files and the qualification helper matched the clones byte for byte, and both trees
were clean after the runs. `make test` passed 23 tests on every host. CI was green at `824a384`. GitHub left the macOS job
without a runner twice; it passed on the third attempt.


### The launchd system install (`macos-system`)

**macOS acceptance against the system install** (`HV_TARGET=macos-system
runner/tests/e2e_kvm.sh`, `RESTART=1 CRASH=1 GUEST_EXIT=1 DUP_LABEL=1`, run with `sudo -H` by a
member of `hull-vm`; the CLI ran as that user):

| | |
|---|---|
| Host | MacBook Pro, Apple M1 Max, macOS 26.6.2 |
| Source | branch `macos-install` at `828acbe`, a clean clone. The runner was installed from a clean clone of `93855f9`; `828acbe` changes only `runner/tests/e2e_kvm.sh`. |
| Install | `packaging/macos/install-system.sh`: LaunchDaemon `io.artalis.hull-vm-runner` (root), `mode: "system"`, `vz` with `isolation: "sandbox"`, pool `_hullvm00`–`03` (uids 7100–7103), socket `/private/var/lib/hull-vm/run/runner.sock` (group `hull-vm`) |
| runner, helper, wrapper | `d234db08…`, `hull-vm-vz` `75fd3237…` (ad hoc signed, with the virtualization entitlement), `hull-vm-sandbox` `fed88f66…` |
| Hull, CLI | `e955b5a9…` (pinned in `packaging/macos/pinned.sha256`), CLI `90ba0ef9…` |
| e2fsprogs | 1.47.4 from the tarball pinned in `deps.lock` (`mke2fs` `e95c5a40…`, `debugfs` `07077030…`; the build is reproducible) |
| Guest images | the arm64 set qualified at `044ccab`, verified against `pinned.sha256` at install |
| Result | **66 passed, 0 failed, 3 not applicable** (2026-12-16) |

**What the result covers, beyond the dev-mode suite:**
- The ad hoc signed helper starts VMs under a LaunchDaemon (proposal question Q4).
- Caller identity through the socket and peer credentials:
  - a uid outside `hull-vm` is refused by the socket (rc 6);
  - a uid with the socket's gid but not a member is refused by the runner (rc 11);
  - another member (`nobody`, with `hull-vm` as its gid) cannot see, stop or grant on another
    user's run (`not_found`).
- Restart through `launchctl kickstart`, and the test hooks through the plist (each removed
  again, the original plist reloaded).
- Crash: `launchctl kill SIGKILL`; launchd restarted the runner. The restarted runner killed
  the stale VMM itself (`vmms_killed` 1). The run was aborted, and no grant came back.
- The source build in the build guest, its output extracted and re-staged as the pool account.

**The 3 not applicable:** per-VM cgroups (the VMM caps guest memory and vCPUs; the helper itself
has no hard cap), the jail and cgroup removal after the duplicate-label refusal (Linux jailer),
and the systemd crash variants.

**Not covered:** the package built by a development Hull, as there was no development Hull build
on the Mac.

**Found and fixed by the first runs** (`caf84e5`: 54/12/3; `93855f9`: 64/2/3):
- **The first VM on a pool account could fail to start.** `launchctl bootout` of an absent user
  domain creates it and tears it down asynchronously. A helper started in that window failed in
  Virtualization.framework ("Internal Virtualization error"; launchd: "Domain is tearing
  down"). An account with nothing running is now not booted out. After a real bootout the runner
  waits 0.5 s for launchd. That wait is a bound observed on this macOS, not a signal from
  launchd.
- **Building from source failed in system mode.** The stage worker walked directories with
  `O_RDONLY` on macOS, which the 0711 state directory refuses to the pool account. It now uses
  `O_SEARCH`. `e2e_process.sh` checks staging through a search-only directory.
- **Suite fixes:** the caller-identity helper's cwd, state directory and `HOME`; the daemon's
  pid from launchd rather than by name; a fatal signal now exits through the cleanup traps.

**Linux regression for the shared runner changes** (`main.c`, `confine.c`, `stage.c`, the CLI's
socket choice). The candidate `828acbe` ran the full Linux suite on both qualification hosts:
`RESTART=1 CRASH=1 REAPER=1 GUEST_EXIT=1 DUP_LABEL=1`, from fresh clones, under the default umask.

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| runner | `549ca274…` | `093399c5…` |
| CLI | `1e7807ce…` | `860780ea…` |
| Images | the 044ccab baseline (`rootfs.ext4` `de2e32d9…`) | the 044ccab baseline (`rootfs.ext4` `49564d1a…`) |
| KVM suite | **77 passed, 0 failed** | **77 passed, 0 failed** |
| `e2e_process.sh` | 42/42 | 42/42 |

The installed files and the qualification helper matched the clones byte for byte, and both trees
were clean after the runs. `make test` passed 23 tests on every host. On spark the first attempt
stopped in the image build (a package download got an empty reply from Launchpad), before
anything was installed; the rerun from a fresh clone is the result above. CI was green at
`828acbe`.

At this point the proposal's negative confinement checks from inside a helper had run only in the
step 0 spike. The qualification run below adds them to the suite.

### Qualification run (`057416f`)

The proposal (#6, "Qualification") requires, beyond the acceptance suite, negative checks from
inside a helper. `runner/tests/confine_probe.c` (`hull-vm-confine-probe`, a test program, never
installed) does them. With two runs live, `e2e_kvm.sh` starts it through the **installed**
wrapper, `hull-vm-sandbox`, exactly as the runner starts a helper: the same pool-account drop,
the same profile (with `HELPER` = the probe), the same limits. It runs as a spare pool account,
in a root of its own, so it is a second run trying to reach the first.

| | |
|---|---|
| Host | MacBook Pro, Apple M1 Max, macOS 26.6.2 |
| Source | branch `confine-checks` at `057416f` (`main` at `20ccd3c` plus the probe and reproducible macOS builds), a fresh clone from GitHub, built on the Mac; tree clean apart from the build outputs |
| Installed | `hull-vm-runner` `cd58e15d…`, `hull-vm-vz` `75fd3237…`, `hull-vm-sandbox` `51302ba3…`, `hull` `e955b5a9…`, e2fsprogs `mke2fs` `e95c5a40…` / `debugfs` `07077030…` |
| CLI, probe | `90ba0ef9…`, `f48fb474…` |
| Guest images | the arm64 set qualified at `044ccab`, verified against `pinned.sha256` at install |
| Run | `HV_TARGET=macos-system RESTART=1 CRASH=1 GUEST_EXIT=1 DUP_LABEL=1`, 2026-12-17 |
| Result | **92 passed, 0 failed, 3 not applicable** |

**The confinement checks (26).** Every live VMM is sandboxed (2 of 2, checked with
`sandbox_check`). The probe ran as pool uid 7102 (`_hullvm02`), sandboxed, while the runs held
7100 and 7101. Nothing was left running as 7102 afterwards. The error each denial returned
shows which layer stopped it:

| Probe | Result |
|---|---|
| its own root: write, list, bind `v.sock` (the probes can succeed) | allowed |
| another run's root: list | denied by the profile (`EPERM`) |
| another run's root: read `rootfs.ext4`, write a file; its `v.sock`, its `v.sock_1080` (the runner's broker listener) | denied by the pool account's permissions (`EACCES`) |
| a world-readable host file, `/etc/master.passwd`, writing in `/private/tmp`, the runner's API socket | denied by the profile |
| a live app's loopback port, outbound TCP and UDP, a TCP listener | denied by the profile |
| fork | denied by `RLIMIT_NPROC` 1 (`EAGAIN`) |
| `setuid(0)`, `seteuid(0)`, exec `/bin/sh` | denied |

Where the account's permissions or the process limit stop a probe first, the profile stops it
too: the same probe under the profile alone (`sandbox-exec`, as the desktop user, against
listeners in a directory that user owns) was denied on every line above. Unconfined, the same
probe was allowed on 14 of the 17 (all but `/etc/master.passwd`, `setuid(0)` and `seteuid(0)`), so the checks do detect a gap.

**The proposal's other items:**
- socket group and peer credentials, and the crash through launchd: passed, as in the 66/0/3
  run above;
- after the duplicate-label refusal, the VM's root is removed (the jail and cgroup check is
  N/A);
- the Linux suites: no runner source changed after the JSON fix (`7f73f06`, 77/77 on both
  hosts, below). `057416f` builds byte-identical Linux runners to that run's (`fbab5060…`,
  `d1b245bc…`; rebuilt on both hosts), so that result covers this commit.

**Reproducible macOS builds.** The run also found that no two macOS builds of the C binaries
matched: ld64's debug map records each object's path and modification time. `057416f` links
with `-oso_prefix` and `ZERO_AR_DATE=1`; the runner, the wrapper and the probe are now
byte-identical across rebuilds and checkout paths (the digests above came from a fresh clone,
and match a build in the working tree).

**Not covered, or limited:**
- the package built by a development Hull: no development Hull build on the Mac (covered on
  both Linux hosts);
- the helper's own memory and CPU are not capped (no cgroups); the runner logs this at startup.
  Guest memory and vCPUs are hard caps, set by the VMM;
- no per-run network namespace: the profile denies the helper all network access, and the guest
  has no NIC;
- the Virtualization XPC service is shared system code outside the sandbox (the same trust as
  KVM on Linux);
- one host and one macOS version. The install is for a single operator, with the pool size as
  the cap on concurrent VMs; it is not resource isolation between mutually untrusted tenants.

### Re-qualification at `77349d1`

**The fix** (branch `trusted-paths`, on top of the audit at `aa961d3`; one commit per finding):

| Finding | Commit | Change |
|---|---|---|
| H1 / G22 (high) | `1f4eb6f` | The macOS install moves to `/Library/Hull-VM`; the installer removes `/usr/local/lib/hull-vm` and checks that the launchd job and `/etc/hull-vm` no longer refer to it. In system mode, on both platforms, the runner refuses to start (`insecure_path`) unless every executable, image and configuration file it uses, its own binary included, and every directory on the way to each (before and after resolving links) is root-owned and not writable by group or others. `hull-vm-sandbox` checks its helper the same way. |
| L1 | `dd50a06` | A root dev runner with confinement reads guest output as the VM's account. |
| M1 / G20 | `d7839ea` | A VM's root is renamed into a root-only `.trash` and removed on a worker; teardown and slot release keep their order. |
| G21 | `dbf54a0` | The recovery record names the provider that placed the VM. |
| L3 | `1be865e` | Truncation checks in the `vz` driver. |
| | `77349d1` | The unit test's assertions that need a root-only checkout run only in one. |

**macOS.** Built on the Mac from a clean clone of `77349d1`; `make test` passed (6 + 2 + 25).
Both runs used `HV_TARGET=macos-system RESTART=1 CRASH=1 GUEST_EXIT=1 DUP_LABEL=1` against the
installed files:

| | |
|---|---|
| Host | MacBook Pro, Apple M1 Max, macOS 26.6.2 |
| Installed | `hull-vm-runner` `8668a4d4…`, `hull-vm-vz` `75fd3237…` (unchanged), `hull-vm-sandbox` `80dcb1d6…`, `hull` `e955b5a9…`, e2fsprogs `mke2fs` `e95c5a40…` / `debugfs` `07077030…`, all under `/Library/Hull-VM` (root:wheel 0755 on every directory) |
| CLI, probe | `5f46976a…`, `f48fb474…` |
| Guest images | the arm64 set qualified at `044ccab`, verified against `pinned.sha256` at install |
| Upgrade | the old layout installed from `aa961d3` (its build reproduced the `057416f` digests), then the `77349d1` installer run over it: **103 passed, 0 failed, 3 not applicable**. Afterwards `/usr/local/lib/hull-vm` was gone, and the launchd plist, `launchctl print` and `/etc/hull-vm` named only `/Library/Hull-VM` |
| Fresh install | uninstalled, then installed from scratch: **103 passed, 0 failed, 3 not applicable** (2026-12-17) |

The 103 are the 92 of the `057416f` run plus 11 new checks:
- **Trusted paths (8):** the installed runner checks a configuration whose verifier (`hull`) sits
  in each place below (`check-config`, `qual-dropin.sh trusted-paths`). It accepts the control (a
  root-only directory) and refuses, naming the culprit: a group-writable directory; a
  world-writable sticky directory, as `/tmp`; a directory a non-root user owns; the binary itself
  group-writable; a root-only path that links into a group-writable directory; the configuration
  file in a group-writable directory. The eighth check confirms all 7 cases ran.
- **The wrapper as a backstop (2):** the installed `hull-vm-sandbox` refuses a helper in a
  group-writable directory and one reached through a link into it (exit 125, nothing run).
- **Deferred removal (1):** after teardown, `.trash` is root:700 and empty.

The 3 not applicable are those of the `057416f` run (per-VM cgroups, the jail and cgroup check
after the duplicate-label refusal, the systemd crash variants).

**Linux.** The trusted-path check is shared code, so both hosts ran the full suite
(`RESTART=1 CRASH=1 REAPER=1 GUEST_EXIT=1 DUP_LABEL=1 HULL_DEV=1`) from fresh clones of
`77349d1`, under the default umask (0002):

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| Kernel | 7.2.15 | 7.0.0-1024-nvidia |
| runner | `f5b7202a…` | `e20df144…` |
| CLI | `1e7807ce…` (unchanged) | `860780ea…` (unchanged) |
| Images | the 044ccab baseline (`rootfs.ext4` `de2e32d9…`) | the 044ccab baseline (`rootfs.ext4` `49564d1a…`) |
| Firecracker | v1.18.0 | v1.18.0 |
| `make test` | 6 + 2 + 25 | 6 + 2 + 25 |
| KVM suite | **85 passed, 0 failed** | **85 passed, 0 failed** |
| `e2e_process.sh` | 42/42 | 42/42 |

The 85 are the earlier 77 plus the 8 trusted-path checks above, through `sudo -n` and the
root-owned `qual-dropin.sh`. The installed files and the qualification helpers matched the clones
byte for byte, and both trees were clean before and after the runs.

**Not covered, or limited:** as at `057416f` ("Qualification run", above), and:
- **ASan on macOS:** blocked by the start-up hang (above); the Linux ASan + UBSan results stand;
- C audit L2 (the helper's `sysctl-read`) is open, pending a spike;
- the trusted-path check runs at startup; a directory made unsafe while the runner runs is
  caught at the next start, not before.

## Fix: re-encoded JSON numbers keep their precision (`7f73f06`)

`hv_json_write_value` wrote every non-integer number through libhull's default double format,
which keeps 5 significant digits: a run record reloaded or recovered by the runner had its
`created` and `ready` times rounded to the nearest 100 000 seconds (`1797401235.723` became
`1.7974e+09`). It now writes the shortest of 15 to 17 significant digits that reads back to the
same value, and non-finite values as `null`. A unit test round-trips such a record.

The candidate `7f73f06` (the fix on top of `c7cea2f`) ran the full Linux suite on both
qualification hosts, from fresh clones, under the default umask:
`RESTART=1 CRASH=1 REAPER=1 GUEST_EXIT=1 DUP_LABEL=1`.

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| runner | `fbab5060…` | `d1b245bc…` |
| CLI | `1e7807ce…` (unchanged) | `860780ea…` (unchanged) |
| Images | the 044ccab baseline (`rootfs.ext4` `de2e32d9…`) | the 044ccab baseline (`rootfs.ext4` `49564d1a…`) |
| KVM suite | **77 passed, 0 failed** | **77 passed, 0 failed** |
| `e2e_process.sh` | 42/42 | 42/42 |

The installed files and the qualification helper matched the clones byte for byte, and both trees
were clean before and after the runs. `make test` passed 24 tests on every host. CI was green at
`7f73f06`. The macOS system install was not rerun for this change: the fix is in shared JSON
encoding, covered on macOS by `make test` and CI only.

## Release 0.4.0 (`a047b62`)

The first release with per-platform bundles and a one-line `install.sh`. The release workflow
built the bundles from the signed tag `v0.4.0` (`a047b62`, whose sources differ from the qualified
`77349d1` only in the version strings, the release machinery and docs) and made a draft. The
draft's own files were qualified before it was published: on each platform they were fetched from
the draft (`gh release download v0.4.0`), installed with the draft's `install.sh --from DIR
--trust WORK/trust.json`, compared byte for byte with the bundle, and run through the full suite
with the installed CLI and runner. The test scripts and sample came from a clean clone at the tag.
The published release is the same files: the public URLs were downloaded again after publishing
and matched `SHA256SUMS`.

| Asset | SHA-256 |
|---|---|
| `hull-vm-0.4.0-linux-x86_64.tar.gz` | `7b7376a24e8c8f96730f1df6534ddd44cc0299c9cd78feab1ffca32f61840e74` |
| `hull-vm-0.4.0-linux-aarch64.tar.gz` | `8a8dacc0ae179780564e4162aa98aadc5f9d8da84616995c3d9d6355da6e273c` |
| `hull-vm-0.4.0-darwin-arm64.tar.gz` | `45b2822076ecfb3697e20e5c062bc2d52859b2c500a6f2c10e1eb839c0fc0491` |
| `install.sh` | `33585edd06a85ab1f05850a3077213d47b3efffd6f44fbb9d251c7d6117ce444` |
| `SHA256SUMS` | `a5d3811bce8319d2fae7e17709ba06a74f9c66e9d053f2896e823b52ea25d02a` |

The bundles and `install.sh` carry GitHub build provenance (`gh attestation verify`). The guest
images, `hull`, Firecracker, the jailer, e2fsprogs, `hull-vm-vz` and `hull-vm-sandbox` are the
qualified `77349d1` files, byte for byte. The runner and CLI are new builds (the version string):

| | x86-64 (core-1) | ARM64 (spark-3eb0) | macOS ARM64 (M1 Max, 26.6.2) |
|---|---|---|---|
| runner | `124b75ee…` | `283773ea…` | `c975434b…` |
| CLI | `6d853020…` | `61a84d37…` | `fc0e0540…` |
| Same bytes from a local build of the tag | yes, both | no (toolchain differs) | no (toolchain differs) |
| Install | after `uninstall-system.sh` of the `77349d1` install | after `uninstall-system.sh` | after `packaging/macos/uninstall-system.sh` |
| Installed files = bundle | yes | yes | yes |
| Acceptance | KVM suite **85 passed, 0 failed** | KVM suite **85 passed, 0 failed** | **103 passed, 0 failed**, 3 not applicable |
| `e2e_process.sh` | 42/42 | 42/42 | |

Linux ran `RESTART=1 CRASH=1 REAPER=1 GUEST_EXIT=1 DUP_LABEL=1` with a development Hull; macOS ran
`HV_TARGET=macos-system RESTART=1 CRASH=1 GUEST_EXIT=1 DUP_LABEL=1` (the three checks not
applicable are the Linux cgroup and systemd ones). The trees were clean before and after.

The installer itself, beyond the install: on x86-64 and macOS a copy of the bundle with one byte
appended was refused before anything changed (exit 10, "nothing was installed"); on x86-64
`install.sh --uninstall` removed the service, `/usr/local/lib/hull-vm`, `/etc/hull-vm`, the CLI
and the group, and the suite then ran on a fresh reinstall.

After publishing, the public one-liner (`curl -fsSL …/releases/latest/download/install.sh | sudo
bash`) was run on the macOS host over the draft-installed 0.4.0: it downloaded the bundle, checked
its digest (`45b28220…`), replaced every installed file with the bundle's bytes (compared again
afterwards), kept the existing `/etc/hull-vm/trust.json` unchanged, and the runner came back on
0.4.0. It also printed the "add the signers you trust" hint although the kept trust file names
signers: a wording bug, fixed in `install.sh` after 0.4.0. The suite was not rerun after this
upgrade (the binaries are the ones that passed above).

**Not covered:** the `curl … | sudo bash` download on Linux; `--uninstall` on ARM64 and macOS; an
upgrade by `install.sh` over a Linux install.

## Hardening and the narrowed macOS sysctls (`1199d5b`)

The candidate `1199d5b6d3cbc7d701c15294e566c63ca6ce891f` (PR #20) is the compiler, linker and
systemd hardening (`bd80b23`, `49c4399`, `ecafa50`) with the macOS sysctl narrowing (C audit L2,
`f8cfcac`, `c052c92`, PR #19) merged in. It changes every runner binary and, through the hardened
init, both root filesystems on both architectures, so all three platforms were qualified again.

**The files qualified are CI's.** The release workflow built dev release `0.4.0-dev.bd76bcf`
(run 50319377639) from GitHub's merge ref for PR #20, `bd76bcf94454edf1ed73d553f986bf93d9916227`,
whose parents are main `49a1eb1` and the candidate. Main is an ancestor of the candidate, so the
two commits have the same tree (`12901000d81b80dd71cb912b1a32994766201667`): the bundles were
built from the candidate's sources. A pinned build of `1199d5b` (`build-linux.sh` on each Linux
host, `build-macos.sh` on the Mac) gave CI's runner and CLI byte for byte on all three.

| Asset | SHA-256 |
|---|---|
| `hull-vm-0.4.0-dev.bd76bcf-linux-x86_64.tar.gz` | `da9e8fbae2725a703b865f559276ec25b9d3363496ee65cdc2c5d6a153fa27d4` |
| `hull-vm-0.4.0-dev.bd76bcf-linux-aarch64.tar.gz` | `313eb5296965e0a3e386035373976a8a85e3e6336fe72b366a9ae706e1368e4e` |
| `hull-vm-0.4.0-dev.bd76bcf-darwin-arm64.tar.gz` | `30580c2eb39614e7a34c0b697dad62ab0006e7870ce46906e637264820f90b8e` |
| `install.sh` | `673ea8f993fe1664d456559e3e6328fc6d3c5cd9dbd591677046694311d6f620` |
| `SHA256SUMS` | `1c6bf940105e4f64704bcb533db3d83fb723e3c112e29df37edf6b3d9fd9033d` |

| File | x86-64 | ARM64 | macOS ARM64 |
|---|---|---|---|
| runner | `d180ae5c5c36fa502604e22b6024c1e42e7f5b69bbd95f445f1bbb6b1c932a66` | `1c4a9ac35767e278ec9d165f807e8dc7e940578247e877e2a5872e42b0ae8bda` | `6991a5fd5b940220160f792e56c8c71310880125c897e58f0b192d6471f1c2cc` |
| CLI (unchanged since the toolchain pin) | `d335521161ff75841085602ab8d0d9e15736b061a1ebaabb59201a989c7e9163` | `61a84d37c0955d544ae13f624a7445f0dfdc0da6c4d4ad3b074def845726420c` | `f01f937a7b1bc0ed294ca1d5725ad181e21c41f266d8ea6a6828dcdf2c7e2c34` |
| `rootfs.ext4` | `bc8391206c7821faf199da3b89e4ae0d59af50cc4ce23fdd90076205feca4565` | `fa4634ba741b661feac20f09ba6b56250cc769f30f2d6d5b4d5ec057c3b81480` | the ARM64 file |
| `build-rootfs.ext4` | `ffa86f44ce6415b49daa089d6c3498c0784020aafeb7e4a0473b7ad90f559264` | `c86079b02bf86e8cae6022c7bbb170b50dd6447c148eb07390f7c002ea93cd35` | the ARM64 file |
| `hull-vm-sandbox` | | | `7e5c5e6ed0b75ef6593fe276beb1029340c14b9dcee408cc2989684ff8486065` (L2) |
| `hull-vm-vz` (unchanged) | | | `c8a664e1d62beaaeff290d3120dc9fcd1d95e861b8b8c2939c61afa7053749a0` |
| `mke2fs` / `debugfs` | | | `177361865af53da6ccd781851a9a08ec754fbb65a034354f743791d2f8fb0ae1` / `713851c58349cab388bbabf8948d22f8a8b5c48d748c339710f32b2eb78ede58` |

`vmlinux`, Firecracker, the jailer and `hull` are unchanged. `check-hardening.sh` passed on
both Linux runners and CLIs and on both inits (x86-64: IBT and SHSTK; ARM64: no BTI, see
docs/security.md).

**Staging.** Everything root ran was first copied into a root-owned directory whose ancestors
only root can write (`/usr/local/lib/hull-vm-stage/` on Linux, `/Library/Hull-VM-Qual/` on
macOS) and checked there against the full digests above, written into the commands rather
than read from the copied `SHA256SUMS`: the installer, the bundle and the trust file; on
macOS also the suite and `qual-dropin.sh` (a `git archive` of `1199d5b`, `8cd0a55c…`) and the
confinement probe (`4b8123b2…`, from the pinned Mac build). The macOS suite ran as root with
`PATH=/usr/bin:/bin:/usr/sbin:/sbin`. Its work directory stays the operator's (the CLI runs as
SUDO_USER from it); root executes nothing from it. On Linux the suite runs as the user and
reaches root only through the root-owned copies of `qual-dropin.sh` and the uninstaller, which
matched the candidate.

| | x86-64 (core-1) | ARM64 (spark-3eb0) | macOS ARM64 (M1 Max, 26.6.2) |
|---|---|---|---|
| Install | `install.sh --from` over the 0.4.0 install (an upgrade) | upgrade over 0.4.0, then `--uninstall` (no files, unit or group left), then a fresh install | `--uninstall` of 0.4.0 (no files, LaunchDaemon, pool accounts or group left), then a fresh install |
| Installed files = bundle | yes (11 files) | yes (11 files) | yes (runner, helpers, CLI, `hull`, e2fsprogs, uninstaller, images, trust file) |
| Acceptance | KVM suite **85 passed, 0 failed** | KVM suite **85 passed, 0 failed** | **105 passed, 0 failed**, 3 not applicable; exit status 0 |
| `e2e_process.sh` | 42/42 | 42/42 | |

Linux ran `RESTART=1 CRASH=1 REAPER=1 GUEST_EXIT=1 DUP_LABEL=1` with a development Hull
against the hardened unit (`NoNewPrivileges=yes`, the syscall deny list, the address families
and the bounding set active; `systemd-analyze security`: 5.4). The unit's journal from the
install to the end of the suite shows no SIGSYS, seccomp or status=31 line on either host;
the only abnormal exits are the two SIGKILLs the CRASH checks send. The kernel's seccomp
audit records were not read (they need root). macOS ran `HV_TARGET=macos-system RESTART=1
CRASH=1 GUEST_EXIT=1 DUP_LABEL=1`; the confinement probe's new checks passed: `kern.hv_support`
readable, `kern.proc` (every host process) denied. The clean clones were unchanged before and
after.

This round closes two of the installer gaps left by 0.4.0: an upgrade by `install.sh` over a
Linux install, and `--uninstall` on ARM64 and macOS.

**Not qualification evidence:** the published-URL install (`curl … | sudo bash`). Dev releases
are not published; it is a smoke test after the next release is published, on Linux too.

The merged tree adds only this record, the audit note, and the comments in the two Linux pin
files, which are not shipped. `packaging/macos/pinned.sha256` ships in the macOS bundle, so it
is left as qualified, including its "pending that record" comment line; the next change to
that file updates it.

## Release 0.5.0 (`4878ac2`)

The release workflow built the bundles from the signed tag `v0.5.0`
(`4878ac25430339a5fbb1969c4f161204f7d75362`, which is main) and made a draft. The tag's sources
differ from the qualified `1199d5b` only in the version strings (`cli/app.ts`,
`runner/src/hv.h`), the changelog, docs, and a comment in `packaging/macos/pinned.sha256`.
The draft's own files were qualified before it was published, staged and checked as in the
round above: copied into a root-owned directory, checked there against the full digests below,
installed with the draft's `install.sh --from DIR --trust WORK/trust.json` over the qualified dev
install (an upgrade on every platform), compared byte for byte with the bundle, and run through
the full suite. The suite, `qual-dropin.sh` and the sample came from the tag.

| Asset | SHA-256 |
|---|---|
| `hull-vm-0.5.0-linux-x86_64.tar.gz` | `eb340c4cc316361e85d3549deac5fe5f0190d817e3e076c9eef52b6ba0229704` |
| `hull-vm-0.5.0-linux-aarch64.tar.gz` | `f13ebd734255b0e3eb94f164fa106c4e51dd79e16b006f737a6b2219d35c3d43` |
| `hull-vm-0.5.0-darwin-arm64.tar.gz` | `bcb0d5be342233c8f5d3729fede14d77492d8f2ff628dd36f5b39dfbf419acfd` |
| `install.sh` | `8f7323b084e1fba4b0d44dbf38e0ac8a40204601071c49c89665e66d109afa52` |
| `SHA256SUMS` | `4e954b8de40c446d75ad428f93458b8cdb536cd9835ce5eb271e256465707c69` |

All five carry GitHub build provenance (`gh attestation verify`). The guest images, `hull`,
Firecracker, the jailer, e2fsprogs, `hull-vm-vz` and `hull-vm-sandbox` are the `1199d5b` files,
byte for byte. The runner and CLI are new builds (the version string); a pinned build of the tag
on each platform gave the same bytes:

| | x86-64 (core-1) | ARM64 (spark-3eb0) | macOS ARM64 (M1 Max, 26.6.2) |
|---|---|---|---|
| runner | `1e7817a3c66e4f94b8f57b7f54a5aa5b58739320ca5f48dde98942b594bb4143` | `5e0d86b0b7c30a57cc2598948977bdbdd332ff93bcce38787162b18a6dd70a5a` | `43996af7a8848ea7df1df75372a0384a28db12067ee562ad77c95bd6554b5118` |
| CLI | `5a6193e4b838269c4e617cfac9f318fd9f2f11590ec0ed475aee6f921d7022c6` | `47d5a9ee069eca268c3be11c5b9869bfae785fb7504cd64db170460fa384b0c7` | `7382f625408d249124dcab4f17383f7911a504c6ef27ecda09fe3a64200fdb8b` |
| Installed files = bundle | yes | yes | yes (13 files, the trust file included) |
| Acceptance | KVM suite **85 passed, 0 failed** | KVM suite **85 passed, 0 failed** | **105 passed, 0 failed**, 3 not applicable; exit status 0 |
| `e2e_process.sh` | 42/42 | 42/42 | |

Linux ran `RESTART=1 CRASH=1 REAPER=1 GUEST_EXIT=1 DUP_LABEL=1` with a development Hull, under
the hardened unit: the unit's journal from the install on shows no SIGSYS or seccomp line (only
the two SIGKILLs of the CRASH checks), and the kernel log has no seccomp audit record (type
1326) on either host. macOS ran `HV_TARGET=macos-system RESTART=1 CRASH=1 GUEST_EXIT=1
DUP_LABEL=1` with root's `PATH` limited to the system directories. The clean clones were
unchanged before and after.

Published on 2026-12-18 unchanged: the public URLs, `releases/latest/download/install.sh`
included, were downloaded again afterwards and are the files above, byte for byte.

**Not qualification evidence:** the published-URL install (`curl -fsSL …/releases/latest/download/install.sh
| sudo bash`), a smoke test after publication, on Linux too.

## The qualification account and its root door (`11836d9`, by hand on core-1)

Step 2 of the [automation proposal](proposals/2026-12-18-kvm-qualification-automation.md): the
0.5.0 release re-installed and re-qualified on core-1 entirely as the unprivileged account
`hvqual`, whose only root access is `qual-root` (`sudo -n`, one rule). Nothing was triggered
from GitHub. This qualifies the method, not a new release: the bundle is 0.5.0's, byte for byte.

The operator's one-time setup ran `packaging/qual/setup-host.sh` as root from a root-owned copy
of `11836d9` (a `git archive`, checked by full digest before it was extracted). It installed:

| File in `/usr/local/lib/hull-vm-qual/` | SHA-256 |
|---|---|
| `qual-root` | `d02a5f6fe9039ffc70a2115a1c65c4238b468075e5552c75f9f39dfd0a607c7c` |
| `qual-dropin.sh` | `a4b1320740b23c0192cd372f495b61a2aa4abf85d1c8fe4cddd5e644804c67e7` |
| `gh` 2.106.1 (from the release tarball pinned in `gh.lock`) | `d7c84653fee9e492ca7da25ba8619635e9d7b6d6d7ce3f1f0e0dea67bb61675c` |

`hvqual`: password locked; groups `hvqual` and `hull-vm` only (no `sudo`, `docker` or `adm`).
As `hvqual`, from the `11836d9` tree:

- `qual-root stage` copied the 0.5.0 files in as `hvqual` and verified them in its root-owned
  stage: both `install.sh` (`8f7323b0…`) and `hull-vm-0.5.0-linux-x86_64.tar.gz` (`eb340c4c…`)
  attested by `release.yml` from `refs/tags/v0.5.0`, both matching `SHA256SUMS` (`4e954b8d…`),
  and the bundle the digest `install.sh` embeds;
- `qual-root install` installed it; all 11 installed files equal the bundle's;
- the KVM suite with `QUAL_ROOT=` (every root step through the wrapper, the caller-identity
  checks through `qual-root as` instead of Docker), `RESTART=1 CRASH=1 REAPER=1 GUEST_EXIT=1
  DUP_LABEL=1` and a development Hull: **85 passed, 0 failed**, the same as 0.5.0's manual record;
- no SIGSYS or seccomp line in the unit's journal since the install, and no seccomp audit record
  in the kernel log.

Three faults in the new pieces were found and fixed on the way, each before this run:
`SETUP_ONLY` built nothing under the account's umask 002 and said nothing (the suite now sets
`umask 022`, closes stdin, and fails setup when a package is missing); and `qual-root as` ran the
CLI from the caller's unreadable working directory and, for a uid with no user record, without a
home (it now runs from `/` with `HOME=/`).

## First automated run: 0.5.0 re-qualified by `kvm-qual` on core-1 (`500277d`)

Step 3 of the [automation proposal](proposals/2026-12-18-kvm-qualification-automation.md):
[run 50492948952](https://github.com/artalis-io/hull-vm/actions/runs/50492948952), dispatched on
`main` at `500277d` for the v0.5.0 tag's release run
([50374872588](https://github.com/artalis-io/hull-vm/actions/runs/50374872588), `4878ac2`).

- The job waited for the `kvm-qualification` environment's required reviewer. Only after the
  approval did the minter on core-1 find the queued job, check it (`kvm-qual.yml` on `main`,
  `workflow_dispatch`, this repository), register one-time runner 21 for that run's label, and
  confirm the runner took that job. When the job ended, the minter deregistered the runner and
  removed its home, and no `hvqual` process was left.
- The public job log names the runner `kvmq-kvm-x86_64-50492948952-1-a59c106a` and the machine
  `localhost`. It contains no host name, account name or home path.
- The job ran as `hvqual`, root only through `qual-root`. The suite came from `500277d`, because
  0.5.0's own suite predates the `QUAL_ROOT=` mode; the binaries are the attested bundle's.

The job's summary:

| | |
|---|---|
| Attestation | both files by `release.yml` from `refs/tags/v0.5.0` |
| `install.sh` | `8f7323b084e1fba4b0d44dbf38e0ac8a40204601071c49c89665e66d109afa52` |
| `SHA256SUMS` | `4e954b8de40c446d75ad428f93458b8cdb536cd9835ce5eb271e256465707c69` |
| `hull-vm-0.5.0-linux-x86_64.tar.gz` | `eb340c4cc316361e85d3549deac5fe5f0190d817e3e076c9eef52b6ba0229704` |
| Installed files = bundle | 11 of 11 |
| Installed runner / CLI | `1e7817a3…` / `5a6193e4…`, as in 0.5.0's record |
| Development Hull | v0.30.3 (`45544e3b`), built on the host |
| KVM suite (`RESTART CRASH REAPER GUEST_EXIT DUP_LABEL`, development Hull) | **85 passed, 0 failed**, 0 not applicable |
| Syscall denials since the install | unit journal 0, kernel seccomp audit records 0 |

This matches 0.5.0's manual record. The full logs are on the host, in the run's evidence directory.

## Both Linux hosts: 0.5.0 re-qualified by `kvm-qual` (`b898b91`)

Step 4 of the [automation proposal](proposals/2026-12-18-kvm-qualification-automation.md):
[run 50502605313](https://github.com/artalis-io/hull-vm/actions/runs/50502605313), dispatched on
`main` at `b898b91` for the v0.5.0 tag's release run (50374872588, `4878ac2`). One approval in the
`kvm-qualification` environment released both host jobs. Each host's minter registered a
one-time runner for its own job (x86-64 runner 22, ARM64 runner 23) and confirmed it took that
job. Afterwards no runner remained registered on the repository. On both hosts, the job unit had
ended, no `hvqual` process was left, and the runner's home was gone. The public log reports both
machines as `localhost` and contains no host name, account or home path. The suite came from
`b898b91` (0.5.0's suite predates the `QUAL_ROOT=` mode); the binaries are the attested bundles'.

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| Kernel | 7.2.15 | 7.0.0 |
| Attestation | `release.yml`, `refs/tags/v0.5.0` | `release.yml`, `refs/tags/v0.5.0` |
| Bundle | `eb340c4cc316361e85d3549deac5fe5f0190d817e3e076c9eef52b6ba0229704` | `f13ebd734255b0e3eb94f164fa106c4e51dd79e16b006f737a6b2219d35c3d43` |
| `install.sh`, `SHA256SUMS` | `8f7323b0…`, `4e954b8d…` | `8f7323b0…`, `4e954b8d…` |
| Installed files = bundle | 11 of 11 | 11 of 11 |
| Installed runner | `1e7817a3…` | `5e0d86b0…` |
| Installed CLI | `5a6193e4…` | `47d5a9ee…` |
| KVM suite (every hook, development Hull v0.30.3 built on the host) | **85 passed, 0 failed** | **85 passed, 0 failed** |
| Syscall denials since the install | journal 0, kernel 0 | journal 0, kernel 0 |

This matches 0.5.0's manual record on both hosts. The Linux KVM qualification is now automated.
macOS stays manual (proposal §6).

## Root parses no `package.sig` when signing a build (#31, `9e23eb0`)

Step 0 of the [privilege-split proposal](proposals/2026-12-19-runner-privilege-split.md): the
build's re-sign reuses the unsigned document the helper uid parsed at extraction, bound to the
extracted files by digest, so root no longer parses guest output while signing.
[Run 50521508057](https://github.com/artalis-io/hull-vm/actions/runs/50521508057) qualified
the attested candidate from `refs/heads/sign-work-unprivileged` (release run 50508004501), with
the candidate's own suite, before the merge (`79b12fd`).

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| Version | `0.5.0-dev.9e23eb0` | `0.5.0-dev.9e23eb0` |
| Attestation | `release.yml`, `refs/heads/sign-work-unprivileged` | `release.yml`, `refs/heads/sign-work-unprivileged` |
| Bundle | `64ceb79e96eec10fe83617d34e5f9bf6e69d457d14693db75f949062de2bcdb0` | `93c07afe0d12b9c990e0191501b2e1128323f766955928e45c1e371cc140d3d5` |
| `install.sh`, `SHA256SUMS` | `5462bf97…`, `313c9c45…` | `5462bf97…`, `313c9c45…` |
| Installed files = bundle | 11 of 11 | 11 of 11 |
| Installed runner | `c1475aaf…` | `feabeeb2…` |
| Installed CLI | `5a6193e4…` | `47d5a9ee…` |
| KVM suite (every hook, development Hull v0.30.3 built on the host) | **85 passed, 0 failed**, 0 not applicable | **85 passed, 0 failed**, 0 not applicable |
| Syscall denials since the install | journal 0, kernel 0 | journal 0, kernel 0 |

## The core reaches privileged operations only through `priv.c` (#32, `74d029b`)

Step 2 of the [privilege-split proposal](proposals/2026-12-19-runner-privilege-split.md), in
process: the core holds a slot-and-generation reference to each VM, the privileged side holds
the VM and chooses each helper's identity, and the stage worker reads its path from stdin.
`runner/tests/check_priv_boundary.sh` keeps the core's files off privileged calls.

The first candidate, `1ea3152` ([run 50540565198](https://github.com/artalis-io/hull-vm/actions/runs/50540565198)),
failed one check on both hosts: **84 passed, 1 failed** ("grants after restart":
`run_not_found`). `finalize()` removes the VM, then persists the run; the removed reference had
no backend record, so every finished run's `state.json` held `"backend":"slot":-1`, and after a
restart the runner could not load those runs. e2e_process never parsed those files. `74d029b`
keeps the record in the core, taken once prepare or start has finished, and e2e_process now
checks that every run's `state.json` parses. That result is void; the fix was qualified below.

[Run 50544056892](https://github.com/artalis-io/hull-vm/actions/runs/50544056892) qualified the
attested candidate from `refs/heads/priv-interface` (release run 50542933624), with the
candidate's own suite, before the merge (`d9ef7eb`).

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| Version | `0.5.0-dev.74d029b` | `0.5.0-dev.74d029b` |
| Attestation | `release.yml`, `refs/heads/priv-interface` | `release.yml`, `refs/heads/priv-interface` |
| Bundle | `0a8beba51eb9b7aac101a17f11877d6fee4561b99c76203e1e6a793c13ace17e` | `21dd1e406c133ab01fa80b52b7a10d83552f2201093294487a2bf1d9b0236676` |
| `install.sh`, `SHA256SUMS` | `273bcda7…`, `dbbebb1b…` | `273bcda7…`, `dbbebb1b…` |
| Installed files = bundle | 11 of 11 | 11 of 11 |
| Installed runner | `fbd8b631…` | `80c409be…` |
| Installed CLI | `5a6193e4…` | `47d5a9ee…` |
| KVM suite (every hook, development Hull v0.30.3 built on the host) | **85 passed, 0 failed**, 0 not applicable | **85 passed, 0 failed**, 0 not applicable |
| Syscall denials since the install | journal 0, kernel 0 | journal 0, kernel 0 |

## `hull-vm-jobs/1` capabilities, operations and inputs (#35, `6e2e028`)

The first guest-jobs change ([docs/jobs.md](jobs.md)). The new API and its restart behaviour
are covered by the process suite. This run checks that the shared privileged staging path,
now with caps enforced by the reading side (`hv_copy_in_capped`), still works in the installed
KVM configuration. [Run 50554489338](https://github.com/artalis-io/hull-vm/actions/runs/50554489338)
qualified the attested candidate from `refs/heads/jobs-v1` (release run 50553390147), with the
candidate's own suite, before the merge (`34a29cf`).

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| Version | `0.5.0-dev.6e2e028` | `0.5.0-dev.6e2e028` |
| Attestation | `release.yml`, `refs/heads/jobs-v1` | `release.yml`, `refs/heads/jobs-v1` |
| Bundle | `b7fa7218405f8f465b327693e4e74e9b65c6c1e269a62de995d7ce128a30ec94` | `63beb04cd87b68d212f115cc31d2c612e02ce7e7f0ae57b8c9cb3b3c32b68dcb` |
| `install.sh`, `SHA256SUMS` | `8d704132…`, `c4545ed4…` | `8d704132…`, `c4545ed4…` |
| Installed files = bundle | 11 of 11 | 11 of 11 |
| Installed runner | `1470c6db…` | `2eb2f512…` |
| Installed CLI | `5a6193e4…` | `47d5a9ee…` |
| KVM suite (every hook, development Hull v0.30.3 built on the host) | **85 passed, 0 failed**, 0 not applicable | **85 passed, 0 failed**, 0 not applicable |
| Syscall denials since the install | journal 0, kernel 0 | journal 0, kernel 0 |

## `hull-vm-jobs/1` jobs (#37, `de4fc8e`)

The second guest-jobs change ([docs/jobs.md](jobs.md)): `POST /v1/jobs` with the J2–J5
journal and restart recovery, cancel, and delete with a receipt. Jobs run on the process
backend only and are refused on guest_vm hosts (`unsupported_profile`), so the process suite
covers them. This run checks that the shared runner paths they touch (slot allocation, the
manager's recovery and shutdown, the operation records) still work in the installed KVM
configuration. [Run 50599820749](https://github.com/artalis-io/hull-vm/actions/runs/50599820749)
qualified the attested candidate from `refs/heads/jobs-run` (release run 50598755994), with the
candidate's own suite, before the merge (`7bdab5d`).

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| Version | `0.5.0-dev.de4fc8e` | `0.5.0-dev.de4fc8e` |
| Attestation | `release.yml`, `refs/heads/jobs-run` | `release.yml`, `refs/heads/jobs-run` |
| Bundle | `f19f86f2d6e0a54f817c18c9932dc5caca7f05fa0e749e96aeb6ad8f88bf8693` | `ad262b6674342a399462980b1b3279c3ba9c7884d5552f93f52af812064db939` |
| `install.sh`, `SHA256SUMS` | `59c9a388…`, `0aa55e41…` | `59c9a388…`, `0aa55e41…` |
| Installed files = bundle | 11 of 11 | 11 of 11 |
| Installed runner | `10cb8d38…` | `cd429ef8…` |
| Installed CLI | `5a6193e4…` | `47d5a9ee…` |
| KVM suite (every hook, development Hull v0.30.3 built on the host) | **85 passed, 0 failed**, 0 not applicable | **85 passed, 0 failed**, 0 not applicable |
| Syscall denials since the install | journal 0, kernel 0 | journal 0, kernel 0 |

## `hull-vm-jobs/1` job output (#39, `175da65`)

The third guest-jobs change ([docs/jobs.md](jobs.md) "Output"): a job's stdout and stderr
come in on guest-initiated ports 1101 and 1102. Each stream is kept in a spool with its own cap,
the first recorded stop wins, and `GET /v1/jobs/{j}/output/{stream}` reads by offset. Jobs
still run on the process backend only, so the process suite covers the output paths. This run
checks that the shared runner paths they touch (the job step's streams, `hv_base64`, the job
manager's stop and cleanup) leave the installed KVM configuration working.
[Run 50667268484](https://github.com/artalis-io/hull-vm/actions/runs/50667268484) qualified the
attested candidate from `refs/heads/jobs-streams` (release run 50664762761), with the
candidate's own suite, before the merge (`dcc2f63`).

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| Version | `0.5.0-dev.175da65` | `0.5.0-dev.175da65` |
| Attestation | `release.yml`, `refs/heads/jobs-streams` | `release.yml`, `refs/heads/jobs-streams` |
| Bundle | `e1be2292eb9b208644b0f97ddc3ba53ca06b4841b70defb5e8395e214b151024` | `86455f328f365360a82c8666242d83fefd04c197a1035a57c0641d80a9e2ff7f` |
| `install.sh`, `SHA256SUMS` | `91d9f949…`, `0d08cdf3…` | `91d9f949…`, `0d08cdf3…` |
| Installed files = bundle | 11 of 11 | 11 of 11 |
| Installed runner | `1e75eb33…` | `42881ffe…` |
| Installed CLI | `5a6193e4…` | `47d5a9ee…` |
| KVM suite (every hook, development Hull v0.30.3 built on the host) | **85 passed, 0 failed**, 0 not applicable | **85 passed, 0 failed**, 0 not applicable |
| Syscall denials since the install | journal 0, kernel 0 | journal 0, kernel 0 |

## `hull-vm-jobs/1` job events (#41, `6ffe81f`)

The fourth guest-jobs change ([docs/jobs.md](jobs.md) "Events"):
`GET /v1/jobs/{j}/events?after=N&wait_ms=W`.
- Each job has a fixed-record event log with dense seqs: states, output that names ranges of
  the spools, and exactly one end.
- Waits use long-poll, with at most 64 held.
- Recovery ends the events of a job that was live at a crash.

What is qualified where:
- **Job-event behaviour: on the process backend.** Jobs run only there until phase C. The
  process suite (`e2e_process.sh`, "job events", hosted CI including ASan/UBSan on both Linux
  architectures) covers it. That includes the replay, cross-interface, saturation, descriptor
  and recovery-idempotence checks asked for before the merge.
- **The installed shared runner paths: on KVM.** These are the jobs module's timers, suspended
  replies and recovery, in the installed configuration. The run below covers them. It does not
  run a job in a real guest.
[Run 50682956276](https://github.com/artalis-io/hull-vm/actions/runs/50682956276) qualified the
attested candidate from `refs/heads/jobs-events` (release run 50677228180), with the
candidate's own suite, before the merge (`a3b2820`, on Mark's sign-off).

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| Version | `0.5.0-dev.6ffe81f` | `0.5.0-dev.6ffe81f` |
| Attestation | `release.yml`, `refs/heads/jobs-events` | `release.yml`, `refs/heads/jobs-events` |
| Bundle | `7884a937200c72d7d8cb81b1cb8bfb5170fcc006ede327b5a46feefab2475216` | `ab2a3d4833f4135ec5a6c6ca9325db1522320b4d22a053017cbf2ef432e94e3d` |
| `install.sh`, `SHA256SUMS` | `a370dbc1…`, `a660a158…` | `a370dbc1…`, `a660a158…` |
| Installed files = bundle | 11 of 11 | 11 of 11 |
| Installed runner | `52e608fc…` | `4aaa0055…` |
| Installed CLI | `5a6193e4…` | `47d5a9ee…` |
| KVM suite (every hook, development Hull v0.30.3 built on the host) | **85 passed, 0 failed**, 0 not applicable | **85 passed, 0 failed**, 0 not applicable |
| Syscall denials since the install | journal 0, kernel 0 | journal 0, kernel 0 |

## `hull-vm-jobs/1` job artifacts (#43, `f140834`)

The fifth guest-jobs change ([docs/jobs.md](jobs.md) "Artifacts"):
`GET /v1/jobs/{j}/artifacts/{name}`.
- A job whose program ends on its own (exited or signalled), declared exports, and had no stop
  recorded enters the new non-terminal state `exporting`. Its outcome is decided before that.
- Each export is extracted in order, capped by the remaining `export_bytes`. It ends as
  `exported` (with its size and SHA-256), `missing`, or `refused` (`not_a_file`,
  `export_bytes` or `unreadable`).
- Recovery treats `exporting` like running: it reads the result and collects the exports again
  from scratch.
- The process backend's extractor walks the path one component at a time with `O_NOFOLLOW`, so
  links are refused.

What is qualified where:
- **Artifact behaviour: on the process backend.** Jobs run only there until phase C. The
  process suite (`e2e_process.sh`, "artifacts" and crash (c), hosted CI including ASan/UBSan on
  both Linux architectures) covers it.
- **The installed shared runner paths: on KVM.** These are the jobs module's export worker,
  recovery and the artifact route, in the installed configuration. The run below covers them.
  It does not run a job in a real guest.
- **Not yet qualified: guest exports from an ext4 drive.** Before real guests export, the
  ext4 extractor must refuse links, directories and devices and quote paths (phase C). Until
  then jobs stay refused on KVM hosts (`unsupported_profile`).
[Run 50893225838](https://github.com/artalis-io/hull-vm/actions/runs/50893225838) qualified the
attested candidate from `refs/heads/jobs-artifacts` (release run 50889217799), with the
candidate's own suite, before the merge (`f97e8d1`, on Mark's sign-off).

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| Version | `0.5.0-dev.f140834` | `0.5.0-dev.f140834` |
| Attestation | `release.yml`, `refs/heads/jobs-artifacts` | `release.yml`, `refs/heads/jobs-artifacts` |
| Bundle | `841bd124074d3518e01b0ea81f92f16ebeb33fdafa87e6f4ad42e6c835f4f635` | `24192cf37a235d04d0a94141e18c43f7fd389f840df6da65921675c751865cc3` |
| `install.sh`, `SHA256SUMS` | `a96f1baa…`, `f74e118c…` | `a96f1baa…`, `f74e118c…` |
| Installed files = bundle | 11 of 11 | 11 of 11 |
| Installed runner | `12d86660…` | `e94835e9…` |
| Installed CLI | `5a6193e4…` | `47d5a9ee…` |
| KVM suite (every hook, development Hull v0.30.3 built on the host) | **85 passed, 0 failed**, 0 not applicable | **85 passed, 0 failed**, 0 not applicable |
| Syscall denials since the install | journal 0, kernel 0 | journal 0, kernel 0 |

## The ext4 extractor refuses links, directories and devices (#45, `a09110e`)

The first phase C change ([docs/architecture.md](architecture.md) §2.5, `disk_ext4.c`, used by
Firecracker and VZ):
- Each file is looked up one path component at a time with `debugfs stat`. Every component on
  the way must be a directory and the file a regular file; a link, a directory, a device or a
  FIFO is `extract_not_file`.
- A file over its cap is `extract_over_cap` before any byte is written. It is then dumped by
  inode number. Paths are double-quoted for debugfs, and control characters and `.`, `..` or
  empty components are refused.
- The drive goes back into the jail after each extraction, so a job can read its result and
  then each export.

What is qualified where:
- **The extractor's refusals: in hosted CI.** The unit test
  `ext4.extract_refuses_links_dirs_and_devices` runs the real extractor on an ext4 image with
  links, directories, devices and a FIFO, on both Linux architectures, including ASan/UBSan.
- **The build path through the new extractor: on KVM.** The run below builds the sample in a
  real build guest, extracts `result.json`, `app` and `package.sig`, signs and launches it, and
  checks that the build's intermediates and the jails are removed.
- **Not yet qualified: job exports from a real guest.** Jobs stay refused on KVM hosts
  (`unsupported_profile`) until the guest init has a job mode.
[Run 51223453561](https://github.com/artalis-io/hull-vm/actions/runs/51223453561) qualified the
attested candidate from `refs/heads/ext4-extract-safe` (release run 51092111789), with the
candidate's own suite, before the merge (`0ae9afa`, on Mark's sign-off).

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| Version | `0.5.0-dev.a09110e` | `0.5.0-dev.a09110e` |
| Attestation | `release.yml`, `refs/heads/ext4-extract-safe` | `release.yml`, `refs/heads/ext4-extract-safe` |
| Bundle | `d9d838f125cfbf2c17047ec219ab4cfe41d3203229851a05f59ade4e98dbed8e` | `5e1ea1883288a2ff5d0b67b0dd615694a149f9d66358587002fb0fc5aede3580` |
| `install.sh`, `SHA256SUMS` | `17b4b730…`, `89399823…` | `17b4b730…`, `89399823…` |
| Installed files = bundle | 11 of 11 | 11 of 11 |
| Installed runner | `637f5ec3…` | `10424770…` |
| Installed CLI | `5a6193e4…` | `47d5a9ee…` |
| KVM suite (every hook, development Hull v0.30.3 built on the host) | **85 passed, 0 failed**, 0 not applicable | **85 passed, 0 failed**, 0 not applicable |
| Syscall denials since the install | journal 0, kernel 0 | journal 0, kernel 0 |

## Guest init job mode; jobs on Firecracker (#47, `f899ed1`)

The second phase C change: real job guests on KVM ([docs/jobs.md](jobs.md)).
- **Guest init:** with `hullvm.mode=job`, the init boots from the build image. It mounts `src`
  read-only at `/src` and `out` at `/out`, and runs the job steps as uid 1000. The steps connect
  stdout and stderr to host ports 1101 and 1102 before anything runs, copy `/src` to
  `/out/work`, and run `hull test|build .` there. They write `result.json` last, then the guest
  powers off.
- **Runner:** each backend declares whether it runs jobs (`HvBackend.jobs`). The process double
  and Firecracker do; VZ still refuses with `unsupported_profile`.
- **Images:** both root filesystems change with the init. They were built from `dd2b25a` and
  pinned in `2251f3f` (x86-64 `rootfs.ext4` `a51beb94…`, `build-rootfs.ext4` `d8d4aad5…`;
  aarch64 and the macOS set `0b8565c0…`, `8b1f1c38…`). The candidate's release run passed its
  pin check.
- **Fix found by the first KVM run:** the runner's umask (077) left `jobs/` and `inputs/` at
  0700. The extractor runs as the VM's slot uid, so it could not reach the drive in
  `jobs/<id>/`, and every job ended `aborted` with `no_result`.
  [Run 51482213107](https://github.com/artalis-io/hull-vm/actions/runs/51482213107) on
  `2251f3f` failed 93/3 on both hosts: the test job, the build job and the artifact route.
  `f899ed1` sets both directories to 0711 at every start and after recovery, logs why a result
  could not be read, and `e2e_process.sh` checks the modes. That result is void; the run below
  is on the fixed tree.

What is qualified where:
- **Jobs in a real guest: on KVM, both hosts.** The new "guest jobs" section of `e2e_kvm.sh`
  checks:
  - `hull test .` exits 0, with its stdout over vsock and its events;
  - `hull build .` exits 0, and `app` is exported from the guest's ext4 drive (the #45
    extractor) and served by the artifact route with its SHA-256;
  - an 8-byte output cap gives `output_limited`;
  - a cancel while the guest runs gives `cancelled`;
  - no VMM or jail is left afterwards.
- **Boot-argument parsing and drive-label lookup: formal (manual, not CI).** See the checks
  below.
- **Not yet qualified:**
  - the out drive through a KVM runner restart ("Known gap, KVM" in docs/jobs.md);
  - jobs on VZ;
  - macOS with the new arm64 images (needs a `macos-system` run).

[Run 51656867228](https://github.com/artalis-io/hull-vm/actions/runs/51656867228) qualified the
attested candidate from `refs/heads/guest-job-mode` (release run 51645858353), with the
candidate's own suite, before the merge (`a7aa313`, on Mark's sign-off).

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| Version | `0.5.0-dev.f899ed1` | `0.5.0-dev.f899ed1` |
| Attestation | `release.yml`, `refs/heads/guest-job-mode` | `release.yml`, `refs/heads/guest-job-mode` |
| Bundle | `d85e2ae087e9161b8e882bf6ac1c7894e2acef286ea4fe2d2de4c45d826786a7` | `b85278791eec823a5f8e36dbb2f02fa9e72c5e9921fa12132edc191f9313b245` |
| `install.sh`, `SHA256SUMS` | `55814e65…`, `0368a885…` | `55814e65…`, `0368a885…` |
| Installed files = bundle | 11 of 11 | 11 of 11 |
| Installed runner | `8c302b4d…` | `2d889c2d…` |
| Installed CLI | `5a6193e4…` | `47d5a9ee…` |
| KVM suite (every hook, development Hull v0.30.3 built on the host) | **96 passed, 0 failed**, 0 not applicable | **96 passed, 0 failed**, 0 not applicable |
| Syscall denials since the install | journal 0, kernel 0 | journal 0, kernel 0 |

### Formal checks (manual, not CI)

The `guest-args` and `drive-label` areas were re-pinned after a harness review (`dd2b25a`):
`num`, `parse_cmdline` and `find_label` are unchanged, and the new job code is unreachable from
their entries. This run was separate:
- tree: a copy of the working tree. All 114 of its files equal `dd2b25a`, with the Keel
  submodule at its pin. Against `f899ed1` only `runner/src/jobs.c` differs, and no area covers
  it. `guest/init/hull-vm-init.c` (`b30f3de6…`) is the same in both;
- tool: CBMC 6.11.0, pinned in `formal/tools.json`;
- host: core-1, 2026-12-23 (report written 09:28 UTC).

| Area | Checks (properties) | Mutants |
|---|---|---|
| `guest-args` | 11 (149, 405, 8 × 435, 388) | 5 of 5 rejected |
| `drive-label` | 2 (391, 393) | 4 of 4 rejected |

`formal/admission` and `formal/slots` have been stale since `7348a6e` (their sources changed
without a harness review). They were not run here.

## A job's out drive is kept through a restart (#50, `81ba02c`)

The third phase C change. It closes the documented gap ("Known gap, KVM" in docs/jobs.md).
On Firecracker a VM's drives move into its jail, which the startup purge and sweep removed. So a
job that had written its result before a runner crash was reported `aborted`, not
`recovered`.
- **Keeping the drive:** `HvBackend.reap_stale` takes an optional `HvKeep`. Once the VMM is
  confirmed gone (pid plus start time), the backend moves the named drive back to the core's
  path before it removes the VM's files. It does so only for a plain file with one link, and
  never over an existing file (`hv_ext4_keep_drive`, Firecracker and VZ). The process double
  never moves its drives.
- **Recovery order:** `hv_jobs_reap` runs before the purge and the sweep. It reaps each job left
  starting, running or exporting by its record, keeping its out drive in `jobs/<id>/drives/`.
  The record is now journaled in `exporting` too. Recovery prepares the VM with the kept out
  drive alone.
- **Test hooks:** `HULL_VM_TEST_JOB_HOLD_S` and `HULL_VM_TEST_EXPORT_HOLD_S` are accepted in
  system mode, where only root can set them (the qualification drop-in, as for
  `HULL_VM_TEST_GUEST_EXIT_S`). They only delay a job. `qual-dropin.sh` gains `job-hold` and
  `export-hold`. Mark reinstalled it on both hosts (`cd0e146b…`, from `81ba02c`) before the
  run below.

What is qualified where:
- **Recovery from the kept drive under the jailer: on KVM, both hosts.** `e2e_kvm.sh`
  `CRASH=1` SIGKILLs the runner twice with a job held after its guest exited.
  - Before its result is recorded (`hull test`): `exited` 0, `recovered`.
  - While exporting (`hull build`, export `app`): `exited`, `recovered`, `app` exported by
    recovery, the served ELF's SHA-256 the listed one.
  - In both: no VMM and no jail left, no "out drive was not kept" in the journal, and the hook
    removed again. These are the 13 checks beyond #47's 96.
- **Firecracker without the jailer: on spark-3eb0, by hand (dev runner, isolation none).** The
  tree was equal to `2299400` for `runner/` and `guest/`; the later commit changes only test
  hooks, docs and the suite. 8 of 8 checks passed, in three windows:
  - (a) the guest still running: the stale VMM killed. The guest finished during the
    restart and was recovered (`exited` 0), which is also correct.
  - (b) the result written, before J5: `exited` 0, `recovered`.
  - (c) exporting: `exited` 0, `recovered`, `app` exported by recovery.
  - No VM directories or drives left.

  The first spark run found a bug the process suite cannot see, because its drives never
  move. Recovery prepared the VM with both drives, but only `out` is kept. It was fixed in
  `2299400`, before the run above.
- **On the process backend: hosted CI** (`e2e_process.sh` crash windows, unchanged, 174/174).
- **Not yet qualified:** VZ (it runs no jobs; its reaper keeps the drive the same way).

[Run 51756926873](https://github.com/artalis-io/hull-vm/actions/runs/51756926873) qualified the
attested candidate from `refs/heads/job-out-recovery` (release run 51752640232), with the
candidate's own suite, before the merge (`6b2ee77`, on Mark's sign-off).

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| Version | `0.5.0-dev.81ba02c` | `0.5.0-dev.81ba02c` |
| Attestation | `release.yml`, `refs/heads/job-out-recovery` | `release.yml`, `refs/heads/job-out-recovery` |
| Bundle | `d2761deb15a46a65f8bb38f6455796b872ddb734ffd985c530411fb0119d6c68` | `50abc1cb2cfc2f224e445f4f9045c1195663cf456ac663232fbc99fef643f053` |
| `install.sh`, `SHA256SUMS` | `dfdd6468…`, `14f560c1…` | `dfdd6468…`, `14f560c1…` |
| Installed files = bundle | 11 of 11 | 11 of 11 |
| Installed runner | `1e03bbd7…` | `bcb9f697…` |
| Installed CLI | `5a6193e4…` | `47d5a9ee…` |
| KVM suite (every hook, development Hull v0.30.3 built on the host) | **109 passed, 0 failed**, 0 not applicable | **109 passed, 0 failed**, 0 not applicable |
| Syscall denials since the install | journal 0, kernel 0 | journal 0, kernel 0 |

## Jobs on VZ (#52, `d4a27e3`)

The fourth phase C change: jobs run in a real guest on macOS ([docs/jobs.md](jobs.md)).
- **Runner:** VZ sets `HvBackend.jobs`. For a job VM the driver gives its helper the guest
  contract's job ports (1101, 1102), as it gives 1080 for a run. The guest-initiated ports are
  defined once, in `hv.h` (`HV_PORT_*`).
- **Sandbox:** the profile let the helper connect only to the runner's egress listener
  (`v.sock_1080`). It now also allows `v.sock_1101` and `v.sock_1102`. `make test` checks that
  the profile lists exactly the `HV_PORT_*` ports (`tests/check_sandbox_ports.sh`), since the
  wrapper is built without Keel and cannot include `hv.h`.
- **Suite:** the guest jobs section and both job crash cases run on every target. Off Linux
  the hold hooks are set through the plist (`macos-system`) or the dev runner's environment.
  `UP_WAIT` sets how long `macos-system` waits for the runner after a restart (default 30 s).
- **Images:** unchanged. The macOS arm64 set (`vmlinux` `b634dace…`, `rootfs.ext4`
  `0b8565c0…`, `build-rootfs.ext4` `8b1f1c38…`) was pinned in #47 and qualified there on Linux
  KVM only. The `macos-system` run below qualifies it on macOS.

Found by the `macos-system` runs (each result void; the runs below are on the fixed tree):
- **At `c1f0cfa`: every job aborted, `guest_setup_failed`.** Under the sandbox the helper
  could not reach the job's stream listeners, so the guest could not open its streams. The
  `macos-dev` run has no sandbox and passed. Fixed in `eb2ec66` (the profile, above). The same
  run lost 17 checks to restarts that took over 30 s on a loaded Mac (load average about 150):
  the runner hashes the build image at startup. Moving that off the startup path is a
  separate change; the suite's wait is now `UP_WAIT`.
- **At `eb2ec66`: 128 passed, 1 failed.** The job-hold crash case took "running, no VMM" as a
  job held after its guest exited. But a job is `running` from the moment its confinement
  wrapper starts, and the wrapper becomes `hull-vm-vz` only when it execs the helper. On the
  loaded Mac the suite crashed the runner in that window: the guest never ran and wrote no
  result, and recovery rightly ended the job `runner_restarted`. Fixed in `d4a27e3` (test only):
  the case also waits for the guest's stdout.

What is qualified where:
- **Jobs on VZ under the sandbox, with the launchd system install: on control-mac** (M1 Max,
  macOS 26.6.2), by hand, below. It covers the guest jobs section (test, build with an export,
  the output cap, cancel) and recovery from the kept drive after a SIGKILL of the runner, both
  before the result is recorded and while exporting.
- **Jobs on VZ without confinement: on control-mac, dev runner** (`macos-dev`, at `1351ad2`,
  before the two fixes: neither touches the dev path's code). **83 passed, 0 failed**, 5 not
  applicable: every guest jobs check and both job crash cases.
- **Linux KVM: both hosts, unchanged by the fixes** (the installed runners are those of
  `c1f0cfa`), below.

### `macos-system` at `d4a27e3`

The attested candidate (release run
[51913671030](https://github.com/artalis-io/hull-vm/actions/runs/51913671030),
`refs/heads/vz-jobs`), staged root-owned in `/Library/Hull-VM-Qual/d4a27e3` and checked there
by full digest before `install.sh` ran. The suite and sample were a `git archive` of
`d4a27e3`; the work directory was fresh, prepared from the same tree. Run with `RESTART=1
CRASH=1 GUEST_EXIT=1 DUP_LABEL=1 UP_WAIT=120`.

| | control-mac (arm64, macOS 26.6.2) |
|---|---|
| Version | `0.5.0-dev.d4a27e3` |
| Bundle | `169e9653862cc5309ffb862764ff5041c242f59f8bbfd38b2716ce90bbeaf8fb` |
| `install.sh` | `dbc4431d…` |
| `hull-vm-runner` | `4080a511…` |
| `hull-vm-vz` | `c8a664e1…` |
| `hull-vm-sandbox` | `79b59010…` |
| `hull`, `mke2fs`, `debugfs` | `e955b5a9…`, `17736186…`, `713851c5…` |
| CLI | `7382f625…` |
| Confinement probe | `4b8123b2…` |
| Images | `vmlinux` `b634dace…`, `rootfs.ext4` `0b8565c0…`, `build-rootfs.ext4` `8b1f1c38…` |
| Suite | **129 passed, 0 failed**, 3 not applicable (Linux cgroups, the jailer's cgroup removal, systemd `KillMode`) |

### Linux KVM

[Run 51915969687](https://github.com/artalis-io/hull-vm/actions/runs/51915969687) qualified the
same candidate, with its own suite, before the merge (`e0378d0`, on Mark's sign-off).

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| Version | `0.5.0-dev.d4a27e3` | `0.5.0-dev.d4a27e3` |
| Attestation | `release.yml`, `refs/heads/vz-jobs` | `release.yml`, `refs/heads/vz-jobs` |
| Bundle | `24b1058acaae7093696c7e7523478f1c64927a621d38162fb0b5a8e60a122ccb` | `926702659610a317609fd107d1e197474d930452ea14af130691389a8d011abd` |
| `install.sh`, `SHA256SUMS` | `dbc4431d…`, `b3506e13…` | `dbc4431d…`, `b3506e13…` |
| Installed files = bundle | 11 of 11 | 11 of 11 |
| Installed runner | `50e8462d…` | `abf6b4a0…` |
| Installed CLI | `5a6193e4…` | `47d5a9ee…` |
| KVM suite (every hook, development Hull v0.30.3 built on the host) | **109 passed, 0 failed**, 0 not applicable | **109 passed, 0 failed**, 0 not applicable |
| Syscall denials since the install | journal 0, kernel 0 | journal 0, kernel 0 |

## The build image is pinned and checked off the event loop (#55, `7069bee`)

The runner hashed the 400 MB build image on the event loop before it served, only to advertise
the digest. Restarts on a loaded Mac took 6–9 s, and over 30 s in the `c1f0cfa` run above.
- **Pin:** the install writes `vm.build_rootfs_sha256` from the digests it already verified
  (`SHA256SUMS` on Linux, `pinned.sha256` on macOS). `check-config` requires it in system mode
  (`missing_pin`).
- **Check:** the runner advertises the pin as soon as it serves. A worker verifies the installed
  image at startup, and again before each job's VM is prepared (`image_pin.c`). It hashes again
  only when the file's device, inode, size or mtime changes. A failed check reports
  `jobs: false`, refuses new jobs and aborts the job (`image_mismatch` / `image_unreadable`)
  until the runner restarts. Runs are unaffected.
- **Not the ctime:** every backend places the image in a VM's root by a hard link, so each VM's
  prepare and removal changes it. Not covered until the next start: a same-size rewrite in
  place with its mtime set back, and a rewrite within one timestamp tick. Each needs root,
  which can also rewrite the pin.
- **Suite:** `e2e_kvm.sh` checks that a system install advertises the installed image's digest
  as the pin (110 checks on KVM).

Found by the `macos-system` runs (each result void; the runs below are on the fixed tree):
- **At `21fba04`: 127 passed, 3 failed.** The runner log showed two `image_unreadable`
  refusals, each about 3 s after a crash-recovery start, right after a VM's shutdown. The
  check's identity included the ctime, which the VM root's hard link changes. Fixed in
  `7069bee`: the identity is device, inode, size and mtime; a unit test links and unlinks the
  image between checks and expects no second hash. (The 3 failed checks themselves were the
  source build: `debugfs` could not find `/result.json` on the out drive. The guest powers off
  without unmounting, and `debugfs` does not replay the ext4 journal. Reproduced in 2 of 40
  builds on a dev runner; the fix, drives made without a journal, is #56.)
- **At `7069bee`, first run: 127 passed, 3 failed.** The export-hold crash case's job ended
  `aborted` / `guest_setup_failed` with no output. The VZ helper registered its guest → host
  listeners only after `vm.start` completed, and a job's guest connects its streams once, so a
  guest that connected first failed its setup (step `streams`). It predates #55: reproduced
  every time on a dev runner with the registration 3 s late, gone with the listeners set
  before start. The fix is #57. On Mark's decision the same tree was run again, below.

`UP_WAIT` was left at its default (30 s) in both `7069bee` runs: every restart and crash case
passed within it.

### `macos-system` at `7069bee`

The attested candidate (release run
[51993939839](https://github.com/artalis-io/hull-vm/actions/runs/51993939839),
`refs/heads/image-pin`), staged root-owned in `/Library/Hull-VM-Qual/7069bee` and checked there
by full digest before `install.sh` ran. The suite and sample were a `git archive` of `7069bee`;
the work directory was fresh, prepared from the same tree. Run with `RESTART=1 CRASH=1
GUEST_EXIT=1 DUP_LABEL=1`. The second run used the same install and work directory (the
installed runner, helper and wrapper checked equal to the bundle before it); the first run's
log is kept.

| | control-mac (arm64, macOS 26.6.2) |
|---|---|
| Version | `0.5.0-dev.7069bee` |
| Bundle | `dcc3d2f2dae99fc7fb3cc6da2c3902d1a65766bcaf0321f7160eb218602a30ff` |
| `install.sh` | `f5d17641…` |
| `hull-vm-runner` | `7f6f9438…` |
| `hull-vm-vz` | `c8a664e1…` |
| `hull-vm-sandbox` | `79b59010…` |
| `hull`, `mke2fs`, `debugfs` | `e955b5a9…`, `17736186…`, `713851c5…` |
| CLI | `7382f625…` |
| Confinement probe | `4b8123b2…` |
| Images | `vmlinux` `b634dace…`, `rootfs.ext4` `0b8565c0…`, `build-rootfs.ext4` `8b1f1c38…` (the pin) |
| Suite, first run | 127 passed, 3 failed (the VZ listener race, above), 3 not applicable |
| Suite, second run | **130 passed, 0 failed**, 3 not applicable (Linux cgroups, the jailer's cgroup removal, systemd `KillMode`) |

### Linux KVM

[Run 52022401207](https://github.com/artalis-io/hull-vm/actions/runs/52022401207) qualified the
same candidate, with its own suite, before the merge (`a02ad7f`, on Mark's sign-off).

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| Version | `0.5.0-dev.7069bee` | `0.5.0-dev.7069bee` |
| Attestation | `release.yml`, `refs/heads/image-pin` | `release.yml`, `refs/heads/image-pin` |
| Bundle | `1994b2dd2689a3b6d99ab39a411d6a774a8cd8ba4e186c6cb5f4ad8a813a8040` | `d1b0b87949eb7d19cca69e678eaa7f725da3775c1f4fa92c4472c5a50d4323fd` |
| `install.sh`, `SHA256SUMS` | `f5d17641…`, `1cb91679…` | `f5d17641…`, `1cb91679…` |
| Installed files = bundle | 11 of 11 | 11 of 11 |
| Installed runner | `1aec7ffa…` | `e81904f4…` |
| Installed CLI | `5a6193e4…` | `47d5a9ee…` |
| KVM suite (every hook, development Hull v0.30.3 built on the host) | **110 passed, 0 failed**, 0 not applicable | **110 passed, 0 failed**, 0 not applicable |
| Syscall denials since the install | journal 0, kernel 0 | journal 0, kernel 0 |

The `21fba04` candidate (release run 51942276449) had also passed kvm-qual (run 51980542997,
110/0 on both hosts); `7069bee` voids it.

## A guest stream that does not connect says which, why and when (#61, `d70b959`)

Diagnostics only: no retry, timeout, deadline, protocol or stream-lifecycle change. The guest
init records which job stream failed to connect (`stdout`, `stderr` or `both`), each stream's
errno and connect time; the runner logs them (known names only, numbers only in range); the VZ
helper logs a guest stream it refused, with the errno. The init change gives new root
filesystems; every other image and VMM file is byte-identical to its pin.

### Images, rebuilt independently

| | x86-64 | aarch64 (and the macOS set) |
|---|---|---|
| `rootfs.ext4` | `39c3e073b7933217a1a91aa5bee1ed9734bf00ac5dead604425196172abfddda` | `613a32b7ca5321c9ce70dba6647cb0582c48f10c8481b8483287529429deed60` |
| `build-rootfs.ext4` | `22543439bc671b6ccd39a314335109a8efff3973d6135a568ed6ddde2a015fa7` | `b852e7a4ae76378b3929a16cdcf29d1a3474968a2a4b9b7d527a09c734c36a19` |
| Built by hand on | core-1, from a `git archive` of `6dfda73` | spark-3eb0, from a `git archive` of `3710fb0` |
| `firecracker`, `jailer`, `vmlinux`, `hull` | equal to their pins | equal to their pins |

`release.yml` on GitHub's runners rebuilt both sets for the candidate and matched every pin. On
core-1 the build ran as `lab` in a transient systemd unit that alone held the `docker` group
(no change to `lab`'s groups; checked from a fresh session afterwards).

### Linux KVM

[Run 52502246534](https://github.com/artalis-io/hull-vm/actions/runs/52502246534) qualified the
candidate (release run [52497603025](https://github.com/artalis-io/hull-vm/actions/runs/52497603025),
`refs/heads/diag-stream-errors`).

| | x86-64 (core-1) | ARM64 (spark-3eb0) |
|---|---|---|
| Version | `0.5.0-dev.d70b959` | `0.5.0-dev.d70b959` |
| Bundle | `306a39c0f1ed7567ad8c59e305366a0397c800ddfb09afe6fc1eb6c83790db7a` | `9e2bd0471223e7d5d01bdc503b32a880a6b9b77b6d78e76de11a8a95af6df132` |
| `install.sh`, `SHA256SUMS` | `620b78ec…`, `17f47b86…` | `620b78ec…`, `17f47b86…` |
| Installed files = bundle | 11 of 11 | 11 of 11 |
| Installed runner | `f8f122a4…` | `bce01f3c…` |
| Installed CLI | `5a6193e4…` | `47d5a9ee…` |
| KVM suite (every hook, development Hull) | **110 passed, 0 failed**, 0 not applicable | **110 passed, 0 failed**, 0 not applicable |
| Syscall denials since the install | journal 0, kernel 0 | journal 0, kernel 0 |

### `macos-system` at `d70b959`

The attested candidate, staged root-owned in `/Library/Hull-VM-Qual/d70b959` and checked there by
full digest before `install.sh` ran. The suite and sample were a `git archive` of `d70b959`; the
work directory was fresh, prepared from the same tree. Run with `RESTART=1 CRASH=1 GUEST_EXIT=1
DUP_LABEL=1`; production (`e0ad137`) restored and checked afterwards.

| | control-mac (arm64, macOS 26.6.2) |
|---|---|
| Version | `0.5.0-dev.d70b959` |
| Bundle | `391ddf75f1ee4d9bb81025fd72a032ef3ce6174044580e8d83fd818f52256584` |
| `install.sh` | `620b78ec…` |
| `hull-vm-runner` | `1089b8e2…` |
| `hull-vm-vz` | `da20ee98…` |
| `hull-vm-sandbox` | `79b59010…` |
| `hull`, `mke2fs`, `debugfs` | `e955b5a9…`, `17736186…`, `713851c5…` |
| CLI | `7382f625…` |
| Confinement probe | `4b8123b2…` |
| Images | `vmlinux` `b634dace…`, `rootfs.ext4` `613a32b7…`, `build-rootfs.ext4` `b852e7a4…` |
| `runner.json` | `e46750ad…` (production's, with the new `build_rootfs_sha256`) |
| Suite | **131 passed, 0 failed**, 3 not applicable (Linux cgroups, the jailer's cgroup removal, systemd `KillMode`) |

A first window stopped before the suite: the window script expected production's `runner.json`,
not one naming the new build image. The installed file was correct; the script was fixed and the
window run again.

## `hv_admit_limits` proved (A1); admission and slots reconciled with `jobs.c` (#63, `7a8c8a4`)

These are formal results only, run manually and kept separate from CI and the KVM runs
(`formal/README.md`, "Evidence"). #63 changed only `formal/` and `docs/audits/`, with no runtime,
image or packaging file. The review behind it is in
`docs/audits/2026-12-29-formal-reconciliation.md`.

- **Tree:** `7a8c8a4`, the head of #63 and merged as `9f5aba1`. The input was a `git archive` of
  the commit plus Keel `f3dc96c` (the submodule commit it names). Every harness and pinned
  source recorded in `report.json` has the SHA-256 of that commit's file.
- **Tool:** CBMC 6.11.0, pinned in `formal/tools.json`. Fetched with `tools/formal.py --fetch` and
  checksum-verified. `admission` uses `--sat-solver cadical`.
- **Host:** core-1, 2026-12-29 23:26 CET to 2026-12-30 about 01:20 CET. All five areas ran.

| Area | Checks | Properties | Mutants |
|---|---|---|---|
| `admission` | 7 hold | 1021 | 16 of 16 rejected |
| `drive-label` | 2 hold | 784 | 4 of 4 rejected |
| `guest-args` | 11 hold | 4422 | 5 of 5 rejected |
| `parse-worker` | 6 hold; the three `count_nodes` checks are **provisional** | 614 | 5 of 5 rejected |
| `slots` | 4 hold, and both witnesses are reachable as required | 320 | 8 of 8 rejected |

### New in `admission`: A1

| Check | What it proves | Bound | Properties |
|---|---|---|---|
| `check_limit_enforcement` | `hv_limit_enforcement` is exactly its table for any host facts and any limit index, out-of-range ones included | any ints | 68 hold |
| `check_admit_limits` | A mandatory limit the host does not enforce is refused as `limit_not_enforceable`, naming the lowest such limit, whatever the requested values, with `eff` untouched. Otherwise a requested value outside 1..max is refused as `limit_over_ceiling`, naming the lowest. Both are `HV_REFUSED`, return -1, and set the error exactly once. Otherwise every valued limit is the request or the table's default, with no error set. | any host facts, any table, any `int64` requests, any flags | 287 hold |

| Mutant | Rejected by |
|---|---|
| `limits-ceiling-before-enforceable` (the two loops swapped) | `check_admit_limits.assertion.2`–`.4` |
| `limits-lower-off-by-one` | `.5`–`.7` |
| `limits-upper-off-by-one` | `.7`–`.9` |
| `limits-default-is-ceiling` | `.9` |
| `limits-guest-enforced-accepted` | `.1`–`.4` |
| `limits-mandatory-valued-only` | `.1`–`.4` |
| `limits-highest-refusal-named` | `.3` |
| `enforcement-vmm-caps-from-vm` | `check_limit_enforcement.assertion.1` |

The other five admission checks and the other four areas gave the same property counts and
mutant verdicts as at `2ecd97b` (above).

### What these results depend on

These results are **conditional**. Each holds within its stated bound, and only as far as the
models and assumptions below are faithful.

- **`parse-worker`'s `count_nodes` checks stay provisional.** CBMC 6.11.0 reports a
  counterexample that cannot happen. The checks pass only with `--no-simplify` and a recursion
  bound (`formal/README.md`, "Known tool issues"). This run does not change that.
- **Hand-written libc models.** None of these models has yet been validated against the guest's
  libc. A result that goes through a model holds only if the model matches glibc for the inputs
  involved.

  | Area | Model | What it replaces |
  |---|---|---|
  | `guest-args` | `__isoc23_strtol` | base-10 `strtol`, which glibc calls `__isoc23_strtol` under `_GNU_SOURCE` and CBMC does not model |
  | `guest-args` | `strtok` | strtok |
  | `guest-args` | `snprintf` | snprintf for `"%s"` |
  | `drive-label` | `snprintf` | snprintf for literal text plus one `%s` |
  | `drive-label` | `strncmp` | strncmp, because CBMC's own gives an impossible result |
  | `drive-label` | `opendir`, `readdir`, `closedir`, `open`, `pread`, `close` | the environment, by design |
  | `admission` | `hv_err_set` | `util.c` (a recorder) |
  | `parse-worker` | `sh_json_type` and two `sh_json` writers | the Hull library |

  For F3, a probe confirmed that CBMC 6.11.0's own `snprintf` is unconstrained (it satisfies
  neither exact copy nor the return value), and that `strtok_r` has no model at all. So the
  `strtok`, `snprintf` and `strtol` models are load-bearing for `guest-args` and `drive-label`.
  Validating them is tracked as its own work, after which those areas are qualified again.
- **Lifecycle assumptions** (`formal/README.md`). The in-flight counters and the job slots follow
  their acquire and release discipline, and `vm_gone` is set only when no VMM lives. These were
  established by review at `34c097b`, not proved. The review found that fenced job slots are
  never released, that fenced jobs and runs torn down while their VMM lives are not counted in
  `max_runs`, and that termination is sometimes assumed without evidence. That is runtime work
  (audit F1, F2), not a property these results cover.
- **Bounds and liveness.** As in each harness header. No eventual reclamation is claimed.

Evidence is kept outside the repository: the run's log, `report.json` and the input archives,
with their SHA-256 sums.

## The libc models checked against glibc; `guest-args` and `drive-label` proved again (#68, `de669b7`)

These are formal results and a differential test, run manually on core-1 and kept separate from
the KVM runs. #68 changes only `formal/`, `tools/`, CI and docs. No runtime, guest or image file
changes. The review is in `docs/audits/2026-12-30-libc-models.md`.

- **Tree:** `de669b7`, the head of #68, from a fresh clone of the pushed branch with Keel at
  `f3dc96c`. The clone was still clean after the run. Every harness and pinned source in
  `report.json` has the SHA-256 of that commit's file.
- **Host:** core-1, 2026-12-30, 09:00–10:28 UTC. Linux 7.2.15 x86-64, glibc
  `2.39-0ubuntu8.12`, gcc 13.3.0, Python 3.12.3.
- **Tools:** CBMC 6.11.0, pinned in `formal/tools.json`. For the guest-libc build: `libc6-dev`
  `2.39-0ubuntu8.13`, from `guest/images/debs.lock` and SHA-256 checked. `mke2fs` 1.47.0.
- **Before the run:** `formal_pins.py check` passed (5 areas), and `test_formal_pins.py` passed
  22 tests.

### Differential test (`formal/models/difftest.sh --guest-libc`)

The test ran three builds: plain (unfortified and dynamic, as CBMC sees the code); with the
guest init's flags (static PIE, `_FORTIFY_SOURCE=3`); and against the guest's own `libc.a`. In
every build, every model agrees with glibc. The table gives the plain build's counts. The
fortified builds skip the 18 + 30 boundary calls that pass a size larger than their buffer,
because fortified glibc aborts there by design.

| Model | Exhaustive | Boundary | Random | Adversarial | Rejected | Mismatches |
|---|---|---|---|---|---|---|
| `strtol` (base 10) | 11,176,392 | 7,101 | 200,000 | 118 | 10 | 0 |
| `strtok` | 4,044,554 sequences | 21 | 200,000 | 168 | 1 | 0 |
| `strtok_r` | 4,044,554 sequences | 21 | 200,000 | 168 | 1 | 0 |
| `snprintf "%s"` | 502,184 | 105 | 200,000 | 144 | 15 | 0 |
| `snprintf` text`%s`text | 264,000 | 475 | 200,000 | 520 | 14 | 0 |
| `strncmp` | 2,734,375 | 2,916 | 200,000 | 70 | not applicable | 0 |

- **Seed and inputs.** The seed was `0x68756c6c2d766d31`. The bounds are in `formal/README.md`
  ("Assumptions: models").
- **What glibc does outside the models' contract**, as the test observed it:
  - `strtok_r(NULL, .., &save)` with `save` NULL faults (SIGSEGV).
  - Unfortified `snprintf` with `dst + size` past the end of memory returns 3 for `"qqq"` and
    writes `"qq"`; fortified, it aborts.

  The models reject both.
- **The ext4 superblock layout** that `drive-label`'s `pread` stub assumes matches
  `mkfs.ext4 -L` images labelled `data`, `pkg`, empty, and 16 bytes (`abcdefghijklmnop`).
- **The same test against the models as first moved** (`01ade27`, which are the models the #63
  record proved): M1 and M2 (the audit), and nothing else. For M1, the model's `strtok` returned
  NULL for `strtok(NULL, ..)` with no earlier string, and its state was NULL where glibc's is the
  terminating NUL. For M2, neither `snprintf` model rejected a size past the end of memory.

### Proofs

| Area | Checks | Properties | Mutants | At `7a8c8a4` (#63) |
|---|---|---|---|---|
| `drive-label` | 2 hold (396, 398) | 794 | 4 of 4 rejected | 2 / 784 / 4 |
| `guest-args` | 11 hold (149, 411, 8 × 441, 394) | 4482 | 5 of 5 rejected | 11 / 4422 / 5 |

Every check and mutant verdict is the same as at `7a8c8a4`. Each mutant is rejected by the same
assertion as before. Only line numbers changed, because the models left the harnesses.

**Why the property counts changed.** They changed only through the two model fixes:
- **`drive-label`, + 5 per check.** The new `snprintf` assertion, plus four pointer-primitive
  checks that CBMC derives for `__CPROVER_w_ok(dst, size)`. That is the whole difference between
  the property lists at `01ade27` and `de669b7`.
- **`guest-args`, + 6 per check that calls `parse_cmdline`.** The same 5 for `snprintf "%s"`,
  plus the new `strtok` assertion. `check_num` calls neither model, and keeps 149.

**The move itself changes no proof.** The same areas were run at `01ade27`, where the models had
moved unchanged, from a fresh clone, on 2026-12-30 between 10:30 and 11:54 UTC. They give the #63
counts exactly, and every mutant is rejected by the same assertion:
- `drive-label`: 391 and 393;
- `guest-args`: 149, 405, 8 × 435 and 388.

At `01ade27`, the property lists differ from `de669b7` only by the five or six properties named
above. The two slow mutants (`port-lower-bound` and `input-range`, about 30 minutes each) take
the same time at both commits.

### What these results depend on

These results are conditional on model fidelity, as in `formal/README.md`. The libc models are
now checked against glibc 2.39, over bounded inputs, which is not a proof of equivalence. CBMC's
own string models (`strchr`, `strcmp`, `strncmp` in `guest-args`, `strlen`, `memcpy`) and the
environment models are not covered by that test. `admission`, `parse-worker` and `slots` do not
include the library and were not run again. Their #63 results stand.

Evidence is kept outside the repository, with a `MANIFEST.sha256`: the run's logs, each
`report.json`, the difftest output (including the run against the models as first moved), the
run scripts, and the `01ade27` run.

## `hvj_parse` checked: bounded proofs at 4096 and 66 bytes, native tests at 4096 (F3, `a6543e9`)

These are formal results and native tests, run manually on core-1 and kept separate from the KVM
runs. The branch adds `formal/hvj-parse/`, a native test and a fuzzer, two `tools/formal.py`
features and documentation. Its only guest change is #71's `HVJ_LINE_MAX` (the init binary is
byte-identical; #71 has the digests). The review is in `docs/audits/2026-12-30-hvj-parse.md`.
**This is not a full verification of `hvj_parse`.** The audit separates what each result
establishes.

- **Tree:** `a6543e9`, the head of `formal-hvj-parse`, stacked on #71 (`835a571`) on `main` after
  #68. It was a fresh clone of the pushed branch, with Keel at `f3dc96c`, and the clone was still
  clean after the run. The harness's SHA-256 in `report.json` is that commit's
  (`27404f7e…`), and so is every pinned source's.
- **Host:** core-1, 2026-12-30. Linux 7.2.15 x86-64, glibc `2.39-0ubuntu8.12`, gcc 13.3.0,
  clang 18.1.3, Python 3.12.3.
- **Tools:** CBMC 6.11.0, pinned in `formal/tools.json`, run with its default MiniSat. Hull
  `v0.30.3` (`HULL_VERSION`), for `make -C runner test`.
- **Before the run:** `formal_pins.py check` passed (6 areas), and `test_formal_pins.py` passed
  22 tests.
- **Proofs:** `tools/formal.py --area hvj-parse`, 15:15–16:22 UTC: 1 h 07 min, peak 8.5 GB.
  Every check ran under `nice 10` with a 32 GiB address-space limit.
- **Costs:** a second pass, 16:23–17:40 UTC, ran each check with `--verbosity 8` under
  `/usr/bin/time -v` from the same clone (`metrics/`). The verdicts were the same.

### Proofs

| Check | Copy | Properties | Variables / clauses | Symex / solver | Peak RSS | Wall |
|---|---|---|---|---|---|---|
| `real_null_and_empty` | 4096 | 364 | — (constant) | 0.1 s / — | 44 MB | 0:00 |
| `real_fits_4094` | 4096 | 373 | — | 77 s / — | 229 MB | 1:17 |
| `real_fits_4095` | 4096 | 373 | — | 77 s / — | 229 MB | 1:17 |
| `real_refused_4096` | 4096 | 375 | — | 34 s / — | 122 MB | 0:34 |
| `real_refused_4097` | 4096 | 375 | — | 34 s / — | 122 MB | 0:35 |
| `real_env_keys` | 4096 | 375 | — | 82 s / — | 231 MB | 1:23 |
| `real_dup_env` | 4096 | 370 | — | 3 s / — | 53 MB | 0:03 |
| `check_any_line` (12 bytes) | 66 | 853 | 3.0M / 13.5M | 5 s / 47 s | 2.1 GB | 0:56 |
| `check_job_value` (6) | 66 | 867 | 3.5M / 11.8M | 7 s / 24 s | 2.0 GB | 0:35 |
| `check_env_value` (4) | 66 | 867 | 7.4M / 17.2M | 16 s / 29 s | 3.4 GB | 0:52 |
| `check_env_key` (8) | 66 | 867 | 7.8M / 25.6M | 16 s / 54 s | 4.5 GB | 1:18 |
| `check_env_dup` (2 + 2) | 66 | 869 | 11.0M / 30.5M | 24 s / 51 s | 5.7 GB | 1:26 |
| `check_job_dup` (5 + 5) | 66 | 874 | 7.4M / 27.6M | 15 s / 59 s | 4.6 GB | 1:23 |
| `check_value_max` (31–33) | 66 | 883 | 11.3M / 34.6M | 28 s / 58 s | 6.1 GB | 1:37 |
| `check_boundary` (63 + 4) | 66 | 867 | 13.8M / 35.5M | 32 s / 58 s | 7.0 GB | 1:44 |
| `check_long` (68) | 66 | 382 | 0.8M / 3.9M | 1 s / 6 s | 0.7 GB | 0:08 |

All 16 checks hold, 9934 properties in all. Every loop bound is proven sufficient
(`--unwinding-assertions`), including the token-loop bound `hvj_parse.1` of each check. The
`real_*` lines are constant, so CBMC decides them during symbolic execution, and no SAT formula
is built.

**Witnesses** (each refutes exactly its own assertion): `job_value_build`, `job_value_test`,
`env_value_set`, `env_key_set`, `job_dup_last_build`, `job_dup_last_test`, `value_max_32` (a
32-byte value taken) and `boundary_longest_accepted` (a 65-byte line accepted). They cost the same
as their checks: 0:35–1:50 and 2.0–7.0 GB.

**Coverage** (`--cover location` on the checks' own constructions; every block of `hvj_parse` and
`hvj_value_ok`, apart from the listed blocks, which checks.json gives with reasons):

| Check | Reached | Allowed unreached | Wall, peak |
|---|---|---|---|
| `cover_any_line` | 40 | 22 | 1:25, 2.2 GB |
| `cover_job_value` | 29 | 33 | 1:12, 2.1 GB |
| `cover_env_value` | 53 | 9 | 1:58, 3.7 GB |
| `cover_env_key` | 55 | 7 | 4:54, 5.2 GB |
| `cover_env_dup` | 51 | 11 | 4:02, 6.3 GB |
| `cover_boundary` | 53 | 9 | 8:19, 8.5 GB |
| `cover_long` | 8 | 54 | 0:18, 0.8 GB |

Together, the reduced constructions reach every block apart from NULL (`91/4`). The fixed
`real_null_and_empty` reaches that one.

**Mutants:** 15 of 15 are rejected, each by its named check:

| Mutant | Check |
|---|---|
| `no-memset`, `no-job-required` | `check_any_line` |
| `truncated-accepted`, `copy-one-short` | `check_boundary` |
| `truncated-accepted-4096` | `real_refused_4096` |
| `any-job-value`, `space-only-first-delim` | `check_job_value` |
| `first-job-wins` | `check_job_dup` |
| `dup-env-accepted` | `check_env_dup` |
| `no-equals-ignored`, `key-prefix-match` | `check_env_key` |
| `value-33-accepted`, `value-copy-short` | `check_value_max` |
| `empty-value-accepted`, `no-charset-check` | `check_env_value` |

### Native tests and fuzzing (the production 4096-byte copy; not proofs)

- `make -C runner test`, from a second fresh clone of `a6543e9`, with gcc 13.3.0. All suites pass,
  `test_hvj` included (7 tests: the cases in the audit, section 4, and 200,000 seeded random lines
  of 0–4200 bytes against `spec.h`). `test_hvj.c` builds without warnings. It also passes on
  macOS (clang, Apple arm64).
- `fuzz_hvj`, built with clang 18 (`-fsanitize=fuzzer,address,undefined`) from the same sources,
  ran 600 s with `-seed=1`: 30,607,499 executions, 6,166 new units, no crash, no divergence from
  `spec.h`. ASan reserves more address space than the 32 GiB limit allows, so the fuzzer ran
  without it, with `-rss_limit_mb=4096`; it peaked at 489 MB. On this macOS host, ASan hangs in
  its initialization for every fuzz target, which is an environment problem. CI's
  `fuzz-smoke` job runs `fuzz_hvj` with the others.

### What these results depend on

- **The bounds.** The 66-byte copy is a verification build (`HVJ_VERIFY`); its proofs do not
  establish correctness at 4096. At 4096, only the seven fixed lines are proved.
- **The generalization argument** (audit, section 3) carries the reduced results towards 4096. It
  is an argument, not a proof.
- **A CBMC 6.11.0 fault** drops writes into `s->env[1]` and `s->env[2]` at a symbolic row
  (`formal/README.md`, "Known tool issues"). So the symbolic checks exclude `LC_ALL` and `TZ`.
- **The trusted models:**
  - the shared libc models (`strtok_r`, `snprintf "%s"`) are checked against glibc 2.39, over
    bounded inputs (#68), not proved;
  - CBMC's own `strncmp`, `strcmp`, `strchr`, `strlen` and `memset` are trusted (assessed in #70);
  - the specification `spec.h` is trusted as the statement of intent.

Evidence is kept outside the repository, with a `MANIFEST.sha256`: the run's log and
`report.json`, every CBMC log, the cost pass, the native test and fuzz logs, the run scripts, and
the CBMC fault's reductions.

## `hvj_parse` checked again after the rebase onto #69 and #71 (#73, `cbc31b7`)

The `a6543e9` record above covers that tree only. #73 was rebased onto `main` after #69 (the
ledger area) and #71 (`HVJ_LINE_MAX`, merged as `a7cff52`). The rebase changed `tools/formal.py`:
#69 builds harnesses and mutants from the mutant's own copy of the area, so the copy now includes
`formal/models` as well. It also added the classified CBMC regression
`formal/known-defects/cbmc-9925.c`. So the area was run again in full, at the exact head.

- **Tree:** `cbc31b7`, from a fresh clone of the pushed branch, with Keel at `f3dc96c`. The clone
  was still clean after the run. `report.json` records the harness's SHA-256 (`a47f68d6…`),
  which differs from `a6543e9`'s by comment lines only, and every pinned source's.
- **Host and tools:** as for `a6543e9`. The pinned CBMC 6.11.0 ran with MiniSat, and each check
  ran under `nice 10` with a 32 GiB address-space limit. Hull `v0.30.3`.
- **Before the run:** `formal_pins.py check` passed (7 areas), and `test_formal_pins.py` passed
  22 tests.
- **Known defect, first:** `cbmc-9925` reproduced as classified. `false_success` verifies (the
  defect), `row_pointer_write` fails, and the three controls verify.
- **Proofs:** `tools/formal.py --area hvj-parse`, 17:21–18:28 UTC on 2026-12-30: 1 h 07 min, peak
  8.5 GB.

**Results: the same as `a6543e9`, check for check.**
- 16 of 16 checks hold, with the same property counts and 9934 properties in all. The `real_*`
  checks have 364, 373, 373, 375, 375, 375 and 370 properties. The reduced checks have 853, 867,
  867, 867, 869, 874, 883, 867 and 382.
- 8 of 8 witnesses are reachable.
- 7 of 7 coverage checks pass, reaching 40, 29, 53, 55, 51, 53 and 8 goals, with the same
  allowed unreached blocks.
- 15 of 15 mutants are rejected, each by the same check and the same assertions. Only line
  numbers moved, by the comment.

The formula sizes in the `a6543e9` table were not measured again: the harness differs only in
comments. The wall times per check were within 15 % of `a6543e9`'s (`report.json`).

**Native tests and fuzzing at 4096** (a second fresh clone of `cbc31b7`):
- `make -C runner test` passes every suite, `test_hvj` included (7 tests).
- `fuzz_hvj` ran 600 s with `-seed=1`: 32,829,730 executions, 5,761 new units, no crash and no
  divergence from `spec.h`. Its peak was 480 MB.

**`tools/formal.py` still drives the other areas (a smoke run, not a record).** I ran a copy of
the same tree with trimmed `checks.json` for `ledger` and `guest-args`; `checks.json` is not
pinned:
- `ledger`: `check_safety` (1896 properties) and `check_recovery_idempotent` (1746) hold, the
  same counts as #69's record. Both witnesses are reachable. Mutant `overlapping-reclamation` is
  rejected by `step.assertion.3` (line 182), as in #69's record.
- `guest-args`: `check_num` and `check_parse_cmdline_values` (394) hold. Mutants
  `num-no-end-check` and `port-ignored` are rejected. Without the `formal/models` copy, those
  mutants would not have built from #69's mutant tree.

This is not a new record for `ledger` or `guest-args`. Their own records stand for their trees.

Evidence is kept outside the repository, with a `MANIFEST.sha256` (the `a6543e9` evidence is
kept as history): the run's log and `report.json`, every CBMC log, the known-defect logs, the
native test and fuzz logs, the smoke run, and the scripts.

## `hvj_parse` after the parser hardening (#72, `0ddc351`): hvj-parse, guest-args and drive-label proved again

#72 changes the guest's boot-line parsing:
- `hvj_parse` refuses a second `hullvm.job`;
- every refusal clears `*s`;
- both copies are guarded by `hvj_fits` (`r >= 0 && r < size`);
- `read_cmdline` reads the whole line or none of it (`hvj_read_all`).

`formal/hvj-parse` follows the new behaviour (audit, section 7). Its proof boundaries, the 66-byte
configuration and the `LC_ALL`/`TZ` exclusion are unchanged. The earlier records (`a6543e9`,
`cbc31b7`) are history: they do not cover the changed parser.

- **Tree:** `0ddc351`, the head of `guest-parser-hardening`: `9c51899` (the parser), `b0653fb`
  (the guest-args and drive-label pin reviews), `0ddc351` (this area).
  - Fresh clones with Keel at `f3dc96c`; one ran the proofs, the other the native tests.
  - The proof clone was still clean after the runs.
- **Host and tools:** core-1, 2026-12-30. The pinned CBMC 6.11.0 ran with MiniSat, each process
  under `nice 10` with a 32 GiB address-space limit. Hull `v0.30.3`, gcc 13.3.0, clang 18.1.3.
- **Before the run:** `formal_pins.py check` passed (7 areas), and `test_formal_pins.py` passed
  22 tests.
- **Every run started with the known defect:** `cbmc-9925` reproduced as classified.
- **Runs:** three `tools/formal.py --area` runs, one per area, side by side, 19:13–20:41 UTC.

### hvj-parse: 33 checks, 10259 properties; 17 of 17 mutants rejected (1 h 10 min, peak 8.5 GB)

| Kind | Results |
|---|---|
| `real_*` (4096) | `null_and_empty` 371, `fits_4094` 380, `fits_4095` 380, `refused_4096` 393, `refused_4097` 393, `env_keys` 382, `dup_env` 389 |
| Reduced (66) | `any_line` 877, `job_value` 891, `env_value` 891, `env_key` 891, `env_dup` 893, `job_dup` 893, `value_max` 907, `boundary` 891, `long` 389 |
| New unit checks | `check_fits` 2 (any `int r`, any `size_t size`); `check_value_ok` 46 |
| Witnesses (7, all reachable) | `job_value_build`, `job_value_test`, `env_value_set`, `env_key_set`, `job_dup_refused_after_valid`, `value_max_32`, `boundary_longest_accepted` |
| Coverage (8, all pass) | `any_line` 47, `job_value` 37, `env_value` 65, `env_key` 67, `job_dup` 35, `env_dup` 63, `boundary` 65, `long` 10 goals reached. Every unreached block is listed with its reason in `checks.json`. |

**Coverage across all constructions.** Every block of `hvj_parse`, `hvj_value_ok` and `hvj_fits` is
reached by some construction, apart from:
- NULL, reached by the fixed `real_null_and_empty`;
- the copy into `env[i]` not fitting (`116/53`), which is unreachable after `hvj_value_ok`;
- two compiled fall-throughs after `goto bad` (`115/48`, `116/54`).

The property counts are higher than at `cbc31b7` because of the new assertions (the clear on
refusal) and the new `hvj_fits` calls.

**Mutants and the checks that rejected them:**
- `no-memset` and `no-job-required`: `check_any_line`;
- `no-clear-on-refusal`, `no-equals-ignored` and `key-prefix-match`: `check_env_key`;
- `truncated-accepted` and `copy-one-short`: `check_boundary`;
- `truncated-accepted-4096`: `real_refused_4096`;
- `negative-accepted`: `check_fits`;
- `any-job-value` and `space-only-first-delim`: `check_job_value`;
- `dup-job-accepted`: `check_job_dup`;
- `dup-env-accepted`: `check_env_dup`;
- `value-33-accepted`: `check_value_ok`;
- `empty-value-accepted` and `no-charset-check`: `check_env_value`;
- `value-copy-short`: `check_value_max`.

**The negative `snprintf` branch.** `hvj_parse` cannot reach it through the snprintf model: the
model returns the string's length, and glibc returns -1 only for an output over `INT_MAX` bytes.
So it is proved on `hvj_fits` alone, for every argument (`check_fits`), and `negative-accepted`
is rejected there.

### guest-args: 11 checks, 4482 properties; 5 of 5 mutants rejected (1 h 27 min, peak 4.1 GB)

The checks hold with #68's counts:
- `check_num` 149;
- `check_parse_cmdline_bytes` 411;
- the eight `check_key_*` 441 each;
- `check_parse_cmdline_values` 394.

The mutants are rejected as before:
- `num-no-end-check` and `num-no-lower-bound` by `check_num`;
- `port-lower-bound` by `check_key_port`;
- `input-range` by `check_key_input`;
- `port-ignored` by `check_parse_cmdline_values`.

`parse_cmdline` is unchanged. `read_cmdline` (`hvj_read_all`) stays outside the area, covered by
#72's unit tests.

### drive-label: 2 checks, 794 properties; 4 of 4 mutants rejected

- The checks hold with #68's counts: `check_find_label_0` 396 and `check_find_label_1` 398.
- `label-no-magic`, `label-short-read`, `label-no-skip-loop` and `label-fd-leak` are rejected by
  `check_find_label_1`.

### Native tests and fuzzing at 4096 (not proofs)

- `make -C runner test`, from the second clone, passes every suite. That includes `test_hvj`
  (7 tests, now also checking the clear on refusal and the refused duplicate job) and #72's
  `test_units` (45 tests).
- `fuzz_hvj` ran 600 s with `-seed=1`: 29,750,693 executions and 5,011 new units, with no crash
  and no divergence from `spec.h` (the clear on refusal included).

### What these results depend on

As in the `a6543e9` record:
- the bounds;
- the generalization argument;
- the CBMC fault [diffblue/cbmc#9925](https://github.com/diffblue/cbmc/issues/9925) and the
  `LC_ALL`/`TZ` exclusion;
- the shared libc models, differentially validated against glibc 2.39;
- CBMC's own models, assessed in #70.

`hvj_parse` is not fully verified.

Evidence is kept outside the repository, with a `MANIFEST.sha256`:
- the three runs' logs and `report.json`, and every CBMC log;
- the native test and fuzz logs, and the fuzz corpus;
- the scripts;
- the preflight, which is not a record.

## The guest parser hardening, qualified (#72, `0002a4c`)

**Candidate:** `0002a4c` (branch `guest-parser-hardening`), release run 52852374421, attested by
`release.yml`. Its tree is `4ed0f7e` plus the three pin files' new root filesystem digests. It
changes the guest init (a second `hullvm.job` refused; the boot line read whole or not at all;
`snprintf` results checked) and therefore the two root filesystems. The runner, helper, wrapper,
CLI, Hull, e2fsprogs and `vmlinux` are byte-identical to d70b959's on every platform.

**A void candidate first.** `e27b07b` (release run 52845485998) is void. Its pin commit
`91034d8` was made from a worktree whose index still held older versions of nine files, and so
reverted the hvj-parse area, `test_hvj.c`, `fuzz_hvj.c` and three records. The macOS release job
failed on it. `0002a4c` restored the nine files exactly. Nothing from `e27b07b` is used here.

**Images.** Release run 52842739940 (`4ed0f7e`) gave the new digests: `rootfs.ext4` and
`build-rootfs.ext4` changed, and nothing else.
- aarch64 and macOS: `93708afd…`, `1d3f036f…`. An independent build on spark (`git archive` of
  `4ed0f7e`, `guest/images/build-images.sh`) reproduced all six files.
- x86-64: `171b6050…`, `f882d24b…`. They were not reproduced on a second x86-64 host. The
  candidate run rebuilt both sets and matched them before bundling.

**The formal record applies by equivalence, not by a run on this commit.** The hvj-parse,
guest-args and drive-label record above ran at `0ddc351`. Every file in those areas' proof
dependency closure is identical at `0002a4c`: 60 blob comparisons, 0 differences, Keel
`f3dc96c5` at both commits. That is why it applies.

| | core-1 (x86-64) | spark (aarch64) | control-mac (arm64, macOS 26.6.2) |
|---|---|---|---|
| Run | kvm-qual 52861578577 | kvm-qual 52861578577 | `macos-system` window, 2026-12-31 01:20–01:23 |
| Attestations | bundle and `install.sh` verified | same | same, checked before staging |
| Installed files | 11 of 11 equal to the bundle | 11 of 11 | 12 by digest; `runner.json` is production's with only `vm.build_rootfs_sha256` = `1d3f036f…` |
| Runner | `f8f122a4…` (= d70b959) | `bce01f3c…` (= d70b959) | `1089b8e2…` (= d70b959) |
| Suite | **110 passed, 0 failed** | **110 passed, 0 failed** | **131 passed, 0 failed**, 3 not applicable (Linux cgroups, the jailer's cgroup removal, systemd `KillMode`) |
| Syscall denials | 0 | 0 | — |

**On the Mac**, the window staged every input root-owned in `/Library/Hull-VM-Qual/0002a4c` and
checked each by full digest there. The suite ran with `RESTART=1 CRASH=1 GUEST_EXIT=1
DUP_LABEL=1` and the confinement probe (`4b8123b2…`, built from `0002a4c`).

A first window at 00:58 stopped at the install, and the suite did not run. The runner refused
the work directory's `trust.json`, whose local-dev key was empty. The key had not been created
because the CLI refused a state directory under a group-writable parent on the preparing host.
That was a preparation fault. The work directory was prepared again, and the second window is
the result above.

**Production restored and verified on all three hosts.**
- **Linux:** kvm-qual 52864701464 on d70b959's own attested release run 52497603025. Each host
  got 11 of 11 files and 110 passed, 0 failed. Afterwards both had the d70b959 runner and image
  digests, no VMM or jailer process, and no per-VM cgroup.
- **The Mac:** after each window, d70b959 was restored from `/Library/Hull-VM-Qual/d70b959-prod`.
  All 13 production digests and the health check passed. No helper, Virtualization process or
  pool-uid process remained.

## The slot ledger, qualified on Linux (#74, `3bf4335`)

**Candidate:** `3bf4335` (branch `slot-ledger`), release run 53196472427, attested by
`release.yml`. Only the runner differs from the production baseline 0002a4c: aarch64 `16c502f4…`,
x86-64 `ae7be57e…`. The CLI, unit, uninstaller, Firecracker, jailer, Hull and images are
0002a4c's. macOS is not qualified here: it needs the §12.4 system-mode window, and automatic
reclamation there stays report-only until that evidence is reviewed and accepted.

**Two void candidates first.**
- **`673ed05`** (kvm-qual 53073129635): 97 passed, 24 failed on core-1; 98 passed, 23 failed on
  spark.
  - Runner defect: at startup the quiet check read every `/proc/N/status` once per released
    slot, so each start took slots × processes reads. That was 2–5 s without a socket; 0002a4c
    serves in about 0.1 s. Fixed in `b12971a`: one process-table pass for every slot.
  - Suite defects, fixed in `72c9c13`:
    - the suite waited 2 s after a restart, and not at all after the install;
    - it looked VMMs and jails up by run id, while the ledger names them by the slot's
      generation.
- **`72c9c13`** (kvm-qual 53180710300): core-1 passed (120, 0); spark failed 2.
  - The faster restarts put a job crash's automatic restart at a sixth start within 10 s.
    systemd's default start limit refused it ("Start request repeated too quickly").
  - Fixed in the suite only, in `3bf4335`: a deliberate crash waits until the last start is
    10.5 s old. The shipped unit is unchanged.

| | core-1 (x86-64) | spark (aarch64) |
|---|---|---|
| Run | kvm-qual 53203006890 | kvm-qual 53203006890 |
| Attestations | bundle and `install.sh` verified | same |
| Installed files | 11 of 11 equal to the bundle | 11 of 11 |
| Suite | **120 passed, 0 failed**, 10 not applicable | **120 passed, 0 failed**, 10 not applicable |
| Upgrade from 0002a4c | migration ran (1000 slots) | same |
| Restarts (recovery twice) | serving in 886 ms, 870 ms; no migration, nothing ambiguous | 1096 ms, 878 ms; same |
| Syscall denials | 0 | 0 |

**The ledger checks** (`e2e_kvm.sh`):
- each VMM runs in `vms/<generation>`, and its jailer `--id` is that generation;
- the live slot is used, not fenced;
- after every VM end, the crash cases and recovery, no per-VM cgroup is left and the ledger is
  quiet: nothing used or fenced, no write failure, no unresolved orphan;
- recovery run twice leaves the same ledger.

**Not applicable, 10 per host.**
- Eight are "jails removed". The jail base is `root:root 0700`, and kvm-qual runs the suite as
  `hvqual`, which cannot list it. The VMM and per-VM cgroup checks stand in for them.
- The ledger admin commands and the §9 rollback: root-only, and `qual-root.sh` has no ledger
  command. They are covered by the restore below.
- The fault-injected cases (uncertain or failed termination, unavailable probes, stale
  completions, write failures): the hooks are test-only, so the unit tests and `e2e_process.sh`
  cover them.

**The earlier records' jail checks never looked.** Before `72c9c13`, the suite checked for a jail
with `[ -e /srv/hull-vm/jail/firecracker/$RUN ]`. As `hvqual` that test is false whatever exists.
So the "jail removed" lines in every kvm-qual run, including the d70b959 and 0002a4c records
above, passed without looking. The "no VMM left" and "per-VM cgroup removed" checks in those
runs were real, and so were the root-run promote scripts' "no jail left" checks.

**The §9 rollback, then production restored.** Mark ran `restore-linux.sh` on each host with
sudo, one host at a time, from the qualified candidate (sha256 `2d2176ca…`). Both were ACCEPTED,
53 PASS each:
- spark at 23:14 CET, core-1 at 23:37 CET on 2027-01-01;
- `ledger drain`, then nothing used or fenced;
- the runner stopped;
- `ledger status --require-empty --operator-confirmed` printed the `rolled_back` marker, and
  `ADMIN.log` recorded it as uid 0;
- 0002a4c installed, with the promotion's acceptance: VM and job smoke tests under a one-use
  signer, then the exact production trust file;
- `state/slots` and `ADMIN.log` preserved.

Afterwards each host has 0002a4c's digests, its production trust (spark `c795495b…`, core-1
`1cfc5e24…`) and runner.json, no VMM and no drop-ins. Evidence: `hvq-evidence/qual-74-3bf4335/`.
