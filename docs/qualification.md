# Qualification

## Milestone 1: Linux x86-64, KVM, Firecracker

**Status: QUALIFIED on 2026-12-12, at commit `63ced593db18a555316b6ffad6d6d7af8b4136bd`**
(see "Re-qualification at 63ced59" at the end; the first run, below, was on the pre-commit tree). The runner was in system mode (root, Firecracker jailer)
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
- **A guest that exits on its own after it is ready.** Hull v0.30.3 gives an app no way to end
  its own process (H8). The guest-exit path (app exit → init powers off → VMM exits → teardown) was
  exercised through `stop` and through failed startup, which share it.
- **Resource limits.** The jailer runs with `--cgroup-version 2` and no `--cgroup` limits. A VM
  is bounded by its vCPU and memory configuration, not by cgroup quotas (`vm.jailer_args` takes
  them). Since added: per-VM cgroups with limits, capped logs and per-user quotas (not
  covered by this run; see "Re-qualification").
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

## Since 63ced59 (not yet re-qualified)

Changed since the qualified commit, so its results do not cover them:
- per-VM cgroups with limits, capped logs, per-user quotas, periodic GC;
- the security-review fixes;
- packages built by a development Hull reported as `dev_hull_build`;
- guest images without a distribution (docs/design.md §7 "Images"), with the build steps in C.

Development runs of `e2e_kvm.sh` on core-1 (`RESTART=1 CRASH=1 HULL_DEV=…`, new images) pass
51/51, including the cgroup limits on KVM and runner crash recovery. This is not a qualification:
the tree was not a pushed commit cloned fresh.

Crash recovery on KVM: the runner was SIGKILLed (`systemctl kill --kill-whom=main`) with a run
live and a grant active. systemd restarted it. The stale VMM was gone, and so were the loopback
listener, the jail and the per-VM cgroup. The run was aborted with `runner_restarted` and no grant
was revived. The VMM was killed by **systemd**, not by the runner: the unit has `KillMode=mixed`,
so when the main process dies systemd kills the rest of the service cgroup before the restart.
The restarted runner then ended the stale run and removed what the VMM left behind. Under the
shipped unit, the runner's own kill of a live stale VMM (`reap_stale`) is therefore a fallback
that KVM does not reach; it is covered by the process backend.
