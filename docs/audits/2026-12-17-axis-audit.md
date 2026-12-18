# Axis audit: hull-vm after Milestone 3 (Virtualization.framework, the sandbox provider)

**Date:** 2026-12-17
**Tree:** `aa961d3`

This audit asks one question: did adding a second VMM (`vz`) and a second confinement provider
(`sandbox`) keep the axes of docs/architecture.md separate? The previous audit
(2026-12-13-axis-audit.md, gaps G1-G19) was written before either existed. The C-level findings
are in 2026-12-17-c-audit.md.

## 1. Architecture map (what changed)

| Axis | Code | Notes |
|---|---|---|
| Hypervisor | `host.c` `hv_hypervisor_probe("hvf")`: `sysctl kern.hv_support` | probed only, as KVM is |
| VMM | `backend_vz.c` (an `HvBackend`), `runner/vz/hull-vm-vz.swift` (one process per VM) | config `vm.vz.binary` |
| Confinement | `confine.c` `SANDBOX` (`HvConfiner`), `runner/vz/hull-vm-sandbox.c` (exec wrapper) | config `vm.sandbox.{binary,base,uid_base,uid_count}`; slots = `uid_count` |
| Transport | the helper reproduces Firecracker's hybrid vsock contract: `<root>/v.sock` + `CONNECT <port>`, guest-initiated streams to `<root>/v.sock_<port>` | the preamble stays in the driver (`vz_stream_connect`) |
| Disk format | `disk_ext4.c` (shared with Firecracker): `mkfs.ext4 -d`, `debugfs` dump | e2fsprogs built for macOS, pinned |
| Host plumbing | `hv_proc_starttime` (macOS), `getgrouplist` / `_NSGetExecutablePath` / `OPEN_MAX` under `__APPLE__` | not backend knowledge |
| Packaging | `packaging/macos/` (installer, launchd plist, pool accounts) | |

## 2. Traces (vz × sandbox)

- **Launch:**
  - The API request leads through staging and `hv_verify_decide` to the review binding.
  - `drive_from_tree` (`hv_ext4_drive_from_tree`) makes the drives.
  - On a worker, `prepare` (`vz_prepare`) runs `cf->place` (`sb_place`: pool uid, bootout,
    root). It then links the images, moves the drives in and hands them over (`cf->own`), and
    writes `vz.json`.
  - Back on the loop: `stream_listen` (`v.sock_1080` → listening fd → broker), then `start`
    (`cf->wrap` → `hull-vm-sandbox` → `hull-vm-vz`).
  - The readiness probe goes over `stream_connect` (the `CONNECT` preamble in the driver),
    then the ingress listener, then `ready`.
  - **Backend touch points above the interface:** none.
- **Guest-initiated stream:**
  - The guest connects to vsock 1080. The helper's `VZVirtioSocketListener` connects to
    `<its root>/v.sock_1080`.
  - The runner's listener fd belongs to exactly one run, so the run is known from the endpoint.
  - The stream then goes through broker policy to the upstream.
  - Another run's helper cannot reach this socket. The sandbox profile and the 0700 root both
    prevent it, and the qualification probed it (`another run's v.sock_1080: connect`).
- **Build:**
  - The output drive is taken back with `disk_extract` (`hv_ext4_disk_extract`), as the pool
    uid, through `extract_identity`.
  - The core receives a tree and never sees a format.
- **Stop:**
  - The core sends a stop over the guest contract's control port. The guest init stops the
    app and powers off.
  - `guestDidStop` makes the helper exit 0. The core sees the child exit (`SIGCHLD`) and runs
    `finalize`, which calls `cleanup` (`vz_cleanup` → `sb_remove`).
  - The fallback is `vz_request_stop` (SIGTERM → `requestStop`) on a worker.
- **Crash recovery:**
  - On restart, `hv_manager_recover` finds the recorded backend, which calls `vz_reap_stale`
    (pid together with start time, the recorded confinement, the recorded root).
  - The startup sweep (`vz_sweep` → `sb_sweep`) then boots out every pool account's launchd
    domain and removes every root.

**Mechanical check of the core.** The skill's grep over `manager.c`, `main.c`, `stage.c`,
`verify.c`, `policy.c`, `broker.c`, `ingress.c`, `relay.c`, `admission.c` and `slots.c` found no
backend names or paths. The hits it did produce are all justified:
- `hullvm.*` boot arguments: the guest contract;
- `be->name`, used only in logs and events;
- `__APPLE__` blocks for host plumbing;
- `stage.c`'s "sandbox", which is libhull's own sandbox, not the provider.

The CLI has no hits. Adding `vz` needed no edit of the core: only selection (`host.c`), the
per-axis config keys (`config.c`) and the new files.

## 3. Findings

| # | Severity | Finding | Contract | Smallest fix |
|---|---|---|---|---|
| G20 | medium | **Confinement removal blocks the event loop.** `finalize` calls `be->cleanup` on the loop, and `j_remove` and `sb_remove` call `hv_rmtree` synchronously on a root holding the drive images. G13 moved `prepare` to a worker. Teardown is the remaining blocking call. | §3 "no blocking on the loop" | The provider renames the root into a trash directory under its base, and a worker removes it. The sweep clears leftovers. |
| G21 | low | **Drivers write the confinement name into their recovery record themselves.** They map `be.jailed` to a fixed string: `"sandbox"`/`"none"` in `vz_meta_json`, `"jailer"`/`"none"` in `fc_meta_json`. A second provider for the same VMM would be recorded wrongly, and recovery would then call the wrong `remove`. | §2.3 "confinement separate from the VMM" | Record `hv_confiner_select(c)->name`, or keep the provider in `HvVm.be` when `place` runs. |
| G22 | high | **System mode does not check who controls the VMM, wrapper and disk-tool executables** or the images. Only the configuration files and the pinned `hull` are checked. On macOS the install prefix's parent directory is writable by a user (C audit H1). | §3 "untrusted data stays unprivileged"; docs/security.md | Check ownership of every host-controlled executable and its parent directories at startup, and use an install prefix that is root-only. Requires a re-qualification. |
| — | (documented) | The helper's own memory and CPU are not capped. `sb_limits` returns 0, and the runner logs this at startup. Guest memory and vCPUs are hard caps of the VMM. | §2.3 limits | None now: it is a documented gap of Milestone 3. A watchdog (`proc_pid_rusage`) is a possible later step. |

## 4. Combination matrix

| Hypervisor × VMM × confinement | State |
|---|---|
| KVM x86-64 × Firecracker × jailer | qualified (`0896ca9`, `f23f697`, `044ccab`; runner carry-over to `057416f`) |
| KVM aarch64 × Firecracker × jailer | qualified (`f23f697`, `044ccab`; carry-over to `057416f`) |
| KVM × Firecracker × none | dev only; tested by `e2e_kvm.sh` dev targets |
| HVF × VZ × sandbox | **qualified** for a single-operator launchd install (`057416f`), with the limits in docs/qualification.md and finding G22 |
| HVF × VZ × none | dev only; tested (`macos-dev` target) |
| any × process × none | dev only, refused in system mode; CI |
| sandbox × Firecracker, jailer × VZ | refused at startup (`supports`) |
| WHP × HCS × AppContainer | not started |

## 5. Contract check (docs/architecture.md §3)

| Contract | State |
|---|---|
| Hypervisor only probed | held (`kern.hv_support`, as `/dev/kvm`) |
| VMM behind `HvBackend` | held: no core edit for `vz` |
| Confinement separate from the VMM | held, except that the recovery record names the provider from the driver (G21) |
| Transport: connecting fd / listening fd; preamble in the driver | held |
| Disk format behind the interface; unprivileged extraction | held in system mode (dev as root: C audit L1) |
| Guest contract VMM-neutral | held: the same init, images and `hullvm.*` arguments; `hullvm.exit=poweroff` chosen by the driver |
| Lifecycle exact, no blocking on the loop | partly: teardown blocks (G20) |
| Limits stated once, mapped per provider, gaps reported | held (logged at startup) |
| Untrusted data unprivileged | held for data; the host binaries' ownership is not checked (G22) |

## 6. Roadmap

1. **Now:** G22 / C audit H1 (install prefix and runtime checks of the executables' parent
   directories), then re-qualify Milestone 3 on macOS. On Linux the same check is a regression
   run.
2. **With it:** G20 (teardown on a worker), G21 (record the provider), C audit L1 and L3.
3. **Later:** narrow `sysctl-read` (C audit L2) after a spike (done in `f8cfcac`); a watchdog for the helper's own
   memory and CPU.

## 7. Changes made

None to code. This audit adds its report and updates docs/architecture.md §4.

## 8. Remediation

G20 (`d7839ea`), G21 (`dbf54a0`) and G22 (`1f4eb6f`) are fixed on the branch `trusted-paths`
and re-qualified at `77349d1` on macOS and both Linux KVM hosts (docs/qualification.md). The
matrix above records the state at `aa961d3`; for HVF × VZ × sandbox, the qualified install is
now the one at `77349d1`.
