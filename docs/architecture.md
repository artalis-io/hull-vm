# Architecture: layers and axes

Status: **design**. It describes the separation hull-vm must keep, the contracts between the
parts, and where today's code does not keep it yet (§4, from the axis audit of 2026-12-13). The
migration at the end is incremental. No step has been made yet.

`docs/design.md` is the product specification. `docs/backends.md` lists the platform assumptions.
This document says which part owns what. `.claude/skills/axis-audit` checks the code against it.

## 1. The picture

```text
 Hull VM (product)     CLI (hull-vm), packages, signing, review UX
 ───────────────────── runner API (Unix socket, JSON): the product boundary ──────────────
 Runner core           staging · signature/trust · review binding · policy · broker ·
                       ingress · lifecycle · logs · quotas · recovery
 ───────────────────── VM interface (HvVm*): VMM-, confinement- and hypervisor-neutral ────
 Machine axes          ┌ VMM            Firecracker | Virtualization.framework | Hyper-V HCS
 (orthogonal,          │                | process (test double)
  each replaceable)    ├ Confinement    jailer | none (dev) | macOS sandbox | AppContainer+job
                       ├ Transport      FC hybrid vsock (UDS) | VZ virtio-socket | hvsock | TCP
                       ├ Disk format    raw ext4 | VHDX | directory (test double)
                       └ Hypervisor     KVM | HVF | WHP/MSHV   (consumed by the VMM, probed only)
 Host plumbing         Keel event loop, peer credentials, process identity, file ownership
 ───────────────────── guest contract: boot args, drive roles, vsock ports, stop and exit ──
 Guest                 hull-vm-init (PID 1) · Hull app · build steps    (VMM-neutral)
```

Each layer talks only to the one below it, through a named contract. The machine axes don't call
each other. The VM interface composes them.

## 2. The parts

### 2.1 Hypervisor

This is the hardware virtualization the VMM uses: KVM on Linux, Hypervisor.framework (HVF) on
macOS, WHP or MSHV on Windows.

- **The runner never calls a hypervisor API.** It **probes** the hypervisor and **reports** what
  it found:
  - is it present and accessible (`/dev/kvm` read/write, the entitlement, the Windows feature);
  - the host architecture;
  - nested virtualization, where that matters.
- A probe failure is a normalized error: `no_hypervisor` / `hypervisor_access`, with the native
  detail kept.
- The VMM declares which hypervisor it needs, and the hypervisor declares which guest
  architectures it can run. The guest-arch check for a package (`binary_supported`) asks
  "can this host boot linux-<arch>?". That is a hypervisor and host question, not a Firecracker
  one.

### 2.2 VMM

The VMM is the program that owns one VM: its device model, boot and lifecycle. Examples are
Firecracker, Virtualization.framework through a helper, and Hyper-V HCS.

A VMM driver turns a **VM spec** into a running VM:
- the kernel and rootfs;
- drives with roles and read-only flags;
- vCPUs and memory;
- `hullvm.*` guest arguments;
- the console sink.

After start, the driver provides:
- start, a stop request, kill, exit observation and cleanup;
- what to persist, and reaping after a runner restart.

It also contributes **its own** parts of the boot contract: the console device, `reboot=k`,
`pci=off`, the API socket, and the config format.

Its config lives under its own key. A Firecracker driver knows the `vm.json` schema,
`api.sock`, `SendCtrlAltDel` and the jail layout it is handed. Nothing else does.

### 2.3 Confinement

Confinement is how the VMM **process** is contained on the host. It's separate from the VMM:
the same Firecracker runs jailed (system mode) or not (dev mode), and a Cloud Hypervisor would
need confinement without a jailer.

A confinement provider:
- allocates the per-run identity (uid/gid slot);
- makes the root the VMM sees (chroot, or a sandbox container);
- turns the runner's resource limits (memory, CPU, pids) into its own mechanism (cgroup v2
  through the jailer, job objects, ...);
- wraps the VMM's exec (the jailer is an argv prefix);
- removes all of it, including after a crash.

Valid pairs are declared, never assumed. jailer+Firecracker is valid. jailer with any other VMM is
refused at config time.

### 2.4 Transport

The transport is how the host reaches the guest. It is the VMM's capability, behind a
VMM-neutral contract:

- **Host-initiated stream to guest port P:** returns a nonblocking fd that is connecting.
  Any protocol preamble (`CONNECT P\n` / `OK`) is the driver's business, and the core only sees
  bytes after it. Today the preamble is exposed to `ingress.c`; it should be completed or
  hidden inside the driver.
- **Guest-initiated streams to host port P:** returns **a listening fd** owned by the runner's
  event loop. It must not return a filesystem path: Firecracker binds `<uds>_P`, VZ hands over
  a connection, and hvsock binds an `AF_HYPERV` socket.
- **Run identity is the endpoint.** A stream that arrives on a run's listener belongs to that
  run. The broker and grants rely on this.

### 2.5 Disk format

The disk format is how a staged tree becomes a drive, and how a guest-written drive becomes a
tree again:
- `make(tree) -> drive`;
- `extract(drive, paths) -> tree`, used for the build output.

It is chosen by the VMM's capability: raw ext4 for Firecracker and VZ, VHDX for Hyper-V, a
directory for the process double. **Extraction parses guest-controlled data**, so it always runs
unprivileged (the run's slot uid), whatever the format.

### 2.6 Host plumbing

The host-level pieces the core needs, kept apart from any VMM:
- the event loop (Keel);
- peer credentials;
- process identity (pid plus start time on Linux, `proc_pidinfo` on macOS, a handle on
  Windows);
- file-ownership hand-offs;
- spawning helpers as another uid.

### 2.7 Runner core

The runner core is the product logic above the VM interface: staging, verification, review
binding, policy, the broker, ingress, lifecycle, logs, quotas and recovery.
- It names no VMM, confinement, transport or disk format.
- It never parses untrusted input as root (AGENTS.md).
- It re-checks trust on the staged bytes at launch.

### 2.8 Guest contract

The guest contract is the agreement between the host side and `hull-vm-init`, and it is the
same for every VMM:

| Item | Contract |
|---|---|
| Boot args | `hullvm.mode=run|build`, `hullvm.port`, `hullvm.ingress`, `hullvm.egress`, `hullvm.input`, `hullvm.test_exit_s`. VMM-specific args are added by the driver. |
| Drives | By order and role. Run: `vda` rootfs, `vdb` pkg (ro), `vdc` data, `vdd` input (ro). Build: `vdb` src (ro), `vdc` out. |
| Transport | AF_VSOCK in the guest: 80 ingress (host→guest), 1080 egress (guest→host). Linux exposes VZ virtio-vsock and Hyper-V `hv_sock` through the same AF_VSOCK API. |
| Stop | The init receives SIGINT/SIGTERM, sends SIGTERM to the app, waits 5 s, then SIGKILL. **Today the trigger is the VMM's (Firecracker `SendCtrlAltDel` → SIGINT).** |
| Exit | The app exits, the init powers off, and the VMM exits. That is the only exit signal the core relies on. |
| Console | The init's and kernel's lines go to the VMM's console. The core treats them as untrusted bytes, through a capped sink. |

### 2.9 Product (Hull VM)

The CLI, packages and signing UX. It talks to the runner's API and nothing else. It never learns
which VMM, confinement or hypervisor is in use, except as display strings the runner reports.

## 3. Contracts across the VM interface

These hold for every backend combination.

1. **Ownership.** The core owns a run. The VM interface owns one VM instance for that run. Exactly
   one teardown happens per instance, whichever of stop, exit, kill, failed start or
   restart-reap gets there first. Later signals are no-ops.
2. **Non-blocking.** Every VM-interface call made on the event loop returns without waiting on
   the guest or the VMM. Anything that must wait runs on a worker or is event-driven: a stop
   request, a connect, a reap.
3. **Errors.** VM-interface failures map to stable `HvErr` reasons (`no_hypervisor`, `vmm_start`,
   `vmm_exited`, `transport`, `disk_make`, `disk_extract`, `confine`), and the native detail is
   kept in the message.
4. **Persistence.** What a backend persists for recovery is opaque to the core: it's a JSON
   object it hands back to the same backend. Reaping is idempotent. A process is identified by
   pid plus start time, never pid alone.
5. **Limits.** The core states its limits once, in its own terms: memory, vCPUs, pids, disk,
   log size. Confinement and VMM map them, and a limit that can't be honored is refused at
   config time.
6. **Untrusted data.** Console output, the build output drive and guest-initiated streams are
   guest-controlled on every backend. They are handled unprivileged or through a capped sink,
   never parsed as root.
7. **Selection.** `vm.backend`, `vm.confinement` and the disk format are validated as a
   combination at startup, and the result is observable: the startup log line, `version`, and
   `/v1/health`. An incompatible or partial combination is refused, never silently downgraded.

## 4. Where the code stands

Audited 2026-12-13 at `0991910` (`docs/audits/2026-12-13-axis-audit.md`), then updated for the
fixes made right after it.

| # | Coupling | Where | Contract |
|---|---|---|---|
| G1 | The core extracts the build output itself: `be->name == "process"`, `vm.drive_paths[1]`, `vm.root/out.ext4`, `vm.jailed`/`vm.uid`, and runs `debugfs` | `manager.c` `build_extract_work` | 2.5, 3.6 |
| G2 | Guest-initiated streams arrive on a filesystem path the core binds; the broker binds AF_UNIX by path | `hv.h` `host_listen_path`/`prepare_listener`, `manager.c` `launch_done`, `broker.c` `hv_broker_listen` | 2.4 |
| G3 | The core sends the driver's preamble and parses Firecracker's `OK` reply | `ingress.c` `guest_dial`/`dial_ready` | 2.4 |
| G4 | Confinement (jailer argv, uid = base + slot, chroot layout, chown, cgroup args and removal) is in the Firecracker driver; the slot allocator and `hv_cgroup_expose` are in the core | `backend_fc.c`, `manager.c` `alloc_slot`/`on_probe`, `cgroup.c` | 2.3 |
| G5 | `HvVm` holds backend state: `root`, `uid/gid`, `jailed`, `starttime`, `proc_port`, `drive_paths` | `hv.h` | 3.1 |
| G6 | Firecracker, jailer and ext4 keys are flat in the common config; the only hypervisor check is `/dev/kvm` for dev-mode Firecracker (system mode relies on the unit's `ConditionPathExists`); nothing is reported | `config.c` | 2.1, 2.2, 3.7 |
| G7 | Process identity (`proc_starttime`) is inside the Firecracker driver; the process backend has none | `backend_fc.c` | 2.6, 3.4 |
| G8 | `request_stop` makes a blocking Unix-socket HTTP call from the event loop: connect, send and receive, 1 s each (up to about 3 s) | `fc_request_stop`, `manager.c` `h_stop` | 3.2 |
| G9 | The guest arch check uses `uname` inside the VMM driver; the process backend checks only that the file is executable | `fc_binary_supported` | 2.1 |
| G10 | The stop trigger is Firecracker's `SendCtrlAltDel` (CAD → SIGINT to PID 1) | guest contract | 2.8 |
| G11 | Guest exit is `reboot(RB_AUTOBOOT)`, which ends the VM only because the driver adds `reboot=k` | `hull-vm-init.c`, `backend_fc.c` `BOOT_ARGS` | 2.8 |
| G12 | Builds persist no VM state: runner shutdown does not stop them and restart does not reap them, so build jails (and, without `KillMode=mixed`, build VMMs) are left behind | `manager.c` `build_prep_done`, `hv_manager_shutdown`, `hv_manager_recover` | 3.1, 3.4 |
| G13 | `be->prepare` runs on the event loop and copies the kernel, rootfs and drives when the jail is on another filesystem | `manager.c` `launch_done`/`build_prep_done`, `fc_prepare`, `hv_move_file` | 3.2 |
| G14 | The process backend reaps by pid alone, and the Firecracker reaper removes the jail under the current `jail_base`, not the recorded one. (Fixed: recovery now reaps with the backend that wrote the record, and never with the process reaper in system mode.) | `p_reap_stale`, `fc_reap_stale` | 3.4 |
| G15 | Disk-format file names (`*.ext4`) are listed in the core for cleanup | `manager.c` `finalize`, `hv_manager_recover`, `build_remove_intermediates` | 2.5 |
| G16 | Selection is partly validated: `process` + `jailer` is accepted and reported as `jailer`; dev `jailer` without root fails per launch; `version` reports no combination. (Fixed: `debugfs` and the build rootfs are checked at startup.) | `config.c`, `main.c` | 3.7 |
| G17 | Failure reasons differ by backend and the §3.3 reasons do not exist | both backends, `images.c` | 3.3 |
| G18 | Limits apply only through jailer cgroups; builds are outside `limits.max_runs` | `cgroup.c`, `manager.c` `quota_run` | 3.5 |
| G19 | Root parses `package.sig` and the build guest's `result.json`/`package.sig` with `sh_json` (bounded, fuzzed), contrary to AGENTS.md; `docs/security.md` now says so | `verify.c` `hv_verify_decide`, `manager.c` `build_extract_work` | 3.6 |

Already in line:
- the CLI has no VMM knowledge;
- staging, verification and policy never touch the backend;
- the init depends on its `hullvm.*` arguments, the drive order and the vsock ports, except for
  the stop trigger (G10), the exit (G11) and the virtio-blk device names;
- the process double runs the same core for runs (builds branch on it, G1);
- runs have one teardown path (`teardown`/`finalize`); a VMM killed but not yet reaped now
  keeps its uid slot and its run record until its exit arrives;
- the Firecracker reaper identifies a VMM by pid plus start time.

## 5. Proposed interface (to be confirmed by the audit)

`HvBackend` becomes a **VM interface** composed from the separate axes. The core keeps calling
one table, and the table no longer exposes backend state.

```c
/* The core sees only this. */
typedef struct HvVmOps {
    const char *name;                                  /* "firecracker+jailer", for display */
    int  (*host_can_boot)(const char *elf, char *why, size_t n);   /* hypervisor + arch */
    int  (*disk_make)(HvVmInst *, const HvDiskReq *, HvErr *);     /* tree -> drive      */
    int  (*disk_extract)(HvVmInst *, const char *role, const char *const *paths,
                         const char *dest, HvErr *);               /* unprivileged       */
    int  (*start)(HvVmInst *, const HvVmSpec *, HvErr *);          /* spec is neutral    */
    int  (*stream_connect)(HvVmInst *, uint32_t port);             /* fd, preamble done  */
    int  (*stream_listen)(HvVmInst *, uint32_t port);              /* listening fd       */
    void (*request_stop)(HvVmInst *);                              /* never blocks       */
    void (*kill)(HvVmInst *);
    void (*cleanup)(HvVmInst *);                                   /* idempotent         */
    int  (*persist)(HvVmInst *, ShJsonWriter *);                   /* opaque to the core */
    int  (*reap)(const ShJsonValue *meta);                         /* 1 = killed a VMM   */
} HvVmOps;
```

`HvVmInst` is opaque to the core. Inside it, two separately replaceable parts are composed:

- **`HvVmmDriver`** (`vmm_firecracker.c`, `vmm_process.c`): the config format, the boot-arg
  additions, the API calls, the transport details, and the disk format it accepts.
- **`HvConfiner`** (`confine_jailer.c`, `confine_none.c`): the slot identity, the root, the exec
  wrapper, limits, and removal. It declares which VMM drivers it can wrap.

The process identity moves to host plumbing (`hv_proc_ident`). The hypervisor probe becomes
`hv_hypervisor_probe()`, which reports what it found.

## 6. Migration (each step stands alone and is tested by `e2e_process.sh`, then `e2e_kvm.sh`)

0. **G19 (security, first):** parse `package.sig` and the build guest's JSON in the helper uid,
   and hand the runner a small fixed-schema summary.
1. **G1, G15:** move build-output extraction and drive file names behind the interface
   (`disk_extract`). The core stops naming backends, jail paths and `*.ext4`.
2. **G8, G13:** make `request_stop` non-blocking (event-driven, or on a worker), and move
   `prepare` off the event loop.
3. **G12:** persist build VMs like runs, so shutdown stops them and restart reaps them.
4. **G2, G3:** `stream_listen` returns a listening fd, and `stream_connect` completes the
   preamble inside the driver.
5. **G7, G9, G14:** process identity to host plumbing (the process backend gets it too), the
   reaper uses the recorded root, and `hv_hypervisor_probe()` reports in `version` and
   `/v1/health`.
6. **G4, G5:** split confinement out of `backend_fc.c` (`confine_jailer.c`, `confine_none.c`),
   move the slot allocator with it, and make `HvVmInst` opaque.
7. **G6, G16, G17, G18:** config nesting (`vm.firecracker{}`, `vm.confinement{}`), reading the
   flat keys for one release with a deprecation note; combination checks; normalized reasons;
   builds counted in the global cap. This is a public config change: document it first.
8. **G10, G11 (guest contract):** stop over the transport (a VMM-neutral control port, with the
   VMM's own stop as a fallback), and a power-off that ends the VM on every VMM. It changes the
   init, so it needs a new image set and a KVM run.

Steps 0 to 6 change no external behaviour and need no re-qualification beyond the normal runs.
Steps 7 and 8 change the config file and the guest contract.
