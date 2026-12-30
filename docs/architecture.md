# Architecture: layers and axes

Status: **implemented** on branch `architecture`. This document describes the separation hull-vm
keeps and the contracts between the parts. §4 records the gaps the 2026-12-13 axis audit found
and how each was closed.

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
  detail kept (`host.c`).
- The VMM declares which hypervisor it needs, and the hypervisor declares which guest
  architectures it can run. The guest-arch check for a package (`hv_host_can_boot`) asks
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
- `extract(drive, paths) -> tree`, used for the build output, a job's `result.json` and its
  exports. Each path must be a plain file under its cap, reached through no link. Anything else
  fails with `extract_not_file` or `extract_over_cap`; an absent path is skipped. Both
  extractors hold to this: the process double walks the path with `O_NOFOLLOW`, and the raw
  ext4 one (`disk_ext4.c`) checks each component with `debugfs stat`, then dumps by inode.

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
- It reaches every privileged operation through `priv.c` (`hv_priv_*`): workers as another
  uid, the backend's VM operations, recovery. `tests/check_priv_boundary.sh` enforces this
  on the core's files.
- It re-checks trust on the staged bytes at launch.

### 2.8 Guest contract

The guest contract is the agreement between the host side and `hull-vm-init`, and it is the
same for every VMM:

| Item | Contract |
|---|---|
| Boot args | From the core: `init=/sbin/hull-vm-init`, `hullvm.mode=run\|build\|job`, `hullvm.port`, `hullvm.ingress`, `hullvm.egress`, `hullvm.control`, `hullvm.input`, `hullvm.test_exit_s`; for a job, `hullvm.job=test\|build` and `hullvm.env.LANG\|LC_ALL\|TZ` (docs/jobs.md; the guest init's job mode, `hullvm.mode=job`: the src and out drives, the job steps as uid 1000, the two streams connected before the program starts, then power-off). From the driver: its console, root device and `hullvm.exit`. The init uses the line only if it reads all of it, at most 4095 bytes; otherwise it keeps its defaults and a job guest runs nothing. A job's settings are refused, never resolved, when one is repeated (docs/jobs.md, "The guest's command line"). |
| Drives | By ext4 label, never by device name: run `pkg` (ro), `data`, `input` (ro); build `src` (ro), `out`. The root device is the driver's argument. |
| Transport | AF_VSOCK in the guest: 80 ingress (host→guest), 1080 egress (guest→host), 7 control (host→guest); for a job, 1101 stdout and 1102 stderr (guest→host, raw bytes, docs/jobs.md). Linux exposes VZ virtio-vsock and Hyper-V `hv_sock` through the same AF_VSOCK API. |
| Stop | "stop" from the host (CID 2) on the control port, or SIGINT/SIGTERM (the VMM's own stop, the fallback). The init sends SIGTERM to the app, waits 5 s, then SIGKILL. |
| Exit | The app exits and the init ends the VM as `hullvm.exit` says (`reboot` or `poweroff`), and the VMM exits. That is the only exit signal the core relies on. |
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
   pid plus start time, never pid alone. A reap can be asked to keep one drive (`HvKeep`, a
   job's out drive): once the VMM is confirmed gone, the backend moves that drive back to a
   path the core names, before it removes the VM's files. The core never learns where the
   backend kept it.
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

The axis audit of 2026-12-13 (`docs/audits/2026-12-13-axis-audit.md`) found gaps G1-G19 at
`0991910`. All of them were closed on branch `architecture`:

| # | Gap | Closed by |
|---|---|---|
| G1 | The core extracted build output itself (backend names, jail paths, `debugfs`) | `disk_extract`: the backend reads three named files back, each under a cap |
| G2 | Guest listeners were filesystem paths the core bound | `stream_listen` returns a listening fd; the broker takes the fd |
| G3 | The core sent Firecracker's preamble and parsed its reply | `stream_connect`: the driver completes its own handshake (`dial.c`) |
| G4 | Confinement lived in the Firecracker driver and the core | `confine.c` (`jailer`, `sandbox`, `none`): identity, root, paths, ownership, wrapper, limits, removal, sweep. The slot table is sized by the provider's identity pool (`vm.slots`), not by a jailer key |
| G5 | `HvVm` exposed backend state | `HvVm.be`, which the core never reads |
| G6 | Flat backend keys in the config; the KVM check was Firecracker-specific | per-axis config objects (flat keys still read, with a warning); `host.c` probes the hypervisor a backend declares |
| G7 | Process identity was in the Firecracker driver | `hv_proc_starttime` (Linux and macOS); the process backend checks it too |
| G8 | The VMM stop request blocked the loop | a worker, on a copy of the VM descriptor |
| G9 | The guest-arch check was in the driver | `hv_host_can_boot` |
| G10 | The stop trigger was Firecracker's Ctrl-Alt-Del | the guest contract's control port; the VMM's stop is the fallback |
| G11 | Guest exit worked only because of `reboot=k` | `hullvm.exit`, chosen by the driver |
| G12 | Builds were neither stopped at shutdown nor reaped | live builds are tracked and their VMM records reaped; a startup sweep clears jails and cgroups |
| G13 | `prepare` copied images on the loop | a worker |
| G14 | Recovery used the configured backend and the current `jail_base` | the recorded backend and root |
| G15 | The core named `*.ext4` drive files | drives live in `<dir>/drives` |
| G16 | Backend combinations were partly validated | checked at startup and reported (`check-config`, the startup log, `/v1/health`) |
| G17 | Failure reasons differed by backend | `vmm_start`, `confine`, `disk_make`, `disk_extract`, `transport`, `no_hypervisor` |
| G18 | Limits came only from jailer cgroups; builds were outside the cap | builds count in `limits.max_runs`; the runner warns at startup when limits are not enforced |
| G19 | Root parsed `package.sig` and guest JSON | the sealed parse worker (docs/security.md) |

The axis audit of 2026-12-17 (`docs/audits/2026-12-17-axis-audit.md`, at `aa961d3`) checked
the second VMM (`vz`) and the second confinement provider (`sandbox`). Adding them needed no
edit of the core. It found these gaps, all fixed and re-qualified at `77349d1`:

| # | Gap | Fix |
|---|---|---|
| G20 | Removing a VM's root (`j_remove`, `sb_remove`) ran on the event loop, from `finalize` | The root is renamed into a root-only `.trash` and removed on a worker (`hv_rmtree_deferred`) |
| G21 | Drivers wrote the confinement name into the recovery record, from `be.jailed` | `place` records the provider's name in `be.confiner` |
| G22 | System mode did not check who controls the executables or the images (only the configuration files and the pinned `hull`); the macOS prefix's parent was user-writable | Every trusted file and each directory on its path, before and after resolving links, must be root-owned and not writable by group or others (`hv_check_trusted_path`); the macOS install moves to `/Library/Hull-VM` |

Still as designed, not gaps:
- `vm.jailer.uid_count` sizes the VM slots: it is the number of identities confinement can hand
  out.
- The `none` confinement and the `process` backend enforce no limits. They are dev-only, and the
  runner says so at startup.

## 5. The interface

As implemented:
- `HvBackend` (the VM interface) and `HvConfiner` (confinement) are declared in
  `runner/src/hv.h`.
- Their operations are listed in `docs/backends.md`.

The core calls only `HvBackend`. A VMM driver composes:
- its own config, API and boot arguments;
- the confinement selected by `vm.isolation`, through `HvConfiner`;
- host plumbing (`dial.c`, process identity).

The hypervisor is probed by `host.c`. Adding a VMM means:
1. a new driver;
2. a confinement provider that supports it, or `none` for development;
3. an entry in `hv_backend_named` / `hv_backend_select`.

Nothing in the core changes (checked by `/axis-audit`'s grep).
