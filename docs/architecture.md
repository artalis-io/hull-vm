# Architecture: layers and axes

Status: **design**. It describes the separation hull-vm must keep, the contracts between the
parts, and where today's code (`hardening` at `0991910`) does not keep it yet. The migration at
the end is incremental. No step has been made yet.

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

## 4. Where the code stands (at 0991910)

| # | Coupling | Where | Contract |
|---|---|---|---|
| G1 | The core reads backend internals for the build output: `be->name == "process"`, `vm.root/out.ext4`, `vm.jailed`/`vm.uid`, and runs `debugfs` directly | `manager.c` `build_extract_work` | 2.5, 3.6 |
| G2 | The guest listener is a filesystem path that the core binds (`host_listen_path` / `prepare_listener`) | `hv.h`, `manager.c:1263`, both backends | 2.4 |
| G3 | The transport preamble is exposed to `ingress.c` | `connect_preamble` | 2.4 |
| G4 | Confinement (the jailer argv, uid slots, chroot layout, cgroup arguments) lives inside the Firecracker driver, and the uid slot allocator lives in the core | `backend_fc.c`, `manager.c` slots, `cgroup.c` | 2.3 |
| G5 | `HvVm` mixes core and backend state: `root`, `uid/gid`, `jailed`, `proc_port`, `drive_paths` | `hv.h` | 3.1 |
| G6 | Firecracker, jailer and ext4 keys sit flat in the common config, and the KVM check is a Firecracker special case | `config.c` | 2.1, 2.2, 3.7 |
| G7 | Process identity (`proc_starttime`) is inside the Firecracker driver | `backend_fc.c` | 2.6 |
| G8 | `request_stop` makes a blocking Unix-socket HTTP call (up to 1 s send and 1 s receive) from the event loop | `fc_request_stop`, `manager.c:2576` | 3.2 |
| G9 | The guest arch check uses `uname` inside the VMM driver | `fc_binary_supported` | 2.1 |
| G10 | The stop trigger is VMM-specific (`SendCtrlAltDel`), so each new VMM must find a way to deliver SIGINT to PID 1 | guest contract | 2.8 |

Already in line:
- the CLI has no VMM knowledge;
- the init knows no VMM beyond its arguments;
- staging, verification, policy and the broker never touch the backend;
- the process double runs the same core;
- runs have one teardown path (`teardown`), and `reap_stale` identifies processes by pid plus
  start time.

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

1. **G1:** move build-output extraction behind the interface (`disk_extract`). The core stops
   naming backends and jail paths.
2. **G8:** make `request_stop` non-blocking: event-driven on the API socket, or on a worker.
3. **G2, G3:** `stream_listen` returns a listening fd, and `stream_connect` completes the
   preamble inside the driver.
4. **G7, G9:** process identity to host plumbing, and `hv_hypervisor_probe()` with its result in
   `version` and `/v1/health`.
5. **G4, G5:** split confinement out of `backend_fc.c` (`confine_jailer.c`, `confine_none.c`),
   move the slot allocator with it, and make `HvVmInst` opaque.
6. **G6:** config nesting (`vm.firecracker{}`, `vm.confinement{}`), reading the flat keys for
   one release with a deprecation note. This is a public config change: document it first.
7. **G10 (guest contract):** stop over the transport, a VMM-neutral control port, with the
   VMM's own stop as a fallback. It changes the init, so it needs a new image set and a KVM run.

Steps 1 to 5 change no external behaviour and need no re-qualification beyond the normal runs.
Steps 6 and 7 change the config file and the guest contract.
