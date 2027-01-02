# VMM backends

The layering and the contracts every backend must keep are in `docs/architecture.md`. This
document lists the interface as it is today and the platform assumptions.

The VM interface (`runner/src/hv.h`, `HvBackend`):

| Operation | Purpose |
|---|---|
| `hypervisor` | What the VMM needs (`"kvm"`). `host.c` probes it and checks that the app can boot. |
| `drive_from_tree` | Turn a staged tree into a drive, in the backend's disk format. |
| `disk_extract` | Read listed files back from a guest-written drive, unprivileged, each under a cap. |
| `prepare` | The VM's root (through confinement), images, VMM config. Runs on a worker. |
| `stream_listen` | A listening fd for guest-initiated streams to a host port. |
| `start` | Start the VMM (confined). |
| `stream_connect` | A host-initiated stream to a guest port, with any handshake done. |
| `ready` | The guest is up (limits made visible). |
| `request_stop` | The VMM's own stop. The guest contract's control port is tried first. |
| `kill` | End the VMM. |
| `cleanup` | Remove the VM's root and limits. |
| `meta_json` / `reap_stale` | What to persist, and reaping after a runner restart. A reap may keep one drive (`HvKeep`): moved back to the core's path once the VMM is confirmed gone, if it is a plain file with one link. |
| `sweep` | At startup: remove everything the backend could have left. |

Confinement (`HvConfiner`, `confine.c`): `jailer` (Firecracker, Linux), `sandbox` (vz, macOS)
or `none` (dev only).
- It owns the identity, the root and paths in it, file ownership, the exec wrapper, limits,
  removal and the sweep.
- It declares the VMMs it can wrap.

Host plumbing:
- `dial.c`: connect with an optional one-line handshake, and Unix listeners.
- `util.c`: process identity.

These stay above the interface, unchanged for every backend:
- staging;
- signature and trust;
- review binding;
- policy;
- the broker;
- ingress;
- logs and lifecycle.

Implemented:
- `firecracker` (Linux x86-64 and ARM64, qualified), confined by `jailer`.
- `vz` (macOS ARM64, not qualified), confined by `sandbox`, or `none` in dev mode.
- `process`: test-only, no isolation, refused in system mode.

The `sandbox` provider (macOS):
- **Identity:** each VM's helper runs as one of a pool of hidden role accounts (`_hullvm*`, uids
  `vm.sandbox.uid_base` onwards, one per concurrent VM). An accountless uid does not work:
  launchd starts Virtualization.framework's VM service only for a uid with a user record.
- **The wrapper:** `hull-vm-sandbox` drops to the account and applies a deny-by-default sandbox
  profile (compiled in), then execs the helper. It fails closed.
- **The profile allows** the VM service, the disk-image service, the system libraries, the VM's
  root at `<vm.sandbox.base>/<run>` (owned by the account, mode 0700), and its vsock relay
  sockets: the helper's own, and the runner's listeners for ports 1080 (a run's egress), 1101
  and 1102 (a job's stdout and stderr). Nothing else: no network, no other files.
- **Reuse:** automatic release is a build setting, off by default and on only in a qualification
  candidate (`docs/security.md`, "Automatic release"). With it on, the slot ledger releases a
  pool account only on the ordered evidence there: the helper gone, `launchctl bootout user/U` torn down,
  a complete empty enumeration, 0.5 s for launchd to drop the domain, and a second empty
  enumeration. Placement then fails closed if anything still runs as the account. Observed on
  macOS 26.6.2 (window 1), not guaranteed by Apple:
  - the VM service runs in the helper's process-scoped launchd domain and ends with the helper;
    `bootout user/U` does not end a running VM;
  - the account's user domain gains per-user agents (distnoted, lsd, trustd) through the
    helper's lookups, and they outlive the helper until the domain is booted out;
  - `bootout` exits 0 whether it tore the domain down or the domain was absent;
  - a second `bootout` while launchd is still tearing the domain down exits 124 ("Domain is
    tearing down"), and a helper started then fails in Virtualization.framework. The 0.5 s
    settle is a bound observed on macOS 26, not a signal from launchd.
- **Limits:** the VMM caps guest memory and vCPUs. The helper process itself has no hard memory or
  CPU cap (macOS has no cgroups).
- **The system install** (`packaging/macos/install-system.sh`) creates the pool, the `hull-vm`
  socket group and a LaunchDaemon. It installs only the image set and the Hull listed in
  `packaging/macos/pinned.sha256`, and an e2fsprogs built from the tarball pinned in
  `guest/images/deps.lock`. The socket is `/private/var/lib/hull-vm/run/runner.sock` (canonical: neither end follows
  the `/var` link). macOS has no `/run`, and Keel refuses
  `/var/run` as a socket parent: it is writable by group `daemon` and not sticky.
- **Signature:** `hull-vm-vz` is signed ad hoc with `com.apple.security.virtualization`. Whether
  macOS accepts that for a helper under a LaunchDaemon is checked by the install's acceptance
  run.

## Linux / Firecracker assumptions a new backend must revisit

1. **Transport.** vsock, reached from the host through Firecracker's UDS:
   - host-initiated streams send `CONNECT <port>\n` and get `OK <n>\n` back;
   - guest-initiated streams arrive on `<uds>_<port>`.

   Run identity is that endpoint. A backend listens for guest-initiated streams before the
   guest starts: a job's init connects its stdout and stderr once, as soon as it boots, and a
   refused connection fails the job's setup (step `streams`). Other options: macOS Virtualization.framework
   `VZVirtioSocketDevice` (listener / connect APIs), and Hyper-V sockets (hvsock, `AF_HYPERV`
   with service GUIDs) on Windows.
2. **Guest image format.** ext4 images from `mkfs.ext4 -d`, each labelled with its role
   (`pkg`, `data`, `input`, `src`, `out`). The guest finds drives by label, not by device name,
   so virtio-blk (`vdX`) and SCSI (`sdX`) both work. Three files of the build output are read
   back with `debugfs` (`disk_extract`). The drives have no journal: the guest syncs and powers
   off without unmounting, and `debugfs` does not replay a journal, so a journaled drive could
   show the host stale metadata. Read-only attachment is enforced by the VMM. Hyper-V
   needs VHDX: a different `drive_from_tree` / `disk_extract`.
3. **Guest kernel.** It must have virtio-vsock, virtio-blk, ext4, a serial console and
   **Landlock** (Hull fails closed without it). The kernel must also be new enough for Hull's
   build sandbox (H6: 7.2 works, 6.1 and 6.12 do not).
4. **Guest architecture.** The guest is Linux on the host CPU's architecture. A package's `app`
   is an ELF for that architecture. On macOS and Windows the guest is still Linux, so packages
   for them must be built for Linux, and the source path's build guest produces Linux binaries.
5. **Isolation around the VMM.** The jailer provides a chroot, a per-run uid and cgroup v2, on top
   of Firecracker's own seccomp filters. Each platform needs its equivalent, for example a
   sandboxed XPC service or helper on macOS, or an AppContainer / low-integrity job object on
   Windows.
6. **Lifecycle signals.**
   - Graceful stop is "stop" on the guest's vsock control port (`hullvm.control`), accepted
     only from the host CID. Firecracker's `SendCtrlAltDel` (SIGINT to the init) is the
     fallback.
   - The guest ends its VM as `hullvm.exit` says. Firecracker uses `reboot`, with `reboot=k`
     making Firecracker exit on a guest reboot. A VMM with ACPI power-off would use
     `poweroff`.
   - Exit is observed through SIGCHLD.
   - Stale VMMs are identified by pid plus start time (`hv_proc_starttime`).
7. **Host plumbing.** The runner relies on:
   - peer credentials: SO_PEERCRED, or getpeereid on macOS;
   - group-permissioned Unix sockets;
   - systemd socket activation (optional);
   - `O_PATH` (Linux) or `O_SEARCH` (macOS) for walking traverse-only directories;
   - `rename`/`EXDEV` copy fallback between the state and jail filesystems.

   Windows needs named pipes or AF_UNIX plus `GetNamedPipeClientProcessId`, or its AF_UNIX
   equivalents.
8. **Images.** Built with docker from a digest-pinned Ubuntu base. Signing and distributing image
   sets for other platforms is open.

9. **Termination evidence (the slot ledger).** A slot is released only when the backend's
   evidence for its generation is "gone" (`HvBackend.evidence`, or `reclaim` for a blocking
   protocol). These are trusted OS semantics, not proved:
   - **Linux (kernel-backed):**
     - cgroup v2's `populated` and `rmdir` semantics, and `cgroup.kill`;
     - `clone3(CLONE_INTO_CGROUP)` starts the child inside the cgroup;
     - no other privileged actor moves processes into or out of the runner's delegated
       subtree;
     - the jailer and Firecracker stay inside `vms/<generation>`, as shown at jailer v1.18.0;
     - systemd removes a unit's cgroup only when it is empty;
     - `boot_id` is regenerated on every boot.
   - **macOS (protocol-backed):** these behaviours were observed in the spikes and are not
     documented by Apple:
     - launchd tears down a host's process-scoped services when the host exits;
     - it spawns none into a dead host's domain;
     - with no process of uid U left and the domain torn down, nothing re-creates a uid-U process
       unless a uid-U process or a request on U's behalf asks for it;
     - an XPC service runs as the requesting uid.

     `kern.bootsessionuuid` is not yet established as a boot identity. The macOS
     system-mode qualification observes these on the qualified macOS version; it does not
     prove them. Also assumed, and failing closed if they change: launchctl's exit codes and
     its exact "Domain is tearing down" message (anything else is a failed teardown), and
     `proc_listpids` returning fewer entries than the buffer only when its list is complete
     (libproc is not a documented, stable Apple API). The enumeration covers the real and
     effective uid, not the saved uid: a process that only holds U as its saved uid (a
     set-uid-U binary run by another account, or root) is not seen.
   - **Development (the process backend, and Firecracker without cgroups):** the recorded pid
     and start time, documented as weaker. System mode refuses this evidence.
   - **Durability:** the ledger relies on "what was acknowledged is durable" and on atomic
     rename, for ext4 (Linux qualification hosts) and APFS with `F_FULLFSYNC`. Other
     filesystems are not qualified.

   A new backend supplies its own evidence predicate and states its assumptions here.

## Roadmap

1. **Linux x86-64 (done).**
2. **Linux ARM64 (done).** The same backend:
   - images built natively;
   - the arm64 `Image` kernel;
   - PSCI power-off;
   - the control-port stop.

   Qualified on a DGX Spark (docs/qualification.md).
3. **macOS ARM64.** The `vz` backend and the `hull-vm-vz` helper (Swift):
   - the `sandbox` confinement provider (above);
   - a launchd system install (`packaging/macos/`, docs/runbook.md).

   Qualified at `77349d1` for a single-operator install on an M1 Max with macOS 26.6.2
   (docs/qualification.md, "Milestone 3"). Jobs (`HvBackend.jobs`): the helper relays the
   guest contract's job ports (1101, 1102) for a job VM, as it relays 1080 for a run. The install moved to `/Library/Hull-VM` after the
   2026-12-17 audit; installs from `057416f` are superseded.
4. **Windows 11 x86-64:** Hyper-V / Windows Hypervisor Platform. Keel's IOCP backend for the
   runner, and hvsock for the transport.
