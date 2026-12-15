# Proposal: Milestone 3, confining the macOS VMM and a system install

Status: **proposal, for review. Nothing here is implemented.** It covers the four items that
`docs/qualification.md` ("Milestone 3") lists as remaining before macOS ARM64 can be qualified.

## Where it stands

- `vm.backend: "vz"` runs guests in Virtualization.framework through `hull-vm-vz`, a Swift
  helper that is signed ad hoc with `com.apple.security.virtualization`.
- It passes dev-mode acceptance (60/0/4 at every merge candidate since `68ec38f`). The VM
  interface needed no change.
- `host.c` refuses it in system mode and with any isolation but `none`.
- `vz_start` forks and execs the helper directly, as the runner's own user. It does not go
  through `HvConfiner.wrap`.
- The helper reads `vz.json`, opens the kernel and the ext4 drives by path, and relays vsock to
  Unix sockets in the VM's work directory (the same `<uds>_<port>` contract as Firecracker).

So on macOS today, a compromised helper (a VMM escape) runs with the full authority of whoever
started the runner. In system mode that would be root. That is why it is refused.

## What qualification needs, by the jailer's standard

The jailer gives Firecracker four things. The macOS provider needs an equivalent for each, or
an explicit, documented gap:

| Jailer | Needed on macOS |
|---|---|
| Per-run uid and gid (slot) | The helper runs as a per-run uid with no other privileges. |
| chroot to the jail root | The helper can reach only its own work directory, the images (read-only), and the Virtualization service. |
| cgroup v2: memory, CPU, pids | Guest memory and vCPUs are capped by the VM configuration. The helper's own process count and file descriptors are capped. **There is no cgroup equivalent for the helper's own memory and CPU** (see Gaps). |
| Removal and the startup sweep | Per-run directories removed. At startup, stale helpers are killed (by pid and start time) and their directories removed. |

Plus the system-mode parts that already hold on Linux:
- a root runner;
- a group-permissioned socket;
- peer credentials (`getpeereid` on macOS);
- the sealed parse worker and stage worker;
- an unprivileged extractor for guest-written drives.

## Design

### 1. Confinement provider `sandbox` (`confine.c`)

A third `HvConfiner`, selected by `vm.isolation: "sandbox"`, which supports only `vz`. It maps
onto the existing operations. No interface change is expected, and needing one would be a
finding.

| Operation | `sandbox` |
|---|---|
| `place` | A per-run root `<base>/<run>` (mode 0700, owned by the slot uid), as the jailer's root is. The images are referenced read-only by path. Images are not copied. |
| `wrap` | The argv prefix runs a small exec wrapper, `hull-vm-sandbox`, part of this repo. It drops to the slot uid and gid (`setgroups(0)`, `setgid`, `setuid`, each checked), applies the sandbox profile (`sandbox_init`, with the run root and image paths as parameters), sets `RLIMIT_NPROC` and `RLIMIT_NOFILE`, then execs the helper. |
| `own`, `vmm_path` | As for the jailer: files handed to the slot uid by descriptor (`fchown`). |
| `ready`, `limits_enforced` | Reports guest memory and vCPUs as enforced (by the VMM), and the helper's memory and CPU as **not** enforced. |
| `remove`, `sweep` | Remove the run root. At startup, sweep roots whose helper is gone. |
| `extract_identity` | The slot uid, as with the jailer. |

`vz_start` then goes through `cf->wrap`, as Firecracker's start does with the jailer. The `none`
path stays for dev mode.

**The sandbox profile** (SBPL, deny by default):
- read: the kernel and the root image (read-only);
- read and write: the run root (drives, `vz.json`, the vsock sockets);
- `mach-lookup` of the Virtualization XPC service only;
- no `process-fork` or `process-exec` (the helper is one process);
- no network (the guest has no NIC; streams are vsock relayed to Unix sockets in the run root);
- no IOKit beyond what Virtualization.framework requires.

The exact list comes from a spike (step 0), not from guesswork.

Why `sandbox_init` and an SBPL profile rather than the App Sandbox entitlement:
- The App Sandbox ties a process to a per-user container in a home directory. Paths outside it
  need security-scoped bookmarks. Neither fits a root daemon launching helpers as per-run uids
  with no home.
- An SBPL profile applied by a wrapper is the same shape as the jailer: the runner decides the
  confinement, and the VMM cannot opt out.
- `sandbox_init` with a custom profile is a deprecated, private-in-practice interface. Apple's
  own daemons, Chromium and Bazel use it. That is a maintenance risk, recorded under Risks.

### 2. System install through launchd

- `packaging/install-system-macos.sh` (root):
  - the runner, the helper, the wrapper and the images under `/usr/local/lib/hull-vm` and
    `/var/lib/hull-vm/images`, each verified against its checksum, as on Linux;
  - a `hull-vm` group (`dscl`), the socket group;
  - a LaunchDaemon (`/Library/LaunchDaemons/io.artalis.hull-vm-runner.plist`), running as root
    with `KeepAlive`, logging to the unified log or a file;
  - `runner.json` with `mode: "system"`, `vm.backend: "vz"` and `vm.isolation: "sandbox"`;
  - a slot uid range: `vm.sandbox.uid_base` and `uid_count`, checked free with `dscl` at install
    time and at startup.
- `packaging/uninstall-system-macos.sh`, the reverse of the installer.
- `host.c` allows `vz` in system mode only with `isolation: "sandbox"`, and the reverse.
  `check-config` reports the combination.
- Socket activation through launchd's `Sockets` key is optional (as systemd's is on Linux), and
  out of scope at first.

### 3. Images

Today the arm64 images used on macOS are built on the aarch64 Linux host. They are
byte-identical to the Milestone 2 set and verified by checksum.

**Proposed:** keep that, and do not build images on macOS. The macOS install consumes the same
pinned, checksum-verified arm64 image set. The image builder needs Linux tooling (docker, a
pinned Ubuntu base, `mkfs.ext4 -d`). Its output is reproducible and builder-independent since
`044ccab`, so a macOS build path would add a dependency without changing the bytes. This changes
item 3 of the remaining list from "build on macOS" to "consume the verified Linux-built set". It
is a decision for you.

The runner itself needs `mkfs.ext4` and `debugfs` on macOS (`disk_ext4.c`). Dev mode uses
Homebrew's e2fsprogs, which is not pinned. The system install would build e2fsprogs from a
source tarball pinned in `deps.lock` and verified by checksum, like every other download.

### 4. Qualification

- `HV_TARGET=macos-system` in `e2e_kvm.sh`:
  - the full suite against the launchd install;
  - socket-group and peer-credential checks (today N/A);
  - the crash variants through launchd (`launchctl kill`);
  - the sandbox removal after the duplicate-label refusal.
- New confinement checks, each a negative test from inside a helper:
  - the helper runs as its slot uid;
  - it cannot read another run's root, or write outside its own;
  - it cannot fork or open a network socket;
  - a second run cannot reach the first run's vsock sockets.
- The Linux suites on both KVM hosts, for any change to shared runner code (`confine.c`,
  `host.c`, `manager.c`).
- A record in `docs/qualification.md`, naming the macOS version and hardware, with the gaps
  below stated.

## Gaps to accept or close

- **The helper's own memory and CPU.** There are no cgroups. Guest memory and vCPUs are hard
  caps set by the VMM, so the uncapped part is the helper's overhead. `RLIMIT_AS` is not
  enforced on macOS. **Proposed:** accept and document this, rather than claiming a limit.
  `limits_enforced` returns false, so the runner logs at startup that per-VM limits are not
  enforced, as it does today for `isolation: "none"` and for the jailer with cgroups off. In
  system mode that is a warning, not a refusal. Whether to refuse instead is part of decision 2.
- **No per-run kernel-level network namespace.** The sandbox denies network access instead. The
  guest has no NIC.
- **The Virtualization XPC service** is shared system code outside the sandbox. That is the same
  trust as KVM is on Linux.

## Step 0: a spike before any design is fixed

These are open questions that decide whether the design holds. Each is answered by a short
experiment on the Mac, run as root (I will give you the `sudo` commands):

1. Can a process running as a **uid with no account and no login session** start a VM through
   Virtualization.framework? Its XPC service is launched in the caller's launchd domain. If
   that fails, the fallback is one dedicated role account (`_hullvm`) for all helpers, with
   the per-run separation coming from the sandbox profile alone. That is weaker than the
   jailer, and would be documented.
2. Does Virtualization.framework work under a deny-by-default SBPL profile, and which
   `mach-lookup` and IOKit rules does it need?
3. Does `VZDiskImageStorageDeviceAttachment` open the drives inside the sandbox by path? If
   not, the wrapper passes file descriptors (`VZDiskBlockDeviceStorageDeviceAttachment` takes a
   file handle, but only for block devices, so this may not be an option).
4. Is the ad hoc signature with the virtualization entitlement accepted for a helper launched
   by a LaunchDaemon, or does that need a Developer ID signature?

If question 1 or 2 fails, I will report back before writing any provider code.

## Order and effort

| Step | Work | Needs |
|---|---|---|
| 0 | Spike: the four questions | your `sudo` on this Mac |
| 1 | `sandbox` provider, `hull-vm-sandbox` wrapper, the profile, `vz_start` through `wrap` | the spike |
| 2 | Negative confinement tests (dev runner as root first) | 1 |
| 3 | launchd install and uninstall, pinned e2fsprogs | 1 |
| 4 | `macos-system` target in `e2e_kvm.sh` | 2, 3 |
| 5 | Qualification: macOS system run, and the Linux suites on both KVM hosts | everything above, on one exact commit |

Steps 1 to 4 land as separate PRs, each reviewed for behaviour as before. Shared runner code is
re-qualified on Linux at each merge candidate.

## Decisions for you

1. Is the `sandbox_init` + SBPL + per-run uid approach acceptable, given that it is a deprecated
   interface? The alternative is the App Sandbox entitlement, which does not fit a root daemon
   (see above).
2. Is the uncapped helper memory and CPU acceptable as a documented gap, rather than blocking
   qualification?
3. Is it acceptable to consume the Linux-built, verified arm64 image set rather than build
   images on macOS?
4. Can I run the step 0 spike? It needs `sudo` on this Mac, which you would run, and installs
   nothing beyond files in a scratch directory.

## Risks

- **`sandbox_init` could change or disappear in a macOS release.** The qualification record
  names the macOS version, and each release would need re-qualification.
- **Spike question 1 may force the shared-role-account fallback**, which is weaker than the
  jailer's per-run uid.
- **Not a multi-VMM claim.** Passing the suite on macOS qualifies that one combination
  (HVF × Virtualization.framework × sandbox). It says nothing about another VMM.
