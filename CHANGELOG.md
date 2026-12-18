# Changelog

## 0.5.0 (2026-12-18)

- **Hardened builds and service, the same qualified platforms.** Every binary and both root
  filesystems change; Linux x86-64, Linux ARM64 and macOS ARM64 were re-qualified on `1199d5b`
  with CI's own bundles, and this release's bundles are qualified through `install.sh` before it
  is published.
- Releases are reproducible: the compilers are pinned on every platform.

See `docs/qualification.md`.

### Changes

- Hardening. The runner, Keel, the sandbox wrapper and the guest init are built with Hull's
  release hardening set (`_FORTIFY_SOURCE=3`, stack clash protection, zeroed automatic
  variables, CET or BTI/PAC, `-z noexecstack`, among others); the init is a static PIE. Linux
  release binaries are checked for it (`packaging/release/check-hardening.sh`). The systemd
  unit sets `NoNewPrivileges` and restricts kernel access, syscalls, capabilities and address
  families (docs/security.md, "Host hardening"). New image digests.
- macOS: the VMM helper's sandbox allows only the nine sysctls Virtualization.framework reads,
  no longer every sysctl. A compromised helper can no longer list the host's processes
  (`kern.proc`); the confinement probe checks it (C audit L2).
- The release compilers are pinned. Linux release binaries and the guest init are built in the
  digest-pinned base image with a toolchain locked by SHA-256 (`packaging/release/build-linux.sh`);
  macOS ones with a pinned Xcode, clang, Swift and SDK and a stated deployment target, macOS 15.0
  (`packaging/release/build-macos.sh`). Any host can rebuild a release's binaries byte for byte.
- `install.sh` no longer tells you to add trusted signers when it kept an existing trust file
  that already names some (an upgrade without `--trust`).

## 0.4.0 (2026-12-17)

- macOS ARM64 (Virtualization.framework) is **qualified** as a single-operator launchd system
  install, with each VMM confined by the `sandbox` provider. Linux x86-64 and Linux ARM64 (KVM,
  Firecracker) are re-qualified on the same commit, `77349d1`.
- The first release with downloadable bundles and a one-line `install.sh`. The release's own
  bundles are qualified through that installer before it is published.

See `docs/qualification.md`.

### Added

- **One-line install from a release.** Each release carries an `install.sh` that checks the host,
  downloads the bundle for its platform (Linux x86-64, Linux ARM64, macOS ARM64), refuses it
  unless its SHA-256 matches, and runs the bundled system install. `--uninstall` removes it
  again. The release workflow rebuilds the guest images and refuses to bundle any that differ
  from the qualified digests, and attests the bundles' build provenance (docs/runbook.md,
  "Install from a release" and "Release").
- **System mode checks trusted paths** (both platforms). This covers every file the runner runs
  as root or trusts: binaries, images, its own binary, and its configuration. Each must be owned
  by root and not writable by group or others, and so must every directory on the way to it,
  before and after resolving links. Otherwise the runner refuses to start (`insecure_path`).
  `hull-vm-sandbox` applies the same check to its helper.
- **macOS system install moves to `/Library/Hull-VM`.** Re-running
  `packaging/macos/install-system.sh` upgrades an install from `/usr/local/lib/hull-vm`. It
  installs to the new place, removes the old directory, and checks that the launchd job and the
  configuration no longer refer to it.
- **macOS `sandbox` confinement provider** (`vm.isolation "sandbox"`, merged at `143b239`): each
  VM's `hull-vm-vz` runs as a pool role account under a deny-by-default sandbox profile,
  applied by the `hull-vm-sandbox` wrapper (docs/backends.md).
- **macOS system install** (`packaging/macos/`): a LaunchDaemon running the runner as root with
  `vm.backend "vz"` and `vm.isolation "sandbox"`. It creates the pool of hidden role accounts
  and the `hull-vm` group. It installs only the pinned arm64 images and Hull
  (`packaging/macos/pinned.sha256`), and an e2fsprogs built from a pinned, checksum-verified
  tarball (`packaging/macos/build-e2fsprogs.sh`). Qualified at `77349d1` (below).
- **CLI:** a system runner is found at `/run/hull-vm/runner.sock` or, on macOS,
  `/private/var/lib/hull-vm/run/runner.sock`. It chooses with a `GET /v1/health` before the first request,
  so a request is never retried on another socket.

### Qualification and fixes

- **macOS ARM64 re-qualified at `77349d1`** (a fresh install and an upgrade, 103/0/3 each), with
  Linux x86-64 and ARM64 at 85/0 on the same commit. The fixes of the 2026-12-17 audits: removal
  of VM roots off the event loop, the provider named in recovery records, guest output read as
  the VM's account by a root dev runner, and truncation checks in the `vz` driver.

## 0.3.0 (2026-12-15)

- Linux x86-64 and Linux ARM64 (KVM, Firecracker) re-qualified at `044ccab`, and every runtime
  change since was qualified at its merge commit. The last, `3791207`, passed 77/77 on both
  architectures. This release changes only version strings and documentation since then.
- macOS ARM64 (Virtualization.framework) is added as a **development runner only**. It is not
  qualified (see Limitations).
- Bounded proofs (CBMC) cover the parse worker's summary validation, the guest init's boot
  arguments and drive lookup, and the runner's admission and slot accounting. They are manual
  evidence, not CI, and never a build or runtime dependency (`formal/README.md`).

See `docs/qualification.md`.

### Changed

- **Guest images** are built with umask 022, so their bytes no longer depend on the builder's
  umask. Before, a builder with umask 0002 gave the x86-64 root image group-writable (`0775`)
  top-level directories. The ARM64 images were always built under 0022. Rebuild the images with
  `guest/images/build-images.sh`.
- **Shutdown** kills every VMM before waiting for any. Before, it waited for each in turn, and a
  second SIGTERM during shutdown could leave later VMs running. systemd's cgroup hid this on
  Linux.
- **Guest init.** The kernel command line is parsed apart from reading it (`parse_cmdline`), and
  its log format strings are checked by the compiler. Its behaviour is unchanged.
- **Runner.** Admission accounting (`admission.c`) and the slot table and its release decisions
  (`slots.c`) moved out of the manager, behaviour unchanged:
  - runs check the owner's limit first, then the host's;
  - builds check the host's limit first, then the owner's build limit;
  - a VM slot is released only once its VMM is gone.
- **Configuration.** `vm.vz{binary}` names the macOS VMM helper (default
  `/usr/local/lib/hull-vm/hull-vm-vz`). Nothing else changed: a 0.2 `runner.json` loads
  unchanged.
- **Qualification.**
  - `e2e_kvm.sh` gains `DUP_LABEL=1`: two drives claim the same label, and the guest must refuse
    to boot.
  - The runner hook `HULL_VM_TEST_DUP_LABEL` serves it, like the other test hooks (logged at
    startup).
- `make -C runner formal-check` runs the formal checks with a pinned CBMC (`HV_CBMC`).

### Upgrading from 0.2

1. Build the 0.3 runner, CLI and images (`docs/runbook.md` "Build").
2. Install with `packaging/install-system.sh`.

The runner API, the configuration and the guest contract are unchanged. Upgrade the runner and
images together all the same: only matched builds are qualified. Runs in flight are not carried
across the upgrade.

### macOS ARM64 (development only)

- `vm.backend: "vz"` runs guests in Virtualization.framework through a signed helper
  (`hull-vm-vz`, built on macOS by `make -C runner`).
- The runner refuses it in system mode, and with any `vm.isolation` other than `none`: no
  confinement provider wraps the helper yet (a macOS sandbox is planned).
- Dev-mode acceptance passed 60/0/4 at each merge candidate. The 4 N/A checks need the Linux
  jailer (per-VM cgroups, jail removal), system mode or systemd. That is acceptance, not
  qualification.

### Limitations

- Qualified only on Linux x86-64 and Linux ARM64 with KVM and Firecracker. ARM64 only on DGX
  Spark GB10 with the vendor 7.0 kernel. Other ARM64 hosts and kernels are not qualified.
- macOS ARM64 is a development runner without isolation. It is not qualified, and is not to be
  used for untrusted packages. Windows is not started.
- The formal results hold within stated bounds and assumptions (`formal/README.md`):
  - the three `count_nodes` checks are provisional, pending an upstream CBMC fix;
  - the duplicate-label refusal and `read_cmdline` are covered by tests, not proofs;
  - the slot proof does not cover runner shutdown or whether a VMM eventually exits.
- An app ending its own process is not qualified through a Hull API (Hull v0.30.3 has none).
- systemd older than 254 is not qualified (`DelegateSubgroup`).
- The `process` backend and `isolation: "none"` are development tools without isolation.

## 0.2.0 (2026-12-13)

- Milestone 1: Linux x86-64 (KVM, Firecracker) qualified at `0896ca9`, and again at `f23f697`.
- Milestone 2: Linux ARM64 (KVM, Firecracker) qualified at `f23f697` on DGX Spark GB10 with the
  vendor 7.0 kernel.

See `docs/qualification.md`.

### Changed

- **Configuration layout.**
  - `runner.json` gives each backend, confinement and disk format its own object:
    `vm.firecracker{}`, `vm.jailer{}` and `vm.ext4{}`.
  - The flat keys of 0.1 are still read. The runner names each one it finds, with its
    replacement, in a startup warning.
  - See "Upgrading from 0.1" below and `docs/runbook.md` "Configuration".
- **Backend separation.**
  - The VM interface is split along its axes (`docs/architecture.md`): VMM driver, confinement
    (`jailer`, `none`), transport, disk format, and a probed hypervisor.
  - The core names no backend, path or disk tool.
- **Guest contract.** The runner and the guest images go together: 0.2 guests need a 0.2 runner
  and the reverse. Rebuild the images with `guest/images/build-images.sh`.
  - A stop is "stop" on a vsock control port, with the VMM's own stop as the fallback.
  - How the guest ends its VM is a boot argument, `hullvm.exit`.
  - Drives are found by their ext4 label, not by device name.
- **Errors.** Backend failures use stable reasons: `vmm_start`, `confine`, `disk_make`,
  `disk_extract`, `transport`, `no_hypervisor`, `hypervisor_access`.

### Security

- `package.sig` and a build guest's JSON are parsed only by a sealed, unprivileged parse worker.
- Build output: only `app`, `package.sig` and `result.json` leave the guest, each under a size
  cap. `debugfs` expands sparse files in full.
- Helpers are reaped with deadlines.
- Resolves are capped per run and bounded in time.
- Grant history is capped.
- The descriptor limit is raised.
- Staged input is validated.
- The verifier's directory is handed over safely.
- User lookups are reentrant.
- Source stages are private.
- Linux builds link with `-pie -z relro -z now`.
- The full list is in `docs/audits/`.

### Lifecycle

- No blocking VM work on the event loop: `prepare` and the stop request run on workers.
- Builds are tracked: stopped at shutdown, and reaped after a crash.
- A startup sweep removes leftover jails and per-VM cgroups (`cgroup.kill`).
- Recovery reaps with the backend recorded for each VM.
- Builds count against `limits.max_runs`.
- The systemd unit has `DelegateSubgroup=runner` (systemd 254+). Without it, a VMM that
  outlived the runner kept the runner from restarting.

### Upgrading from 0.1

1. Build the 0.2 runner, CLI and images (`docs/runbook.md` "Build").
2. Install with `packaging/install-system.sh`. It replaces the unit, which adds
   `DelegateSubgroup=runner`.
3. `runner.json` keeps working. To clear the startup warning, move the keys:

   | 0.1 | 0.2 |
   |---|---|
   | `vm.firecracker` (a path) | `vm.firecracker.binary` |
   | `vm.jailer` (a path) | `vm.jailer.binary` |
   | `vm.jail_base` | `vm.jailer.base` |
   | `vm.jail_uid_base`, `vm.jail_uid_count` | `vm.jailer.uid_base`, `vm.jailer.uid_count` |
   | `vm.jailer_args` | `vm.jailer.args` (only `--cgroup-version`, `--cgroup`, `--resource-limit`, `--netns`) |
   | `vm.cgroups`, `vm.mem_overhead_mib`, `vm.pids_max` | `vm.jailer.cgroups`, `.mem_overhead_mib`, `.pids_max` |
   | `vm.mkfs`, `vm.debugfs` | `vm.ext4.mkfs`, `vm.ext4.debugfs` |

4. `hull-vm-runner --config /etc/hull-vm/runner.json check-config` reports the combination it
   will use (backend, isolation, hypervisor).

Runs in flight are not carried across the upgrade. A runner restart ends them, as it always has.

### Linux ARM64

- **The same runner and code.** Images are built natively per architecture, and the Firecracker
  driver chooses its boot arguments at compile time (PSCI power-off, no Ctrl-Alt-Del on aarch64).
- **Pins:** `deps.lock` pins both architectures, and `debs.arm64.lock` pins the arm64 packages.
- **Qualified** on DGX Spark GB10 with the vendor 7.0 kernel (7.0.0-1024-nvidia), at
  `f23f697` (Milestone 2); see `docs/qualification.md`.

### Limitations

- Qualified on Linux x86-64 and Linux ARM64 with KVM and Firecracker. Linux ARM64 is qualified on
  DGX Spark GB10 with the vendor 7.0 kernel only. Other ARM64 hosts (Graviton included) and other
  host kernels are not. macOS and Windows are not started.
- No VMM other than Firecracker is implemented. The interface is separated, but separation is not
  qualification of another VMM.
- An app ending its own process is not qualified through a Hull API: Hull v0.30.3 has none. A
  root-only test hook covers the rest of that path.
- systemd older than 254 is not qualified (`DelegateSubgroup`).
- The `process` backend and `isolation: "none"` are development tools without isolation. Their
  test results are not VM qualification.

## 0.1.0 (2026-12-12)

First release. Milestone 1 qualified at `63ced59`.
