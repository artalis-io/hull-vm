# Runbook

## Host requirements

- x86-64 Linux with KVM (`/dev/kvm`) and cgroup v2. Qualified on kernel 7.2.15 (Pop!_OS 24.04).
- **Root** for the runner. It is a systemd service and starts each VM through the jailer.
- Members of group `hull-vm` may use the CLI. `install-system.sh` creates the group.
- **Build tools:** e2fsprogs ≥ 1.43 (`mkfs.ext4`, `debugfs`), a C compiler, make, curl, git
  (the Keel submodule), jq (the tests).
- **Images:** `build-images.sh` assembles the root filesystems from pinned packages with `ar`,
  `zstd`, `tar`, `readelf` and e2fsprogs, unprivileged. It uses docker (as a member of `docker`)
  only to compile the kernel and the static init.
- **CLI build:** Node.js 20+ for the TypeScript type gate (optional).
- **Network:** the HTTPS origins you grant. Guests have no other route.

## Install from a release

Each release carries an `install.sh` that knows the SHA-256 of that release's bundles:

```sh
curl -fsSL https://github.com/artalis-io/hull-vm/releases/latest/download/install.sh | sudo bash
# or read it first, then: sudo bash install.sh --trust trust.json
```

It checks the host (KVM, cgroup v2, systemd 254 or later and e2fsprogs on Linux;
Hypervisor.framework on macOS), downloads the bundle for the host's platform, and refuses it
unless its digest matches. It then runs the bundled `install-system.sh` described below, which
checks the images against the qualified digests before it changes anything. The CLI goes to
`/usr/local/bin/hull-vm`. `--user NAME` picks who joins group `hull-vm` (default: the user who
ran sudo), `--trust FILE` installs your signers, and `--uninstall` removes everything again.
Without `--trust`, a new install trusts no signer, so every package is refused until you add
one (below). On macOS, pass `POOL_COUNT`, `VCPUS` and `MEM_MIB` with `sudo env NAME=VALUE bash
install.sh`.

## Build

```sh
git submodule update --init runner/vendor/keel
make -C runner HULL=hull          # fetches libhull-<platform>.a from the pinned Hull release,
                                  # checks it with `hull verify-release`; builds hull-vm-runner
make -C runner test               # unit + broker tests
guest/images/build-images.sh OUT  # firecracker, jailer, vmlinux (Landlock), rootfs, build-rootfs,
                                  # hull, SHA256SUMS; pinned in guest/images/deps.lock
(cd cli && npm ci && hull check --types . && hull build -o hull-vm .)
```

## Install (system mode, from source)

```sh
sudo packaging/install-system.sh runner/build/linux-x86_64/hull-vm-runner OUT "$USER" trust.json
# relog (or `sg hull-vm -c ...`) for the group
```

What it changes, and how to undo it, is in the script header. `packaging/uninstall-system.sh`
removes everything again.

Trust (`/etc/hull-vm/trust.json`, root-owned):

```json
{"signers": [
  {"name": "acme-release", "public_key": "<64 hex from `hull keygen`>", "kind": "publisher"},
  {"name": "alice-laptop", "public_key": "<hull-vm dev-key show>",     "kind": "local-dev"}
]}
```

Policy (`/etc/hull-vm/policy.json`): `default_grant_ttl_s`, `max_grant_ttl_s`, `deny_hosts`,
`allow_input`, `max_input_bytes`. Both files are re-read for every decision.

Runner config (`/etc/hull-vm/runner.json`, read at start). Unknown keys are refused. Each
backend, confinement and disk format has its own object
(docs/architecture.md):

```json
"vm": {
  "backend": "firecracker", "isolation": "jailer",
  "kernel": "...", "rootfs": "...", "build_rootfs": "...", "build_rootfs_sha256": "<64 hex>",
  "vcpus": 1, "mem_mib": 512, "build_vcpus": 2, "build_mem_mib": 2048, "data_mib": 256,
  "boot_timeout_s": 60, "build_timeout_s": 300, "stop_grace_s": 5, "max_log_mib": 16,
  "firecracker": { "binary": "/usr/local/lib/hull-vm/firecracker" },
  "jailer": { "binary": "/usr/local/lib/hull-vm/jailer", "base": "/srv/hull-vm/jail",
              "uid_base": 64000, "uid_count": 1000, "args": ["--cgroup-version", "2"],
              "cgroups": "auto", "mem_overhead_mib": 128, "pids_max": 256 },
  "ext4": { "mkfs": "/usr/sbin/mkfs.ext4", "debugfs": "/usr/sbin/debugfs" }
}
```

Version 0.1 used flat keys: `vm.firecracker` and `vm.jailer` as paths, `jail_base`,
`jail_uid_base`, `jail_uid_count`, `jailer_args`, `cgroups`, `mem_overhead_mib`, `pids_max`,
`mkfs` and `debugfs`. They are still read for now, and the runner names each one it finds in a
startup warning ("deprecated configuration keys"). The key-by-key migration table is in
`CHANGELOG.md` ("Upgrading from 0.1").

**Trusted paths (system mode).** The runner runs some files as root and trusts others:
- the VMM, jailer or sandbox wrapper;
- `mkfs.ext4` and `debugfs`;
- the verifier (`hull`);
- the kernel and root file system images;
- its own binary;
- `runner.json`, `trust.json` and `policy.json`.

It refuses to start (`insecure_path`) unless each of these files and every directory on the way
to it are owned by root and not writable by group or others. This holds both for the path as
configured and for where its links resolve. A sticky bit does not make a directory safe.

`check-config` reports the first path that fails. The Linux installer checks its own parent
directories before changing anything.

**The build image's pin (system mode).** `vm.build_rootfs_sha256` is required in system mode.
The installers write it from the digests they verified: the bundle's `SHA256SUMS` (Linux) or
`packaging/macos/pinned.sha256` (macOS). The runner never hashes the image before it serves:
- capabilities advertise the pin at once;
- a worker verifies the installed image against it at startup;
- each job's VM is prepared only after a check has passed. A check hashes the image again
  whenever its identity changed (device, inode, size, mtime, ctime).

A mismatch, or an image that is not a readable plain file, refuses jobs until the runner
restarts with the pinned image: capabilities say `jobs: false`, a new job is refused
(`unsupported_profile`), and a job whose check failed is `aborted` (`image_mismatch` or
`image_unreadable`). The runner logs "the build image failed its check". Runs are unaffected.
To recover, reinstall (or put back the pinned image) and restart the runner.

`vm.jailer.args` takes only `--cgroup-version`, `--cgroup`, `--resource-limit` and `--netns`.
The runner sets the jailer's other flags itself and watches the pid it forked.

Resource keys and their defaults:

| key | default | what it bounds |
| --- | --- | --- |
| `vm.jailer.cgroups` | `"auto"` | `auto`: each VM gets `hull-vm-runner.service/vms/<run>` (the unit is `Delegate=yes`, `DelegateSubgroup=runner`, systemd 254+ recommended); the runner refuses to start if that fails. `off`: no per-VM cgroup |
| `vm.jailer.mem_overhead_mib` | 128 | `memory.max` = guest memory + this (the VMM's own) |
| `vm.jailer.pids_max` | 256 | `pids.max` per VM; `cpu.max` is the vCPU count |
| `vm.jailer.uid_count` | 1000 | VMs at once (one uid each) |
| `vm.max_log_mib` | 16 | a run's (or build's) log; rotated once, so at most twice this |
| `limits.max_runs` | 64 | VMs on the host: active runs and builds in flight |
| `limits.max_runs_per_user` | 4 | active runs per user |
| `limits.max_builds_per_user` | 1 | source builds in flight per user |
| `limits.max_stages_per_user` | 64 | staged reviews per user (they expire after an hour; their bytes are capped by the next row) |
| `limits.max_stage_mib_per_user` | 2048 | bytes in those staged reviews |
| `limits.run_retention_hours` | 168 | ended runs (state, log) are deleted after this |
| `limits.max_ended_runs_per_user` | 50 | ended runs kept in memory per user |

Per-VM memory, CPU and pids limits are enforced only with `"isolation": "jailer"` and cgroups.
Otherwise the runner says so at startup. With `"isolation": "sandbox"` (macOS), the VMM caps each
guest's memory and vCPUs, but the helper process itself has no hard cap.

Refusals carry `code` 8 (`busy`) and a `reason` starting with `quota_`. Expired stages, builds
and runs are collected every minute.

## Use

```sh
hull-vm check ./app-package [--input FILE]     # identity, digest, signer, trust, permissions
hull-vm run ./app-package [--input FILE]       # same, approve (y/N or --approve DIGEST), launch
hull-vm run ./app-source                       # build in a guest, sign locally, review, launch
hull-vm status [RUN]
hull-vm logs RUN --follow
hull-vm allow RUN https://api.example.com --ttl 5m
hull-vm revoke RUN https://api.example.com     # from any terminal of the same user
hull-vm stop RUN
hull-vm dev-key init | show                    # the local developer identity (for source runs)
```

What these looked like when qualified on core-1 (abridged from the run log,
which stays on the host):

```
$ hull-vm check ./pkg --input data.csv
signature    trusted  qual-publisher (publisher)  key 0c50f4d4b78af0c3…
platform     linux-x86_64
permissions requested by the signed manifest
  https_origin       example.com            on grant    https://example.com (port 443) via the host broker, after `hull-vm allow`
  input_file         input/                 granted     the file chosen with --input, read-only at input/<name>
verdict      launchable
review       sha256:627d1c03…   (approve with --approve)
$ hull-vm run ./pkg --input data.csv          -> url http://127.0.0.1:44779/
$ hull-vm allow r-… https://example.com --ttl 5m; curl …/fetch?url=https://example.com/  -> status 200
$ hull-vm revoke r-… https://example.com;           curl …/fetch?url=https://example.com/  -> connection failed
$ hull-vm run ./src     -> signature trusted  qual-local-dev (local-dev), "locally built and locally signed on this host"
```

## Qualify

### Automated, on the Linux KVM hosts

`.github/workflows/kvm-qual.yml` qualifies a release run on the x86-64 and ARM64 hosts
(docs/proposals/2026-12-18-kvm-qualification-automation.md). Its input is a run of `release`:
a tag's run, or a candidate branch built with `release`'s `workflow_dispatch` (both attested).
A tag's successful release starts it on its own. Otherwise dispatch it from `main`:

```sh
gh workflow run kvm-qual.yml --ref main -f release_run=<release run id>
```

Each host's job waits for the `kvm-qualification` environment's reviewer. After approval, the
host's minter (`hull-vm-qual-mint`) registers a one-time runner for that job. The job runs as the
account `hvqual`, whose only root access is `qual-root`, and:
- verifies the files' attestations;
- stages and installs them;
- checks the 11 installed files against the bundle;
- runs the full suite with every hook and a development Hull;
- checks for syscall denials.

Only a fixed summary reaches the public job log. The full logs stay on the host, in
`/var/lib/hull-vm-qual/runs/<run>-<attempt>-<arch>/` for 30 days. Record the run and its
summary in docs/qualification.md.

**Host setup** (once per host, and again when anything in `packaging/qual/` changes), as the
operator with `sudo`:

1. Copy a reviewed commit's tree (`git archive`) into a root-owned directory, check it by full
   digest, extract it there, and run `sudo bash <dir>/packaging/qual/setup-host.sh`. It creates
   `hvqual`, and installs root-owned in `/usr/local/lib/hull-vm-qual/`:
   - `qual-root`, `qual-dropin.sh`, the minter, and its unit;
   - `gh` and the Actions runner, both pinned by digest.

   It then writes the one sudo rule and prints every digest.
2. Install the GitHub App's key as `/etc/hull-vm-qual/app.pem` (root, 0400). Write
   `/etc/hull-vm-qual/mint.conf` (root, 0600) with `APP_ID=` and `INSTALLATION_ID=`.
3. `sudo systemctl enable --now hull-vm-qual-mint`. Its log should end with `mint: label
   kvm-<arch>, repository artalis-io/hull-vm` and stay quiet until a job is approved.

The App (`hull-vm-qual-minter`) is installed on this repository only, with Administration
(read and write) and Actions (read). The `kvm-qualification` environment has a required
reviewer and allows `main` only.

### By hand (macOS, and Linux without the automation)

```sh
export CLI=$PWD/cli/hull-vm HULL=OUT/hull SAMPLE=$PWD/sample
SETUP_ONLY=1 runner/tests/e2e_kvm.sh WORK     # keys, packages, WORK/trust.json
sudo packaging/install-system.sh runner/build/linux-x86_64/hull-vm-runner OUT "$USER" WORK/trust.json
RESTART=1 runner/tests/e2e_kvm.sh WORK        # needs `sudo -n systemctl restart hull-vm-runner`
```

The full run adds `CRASH=1 REAPER=1 GUEST_EXIT=1 DUP_LABEL=1 HULL_DEV=<hull source tree>`:

- `CRASH=1` SIGKILLs the runner with a run live. It needs `sudo -n systemctl kill
  --kill-whom=main --signal=SIGKILL hull-vm-runner`, or an operator at the prompt. On a
  Linux system install it then crashes the runner twice more with a job held after its guest
  exited: once before its result is recorded, once while exporting. Each must be recovered from
  the out drive the restarted runner kept.
- `REAPER=1` repeats that with `KillMode=process`, so the restarted runner itself must kill
  the stale VMM.
- `GUEST_EXIT=1` has the guest init kill the app after the run is ready (the "app exits on
  its own" path).
- `DUP_LABEL=1` gives a run a second drive labelled `data`. The guest init must refuse to boot
  with `EEXIST`. This is the regression test for duplicate-label refusal, which the bounded
  proof (`formal/drive-label`) does not cover.

The last three, and the jobs part of `CRASH=1`, need the qualification helper
`runner/tests/qual-dropin.sh` (its `job-hold` and `export-hold` drop-ins are new: reinstall it
when it changes, through `packaging/qual/setup-host.sh` on the automated hosts). It adds runtime
systemd drop-ins under `/run`, which the script removes again when it ends. Install it
root-owned, and only on a host being qualified:

```sh
sudo install -o root -g root -m 0755 runner/tests/qual-dropin.sh /usr/local/lib/hull-vm-qual/
# sudoers (NOPASSWD): /usr/local/lib/hull-vm-qual/qual-dropin.sh *
```

`QUAL_ROOT=/usr/local/lib/hull-vm-qual/qual-root` makes the suite use the wrapper for every root
step instead, and for the caller-identity checks too (no Docker needed). This is how the
automated job runs it.

On macOS (`HV_TARGET=macos-system`) the operator runs the suite with `sudo -H`, from files staged
in a root-owned directory and checked by full digest (see "macOS: system install").

## Release

`.github/workflows/release.yml` builds every bundle from one commit. A tag `vX.Y.Z` must match
the runner's and the CLI's version, and makes a **draft** release. A manual run builds the same
files as workflow artifacts, versioned `X.Y.Z-dev.<sha>`.

- Linux bundles are built on GitHub's x86-64 and ARM64 runners. The guest images are rebuilt
  there and must match `packaging/release/linux-<arch>.sha256`, the qualified sets, or nothing
  is bundled.
- The macOS bundle is built on a macOS runner with the ARM64 images from the Linux build.
  Those images must match `packaging/macos/pinned.sha256`, and so must the pinned `hull`.
- The compilers are pinned, so any host builds a commit's release binaries byte for byte
  (below). `bundle.sh` refuses binaries built any other way.
- The publish job writes `install.sh` with the bundles' SHA-256s, lists everything in
  `SHA256SUMS`, and attests the bundles and `install.sh` with GitHub build provenance. Check one
  with `gh attestation verify FILE --repo artalis-io/hull-vm`.

**Pinned toolchains.** On Linux, `packaging/release/build-linux.sh HULL` builds the runner
and the CLI in the digest-pinned base image (`BASE_IMAGE`, guest/images/deps.lock), offline,
with gcc, binutils, libc6-dev and make locked by SHA-256 in the `tool` rows of
guest/images/debs.lock (debs.arm64.lock on ARM64). The guest init is compiled with the same
packages. `guest/images/lock-toolchain.sh` re-resolves them; a new lock changes the binaries.
On macOS, `packaging/release/build-macos.sh HULL` builds with the clang, Swift and SDK in
`packaging/release/macos-toolchain` (the release workflow uses that Xcode; a Mac with the
Command Line Tools of the same release builds the same bytes) and the deployment target
`runner/Makefile` states. A host build of the release commit can then be compared with the
bundle's binaries, and a release whose binaries match a qualified build carries that
qualification.

A draft is published only after its install path is qualified on each platform. On Linux, the
tag's release run starts `kvm-qual` (approve it). On macOS, download the draft's files (`gh
release download vX.Y.Z`) into a root-owned directory and check them against `SHA256SUMS`. Then
run `sudo bash install.sh --from . --trust WORK/trust.json`, and run the suite under "Qualify" by
hand. Record the bundle digests and the results in docs/qualification.md.

## Dev mode (no root, no jailer: not an isolation boundary)

Set `"mode": "dev"` in a runner.json you own, with `"vm": {"isolation": "none"}` and paths under
your home. The user needs read/write on `/dev/kvm`. Point the `socket` at the CLI's state
directory: `$HULL_STATE_DIR/runner.sock`, by default `~/.local/state/hull-vm/runner.sock`. Run the
CLI with `HULL_VM_RUNNER=dev`. For runs without a VM (test-only, no isolation) use
`"backend": "process"` (see `runner/tests/e2e_process.sh`).

## macOS: the `sandbox` provider

On macOS the `vz` backend runs under `"isolation": "sandbox"`
(docs/backends.md):
- a root runner (system mode, or dev mode as root);
- `vm.sandbox`: `binary` (`hull-vm-sandbox`), `base` (VM roots, at most 60 bytes, default
  `/var/lib/hull-vm/sandbox`), `uid_base` (default 7100) and `uid_count` (default 16: the
  most VMs at once);
- a pool of hidden role accounts, one per uid in that range: name `_hullvm*`, shell
  `/usr/bin/false`, primary gid = uid. The runner refuses to start without them;
- `hull-vm-vz` and `hull-vm-sandbox` root-owned, and not group- or world-writable, in
  directories that are all root's and not group- or world-writable (see "Trusted paths").

`packaging/macos/install-system.sh` creates the pool (below). Without an install, the provider is
tested with `HV_TARGET=macos-sandbox runner/tests/e2e_kvm.sh`.

## macOS: system install (qualified at `77349d1`)

On Apple silicon, as an administrator:

```sh
make -C runner                                    # hull-vm-runner, hull-vm-vz, hull-vm-sandbox
packaging/macos/build-e2fsprogs.sh E2FS           # mkfs.ext4 and debugfs, from the pinned tarball
sudo packaging/macos/install-system.sh runner/build/darwin-arm64 IMAGES E2FS HULL "$USER" trust.json
```

- `IMAGES` is the arm64 set built on an aarch64 Linux host (`guest/images/build-images.sh`).
  Images are not built on macOS.
- `HULL` is hull v0.30.3 for darwin-arm64.
- The images and Hull must match `packaging/macos/pinned.sha256`, the qualified set, or nothing
  is installed.
- `POOL_COUNT` (default 4) sets the number of pool accounts, which is the most VMs at once. Pool
  uids start at `POOL_UID` (default 7100), and each must be free. `VCPUS` and `MEM_MIB` (default
  1 and 512) cap each guest.

The binaries go to `/Library/Hull-VM/`. An earlier install put them in `/usr/local/lib/hull-vm`,
which is often owned by an administrator rather than root. Running the installer again upgrades
it: it stops the job, installs to `/Library/Hull-VM`, removes the old directory, and checks that
neither the job nor `/etc/hull-vm` still refers to it.

The runner is the LaunchDaemon `io.artalis.hull-vm-runner`:
- it listens on `/private/var/lib/hull-vm/run/runner.sock`, and the CLI tries both paths. macOS
  has no `/run`, and `/var/run` is writable by group `daemon`. The path must be canonical: the
  runner and Hull's client both refuse to follow a link such as `/var` on the way to a socket;
- its log is `/var/log/hull-vm/runner.log`;
- `sudo launchctl kickstart -k system/io.artalis.hull-vm-runner` restarts it.

The script header lists every change it makes. `packaging/macos/uninstall-system.sh` undoes
them, including the pool accounts.

To qualify the install: `HV_TARGET=macos-system` in `runner/tests/e2e_kvm.sh`, run with
`sudo -H` by a member of `hull-vm`. The work directory must be prepared with `SETUP_ONLY=1` on
an aarch64 Linux host, owned by that user, with its `trust.json` installed. The CLI runs as that
user. Root does the operator's part: `launchctl` restarts and the crash, the test hooks (set in
a copy of the plist, which is restored afterwards), and the caller checks as other uids.
`CONFINE_PROBE` names `runner/build/darwin-arm64/hull-vm-confine-probe` (built by `make`, never
installed). With two runs live, the suite starts it through the installed wrapper as a spare
pool account, in place of a helper, and it tries to reach the first run's root and vsock
sockets, host files, the runner's socket and the network, and to fork, exec and regain root.

**Limits on macOS:**
- guest memory and vCPUs are hard caps, set by the VMM;
- the helper process's own memory and CPU are **not** capped (no cgroups), and the runner logs
  this at startup;
- the install is for a single operator, with the pool size as the host's cap on concurrent VMs.
  It is not resource isolation between mutually untrusted tenants.

## Slot ledger: operations, recovery and rollback

The slot ledger (`state/slots/`, docs/proposals/2026-12-30-slot-ledger.md) owns every VM slot.
A slot is reusable only after its VMM is proved gone. Until then it is **fenced**, counted
against `max_runs`, and probed again with backoff (1 s, doubling, a 30 s cap).

**Watch it:** `GET /v1/health` includes `ledger`:
- every fenced slot, with its state, generation (or why the generation is unknown), age,
  attempts, next attempt and last result;
- `fence_owed`: a slot left reserved or launched because its fence could not be written.
  It stays unavailable and counts as used, and the schedule retries the fence with the same
  backoff. Once the fence is written, the slot is probed like any fenced one. A restart
  settles the durable record again. Persistent `write_failures` mean the state volume needs
  attention;
- `pool_reclaim_auto` (macOS): whether this build releases pool slots automatically;
- probes in flight, `stale_results` and `write_failures`;
- `orphans_unresolved` and `draining`.

**Commands** (`sudo hull-vm-runner --config /etc/hull-vm/runner.json ledger ...`):

| Command | Runner | What it does |
|---|---|---|
| `status` | running or stopped | Read-only: the marker and every slot not released. |
| `probe SLOT` | running | Probe a fenced slot now (resets its backoff). It cannot release anything the evidence does not. |
| `drain` | running | No new VM is admitted (`draining`). VMs already running finish normally. |
| `release SLOT --generation G` | **stopped** | Release on the runner's own evidence; refused unless it is gone. |
| `release SLOT --generation G --host-quiescent` | **stopped** | As above, or if the tool itself finds the host quiet: no runner process, no recorded VMM process, and on Linux no populated per-VM cgroup and no slot-uid process. On macOS it also needs every pool domain torn down afresh, a complete enumeration with no pool-uid process, the 0.5 s settle and a second empty enumeration. |
| `release SLOT --generation unknown --host-quiescent` | **stopped** | For a slot whose record is missing or unreadable. The file moves to `state/slots/quarantine/` (kept) and a fresh released record is written. |
| `status --require-empty --operator-confirmed` | **stopped** | The rollback check (below). |

There is no `--force`. Every `release` and every `status --require-empty` goes to
`state/slots/ADMIN.log`.

**Upgrade from a pre-ledger runner (d70b959).**
- The first start migrates. Every slot is written fenced (reason `migration`) with a fresh
  generation, and only then is the ledger initialized. A crash at any point resumes.
- On Linux the startup probes release every migration slot whose cgroup is gone and whose uid
  has no process.
- That first start does not serve until every slot is settled. Each release is two durable
  commits, so with 1000 slots expect 15-25 s without the socket (kvm-qual 53073129635: 14 s
  on core-1, 22 s on spark). Later starts check every released slot against one process-table
  snapshot and serve within about a second.
- On macOS, the startup probes release every migration slot whose helper is gone, whose pool
  domain tears down and whose pool uid then has no process (after the 0.5 s settle). The same
  steps release each slot after its VM ends, so slots are reused without an operator. The
  `pool teardown` and `pool reclamation` log lines record every step. A slot whose evidence is
  incomplete stays fenced and is probed again with backoff.

**Rollback to a pre-ledger runner** (refused unless every step completes):
1. `ledger drain`: no new VM is admitted.
2. Wait until `ledger status` lists no slot, and every fence has been resolved by evidence.
   Nothing is forced. Then stop the runner.
3. `ledger status --require-empty --operator-confirmed`. It takes the lock, requires every slot
   released, none unknown, and a quiet host. Only then does it write the marker `rolled_back`,
   durably.
4. Install the older runtime. Keep `state/slots/`, `ADMIN.log` and `quarantine/` where they
   are; nothing there is deleted.
5. The next ledger runner start migrates again (`after-rollback`): every slot is re-fenced with
   a fresh generation and released only on evidence.

If the older runtime was installed without this procedure, every start still re-checks the
released slots and the per-VM cgroups. A slot whose identity is not quiet is fenced.

**The runner refuses to serve when:**
- the ledger cannot be opened: a missing marker with records present, an entry that is not the
  ledger's, `LEDGER.lock` held by someone else, or an unreadable marker;
- a per-VM cgroup, or a process on a pool account, outside the ledger cannot be ended
  (`ledger_ambiguous`).

Resolve the cause (see `ledger status` and the log), then start it again.

## Troubleshooting

- `cannot reach the runner`: the service is down, or you are not in `hull-vm` yet (relog).
- A launch that fails prints the reason and the guest's last log lines. `hull-vm logs RUN` has
  the full log: VMM output, the guest console (`hull-vm-init:` lines, the app's own output) and
  the runner's JSON event lines (`hull-vm:`).
- `journalctl -u hull-vm-runner` (macOS: `/var/log/hull-vm/runner.log`): the runner's own JSON log.
