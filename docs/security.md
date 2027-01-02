# Security model

## Boundaries

```
untrusted                    trusted host                                 untrusted
package / source  ──stage──▶ runner (root) ──jailer──▶ Firecracker (per-run uid) ──KVM──▶ guest
CLI caller        ──UDS────▶ runner                                         guest ──vsock──▶ broker
```

- **The guest is untrusted, including guest root.** Its only channels are three vsock streams,
  all on the run's own host endpoint:
  - ingress: host → guest port 80;
  - egress: guest → host port 1080, i.e. the broker;
  - the console.

  A job guest (docs/jobs.md) has no ingress or egress. Its program's stdout and stderr go to
  host ports 1101 and 1102, as raw bytes the runner counts and stores under a cap but never
  parses. Its declared exports are read back from its drive as the job's slot uid. They must
  be plain files under the job's `export_bytes`, with no link on the way. The runner then copies
  each into a file of its own (opened without following links) and hashes it. It never parses
  them, and it serves only its own copy.

  There is no network device and no shared host directory. The guest sees four block images:
  root (ro), package (ro), data (rw, its own) and the input (ro, optional).
- **The package is untrusted until verified.** The runner decides trust on its staged copy,
  using Hull's verifier and the host trust file. A key inside `package.sig` is never trusted on
  its own. Approval cannot override a failed signature check.
- **The caller is identified by the kernel.** SO_PEERCRED is checked behind the socket's group
  permission. Runs, stages and builds belong to the uid that created them.

## What root does

The runner runs as root (systemd) and does only the following:
- create each VM's jail, and chown its private files to the run's uid (64000 + slot);
- start the jailer, which chroots, enters a cgroup and drops to that uid before exec'ing
  Firecracker;
- kill VMMs and remove jails;
- create the runner socket.

It touches no network configuration and mounts nothing.

Untrusted input is parsed by unprivileged or sealed processes:
- **The caller's tree:** read by `hull-vm-runner stage-worker`. It runs as the caller's uid and is
  sealed with libhull (phase-1 pledge, then Landlock/Seatbelt confined to that one tree, no
  exec/fork). It walks by directory fd with `O_NOFOLLOW` and refuses links, devices and FIFOs.
- **`package.sig` and a build guest's `result.json`:** parsed by `hull-vm-runner
  parse-worker`. It runs as the helper uid (packages) or the build's slot uid (guest output).
  - The runner only opens the file (`O_NOFOLLOW`, a regular file, at most 4 MiB) and passes the
    descriptor on stdin.
  - The worker reads it, applies libhull's phase-1 sandbox, seals around an empty directory, and
    only then parses.
  - It writes a fixed-shape summary with bounded scalars. That summary, produced by our own
    writer, is all the runner parses.
  - Every trust decision on its fields stays in the runner: key and hash formats, the release
    layer, and the binding of a build to its sources.
- **The package's signature:** checked by Hull's `hull verify`, run as the helper uid.
- **The build guest's output drive** (and a job's): moved out of the jail and opened
  `O_NOFOLLOW` (it must be a regular file with one link), then put back for the next
  extraction. `debugfs` runs as the VM's own jail uid (a uid that owns nothing else while the
  slot is held). It looks each file up one path component at a time with `stat`, because it
  would follow a link in any component but the last. Every component on the way must be a
  directory and the file a regular file, so a link, a directory or a device is refused
  (`extract_not_file`). A file over its cap is refused before any byte is written. The file
  is then dumped by inode number. Paths are double-quoted for `debugfs`'s command line, and a
  control character is refused. For a build that means exactly three files:
  - `result.json` (64 KiB);
  - `app` (512 MiB);
  - `package.sig` (4 MiB).

  Each cap is enforced with `RLIMIT_FSIZE`, because `debugfs` writes a sparse file's holes out
  in full. The stage worker stages them as the same uid. The sources in the built package come
  from the host's own stage, never from the guest: the build's signature must name exactly
  those, by hash. Intermediates are removed before the slot is released.

The runner itself parses only:
- its own API's JSON (sh_json, with bounded bodies), including the caller's developer-signed
  `package.sig` text when a build is signed;
- its own state files;
- the parse worker's summaries. They carry the document re-encoded by our own writer, never
  the original bytes. Signing a build compares the caller's document with the build's
  `package.sig` as re-encoded at extraction; root never reads the guest-written file;
- the fixed header of `debugfs stat` (inode number, type name, size) from the extracting uid's
  `debugfs`, bounded to 4 KiB, with only numbers and fixed type names used;
- the TLS ClientHello prefix (`sni.c`, bounds-checked, with tests for every truncation and every
  inflated length).

## Slot ledger

VM ownership and capacity are decided by one durable slot ledger, `state/slots/`
(docs/proposals/2026-12-30-slot-ledger.md). The ledger and every root action it drives are part
of what root does.

**Records.**
- The directory and its files are root's: the directory is mode 0700 and each file 0600. Every
  file is opened relative to the directory's descriptor with `O_NOFOLLOW`, checked by `fstat`
  on that same descriptor (regular file, one link, at most 4096 bytes) and read through it.
- Records are written with the durable protocol: tmp, flush (`F_FULLFSYNC` on macOS), rename,
  then a flush of the directory.
- Root parses no ledger JSON itself. The parse worker (helper uid, sealed) turns the bytes into
  fields. Root accepts an answer only if it is bound to that request, slot and digest, and only
  if root's own canonical encoding of the fields reproduces the bytes exactly. The cgroup path
  and pool uid root acts on are always the ones root computes from its own configuration.
- A missing or unreadable record means the slot is fenced, never free. No worker answer can
  authorize a launch, release a slot or choose an identity.

**The launch gate.** The VMM child is forked, then waits on a pipe before it execs anything. Root
writes the authorization byte only after the slot's T2 record is durable. The pipe's write end
exists only in root (`priv.c`), and `tests/check_fork_sites.sh` checks the descriptor rule at
every fork.

**Linux.** Root creates the per-VM cgroup `<vms>/<generation>` after the slot is reserved, forks
the jailer straight into it (`clone3(CLONE_INTO_CGROUP)`), and writes `cgroup.kill` to end it. A
slot is released only when that cgroup is gone or empty-and-removed in the runner's own cgroup2
subtree, and no process has the slot's uid.

**macOS: privileged pool-domain teardown** (`launchctl bootout user/U`, §12.2 of the proposal).
- **Asset:** launchd's state for the pool uids (`_hullvm*`).
- **Adversaries:** a guest, a package, an API caller, or a compromised pool-uid process trying
  to aim the teardown at another uid, to make it report success, or to stall it.
- **Controls:**
  - U comes only from root's configuration and the slot's record. It must equal `uid_base +
    slot` and the record's uid, be nonzero and inside the pool range, be a `_hullvm*` role
    account (shell `/usr/bin/false`, primary gid U), not be a member of `staff` or `admin`, and
    not be the console user. Any check failing means no command runs and the slot stays fenced.
  - No API field, guest output or package field can name a uid or a launchd domain.
  - The command is `/bin/launchctl` by absolute path, with a fixed argv, a fixed environment and
    no shell. The whole teardown has a hard 2 s budget on the monotonic clock, from its first
    attempt (Mark's L6 decision, 2027-01-02). Each run is bounded by what is left of it: past
    that, the runner kills the run's process group (SIGKILL) and reaps it. This is the
    wrapper's timeout, recorded as a timeout and never read as launchctl's exit status. Output
    is captured (bounded).
  - Each run is classified (§12.2, pinned by the macOS window 1 on 26.6.2):
    - `torn_down`: exit 0. This includes a domain that was already absent: launchctl reports
      both the same way, so no separate "absent" result exists.
    - `tearing_down`: exit 124 with exactly `Boot-out failed: 124: Domain is tearing down`. This
      happens when launchd is still tearing the domain down from an earlier or concurrent
      bootout. It is transient: it is retried every 100 ms, the interval clamped to what is
      left of the budget. No run starts once the budget is spent, and a teardown still "tearing
      down" then has failed ("pool teardown: the budget is spent" in the log).
    - `failed`: anything else (not run, a timeout, a signal, any other exit or output).
  - Only `torn_down` lets reclamation continue.
  - No earlier teardown is ever reused as evidence: a process may have run since. A bootout
    that follows another at once meets "tearing down" and is retried (above).
  - Every invocation is audited in the event log: slot, generation, U, argv, attempt, start,
    budget, duration, timed out, status, exit code, output, classification and caller.
  - What the budget does not bound: the kill and reap of a run that outlasts it (SIGKILL,
    then `waitpid`, normally milliseconds; a process in an uninterruptible kernel wait can
    delay its reap), and the host's scheduling latency. The audit records each run's real
    duration, so any overrun is visible. An overrun never counts as success: only a run that
    exited 0 before its bound is `torn_down`.
- **What the teardown does and does not do** (observed in window 1, not an Apple guarantee):
  - Virtualization.framework's VM service runs in launchd's process-scoped domain of the helper
    (`pid/<helper>`), not in `user/U`. It ended with its helper in every observed case.
  - `launchctl bootout user/U` does not end a running VM. It removes the per-user agents that
    the helper's lookups started (distnoted, lsd, trustd). These would otherwise outlive the
    VM and keep the uid busy.
  - So the helper's termination comes first, the teardown second, and a complete enumeration
    with no process of U is the final observation. The teardown provides no containment and
    no termination guarantee. macOS evidence is protocol-backed (the helper's recorded identity,
    launchd, the kernel's process accounting). It is weaker than Linux's cgroup-backed evidence.
- **Automatic release** is a build setting (`runner/Makefile` `POOL_RECLAIM_AUTO`), never a
  configuration key (Mark's M3 decision, 2027-01-02):
  - Off (0) by default: on main, in every ordinary release and in every pull-request build. With
    it off, the scheduler and the startup pass observe only, and nothing is released
    automatically.
  - On (1) only in a qualification candidate: a manual release run with
    `candidate_pool_reclaim_auto`. The workflow refuses that input on a tag and on main.
  - The release records the setting in `BUILD-CONFIG`: the request, and each platform's runner
    reporting its own setting (`hull-vm-runner build-config`). `SHA256SUMS` lists that file and
    the provenance attestation covers it. `bundle.sh` refuses a runner whose setting differs
    from the request, and refuses the setting on in a non-dev version. A draft release refuses
    any build with it on.
  - The runner logs the setting at startup (`serving`) and reports it in health
    (`ledger.pool_reclaim_auto`).
  - Production keeps the qualified 0002a4c. Automatic release in production needs Mark's
    separate approval after window 2.

  With it on, the re-probe schedule, the startup pass and an operator's `ledger release` all
  run the same steps and need the same evidence before a slot is released (`--host-quiescent`
  does them for every pool uid):
  1. the helper of the slot's generation terminated (its recorded identity gone);
  2. the pool domain torn down (above);
  3. a complete enumeration with no process of U;
  4. then 0.5 s for launchd to drop the domain (production 0002a4c's settle, an observed bound)
     and a second complete, empty enumeration.

  A process of U that remains is killed (each pid's uid is re-checked just before the signal; a pid reused in between is a residual race), and steps 2-4 are
  repeated, three rounds at most. Anything else (a live or ambiguous helper, a failed or
  unrecognized teardown, the spent budget, an incomplete enumeration, a remaining process, an
  invalid uid) keeps the slot fenced. The release is durable (`releasing`, then `released`)
  before the slot can be admitted again. There is no force option, and no override for
  uncertain evidence.
- **Option A:** the gated child itself drops to the pool uid before it execs `hull-vm-sandbox
  --no-root`. The wrapper requires that identity, and that no supplementary groups remain.

**Admin commands** (`hull-vm-runner ledger`): these are root's.
- `release` and `status --require-empty` take `LEDGER.lock`, so they refuse to run while a
  runner holds it.
- `release` frees a slot only on the same evidence code the runner uses. `--host-quiescent`
  checks the host itself and never takes the operator's word. There is no `--force`.
- Every use of `release` and `status --require-empty` is appended to `state/slots/ADMIN.log`.

## Host hardening

**Binaries.** The runner, Keel, the sandbox wrapper and the guest init are built with the set
Hull's release build uses (`runner/Makefile` `HARDEN`; Hull's `mk/hardening.mk`):
- stack canaries and `-fstack-clash-protection`;
- `_FORTIFY_SOURCE=3`;
- automatic variables zeroed, and call-used registers zeroed on return;
- `-fcf-protection=full` on x86-64, `-mbranch-protection=standard` on ARM64;
- `-fno-plt` and `-fno-common`;
- on Linux, a PIE with full RELRO (`-z now`), a non-executable stack and separate code pages.

The guest init is a static PIE with the same flags. On x86-64 the runner and the init carry
the IBT and shadow-stack properties; on ARM64 the linker drops BTI because not every linked
object has it. `packaging/release/check-hardening.sh` checks PIE, RELRO, `BIND_NOW`, the
non-executable stack, the stack protector and FORTIFY on every Linux release binary
(`bundle.sh`) and on the init (`build-images.sh`). macOS's e2fsprogs, whose `debugfs` reads
guest-written drives, gets the subset Apple clang has.

**The service (Linux).** systemd runs the runner with:
- `NoNewPrivileges` (nothing it execs is setuid: it drops privileges itself);
- `ProtectSystem=full`, `ProtectHome=read-only`, `PrivateTmp`, and only its own state, run and
  cgroup directories writable;
- kernel modules, kernel logs and the hostname protected;
- no realtime scheduling, no set-uid files, a locked personality, native syscalls only;
- address families: Unix, IPv4, IPv6 and netlink;
- a syscall deny list (clock, debug, module, raw I/O, reboot, swap, CPU emulation, obsolete);
- a bounding set without the capabilities it never uses (module loading, raw I/O, ptrace,
  clock, audit, MAC, BPF, among others).

The jailer and the VMMs inherit all of it. Left out, because the runner needs what they would
take: `PrivateDevices`, `DevicePolicy` and `ProtectClock` (`/dev/kvm` and the jailer's device
nodes), `ProtectControlGroups` and `ProtectKernelTunables` (the per-VM cgroups),
`RestrictNamespaces` (the jailer), `PrivateNetwork` (the broker), `ProtectProc` (the reaper).

**The root runner itself** is not confined by a sandbox of its own, on either platform: its
work is privileged (jails, ownership, the jailer, killing VMMs), and its children inherit a
sandbox. It is contained by doing little as root (above), the trusted-path check, and on
Linux the unit. Everything that parses untrusted input runs unprivileged and sealed.

## Approval binding

`review_digest = sha256({artifact, input, policy, signature})`. At launch the runner rebuilds all
four parts on the exact tree that becomes the package image:
- the files are re-hashed;
- the signature and trust decision run again with the current trust file;
- the policy is recomputed from the current policy file.

Any difference refuses the launch (`review_stale`). The caller's path is read once, by the stage
worker, and never reopened.

## HTTPS broker

A stream is spliced only with all of the following in place:
- a TLS ClientHello with an SNI;
- an active grant for that name on *this* run;
- a host-side resolution to a global address (or a host-configured override);
- a grant still active after resolution and after connecting.

TLS is end to end. The broker holds no keys, the guest's Hull client verifies the origin
certificate, and redirects are new streams. Expiry (monotonic clock) and revocation abort every
stream opened under the grant (RST). Run end ends every grant. Grants are never persisted.

**Limits.**
- The broker sees the SNI, not the HTTP `Host` inside TLS. A client could send a different
  `Host` to the granted origin's servers, but it can only ever reach that origin's addresses.
- Only port 443 is brokered.
- Names only: IP literals are not grantable.
- **Cancellation as callers see it:** a new connection fails before or during the TLS handshake.
  The sample's `fetch` reports `connection failed`, from Hull's synchronous client or `undefined`
  from `httpClient.async.request` (Hull H3). An in-flight response body ends with an `io_error`
  from the stream's `read()`.

## Loopback publication

The guest's HTTP service is bound on `127.0.0.1:<ephemeral>` only, and only after readiness. Any
local user can connect to a loopback port, so the URL is not a credential. The runner relays at most 256
connections per run, so connections to it cannot exhaust the runner's descriptors.

## Resources

- **Per VM:** a cgroup with `memory.max`, `cpu.max` and `pids.max`, inside the runner's unit, so
  stopping the unit still stops every VM.
- **Console:** the VMM writes to a pipe the runner drains into a capped log, never to a file of
  its own, so a guest printing without end costs at most `2 x vm.max_log_mib` of disk.
- **Broker:** handshakes and spliced streams together are capped at `broker.max_conns` per run.
- **Per user:** active runs, builds in flight, staged reviews and their bytes, and stage jobs in
  flight (2); a stage worker that makes no progress for 30 s is killed, so a stopped worker cannot
  hold the runner's pool. Brokers resolve names on a pool of their own.
- **Retention:** stages and builds expire after an hour unless a job is using them; ended runs
  after `limits.run_retention_hours`.

## Input file

The file is staged read-only and appears in the guest at `input/<name>`. The app can keep bytes it
has read for the rest of the run, and send them anywhere a grant lets it. The CLI help says so.

## Dev mode

`mode: "dev"` (the runner as a user, Firecracker without the jailer) is for development. It is not
the isolation setup this document describes.
