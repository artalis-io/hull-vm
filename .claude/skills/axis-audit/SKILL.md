---
name: axis-audit
description: Audit hull-vm's machine architecture; verify the hypervisor, VMM, confinement, transport and disk-format axes stay orthogonal, Firecracker stays behind the VM interface, and the runner core, guest contract and product (CLI) never depend on one backend; produce a findings report and only narrowly-scoped low-risk fixes. Use to assess or harden the core↔VM-interface↔backend separation, or before adding a backend.
user-invocable: true
---

# Machine Architecture Axis Audit

Review hull-vm and verify that it keeps the separation in **`docs/architecture.md`** (read it
first; it is the reference, and this audit checks the code against it):

```text
 Product (CLI)         ── runner API ──
 Runner core           staging · trust · review binding · policy · broker · ingress · lifecycle
                       ── VM interface ──   (VMM-, confinement-, hypervisor-neutral)
 Machine axes          VMM | Confinement | Transport | Disk format | Hypervisor (probed only)
 Host plumbing         Keel loop · peer creds · process identity · ownership hand-offs
                       ── guest contract ──
 Guest                 hull-vm-init · Hull app · build steps (VMM-neutral)
```

**Target:** $ARGUMENTS (default: the whole repo: `runner/src/`, `guest/`, `packaging/`,
`cli/`, `runner/tests/`, `docs/backends.md`, `docs/architecture.md`).

**Do not begin with a refactor.** Map the code, trace the paths below end to end, and write
findings. Make only narrowly scoped fixes where the intended design is clear and the change is
low-risk. **Do not modify code until you can trace one launch, one build, one stop and one crash
recovery end to end with real function names.** Anything that changes the public config, the
runner API, the guest contract or the image set is a finding, not a fix.

Write the report to `docs/audits/YYYY-MM-DD-axis-audit.md`, and update §4 ("Where the code
stands") of `docs/architecture.md` to match: close the gaps that are fixed, and add the new ones.

---

## How to run it

1. **Map first.** Identify the VM interface (`HvBackend` in `runner/src/hv.h`, or its successor),
   each implementation (`backend_fc.c`, `backend_proc.c`), confinement (`jailer`, `cgroup.c`, the
   slot allocator), transport (vsock UDS, `ingress.c`, `relay.c`, the broker listener), disk
   format (`images.c`, the debugfs extraction), the hypervisor check, and host plumbing
   (`children.c`, `util.c`). Verify the map in `docs/architecture.md` against the code; it drifts.
2. **Trace before judging** (see "Required tracing").
3. **Prove the core is backend-neutral mechanically.** Grep the core TUs (`manager.c` (lifecycle and the API routes), `main.c`,
   `stage.c`, `verify.c`, `policy.c`, `broker.c`, `ingress.c`, `relay.c`) and `cli/` for backend
   knowledge:
   `firecracker|jailer|jail_|kvm|/dev/kvm|vsock|v\.sock|api\.sock|vm\.json|CONNECT|ext4|debugfs|mkfs|SendCtrlAltDel|be->name|vm\.root|vm\.jailed|vm\.uid|proc_port|drive_paths`.
   Each hit is either justified (cite why) or a finding. A clean grep is a real result; record it.
4. **Exercise both backends.** The process backend is the test double for the whole core
   (`runner/tests/e2e_process.sh`, macOS and Linux). Firecracker runs only on a KVM host
   (`runner/tests/e2e_kvm.sh`, docs/runbook.md "Qualify"; never edit sources during a
   qualification run). A behaviour the core shows on one backend and not the other is a finding.
5. **Use the sanitizers and the fuzzers** where the audit touches C paths: `make -C runner asan`,
   `make -C runner fuzz-run`.
6. **Scope fixes tightly.** One coherent change at a time; rebuild, `make -C runner test`,
   `e2e_process.sh` after each. Anything needing a KVM run is listed as "needs KVM verification".

---

## Intended architecture (summary of docs/architecture.md)

- **Hypervisor** (KVM, HVF, WHP/MSHV): consumed by the VMM. The runner only **probes** it
  (presence, access, host arch) and reports it; it never calls its API.
- **VMM** (Firecracker; later Virtualization.framework through a helper, Hyper-V HCS; the process
  double): boots and controls one VM from a neutral **VM spec**; owns its config format, API,
  boot-arg additions, and stop mechanism.
- **Confinement** (jailer; none in dev; later a macOS sandbox, AppContainer + job object):
  contains the VMM process: per-run identity, root, limits, exec wrapper, removal. Separate from
  the VMM; valid pairs declared.
- **Transport** (Firecracker hybrid vsock over UDS; VZ virtio-socket; hvsock; TCP for the double):
  host-initiated stream → a connecting fd with any preamble handled inside the driver;
  guest-initiated → a listening fd. Run identity is the endpoint.
- **Disk format** (raw ext4; VHDX; a directory for the double): make a drive from a tree, extract
  a tree from a guest-written drive; extraction always unprivileged.
- **Runner core**: product logic, backend-neutral; trust re-checked on staged bytes at launch;
  never parses untrusted input as root.
- **Guest contract**: `hullvm.*` boot args, drive roles, AF_VSOCK ports, stop and exit semantics,
  console: identical for every VMM.
- **Product**: the CLI talks only to the runner API.

Valid combinations: KVM × Firecracker × {jailer, none (dev only)}; any host × process double
(dev only, refused in system mode). Planned: HVF × Virtualization.framework × macOS sandbox;
WHP × HCS × AppContainer. **Never assume a combination works because the code compiles.**

---

## Primary audit goals

Assess each; cite files and symbols; distinguish a necessary integration point from coupling
that leaks upward.

1. **Hypervisor and VMM are separate.** The runner never issues hypervisor calls; the probe is in
   one place, normalized (`no_hypervisor` / `hypervisor_access`), observable, and not a special
   case of one VMM. Guest-arch checks ask "can this host boot linux-<arch>", not "is this
   Firecracker". Flag `/dev/kvm`, `uname` arch logic or KVM assumptions outside the probe.
2. **Firecracker is orthogonal.** Everything Firecracker-specific (`vm.json` schema, `api.sock`,
   `SendCtrlAltDel`, `reboot=k`/`pci=off`, the UDS vsock and `CONNECT` preamble, the jail layout)
   lives in its driver. Nothing above the VM interface names it, reads its paths, or branches on
   `be->name`. The CLI and the guest init never depend on it. Adding a second VMM should need no
   change in the core: list every place where it would.
3. **Confinement is separate from the VMM.** The jailer is a confinement provider that wraps the
   Firecracker exec, not part of the VMM driver's logic. Per-run uid slots, the chroot root,
   cgroup limits and their removal belong to confinement. Flag confinement logic in the core
   (`vm.jailed`, slot math, `jail_base` paths) or in the VMM config writer. Valid pairs are
   validated at startup.
4. **The transport contract is neutral.** Host-initiated streams: the core gets a nonblocking
   connecting fd; preambles are the driver's. Guest-initiated streams: the core gets a
   listening fd, not a filesystem path. Run identity = endpoint: a guest-initiated stream can be
   attributed only to its own run, on every backend. Readiness probing uses the same contract.
5. **The disk format is behind the interface,** in both directions. The core never runs `mkfs`,
   `debugfs` or opens a drive image. Extraction of guest-written drives runs unprivileged (the
   run's slot uid), regardless of format; the core receives a tree.
6. **The guest contract is VMM-neutral.** The init depends only on `hullvm.*` args, drive roles,
   AF_VSOCK ports and signals. Flag VMM-specific assumptions in the guest (device names beyond the
   contract, console device, a stop trigger only one VMM can send). Check that the driver, not
   the core, adds VMM-specific boot args.
7. **Lifecycle and ownership are exact.** One VM instance per run; exactly one teardown whichever
   of stop, guest exit, kill, failed start, runner shutdown or restart-reap comes first; later
   events are no-ops. Trace: stop racing guest exit; kill racing exit; failed start after
   partial prepare; runner crash with a VM live; restart with stale state. Stale processes are
   identified by pid + start time (never pid alone). Resources (jail, cgroup, listeners, grants,
   drives, slot) are released on every path.
8. **No blocking on the event loop.** Every VM-interface call made on the loop returns without
   waiting on the guest or the VMM (connect, stop request, reap). Flag blocking socket I/O,
   `waitpid` without `WNOHANG`, `usleep` loops, or subprocess waits on the loop thread; name the
   worst-case stall.
9. **Limits and quotas are model-independent.** The core states limits once (memory, vCPUs, pids,
   disk, log size, per-user counts); confinement and VMM map them; a limit a backend cannot
   honor is refused at config time, not silently ignored. Compare what each backend actually
   enforces.
10. **Errors are normalized.** VMM, confinement, transport and disk failures map to stable `HvErr`
    reasons with native detail kept; equivalent failures give equivalent reasons on both
    backends (e.g. guest exit during startup, VMM missing, transport refused).
11. **Persistence and recovery are opaque and idempotent.** What a backend persists is handed back
    only to that backend; reaping twice is harmless; recovery never revives grants or runs; a
    restart with a different backend configured is handled (refused or reaped correctly).
12. **Untrusted data stays unprivileged on every backend.** Console output (capped sink),
    guest-written drives (unprivileged extraction), guest-initiated streams (broker policy),
    `package.sig` (helper uid). Flag any backend path where root parses guest or package bytes.
13. **Selection is validated and observable.** The backend × confinement × disk-format combination
    is checked at startup, refused if incompatible or partial (process in system mode,
    `isolation none` in system mode, jailer with a non-Firecracker VMM), and reported in the
    startup log, `version` and `/v1/health`.
14. **Future backends (assess, don't build).** Could the interface host: a Virtualization.framework
    helper (out-of-process VMM driver over XPC or a socketpair; vsock via `VZVirtioSocketDevice`;
    raw disk images; ARM64 Linux guests); Hyper-V HCS (hvsock, VHDX, no Unix sockets, IOCP
    loop); Firecracker on aarch64; Cloud Hypervisor (no jailer). Report concrete blockers only;
    do not add abstractions that current code does not need.

---

## Required tracing (real function and type names)

- **Launch:** API request → staged package → `hv_verify_decide` → review binding → drives
  (`drive_from_tree`) → backend `prepare` → `start` → readiness probe over the transport →
  ingress listener → `ready`.
- **Guest-initiated stream:** guest connects to vsock 1080 → host listener → run attribution →
  broker policy → upstream.
- **Build:** source staged → src/out drives → build guest → exit → output extraction → re-sign
  → staged package.
- **Stop:** API stop → `request_stop` → guest init SIGTERM → app exit → power off → VMM exit →
  SIGCHLD → teardown.
- **Crash recovery:** runner killed with a VM live → restart → `hv_manager_recover` →
  `reap_stale` → files, cgroup, slot, state.

For each, mark every point where the core touches backend-specific knowledge.

## Tests to inspect or add

Inspect coverage first; prefer the process double and deterministic hooks over sleeps:
the same lifecycle assertions on both backends (a **backend conformance list**: which
`e2e_process.sh` checks have a KVM twin in `e2e_kvm.sh`, and which don't); stop racing exit;
failed prepare unwinding; reap idempotence; transport refused / preamble failure; listener
attribution (a second run cannot reach the first run's listener); extraction of a malicious
output drive (links, devices, huge files) under the unprivileged extractor; combination
refusal at startup.

## Security and robustness

Use-after-teardown, double teardown, stale pid reuse, fd leaks across fork/exec, listener
paths reachable by other uids, symlink/hard-link tricks in jail or state dirs, guest-controlled
sizes as byte counts, unbounded console or log growth, event-loop stalls, unbounded queues per
run, a guest flooding streams, a backend failure leaving a slot or cgroup behind.

## Architectural smells (concrete instances)

The core naming a backend or branching on `be->name`; the core building backend paths
(`vm.root/...`); backend state in the shared VM struct; a VMM driver that also allocates
identities or limits; a "generic" listener that is really a filesystem path; a preamble the core
must know; hypervisor checks inside one VMM's config validation; guest code that assumes one
VMM's device or stop signal; the CLI learning backend names beyond display strings; config keys of
one backend flat in the shared config; test-only behaviour reachable in system mode.

## Avoid these mistakes

Do NOT: build a plugin system; add speculative layers for backends that are not on the roadmap;
force all VMMs into Firecracker's model (UDS vsock, chroot jail) or the reverse; merge
confinement back into the VMM to "simplify"; change the runner API, the config file, the guest
contract or images without documenting the contract and migration first; weaken a security
check for symmetry; do broad formatting or unrelated cleanup. **The goal is a backend-neutral
core and contract, not identical implementations below it.**

---

## Expected output (report sections)

1. **Architecture map**: files, types, vtables, config keys, and which axis each belongs to.
2. **Traces**: the five paths above, with every backend-specific touch point marked.
3. **Findings**: severity (critical/high/medium/low/informational); files and symbols; the
   contract it breaks (docs/architecture.md section); why; a concrete failure scenario (e.g.
   "adding VZ requires editing manager.c:NNN"); the smallest reasonable fix.
4. **Combination matrix**: KVM×Firecracker×jailer, KVM×Firecracker×none, any×process, and the
   planned HVF×VZ, WHP×HCS, KVM(aarch64)×Firecracker: implemented / tested / qualified /
   incomplete / unsupported by design. Do not infer readiness because code exists.
5. **Contract check**: each contract in docs/architecture.md §3 with held / partly / not held.
6. **Roadmap**: correctness fixes now; tests; small cleanups (the migration steps in
   docs/architecture.md §6, re-ordered if the audit says so); deferred.
7. **Changes made**: every modified file and why; build and test results after each group.

## Decision standard

Sound iff: the hypervisor is only probed; each VMM, confinement provider, transport and disk
format is replaceable without touching the core; the guest contract and the CLI are
backend-neutral; lifecycle, ownership, recovery, limits, errors and untrusted-data handling are
defined once above the interface and hold on every implemented combination; and the implemented
combinations are **tested**, not assumed.
