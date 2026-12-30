# Proposal: one durable slot ledger for VM ownership and capacity

**Status:** for review. The persistence format below is not final until this proposal is
accepted.
**Scope:** F1, F2, F2b, B3, R1 and R2 (`docs/audits/2026-12-29-formal-reconciliation.md`, and
the investigation reported on 2026-12-29/30).
**Platforms:** the ledger, the protocol and their proofs are platform-neutral. Linux termination
evidence follows the bootstrap spike, which passed 20 of 20 on both hosts on 2026-12-30 (evidence
kept outside the repository). macOS termination evidence is proposed as option A (§12) after the
VZ lifecycle experiments. It is not yet exercised by the runner itself.

## 1. Problem

Today a VM slot (its confinement identity) has three owners, each with its own bookkeeping:
`manager.c` for runs, `manager.c` for builds, and `jobs.c` for jobs. A slot is in use only
while the in-memory table says so. Recovery rebuilds that table from run and job records that
are written after the VMM starts. The defects found:

- **F1:** a fenced job slot is never released.
- **F2:** fenced jobs are not counted in `max_runs`.
- **F2b:** runs torn down while their VMM lives are not counted in `max_runs`.
- **B3:** a job's state is journalled as starting before its VMM record exists, so a crash in
  between looks like "never started".
- **R1:** `reap_stale` reports "killed", not "gone".
- **R2:** the startup sweep's per-slot result is ignored.

They have one root cause: **ownership of a slot is not durable before the process that uses it
exists**, so recovery has to infer it.

## 2. Model

There is one authoritative **slot ledger**, `state/slots/`, shared by runs, builds and jobs. Each
slot `s` in `0 .. N-1` has at most one ledger record `state/slots/<s>.json`. In memory the slot
table is a cache of the ledger, never the other way round.

A slot is in exactly one state:

| State | Meaning | Counts against `max_runs` | Can be allocated |
|---|---|---|---|
| `free` | no record, or a durable `released` record | no | yes |
| `reserved` | owned by generation `g`; no process may exist yet, or one is being created | yes | no |
| `launched` | owned by `g`; a process is or was authorized to run the VMM | yes | no |
| `fenced` | `g` may still have a live process: termination not yet established | yes | no |
| `releasing` | termination established; `released` not yet durable | yes | no |

**Generation** `g` is a 128-bit random id, created once per reservation and never reused. It
names the record, the per-VM cgroup (Linux), the VM root and the owner's link (run, build or job
id). Evidence, probes and records carry `g`, and a result for any other `g` is ignored.

**Capacity.** `used = #slots in {reserved, launched, fenced, releasing}`. Admission requires
`used < max_runs`, which replaces `vms_total` (today: active runs + building + non-fenced jobs).
The per-user quotas stay as they are. The ledger is the only host-level count, so there is no
parallel accounting.

**Owner link.** Each record names its owner `{kind: run|build|job, id}`. A run, build or job
record names its slot and `g`. Ownership is decided by the ledger. Owner records only supply
context, such as the outcome to report, and never free a slot.

## 3. Persistent schema (v1)

```json
{"schema": "hull-vm-slot/1",
 "slot": 7, "generation": "3f2a…(32 hex)", "state": "launched",
 "owner": {"kind": "job", "id": "j-…"},
 "boot_id": "…/proc/sys/kernel/random/boot_id, or the macOS boot session uuid",
 "evidence": {"kind": "cgroup", "path": "/sys/fs/cgroup/system.slice/hull-vm-runner.service/vms/<g>"},
 "process": {"pid": 1234, "starttime": 1798…},
 "created_at": 1798…, "updated_at": 1798…, "seq": 3}
```

- `schema` is required. An unknown or missing schema means the record is unreadable (§7).
- `seq` increases with every transition. A record whose `seq` goes backwards against the
  in-memory cache is refused, which catches a stale file.
- `evidence.kind` is `cgroup` (Linux system), `pid` (dev, `isolation none`), or the macOS kind
  once decided.
- `process` is set only from `launched` on.
- A released slot keeps a `released` record (with `g`) for one restart, then removes it. A
  missing file and a `released` record mean the same thing.
- Directory `state/slots/` is mode 0700, root-owned. Files are 0600. Like `state/`, they sit
  under the runner's trusted-path checks.

## 4. Transitions

The only allowed transitions, each written durably (§5) **before** the step that depends on
it:

| # | From | To | Trigger | Durable before |
|---|---|---|---|---|
| T1 | free | reserved(g) | admission picks slot `s` | any cgroup, VM root or fork for `g` |
| T2 | reserved(g) | launched(g, pid, starttime) | child created, gated | the authorization byte (§6) |
| T3 | reserved(g) | releasing(g) | launch abandoned before any fork, or fork failed | release |
| T4 | launched(g) | releasing(g) | the owner saw the VMM exit (SIGCHLD, reaped) **and** evidence(g) = gone | release |
| T5 | launched(g) | fenced(g) | recovery or teardown without evidence(g) = gone | (state change only) |
| T6 | fenced(g) | releasing(g) | a probe for `g` returns gone | release |
| T7 | releasing(g) | free | — | the slot is allocatable only after `released` is durable |
| T8 | reserved(g) | fenced(g) | recovery finds `reserved` and evidence(g) ≠ gone | — |

Nothing else. In particular:
- `launched → free` and `fenced → free` do not exist without passing through `releasing` with
  evidence.
- A missing owner record never moves a slot.

**Evidence(g)** returns `gone`, `alive` or `unknown`. Only `gone` releases. `alive` leads to a
kill and a re-probe. `unknown` (errors, unavailable facility, inconsistent hierarchy) stays
fenced.

## 5. Atomic persistence

Each record write:
1. Write `<s>.json.tmp` with `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`, 0600.
2. `fsync`, then `close`.
3. `rename` it to `<s>.json`.
4. `fsync` the directory `state/slots/`.

A transition takes effect only after step 4 returns success.

**On any failure:**
- The in-memory state stays at its **more conservative** value: the old state for T1 and T2,
  in which case the launch is abandoned; or `fenced` for T4 and T6.
- The write is retried with backoff, and logged with a counter.
- A slot is never allocatable on the strength of a write that did not complete.

A leftover `*.tmp` at startup is removed and logged. The previous `<s>.json`, if any, is
authoritative.

## 6. Launch authorization

The order of a launch for slot `s`, generation `g`:

1. **T1** durable: `reserved(g)`.
2. **Linux:** `mkdir vms/<g>` and open it `O_DIRECTORY`. The VM root and drives are prepared,
   as `prepare` does today.
3. `pipe2(O_CLOEXEC)` creates the gate. The authorizer (the runner) holds the write end.
4. **Linux:** `clone3(CLONE_INTO_CGROUP, vms/<g>)`. Otherwise `fork`. The child:
   - closes everything but what it needs (`hv_close_from3` after setting up stdio), so it holds
     only the read end;
   - reads exactly one byte, with no retry on EINTR;
   - `'g'` leads to exec of the wrapper;
   - EOF exits 120, any other byte exits 121, and a read error exits 122;
   - never execs otherwise.
5. **T2** durable: `launched(g, pid, starttime)`.
6. The authorizer writes `'g'` and closes the write end.

If T2's write fails, the authorizer closes the write end without writing. The child exits 120 and
is reaped. The slot then goes from `reserved` to `releasing` only once evidence(g) = gone.

**Descriptor ownership contract**
- The gate's write end exists only in the authorizer.
- Every other child the runner creates is either exec'd at once (O_CLOEXEC drops the write end),
  or a forked worker. A forked worker closes every inherited descriptor above its own set
  (`hv_close_from3`) before doing any work. That is today's rule for the stage and parse
  workers, and the implementation will check it in each fork site (`check_priv_boundary.sh`
  style).
- The child closes its copy of the write end before reading.

The Linux spike confirmed that an exec'd child holds no O_CLOEXEC pipe, and that a fork without
exec does. The second is why the worker rule above is mandatory.

**Crash points:**

| Crash after | On disk | At recovery |
|---|---|---|
| before T1 | nothing | slot free: no cgroup, no process possible |
| T1, before mkdir (Linux) | reserved(g) | `vms/<g>` absent in an accessible hierarchy, and no process can exist without it (clone3 needs the fd): gone → T3 |
| mkdir, before clone | reserved(g), empty `vms/<g>` | populated 0, `rmdir` ok: gone → T3 |
| clone, before T2 | reserved(g), child in `vms/<g>` waiting | the authorizer is dead, so the child got EOF and exited 120 or is about to. Evidence: populated 0 → gone. Until then, alive → re-probe. It can never exec. |
| T2, before `'g'` | launched(g) | as above: EOF, no exec; evidence decides |
| `'g'` sent | launched(g), VMM may run | kill via `cgroup.kill`, then evidence decides |
| T4/T6 evidence, before `releasing` durable | launched/fenced(g) | probe again: gone → releasing (idempotent) |
| `releasing` durable, before `released` | releasing(g) | write `released` (idempotent) |

**Orphan cgroups** (`vms/<x>` with no ledger record naming `x`) cannot come from this protocol,
since T1 precedes mkdir. They can come from a pre-ledger runner (named by run id), a corrupted
ledger, or an external actor. Recovery kills and removes each one:
- if it cannot be emptied and removed, admission stops (`ledger_ambiguous` in `/v1/health`)
  until an operator resolves it (§10);
- it is never mapped to a slot by guesswork;
- an orphan that is removed is logged with its processes' uids.

## 7. Startup reconstruction

Before serving, and before the existing purge and sweep, in this order:
1. Open `state/slots/` as a trusted path. If it is missing on a host that has a ledger marker
   (§9), refuse to serve. If it is unreadable, refuse to serve.
2. For each `<s>.json`:
   - **parse it in the parse worker**: records are runner-written, but a corrupted file must not
     reach root parsing;
   - an unknown schema, a parse failure, or a slot outside 0..N'-1 for the recorded N' → **slot
     `s` fenced, generation unknown**, which only an operator can clear (§10);
   - a valid record becomes the cache entry.
3. A slot number at or above the configured `vm.slots` keeps its record and its capacity. It is
   never allocated again until it reaches `free`. `used` counts it.
4. Each `reserved`, `launched` or `fenced` record → a probe for its `g` (§8). `releasing` → T7.
5. Orphan cgroups (§6).
6. Only then serve. Admission uses `used`, which already includes every outstanding record.

**Reduced `max_runs`.** Records stay accounted. If `used ≥ max_runs`, every new admission is
refused (`no_slots`) until releases bring `used` below the limit. Nothing is evicted.

**Reduced `vm.slots`.** As in step 3. The in-memory table is sized max(`vm.slots`,
highest recorded slot + 1). Slots beyond `vm.slots` are never allocated.

**Idempotence.** Reconstruction reads the ledger and only ever moves a slot forward
(`fenced → releasing → free`) on evidence. Running it twice, or crashing during it, gives the
same result.

## 8. Termination evidence and probes

**Linux (system mode; per-VM cgroups mandatory, `vm.cgroups "off"` refused at startup):**

evidence(g) is:
- `gone` iff one of:
  - the record's `boot_id` differs from the current boot (no process survives a reboot);
  - the recorded parent directory (`…/vms`) exists, is cgroup2 (`statfs` magic), is the
    runner's own current delegated subtree, and either `vms/<g>` is absent or it reports
    `populated 0` and `rmdir` succeeds.
- `alive` iff `vms/<g>` reports `populated 1`. Then `cgroup.kill`.
- `unknown` otherwise. That covers a hierarchy not mounted, a parent missing or different
  (e.g. the unit was renamed), EACCES, EIO, an unreadable `cgroup.events`, and `rmdir` failing
  with anything but EBUSY.

Absence counts only because the history makes it meaningful: T1 is durable before mkdir, mkdir
precedes the only fork, and the kernel refuses rmdir of a populated cgroup.

**Defence in depth, not evidence:** a `/proc` scan for the slot uid that finds a process
downgrades `gone` to `unknown`.

**Trusted assumptions:**
- no other privileged actor creates, renames or moves processes into or out of the runner's
  delegated subtree;
- the jailer and Firecracker stay within `vms/<g>` and its descendants (spike, at jailer
  v1.18.0);
- the kernel's cgroup v2 semantics;
- systemd removes a unit's cgroup only when it is empty.

**Development, `isolation none` (and the process backend):** evidence is the recorded pid plus
start time, and is documented as **weaker**:
- after T2, gone iff that pid's start time no longer matches;
- between T1 and T2 there is no pid. The gate still guarantees no exec, but a child that has not
  yet read EOF is not visible to this check;
- system mode refuses this evidence.

**macOS:** option A, proposed (§12).

**Probes** run on the worker pool, never on the event loop. Each request carries `(s, g, seq)`.
A result is applied only if the slot is still `(s, g)` and in a state that probe can move. Any
other result is dropped and counted. Re-probe backoff runs from 1 s, doubling, up to a 5 min cap.
It never stops, and every attempt is counted.

**Observable in `/v1/health`:**
- fenced slots, each with its age, attempts, last result and last error;
- `ledger_ambiguous`;
- write failures.

## 9. Upgrade, rollback, migration

**Upgrade from a pre-ledger runner (d70b959).** No ledger yet must **not** mean "all free". On
the first start of a ledger runner with no `state/slots/`:
1. Write a **ledger marker** (`state/slots/LEDGER`, with schema and creation time) only after
   the steps below.
2. Treat every slot as `fenced, generation unknown, pre-ledger`.
3. Run the pre-ledger recovery as today:
   - records give pids to kill and drives to keep;
   - **Linux:** every cgroup under `vms/` is an orphan (§6). Kill and remove each, then verify
     `vms/` is empty. All slots are then gone in one step, because every pre-ledger VMM ran in a
     per-VM cgroup under the same `vms/`. This holds when cgroups were on; with cgroups off,
     migration refuses and the operator must restart with cgroups on.
   - **macOS:** the §12 rule for a helper that is not the runner's child, applied to each pool
     uid: the recorded helper is gone, `bootout user/U` succeeded, and the uid snapshot is empty.
     A pool uid that fails stays fenced. Until §12 is accepted, all pre-ledger slots stay fenced
     and admission is refused, which is fail-closed and needs operator action.
4. A fenced job record from d70b959 (`fenced: true`) is honoured: its slot stays fenced until
   evidence says gone.

Afterwards, a missing `state/slots/` with the marker present is fatal (§7).

**Rollback to a pre-ledger runner.** d70b959 ignores `state/slots/`. It cannot be made to honour
the ledger. Its own startup sweep kills every per-VM cgroup on Linux and boots out every pool
account on macOS. But it ignores failures, and its accounting is the one with F1, F2 and F2b.
Options:
- **(a) Supported only with zero outstanding records.**
  `hull-vm-runner ledger status --require-empty` exits non-zero otherwise. The rollback
  procedure in `docs/runbook.md` requires it. The ledger runner's installer prints this when it
  detects a downgrade. The old installer cannot be changed.
- **(b) Compatibility fences.** For each outstanding record, the ledger runner also keeps a
  d70b959-style terminal `fenced` job record (owner uid 4294967294, not listable by any
  caller). d70b959 then keeps that slot out of allocation. This preserves exclusivity under
  rollback but not d70b959's capacity count, adds a second representation, and puts records in
  the jobs directory that are not jobs.

**Recommendation: (a)**, with the rollback test in qualification. (b) is a design decision for
you.

## 10. Administrative recovery

`hull-vm-runner ledger status` (read-only) lists every record, its state, generation, age and
evidence result.

`hull-vm-runner ledger release SLOT --generation G --evidence TEXT` is root-only and the runner
must be stopped. It:
- re-runs evidence(G) itself;
- refuses unless the result is `gone`;
- with `--force`, refuses unless the operator states, in the recorded TEXT, the out-of-band
  reason (e.g. "host rebooted at …", "pool account 7102 verified empty").

Every use is appended to `state/slots/ADMIN.log`. Nothing repairs ambiguous state automatically.

## 11. Formal verification

**Abstract protocol (new area `formal/ledger`, CBMC, an executable C model):**
- **The model:** slots × generations × {ledger state, durable copy, process state (none,
  gated, executing, dead), cgroup state}, with these events:
  - reserve, mkdir, clone;
  - persist T2, authorize;
  - VMM exit, kill, probe(g, result), release;
  - **crash** at any point (volatile state lost, durable kept, the authorizer dead so gated
    children see EOF);
  - recovery;
  - write failure at any write.
- **Properties (safety):**
  1. A process can execute only for a generation whose `launched` record is durable
     (reservation before authorization; durable ownership before execution).
  2. At most one generation owns a slot at any time, and no two executing processes share a
     slot (exclusive ownership).
  3. `used` ≥ the number of slots with a possibly-live process, at every state (conservative
     accounting, fenced included).
  4. A slot becomes allocatable only after a `gone` result for its current generation was
     applied and `released` is durable (release only after evidence; fail-closed writes).
  5. A result for a generation other than the slot's current one changes nothing (stale
     evidence rejected).
  6. Recovery twice in a row gives the same state as once (idempotence).
  7. After `max_runs` is reduced, admission succeeds only while `used` < new `max_runs`.
- **Conditional liveness:** *if* evidence eventually returns `gone` and writes eventually
  succeed, every fenced slot is eventually released. This is checked as a bounded witness, not
  claimed unconditionally. The environment may withhold evidence forever.
- **Mutants**, at least one per property:
  - authorize before T2;
  - release on `unknown`;
  - release without durable write;
  - count fenced as unused;
  - accept a stale-generation result;
  - recovery frees a `reserved` slot without probing;
  - allocate above `vm.slots`;
  - ignore reduced `max_runs`.

**Implementation-level (CBMC, production code included unchanged):** the pure transition
function (`ledger_step(state, event) → state'`, refusing everything outside §4), the
reconstruction from parsed records, and the capacity computation. The persistence and probe code
are reviewed and tested, not proved.

**Kept apart in the record:**

| Kind | Covers |
|---|---|
| Proved, abstract | the protocol model above |
| Proved, implementation | the pure functions above |
| Trusted OS semantics | `fsync` and `rename` durability; `pipe` EOF on the last writer's close; O_CLOEXEC; cgroup v2 `populated` and rmdir/EBUSY; `clone3(CLONE_INTO_CGROUP)` placement; boot_id |
| Experimentally validated | the Linux spike (kernel 7.2.15 and 7.0.0, jailer v1.18.0); the macOS VZ spike (26.6.2, unprivileged and privileged, §12) |
| Tested | crash injection at every row of §6, write failures, stale probes, dirty startup slots, repeated recovery, migration, rollback |

The Linux spike validates the platform. It does not prove the implementation.

## 12. macOS: option A proposed

**Evidence.** All runs were on macOS 26.6.2. The evidence is kept outside the repository. These
are observations, not guarantees, and no latency below is a bound.
- **Unprivileged:** 82 runs as the developer's own uid, with the d70b959 helper.
- **Privileged:** two runs by Mark, as root, from a digest-checked root-owned copy. They used a
  temporary account (uid 7199) that was deleted afterwards. 17 VM launches and 10 non-launch
  cases in run 2, plus run 1's A cases. Production was verified unchanged after each run.

| Observation | Runs |
|---|---|
| The VM runs in `com.apple.Virtualization.VirtualMachine`, an XPC service launchd spawns into `pid/<helper pid>`. Its parent is launchd, and it runs as the helper's uid (7199 when the helper ran as 7199). The helper's exit alone does not establish that the VM ended. | all |
| When the helper exits, launchd ends the service *"during teardown of process-scoped services after host exited"*. Seen within ms, including for guests that never stop by themselves: helper SIGKILL, launchd job SIGKILL, and `bootout`. | every killed case |
| The console the service holds goes quiet and reaches EOF. | 32/33 (one 110-byte in-flight tail) |
| No service spawned after its helper exited. | 24/24, timed on one clock |
| Gated child, authorizer killed before authorizing: no exec, no service, no pool-uid process. | 5/5 |
| Any pool-uid process makes launchd start per-user agents in `user/<uid>` (`lsd`, `trustd`, `distnoted`, `secd`, keepalive). They outlive the helper, and launchd restarts `lsd` within ms of a SIGKILL. | all |
| `launchctl bootout user/<uid>` (root) ends them. No pool-uid process remained within 0.05 to 0.16 s, and none reappeared in the next 5 s. | 17/17 |
| `launchctl print pid/N` succeeds for a zombie, for a reaped pid, and for an unused pid. It is not evidence. | all |
| Option B: `bootout` of the job's domain sends SIGTERM, which the helper does not act on. launchd SIGKILLs it after its 5 s exit timeout. | 3/3 |
| Process polling missed 11 of 29 short-lived services, so polling cannot establish absence. | unprivileged |

**Choice: option A.** Option B (a launchd job per run) gives the same helper-exit and service
teardown, and adds no evidence. It also adds job-management state and a 5 s bootout path.
Option A is simpler: the runner's gated child drops to the pool uid itself and execs the
wrapper in a no-root mode. The runner is the helper's parent.

**Rule.** For generation g on pool uid U, evidence(g) = `gone` iff, in this order:
1. the runner reaped the helper it forked for g (a `waitpid` status, not a pid probe);
2. root's `launchctl bootout user/U` then returned success, or reported that the domain does
   not exist;
3. a `proc_listpids(PROC_UID_ONLY, U)` snapshot taken after (2) is empty.

Further cases:
- A `reserved` slot with no T2 is `gone` iff (2) and (3) hold, because the gate allows no exec
  without T2.
- After a runner restart, the helper is no longer the runner's child, so (1) is unavailable. The
  slot then needs (2) and (3) with the recorded helper (pid and start time) observed gone, or it
  stays fenced.
- Any failure keeps the slot fenced and re-probed: bootout, the snapshot, or a uid-U process
  present.

**Trusted, not proved, and undocumented by Apple:**
- launchd tears down a host's process-scoped services when the host exits;
- it spawns none into a dead host's domain;
- with no uid-U process left, nothing demand-launches a `user/U` agent;
- an XPC service runs as the requesting uid.

Booting out a pool uid's user domain is a new privileged runner action. It applies only to the
runner's own pool uids, and it is part of this proposal for review.

**Remaining before it is a contract:**
- the rule exercised by the runner itself in a macOS-system window, with the production sandbox
  wrapper, not only the spike's direct exec;
- runningboard's attribution checked under the launchd-started runner (runningboard labelled the
  spike's helper with the sudo session's uid, 501).

Until then, macOS keeps the ledger's fail-closed accounting, and its fenced slots are released
only by an operator.

## 13. Proposed implementation sequence

1. **This proposal reviewed**, and the persistence format fixed.
2. **`formal/ledger` abstract model and its mutants** (no runtime change). It settles the
   protocol before code depends on it.
3. **Runtime PR: the combined fix.**
   - `ledger.c` (pure transitions, persistence, reconstruction) and its implementation-level
     proofs;
   - runs, builds and jobs moved onto it, and `vms_total` replaced by `used`;
   - the gate and descriptor rule at every fork site;
   - the Linux evidence, with `vm.cgroups "off"` refused in system mode;
   - dev pid evidence; migration and `ledger status` / `release`;
   - test-only crash and fault hooks, which are absent from release builds and checked as such;
   - full KVM qualification on both hosts, and a macOS-system window with macOS fail-closed as
     in §12.
   - Your decision: hold this PR until macOS is decided, or ship it with macOS fenced slots
     operator-released.
4. **macOS evidence PR**, once decided. A macOS-system window.
5. **Item 2b qualification** on the merged result, including upgrade from d70b959 and rollback
   per §9.

## 14. Decisions requested

1. The persistence format and transition table (§3, §4).
2. Rollback: (a) or (b) (§9).
3. Whether to hold step 3 for macOS, or ship it with macOS fail-closed (§13).
4. The re-probe backoff cap (5 min proposed) and the record-retention rule for `released`.
