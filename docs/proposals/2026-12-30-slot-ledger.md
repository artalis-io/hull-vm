# Proposal: one durable slot ledger for VM ownership and capacity

**Status:** the architecture was approved on 2026-12-30 (§14): the ledger, the gated launch,
option A for macOS, the per-slot JSON format in principle, the rollback policy, and the 30 s
backoff cap. The final persistence format (§3) is presented for review before any production
code commits to it. macOS automatic reclamation stays disabled until its system-mode
qualification (§12.4) passes and its evidence has been reviewed.
**Scope:** F1, F2, F2b, B3, R1 and R2 (`docs/audits/2026-12-29-formal-reconciliation.md`, and
the investigation reported on 2026-12-29/30).
**Platforms:** the ledger, the protocol and their proofs are platform-neutral. Linux termination
evidence follows the bootstrap spike, which passed 20 of 20 on both hosts on 2026-12-30 (evidence
kept outside the repository). macOS evidence is option A (§12): an ordered, protocol-backed
rule from the VZ lifecycle experiments, approved conditionally on system-mode qualification.
Linux evidence is backed by the kernel and macOS evidence by protocol. The two stay distinct
throughout this proposal.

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

## 3. Persistent schema (v1), for review

One file per slot, `state/slots/<s>.json`, plus the marker `state/slots/LEDGER`. Both are
JSON. No database is used: §5 gives the crash consistency needed with one atomic rename per
transition, and a database would be adopted only if that proved insufficient.

```json
{"schema": "hull-vm-slot/1",
 "slot": 7, "generation": "3f2a…(32 lowercase hex)", "state": "launched",
 "owner": {"kind": "job", "id": "j-…"},
 "boot_id": "Linux /proc/sys/kernel/random/boot_id; macOS kern.bootsessionuuid",
 "evidence": {"kind": "cgroup", "path": "/sys/fs/cgroup/system.slice/hull-vm-runner.service/vms/<g>"},
 "process": {"pid": 1234, "starttime": 1798…},
 "created_at": 1798…, "updated_at": 1798…, "seq": 3}
```

For macOS, `evidence` is `{"kind": "pool", "uid": 7102}` (§12). `uid` must equal the configured
`vm.sandbox.uid_base + slot`, and is cross-checked against the pool configuration on every read.

**Validation is strict.** Records are parsed in the parse worker, never by root.
- The file is a regular file, owned by root, mode 0600, `st_nlink == 1`, opened with
  `O_NOFOLLOW`, and at most **4096 bytes**. Larger files are refused unread.
- `schema` must be exactly `hull-vm-slot/1`.
- Every key listed above is required for its state, and **unknown keys are refused**.
- Each value is type- and range-checked: `slot` < 4096 and equal to the file name; `generation`
  exactly 32 lowercase hex; `state` one of the five; `owner.kind` one of three; `owner.id` in the
  owner's id syntax; `pid` > 1; `seq` ≥ 1.
- `process` is present iff the state is `launched`, `fenced` after a launch, or `releasing`
  after a launch.
- Any failure makes the record **unreadable**, with the conservative handling of §7.

**Generations are unique.** A generation is 128 bits from `getentropy`. A record whose `g`
equals another live record's `g` makes both slots fenced and ambiguous (§7).

**`seq`** increases with every transition. A record whose `seq` goes backwards against the
in-memory cache is refused, which catches a stale file.

**Released slots.** A released slot keeps a `released` record (with its `g`) until the next
startup completes reconstruction, then the record is removed. A missing file and a `released`
record mean the same thing, but only while the marker says `active` (§9).

**The marker.** `LEDGER` is `{"schema": "hull-vm-ledger/1", "state": "migrating" | "active",
"created_at": …, "from": "pre-ledger" | "fresh"}`. It records the migration state explicitly.

**Ownership.** `state/slots/` is mode 0700 and root-owned. Files are 0600 and root-owned. Like
`state/`, both sit under the runner's trusted-path checks: every ancestor is root-owned and not
group- or world-writable.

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
1. Open `state/slots/` as a trusted path:
   - missing while other runner state exists → the pre-ledger upgrade (§9);
   - missing on a host whose state says a ledger existed, or present without a valid marker →
     refuse to serve;
   - unreadable → refuse to serve;
   - marker `migrating` → resume the migration (§9).
2. For each `<s>.json`:
   - **parse it in the parse worker**: records are runner-written, but a corrupted file must not
     reach root parsing;
   - an unknown schema, a parse failure, or a slot outside 0..N'-1 for the recorded N' → **slot
     `s` fenced, generation unknown**, which only an operator can clear (§10);
   - a valid record becomes the cache entry;
   - two records with the same generation → both slots fenced and `ledger_ambiguous`.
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

**Probes and reclamation scheduling:**
- Probes run on the existing bounded worker pool, never on the event loop. No probe creates its
  own thread or process beyond the bounded command it runs (§12.2).
- **At most one probe or reclamation is in flight per `(s, g)`.** A request while one is in
  flight is coalesced, not queued.
- Each request carries `(s, g, seq)`. A result is applied only if the slot is still `(s, g)` and
  in a state that probe can move. Any other (stale) result is discarded and counted.
- Backoff starts at 1 s and doubles to a **30 s cap**, then repeats at the cap. It never stops,
  and every attempt is counted. The cap is an operational default, not a correctness parameter:
  no property depends on it.
- An operator can request an immediate probe (`ledger probe SLOT`, or the admin API). That
  resets the backoff and runs the same evidence predicate. It cannot release anything the
  predicate does not.

**Observable in `/v1/health`:**
- fenced slots, each with its age, attempts, next attempt, last result and last error;
- reclamations in flight;
- `ledger_ambiguous`;
- write failures.

## 9. Upgrade, rollback, migration

**Upgrade from a pre-ledger runner (d70b959).** No ledger yet must **not** mean "all free". On
the first start of a ledger runner with no `state/slots/`:
1. Create `state/slots/` and write the marker with `state: "migrating", from: "pre-ledger"`.
   It becomes `active` only after the steps below complete, and a crash in between resumes
   migration.
2. Treat every slot as `fenced, generation unknown, pre-ledger`.
3. Run the pre-ledger recovery as today:
   - records give pids to kill and drives to keep;
   - **Linux:** every cgroup under `vms/` is an orphan (§6). Kill and remove each, then verify
     `vms/` is empty. All slots are then gone in one step, because every pre-ledger VMM ran in a
     per-VM cgroup under the same `vms/`. This holds when cgroups were on; with cgroups off,
     migration refuses and the operator must restart with cgroups on.
   - **macOS:** the §12 rule for a helper that is not the runner's child, applied to each pool
     uid: the recorded helper is gone, the pool domain is torn down or proven absent, and the uid
     snapshot is complete and empty. A pool uid that fails stays fenced. Until §12's
     qualification passes, automatic reclamation is off. Pre-ledger slots stay fenced and need
     an operator (§10).
4. A fenced job record from d70b959 (`fenced: true`) is honoured: its slot stays fenced until
   evidence says gone.

Afterwards, a missing `state/slots/` with the marker present is fatal (§7).

**Rollback to a pre-ledger runner (approved policy).** d70b959 ignores `state/slots/` and cannot
be made to honour it. Rollback is therefore allowed only once no reservation remains for it to
bypass. The supported procedure (`docs/runbook.md`, in the runtime PR):
1. **Stop admission.** `hull-vm-runner ledger drain` makes the running runner refuse every new
   run, build and job (`draining` in `/v1/health`). Existing VMs run to completion or are
   stopped by their owners.
2. **Quiesce.** Wait until every record is `released` or absent, with every fence resolved by the
   approved evidence (§8, §12). Nothing is forced.
3. **Verify.** `hull-vm-runner ledger status --require-empty` exits 0 only if:
   - no record is outstanding;
   - the marker is `active`;
   - no orphan cgroup exists (Linux), or no pool uid has a process (macOS).

   The older runtime can then meet no incompatible state. d70b959 reads none of the ledger, and
   the run, build and job records it does read carry no ledger-only fields that would change its
   behaviour. The runtime PR checks this by test.
4. **Preserve.** `state/slots/` and `ADMIN.log` are left in place, not deleted or downgraded.
   They are evidence, and a later upgrade resumes from them.
5. **Authorize.** The rollback command requires an explicit `--operator-confirmed` flag, which
   is recorded in `ADMIN.log` with the status output.

If step 2 or 3 cannot be completed, **rollback is refused**. No record is ever discarded,
downgraded or reinterpreted to make it possible. The ledger runner's installer prints this
procedure when it detects a downgrade. The old installer cannot be changed, so the runbook is the
control.

On re-upgrade after a rollback, the marker is `active` but the pre-ledger runner may have run VMs
the ledger never saw. So when the run, build or job records show activity newer than the
ledger's last write, the upgrade re-enters `migrating` (§9 upgrade), and every slot is treated
as fenced until proven gone.

## 10. Administrative recovery

`hull-vm-runner ledger status` is read-only. It lists every record, its state, generation, age,
attempts and last evidence result.

`hull-vm-runner ledger probe SLOT` asks the running runner for an immediate probe (§8).

`hull-vm-runner ledger release SLOT --generation G` is root-only and requires the runner to be
stopped. It:
- re-runs the platform's evidence predicate for `(SLOT, G)` itself, through the same code as the
  runner;
- refuses unless the result is `gone`;
- then performs the same durable `releasing → released` sequence.

**Operator recovery never bypasses the termination requirements.** Where evidence is
insufficient, the slot stays fenced unless `--host-quiescent` is given. That flag does not trust
the operator's word: the tool independently establishes a host-wide quiescence condition, and
refuses if any part fails. Either:
- **the boot changed:** the boot id or boot session uuid differs from every outstanding record's
  `boot_id`; or
- **the host is quiet**, with the runner stopped:
  - Linux: no process in the runner's delegated subtree, no populated `vms/*` cgroup, and no
    process with any slot uid;
  - macOS: a complete snapshot shows no process with any pool uid, and no
    `com.apple.Virtualization.VirtualMachine` process owned by a pool uid.

Every use appends to `state/slots/ADMIN.log`: who, when, the command, the evidence and the
result. Nothing repairs ambiguous state automatically.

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
  8. **Ordered reclamation** (§12.3, and the Linux equivalent): a slot is released only after
     each required evidence step succeeded for its current generation, in order. On macOS that
     is helper termination, then pool-domain teardown or proven absence, then a complete empty
     snapshot, then the durable `released` write. No launch occurs in a generation under
     reclamation, and no two reclamations of one `(s, g)` overlap.
- **Conditional liveness:** *if* termination evidence eventually becomes available and writes
  eventually succeed, every fenced slot is eventually released. This is checked as a bounded witness, not
  claimed unconditionally. The environment may withhold evidence forever.
- **The platform is an adversarial environment.** Each evidence step's outcome (success, proven
  absence, generic failure, timeout, incomplete enumeration) is nondeterministic. The proof
  covers the runner's enforcement of the predicates, **not** the behaviour of launchd,
  Virtualization.framework or the kernel. Those stay trusted or experimentally validated (table
  below).
- **Mutants**, at least one per property:
  - authorize before T2;
  - release on `unknown`;
  - release without durable write;
  - count fenced as unused;
  - accept a stale-generation result;
  - recovery frees a `reserved` slot without probing;
  - allocate above `vm.slots`;
  - ignore reduced `max_runs`;
  - snapshot before teardown;
  - treat a generic teardown failure as absence;
  - accept an incomplete snapshot;
  - make the slot reusable before `released` is durable;
  - launch during reclamation;
  - start a second reclamation of the same `(s, g)`;
  - apply a stale reclamation completion.

**Implementation-level (CBMC, production code included unchanged):**
- the pure transition function (`ledger_step(state, event) → state'`, refusing everything
  outside §4);
- the reclamation sequencer (`reclaim_step`, the ordered evidence predicate as a pure function
  of step results);
- the teardown result classifier (§12.2) and the snapshot completeness check (§12.3), as pure
  functions of the command result and the `proc_listpids` return values;
- the reconstruction from parsed records;
- the record validator (§3, over bounded inputs);
- the capacity computation.

The persistence, the probe scheduling and the platform calls are reviewed and tested, not proved.
Any libc behaviour these proofs model goes through the shared, differentially validated model
library (the libc-model remediation PR), and the results are stated as conditional on it.

**Kept apart in the record:**

| Kind | Covers |
|---|---|
| Proved, abstract | the protocol model above, including ordered reclamation |
| Proved, implementation (C) | the pure functions above, conditional on the validated libc models |
| Trusted OS semantics | `fsync` and `rename` durability; `pipe` EOF on the last writer's close; O_CLOEXEC; cgroup v2 `populated` and rmdir/EBUSY; `clone3(CLONE_INTO_CGROUP)` placement; boot_id |
| Trusted platform behaviour, undocumented (macOS) | §12.1's four assumptions about launchd and Virtualization.framework |
| Experimentally validated | the Linux spike (kernel 7.2.15 and 7.0.0, jailer v1.18.0); the macOS VZ spike (26.6.2, unprivileged and privileged, §12) |
| Remaining unverified | §12.4's items until the macOS-system qualification passes; any platform version not qualified |
| Tested | crash injection at every row of §6, write failures, stale probes, dirty startup slots, repeated recovery, migration, rollback |

The Linux spike validates the platform. It does not prove the implementation.

## 12. macOS: option A (approved; system-mode qualification pending)

**Decision.** The runner's gated child drops to the slot's pool identity itself, with
`setgroups(0)`, `setgid` and `setuid`, checked as `hull-vm-sandbox` checks them today. It then
execs the sandbox helper, which applies the profile in a no-root mode. Option B (a launchd job per
run) is not pursued unless qualification shows a correctness gap in A that B resolves. macOS
evidence is **protocol-backed**: an ordered set of runner-checked steps resting on trusted
launchd behaviour. It is not the kernel-backed evidence Linux has, and the record says so.

### 12.1 Evidence from the spikes

All runs were on macOS 26.6.2. The evidence is kept outside the repository. These are
observations, not guarantees, and no latency below is a bound.
- **Unprivileged:** 82 runs as the developer's own uid, with the d70b959 helper.
- **Privileged:** two runs by Mark, as root, from a digest-checked root-owned copy. They used a
  temporary account (uid 7199) that was deleted afterwards. Run 2 had 17 VM launches and 10
  non-launch cases. Production was verified unchanged after each run.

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
| RunningBoard labelled the spike's 7199 helper with uid 501, the sudo session's. Unexplained; see §12.4. | all privileged |
| Option B: `bootout` of the job's domain sends SIGTERM, which the helper does not act on. launchd SIGKILLs it after its 5 s exit timeout. | 3/3 |
| Process polling missed 11 of 29 short-lived services, so polling cannot establish absence. | unprivileged |

**Trusted, not proved, and undocumented by Apple:**
1. launchd tears down a host's process-scoped services when the host exits;
2. it spawns none into a dead host's domain;
3. with no uid-U process left and the domain torn down, nothing re-creates a uid-U process
   unless a uid-U process or a request on U's behalf asks for it;
4. an XPC service runs as the requesting uid.

### 12.2 Privileged pool-domain teardown (approved)

`launchctl bootout user/U`, run as root, under these rules:
- **U's only sources** are the root-owned runner configuration (`vm.sandbox.uid_base`,
  `uid_count`) and the slot's ledger record. U must equal `uid_base + slot`, the record's
  `evidence.uid`, and the record's generation must be the one being reclaimed. No API parameter,
  guest output or package field can name a uid or a launchd domain.
- **U is checked every time:**
  - U ≠ 0, and U is inside the configured pool range;
  - `getpwuid(U)` is an `_hullvm*` role account with shell `/usr/bin/false` and primary gid U,
    as `sb_pool_account` checks today;
  - U is not the uid of any interactive user. U's account is not a member of `staff` or
    `admin`, and U is not the console user.
  - Any check failing → no command is run, and the slot stays fenced.
- **Invocation:** `/bin/launchctl` by absolute path via `hv_run`, with a fixed argv
  (`bootout`, `user/<U>`) built from the integer, a fixed environment, no shell, a bounded
  timeout (10 s, then SIGKILL of the command), and stdout and stderr captured (bounded).
- **Result classification** (a pure function, proved in the implementation level of §11):
  - `torn_down`: exit 0;
  - `absent`: only a positively identified "no such domain" result, whose exact exit code and
    message are pinned by the qualification (§12.4) and matched exactly;
  - `failed`: everything else, including timeout, signal, an unknown code or unparseable output.

  Only `torn_down` and `absent` let reclamation continue. `failed` keeps the fence, and the
  attempt is retried with backoff.
- **Audit:** every invocation appends a structured event to the runner's event log: slot,
  generation, U, argv, start, duration, exit status, the captured output (bounded), the
  classification and the caller (reclaim or admin). The same fields go into `/v1/health`
  counters.
- **Today's code** (`confine.c` `sb_bootout`) already has the pool-account check, the absolute
  path and a bounded timeout. The runtime PR changes three things:
  - the result is no longer ignored (`(void)hv_run`), and is classified as above;
  - bootout is no longer skipped when no process runs as U. It was skipped to avoid launchd's
    asynchronous teardown of a freshly created domain. Qualification pins that behaviour, and
    the sequencer then waits for the domain to be positively gone before any launch;
  - it runs only inside reclamation, never inside `place`.
- **Threat model:** the operation is added to `docs/security.md`, under system mode and root
  actions. Its asset is launchd state for the pool uids. Its adversaries are a guest, a package,
  an API caller, and a compromised pool-uid process trying to aim it at another uid, to make it
  report success, or to stall it. The controls are those above. It is in the runtime PR's
  security review scope (`/c-audit`).

### 12.3 The termination protocol (approved, conditional on qualification)

For slot s, generation g, pool uid U, `reclaim(s, g)` runs on a worker, at most one per `(s, g)`
(§8). While it runs, **no launch can occur for s**: the slot is `fenced` or `releasing` in the
ledger, and neither state is allocatable.
1. **Helper terminated for g.**
   - While the runner is the helper's parent, this is `waitpid` on the pid recorded in T2.
   - After a runner restart, it is the durable identity from T2 (pid and start time) observed
     gone through the recovery protocol: `proc_pidinfo` start time differs, or the pid is absent.
   - For `reserved` with no T2, there is no helper to wait for: the gate allows no exec without
     T2 (12.1's A3 cases).
   - An ambiguous identity (the lookup fails, or the start time is unreadable) means `unknown`,
     so the fence stays.
2. **Pool domain torn down or proven absent:** §12.2 returns `torn_down` or `absent`.
3. **Complete snapshot, empty:** `proc_listpids(PROC_UID_ONLY, U)`, retried while the buffer
   was too small, until a call returns fewer pids than the buffer holds. A complete result with
   zero pids is evidence. An error, a short buffer after retries, or any pid is not. Any pid
   means `alive`: kill only processes whose uid is U, then start again from step 2.
4. **Durable `releasing(g)`, then durable `released(g)`** (§5).
5. **Only then** does the in-memory slot become allocatable.

Elapsed time, repeated quiet snapshots and polling for absence are never used in place of these
steps. Incomplete enumeration, ambiguous identity, an unexpected command result or a persistence
failure keeps the fence. Until §12.4 passes and its evidence is reviewed, macOS runs the
protocol in **report-only** mode. It logs what reclamation would decide, but does not release;
release is operator-mediated, under §10's rules.

### 12.4 macOS system-mode qualification (approved; in an isolated window)

The window opens once Forge is confirmed idle. It uses the real runner, the production sandbox
wrapper, the launchd-started system job and the dedicated pool accounts. The production install
and the rollback staging (`/Library/Hull-VM-Qual/e0ad137` and `d70b959-prod`) are preserved:
- the candidate is installed by the normal installer from a digest-verified root-owned staging
  directory;
- d70b959 is restored, by the same procedure as before, and verified at the end.

To establish, each recorded with its evidence:
1. the helper's actual identity: uid, gid, groups, audit session and the responsible process;
2. the VM service's identity and lifecycle: uid, domain, spawn and teardown, and whether its
   ownership ever differs from the requester;
3. **the RunningBoard uid 501 observation**: under the launchd-started runner, what RunningBoard
   records, and whether any other identity (audit session, responsible pid, persona) links a
   pool-uid VM to another user;
4. whether any service activation happens after helper termination (a single clock: kqueue and
   the launchd log);
5. whether pool-domain teardown covers the service lifecycle, and the exact result codes for
   `bootout` of a live domain, of an absent domain, and of a domain that is tearing down (the
   `absent` pin for §12.2);
6. whether any process or VM resource survives the protocol: processes with uid U, VM services,
   vsock sockets, open files under the VM root, and launchd domains.

Cases:
- natural termination;
- abrupt helper termination;
- runner failure with a VM live (kill -9 of the runner, then restart and recovery);
- pending authorization (runner killed between T2 and the authorization byte);
- failed bootout (by a test-only fault hook that substitutes the command's result; absent from
  release builds);
- incomplete enumeration (the same kind of hook, on the `proc_listpids` result);
- repeated recovery (restart twice during reclamation).

**Pass:** every case either releases with all evidence steps recorded, or keeps the fence. No
resource survives a release, and every privileged teardown appears in the audit log.

**If qualification shows an unresolved ownership gap** (e.g. a service under another identity,
or an activation after termination), it is reported, and automatic reclamation stays disabled.

## 13. Implementation and qualification sequence

1. **This proposal**, with the final persistence format (§3), reviewed. No production code
   commits to the format before then.
2. **`formal/ledger`:** the abstract model and its mutants (§11), including ordered reclamation.
   No runtime change. It lands as its own PR, with a formal record run.
3. **The runtime PR (one coherent PR: F1, F2, F2b, B3, R1, R2).** Developed on one branch, in
   reviewable commits:
   1. `ledger.c`:
      - the pure transitions, `reclaim_step`, the validator, persistence, reconstruction, the
        marker and migration;
      - its implementation-level proofs (§11), with pins (`formal_pins.py`);
      - unit tests with crash injection at every §6 row and write-failure injection.
   2. Runs, builds and jobs moved onto the ledger, with `vms_total` replaced by `used`.
   3. The gate and descriptor rule at every fork site, with a mechanical check
      (`check_priv_boundary.sh` style).
   4. **Linux:** per-VM cgroups under `vms/<g>`, `clone3(CLONE_INTO_CGROUP)`, the §8 evidence,
      and `vm.cgroups "off"` refused in system mode.
   5. **macOS:**
      - option A (the gated child drops to U; the wrapper in no-root mode);
      - §12.2's teardown, with classification and audit;
      - §12.3's sequencer, in report-only mode.
   6. **Development:** the pid evidence, documented as weaker.
   7. The scheduling (§8), `/v1/health`, and the `ledger` commands (`status`, `probe`, `drain`,
      `release`, `--host-quiescent`, `--require-empty`).
   8. The `docs/security.md` threat-model update (§12.2), `docs/runbook.md` (rollback per §9),
      and `docs/backends.md` (the macOS and Linux assumptions).
   9. Test-only fault hooks, absent from release builds and checked as such.
4. **Qualification of the runtime PR** (with the standing gates):
   - CI green;
   - a `/c-audit` covering the new privileged operation;
   - a candidate release from the exact head;
   - `kvm-qual` on both Linux hosts, including restart and recovery, crash injection, upgrade
     from d70b959, the rollback procedure, and item 2b;
   - the **macOS system-mode window (§12.4)**, run by Mark.
5. **Merge** only if both platforms pass. macOS's contract may not be weakened: the candidate
   keeps macOS fail-closed and report-only unless §12.4 passed and was reviewed.
   - If §12.4 passes, a small follow-up turns on automatic macOS reclamation. It needs its own
     macOS window.
   - If macOS becomes a prolonged blocker, a separately qualified Linux-first release strategy is
     presented for approval. It is not adopted by default.
6. **Deployment** only on your approval, host by host, with d70b959 rollback staging kept.

Linux and common ledger work proceed now, independent of §12.4. The macOS code is written
against the approved protocol, and stays report-only until §12.4 passes.

## 14. Decisions (2026-12-30)

| # | Decision |
|---|---|
| 1 | The platform-neutral durable slot ledger and the gated launch protocol: **approved**. |
| 2 | macOS option A: **approved**. Option B is not pursued unless qualification shows a gap A cannot close. |
| 3 | Privileged pool-domain teardown (`launchctl bootout user/U`): **approved** under §12.2's requirements, and added to the threat model. |
| 4 | The macOS ordered termination protocol (§12.3): **approved conditionally** on §12.4. Automatic macOS reclamation stays disabled until §12.4 passes and is reviewed. |
| 5 | Versioned per-slot JSON records under `state/slots/` (§3): **approved in principle**, with no database unless crash consistency requires one. The final format is presented for review before code commits to it. |
| 6 | Rollback: only the policy of §9 (drain, quiesce, verify, preserve, operator-confirmed; otherwise refused). Upgrades from d70b959 start conservatively. |
| 7 | One runtime PR for F1, F2, F2b, B3, R1 and R2. Linux and ledger work proceed independently of macOS. No cross-platform candidate weakens macOS. A Linux-first strategy only by separate approval. |
| 8 | Re-probe backoff: exponential, **30 s cap** (an operational default), and observable (§8). |
| 9 | Formal: extend to ordered reclamation, prove the runner's enforcement and not Apple's behaviour, and keep the five kinds of evidence apart (§11). |

**Open for review now:** the final §3 format. Specifically:
- the 4096-byte record bound;
- refusing unknown keys;
- `released` retention until the next startup;
- the marker's `migrating`/`active` states;
- the macOS `evidence` shape `{"kind": "pool", "uid": U}`.
