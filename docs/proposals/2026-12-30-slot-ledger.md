# Proposal: one durable slot ledger for VM ownership and capacity

**Status:** approved on 2026-12-30 (§14): the architecture, the persistence format with its final
requirements (§3, §5), the parse-worker boundary, the marker, operator recovery, rollback and the
formal plan. Ready for final review. macOS automatic reclamation stays disabled until its system-mode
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

There is one authoritative **slot ledger**, `state/slots/`, shared by runs, builds and jobs. Once
the ledger is initialized (§3.4), **every** slot `s` in `0 .. slot_count-1` has exactly one
record `state/slots/<s>.json`, including free slots: a free slot has a `released` record. In
memory the slot table is a cache of the ledger, never the other way round.

A slot is in exactly one state:

| State | Meaning | Counts against `max_runs` | Can be allocated |
|---|---|---|---|
| `free` | a durable `released` record (and nothing else: a missing record is `fenced`, §7) | no | yes |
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

## 3. Persistent format (approved)

No database is used: §5 gives the needed crash consistency with one atomic rename per
transition. A database would be adopted only if that proved insufficient.

### 3.1 Layout

| Path | Type | Owner | Mode | Notes |
|---|---|---|---|---|
| `state/slots/` | directory | root:root (wheel) | 0700 | every ancestor root-owned, not group- or world-writable (the existing trusted-path check) |
| `state/slots/LEDGER` | regular file, 1 link | root | 0600 | the marker (§3.4) |
| `state/slots/LEDGER.lock` | regular file, 1 link | root | 0600 | `flock` held exclusively by the running runner and by every `ledger` admin command (§9, §10) |
| `state/slots/<s>.json` | regular file, 1 link | root | 0600 | `<s>` is the canonical decimal slot number: `0`, or `[1-9][0-9]{0,3}`, value < 4096 |
| `state/slots/ADMIN.log` | regular file, 1 link | root | 0600 | append-only operator audit (§10) |
| `state/slots/quarantine/` | directory | root | 0700 | unreadable records moved aside by operator recovery only (§10); never read for decisions |

Any other entry in `state/slots/` is refused at startup, and the runner does not serve.

A leftover `<name>.tmp`, where `<name>` is `LEDGER` or a slot file, is the trace of a write that
did not complete. Its rename never happened, so `<name>` still holds the last durable content,
and the tmp's bytes were never acknowledged or read. Startup applies the write path's own step 1
(§5) to it: if it is a regular file of root's with one link, it is removed, the removal is
reported and the directory is flushed. Otherwise the runner refuses to serve. *(Amended
2026-12-30 in implementation, pending review: the earlier text refused every leftover tmp. That
contradicted restartable migration (§3.4) and recovery after a crash during any write, because
a kill -9 mid-write would have needed an operator.)*

### 3.2 Record `hull-vm-slot/1`

**Canonical encoding.** The runner writes every record in exactly one byte form:
- one JSON object;
- keys in the order listed below, with only the keys the state allows;
- no whitespace;
- integers in decimal, with no sign, leading zero, fraction or exponent;
- strings from the restricted alphabets below, so no escaping occurs;
- one trailing `\n`.

The record is at most **4096 bytes**. A file of more than 4096 bytes is refused before it is
read further.

| Key | Type and bounds | States |
|---|---|---|
| `schema` | exactly `"hull-vm-slot/1"`. Any other value, including a later version, is refused, never interpreted. | all |
| `slot` | integer 0..4095, equal to the file name's number and < the marker's `slot_count` | all |
| `generation` | 32 chars `[0-9a-f]`, not all `0`. 128 bits from `getentropy`, never reused. | all |
| `state` | `"reserved"`, `"launched"`, `"fenced"`, `"releasing"` or `"released"` | all |
| `seq` | integer 1..2^53−1. +1 on every write of this slot's record. | all |
| `boot_id` | 36 chars, a lowercase canonical UUID (8-4-4-4-12): Linux `/proc/sys/kernel/random/boot_id`, macOS `kern.bootsessionuuid` lowercased, at the write | all |
| `owner` | object `{"kind": "run"\|"build"\|"job", "id": ID}`. ID is 1..64 chars `[A-Za-z0-9_-]`, in the owner's own id syntax. | present iff T1 created the generation: required in `reserved` and `launched`, and kept through `fenced`, `releasing` and `released` (where it names the last owner). **Absent** for a generation T1 did not create (migration, REFENCE): such a record is never `reserved` or `launched`, has no `process`, and is fenced only with reason `migration` or `recovery`. A `migration` fence never has an owner. *(Amended 2026-12-30 in implementation, pending review: the earlier text required an owner in every state, but migration and REFENCE records have none.)* |
| `evidence` | `{"kind":"cgroup","path":P}`: P equals `<vm.cgroup_vms>/<generation>`, recomputed from the configuration. `{"kind":"pool","uid":U}`: U equals `vm.sandbox.uid_base + slot`. `{"kind":"pid"}`: development only. The kind must equal the configured backend's kind. | all |
| `process` | `{"pid": 2..2^31−1, "starttime": 0..2^53−1}`, the T2 identity | required in `launched`. Present in `fenced`, `releasing` and `released` iff T2 happened in this generation. Absent in `reserved`. |
| `fence` | `{"reason": "recovery"\|"teardown"\|"migration"\|"write_failure", "since_seq": 1..seq}` | `fenced` only |
| `created_at`, `updated_at` | integers 0..2^53−1, wall-clock seconds | all. **Informational only:** no decision reads them. |

`released` with generation `g` means that generation `g` ended with evidence. The next T1
replaces it with a new generation. Released records are kept: releasing capacity is a write,
never a deletion.

**Validation.** All of it applies to the record, and to the marker as well.
- **Open:** `openat(dirfd, name, O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)`, relative to the
  already-validated `state/slots/` descriptor.
- **Check the descriptor:** `fstat` on that descriptor gives a regular file, uid 0, mode exactly
  0600, `st_nlink == 1`, and size ≤ 4096.
- **Read the same descriptor:** read it to EOF, refusing it if more than 4096 bytes arrive.
  Then `fstat` again, and refuse the file if size, inode, mtime or ctime changed. The bytes
  validated are the bytes parsed. No pathname is reopened.
- **Parse** in the parse worker (§3.3):
  - exactly one JSON object;
  - **duplicate keys rejected explicitly** (a member-name scan, not relying on the parser's
    lookup);
  - unknown keys rejected;
  - every listed key present iff its state allows it;
  - every value type- and range-checked as above; integers must be exact (no fraction, at most
    2^53−1).
- **Accept** only if the canonical re-encoding matches the bytes (§3.3).
- **Any failure** makes the record **unreadable**, with §7's handling. The file is never
  rewritten or removed automatically.

### 3.3 The parse worker trust boundary

The parse worker (an unprivileged uid, sealed as today) turns bytes into fields. **The root
runner stays the ownership authority**, and accepts nothing from the worker on trust:
1. **Binding.** The runner sends `(request id, slot, the bytes)` and expects back
   `(request id, slot, sha256(bytes), fields)`. A response for another request, slot or digest is
   dropped and counted, and the record counts as unreadable. The generation in the fields must
   be the generation the caller expects, when the caller has one (probes, reclamation).
2. **Canonical round trip.** The runner re-encodes the returned fields with its own writer
   (§3.2's canonical form) and compares the result byte for byte with the bytes it read. Every
   ledger file is written by that writer. So a faithful parse round-trips exactly, and any lie
   by the worker makes the comparison fail. A non-canonical file fails the same way: a hand
   edit, a duplicate key, whitespace, reordering. Root runs no JSON parser; it runs its own
   writer and a `memcmp`.
3. **Independent root checks** on the accepted fields:
   - the value bounds of §3.2;
   - `slot` equal to the file name and to the requested slot;
   - `evidence` equal to what the runner computes from its own configuration for that slot and
     generation;
   - the state-transition precondition of the operation that asked (§4).

   The cgroup path and the pool uid the runner acts on are always the ones it computes. The
   record's copies are only compared with them.
4. **Unavailability.** If the worker is unavailable, times out (bounded) or crashes, the records
   count as unreadable. At startup the runner refuses to serve. At runtime a slot read only
   happens at startup or for admin commands, which fail.

So no worker response can:
- authorize a launch: T2 and the authorization byte come only from the runner's own in-memory
  T1 state, never from a parsed record;
- fabricate termination evidence: evidence is computed by root from configuration and kernel or
  launchd state;
- select a pool uid or cgroup;
- release a reservation.

Negative tests in the runtime PR feed the runner forged worker responses:
- wrong request id, slot, digest or generation;
- a different state;
- extra or missing fields;
- out-of-range values;
- a response for a stale `seq`;
- truncated, oversized and garbage frames.

### 3.4 Marker `hull-vm-ledger/1` and its state machine

The marker has the same canonical encoding and validation as a record:

| Key | Type and bounds |
|---|---|
| `schema` | exactly `"hull-vm-ledger/1"` |
| `state` | `"migrating"`, `"initialized"` or `"rolled_back"` |
| `origin` | `"fresh"`, `"pre-ledger"` or `"after-rollback"` |
| `slot_count` | integer 1..4096: the slot records this ledger has established, the highest configured `vm.slots` ever seen. It never decreases. |
| `seq` | integer 1..2^53−1, +1 per marker write |
| `boot_id` | as in records, at the last marker write |
| `created_at`, `updated_at` | informational |

States, with `state/slots/` absent counting as **uninitialized**:

| From | To | When | Durable before |
|---|---|---|---|
| uninitialized | migrating(origin) | first start of a ledger runner. `origin` is `fresh` if `state/` holds no run, build, job or VM record and no per-VM cgroup or pool-uid process exists; otherwise `pre-ledger`. | any record |
| migrating | migrating | each established record (restart resumes) | — |
| migrating | initialized | **every** slot `0..slot_count-1` has a durable, valid record (`released`, or `fenced` with reason `migration`) | admission |
| initialized | initialized (`slot_count` raised) | `vm.slots` raised: first a durable `fenced` (reason `migration`) record for each new slot, then the marker. The new slots are then probed like any migration slot (they may have been used by a pre-ledger runner, §9). | allocation of a new slot |
| initialized | rolled_back | the rollback procedure, after `--require-empty` (§9) | the old runtime's installation |
| rolled_back | migrating(after-rollback) | the next ledger runner start | admission |

**Fail closed:**
- `state/slots/` missing while `state/` shows earlier ledger use → refuse to serve;
- the marker missing, unreadable or inconsistent with the records → refuse to serve. That covers
  a record for a slot ≥ `slot_count` and an unknown state. One exception: an interrupted raise of
  `slot_count` leaves `fenced` (`migration`) records for the new slots, below the configured
  `vm.slots`, before the marker. The next start keeps them and completes the raise.
- a slot < `slot_count` without a record while `initialized` is **fenced with its generation
  unknown** (§7 step 2, as approved), not a refusal to serve. *(Amended 2026-12-30 in
  implementation, pending review: this section listed it as a refusal, which contradicted §7 and
  the approved "a missing record after initialization means fenced".)*
- A `migrating` marker is never treated as `initialized`. Migration is restartable and
  idempotent: each step writes or re-checks one slot's record and is skipped when the record is
  already durable and valid. A crash at any point resumes at the first slot without one.

**Capacity reduction.** `slot_count` never shrinks. Slots ≥ the configured `vm.slots` keep their
records and are counted in `used` while not `released`. A `released` one is not allocated. §7
applies.

## 4. Transitions

The only allowed transitions, each written durably (§5) **before** the step that depends on
it:

| # | From | To | Trigger | Durable before |
|---|---|---|---|---|
| T1 | released(g0) | reserved(g), g ≠ every earlier g | admission picks slot `s` | any cgroup, VM root or fork for `g` |
| T2 | reserved(g) | launched(g, pid, starttime) | child created, gated | the authorization byte (§6) |
| T3 | reserved(g) | releasing(g) | launch abandoned before any fork, or fork failed | release |
| T4 | launched(g) | releasing(g) | the owner saw the VMM exit (SIGCHLD, reaped) **and** evidence(g) = gone | release |
| T5 | launched(g) | fenced(g) | recovery or teardown without evidence(g) = gone | (state change only) |
| T6 | fenced(g) | releasing(g) | a probe for `g` returns gone | release |
| T7 | releasing(g) | released(g) = free | — | the slot is allocatable only after `released` is durable |
| T8 | reserved(g) | fenced(g) | recovery finds `reserved` and evidence(g) ≠ gone | — |

Nothing else. In particular:
- `launched → free` and `fenced → free` do not exist without passing through `releasing` with
  evidence.
- A missing owner record never moves a slot.

**Evidence(g)** returns `gone`, `alive` or `unknown`. Only `gone` releases. `alive` leads to a
kill and a re-probe. `unknown` (errors, unavailable facility, inconsistent hierarchy) stays
fenced.

## 5. Atomic persistence and durability

**Write protocol** for `<name>`, which is a record or the marker. All of it is relative to the
validated directory descriptor `dfd`:
1. `openat(dfd, "<name>.tmp", O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600)`. If
   `EEXIST`, the stale tmp is checked first (regular, root, 1 link), then unlinked, and the
   unlink is logged and repeated. The single runner holds `LEDGER.lock`, so no other writer
   exists.
2. Write the whole canonical encoding, looping over short writes and EINTR. Any other error →
   unlink the tmp, and the write fails.
3. Flush the file's data:
   - **Linux:** `fsync(fd)`;
   - **macOS:** `fcntl(fd, F_FULLFSYNC)`. Plain `fsync` on macOS does not flush the drive's
     cache. If `F_FULLFSYNC` returns an error, the write fails; there is no fallback to `fsync`.
4. `close(fd)`, checked.
5. `renameat(dfd, "<name>.tmp", dfd, "<name>")`.
6. Flush the directory: `fsync(dfd)` on Linux, `fcntl(dfd, F_FULLFSYNC)` on macOS.

A transition takes effect, in memory and for any decision, only after step 6 succeeds. The bytes
written are kept in memory as the cache entry's canonical form for the next §3.3 comparison.

**Failures.** Any failure at any step means the transition did not happen:
- **T1 or T2 fails:** the launch is abandoned. For T2, the authorizer closes the gate without
  the byte (§6). The slot stays at its last durable state plus the more conservative in-memory
  state: `fenced` if a process may exist.
- **releasing or released fails:** the slot stays `fenced` or `releasing` in memory, and **is
  never allocatable**. The write is retried with the §8 backoff. `write_failure` is shown in
  health.
- **Unknown durability.** A failure after the rename (step 6, directory sync) leaves the new
  name possibly durable, possibly not. The in-memory state takes the more conservative of the
  old and new states. The next attempt rewrites the same content with `seq + 1`. On restart,
  either file content is valid, and either one leads to the same conservative handling, because
  each step is idempotent.

**Durability assumptions** (trusted OS semantics, §11; not proved):
- **Linux, ext4** (the qualification hosts: core-1 on LVM `/dev/mapper/data-root`, spark on
  NVMe; default `data=ordered`, barriers on):
  - after `fsync(file)` returns, the file's data and inode are on stable storage;
  - `rename` replaces the name atomically;
  - after `fsync(dir)` returns, the rename is durable;
  - the device honours flush/FUA, and device-mapper passes flushes through.

  Other filesystems are not qualified. The runner logs the filesystem type of `state/` at
  startup (`statfs`), and refuses system mode on a filesystem other than ext4, xfs or btrfs
  unless configured to accept it.
- **macOS, APFS** (the Data volume):
  - `F_FULLFSYNC` makes the file's data, and then the directory, durable on the drive,
    including through its cache;
  - `rename` within a volume is atomic;
  - APFS copy-on-write metadata never exposes a partially renamed state.
- **Both:** a crash can lose any write whose step 6 had not returned. The protocol only depends
  on "what was acknowledged is durable" and on atomic rename.

The formal model (§11) treats persistence abstractly: a write either took effect or not, and a
failure is unknown. It does **not** prove filesystem crash durability. Qualification checks the
assumptions with fault injection, not power cuts:
- a test-only hook fails each step (2 to 6);
- partial writes and a kill -9 between steps;
- a leftover tmp, and a full filesystem.

**Today's `hv_write_file_sync`** (used by the job journal, `jobs.c:218` and `:1225`) renames
before it fsyncs the data, and uses `fsync` on macOS. A crash can therefore leave a
renamed-but-unflushed file, and macOS does not flush the drive cache. This is a pre-existing
defect. The runtime PR replaces it with the protocol above for both the ledger and the journal.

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
| before T1 | `released(g0)`, unchanged | slot free: no cgroup for a new g, no process possible |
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
1. **The ledger directory.**
   - Take `LEDGER.lock`. If it is held, another runner or an admin command is active: refuse.
   - Open `state/slots/` with `O_DIRECTORY|O_NOFOLLOW` under the trusted-path walk, and
     validate the descriptor (`fstat`: a directory, uid 0, mode 0700).
   - Absent → the marker state machine (§3.4).
   - Present → read the marker (§3.2's validation): `migrating` resumes migration (§9);
     `rolled_back` starts `after-rollback` migration (§9); `initialized` continues here.
2. **The records.** Enumerate the directory once. Any entry not in §3.1 → refuse to serve.
   Then for each `s` in `0..slot_count-1`:
   - **valid** → the cache entry;
   - **missing** → **fenced, generation unknown** (`ledger_ambiguous` in health). A missing
     record is never availability.
   - **unreadable**: any §3.2 or §3.3 failure, an unsupported schema, or a mismatch with the file
     name, the configuration or `slot_count` → **fenced, generation unknown**. The file is kept
     as it is.
   - two records with the same generation → both fenced, generation unknown.

   A slot that is fenced with its generation unknown is released only by operator recovery
   (§10).
3. **Capacity.** Slots ≥ the configured `vm.slots` keep their records and are counted while not
   `released`. They are never allocated. The in-memory table has `slot_count` entries.
4. **Probes.** Each `reserved`, `launched` or `fenced` record (generation known) gets a probe
   for its `g` (§8). `releasing` → write `released` (T7).
5. **Released slots: confirm quiet.** Every start re-checks the released slots too (§9). That
   covers any interval in which a runner that does not keep the ledger may have run:
   - **Linux:** the orphan check below, and no process with the slot's uid;
   - **macOS:** no process with the pool uid.

   A slot that fails is moved durably to `fenced` (reason `recovery`) with a fresh generation,
   and probed.
6. **Orphans, on every slot identity the host has, not only those below `slot_count`.**
   - **Linux:** every cgroup under `vms/`, whatever it is named.
   - **macOS:** every `_hullvm*` pool account, including accounts beyond the configured range.

   A pre-ledger runner may have used a larger `vm.slots`. A VMM found on a slot identity outside
   the ledger is killed. If it cannot be ended, the runner refuses to serve (the formal model's
   `recovery-skips-orphans` mutant).
7. Only then serve. Admission uses `used`, which already includes every outstanding record.

**Reduced `max_runs`.** Records stay accounted. If `used ≥ max_runs`, every new admission is
refused (`no_slots`) until releases bring `used` below the limit. Nothing is evicted.

**Idempotence.** Reconstruction only moves a slot forward on evidence (`fenced → releasing →
released`), or toward more caution (`released → fenced`). Running it twice, or crashing during
it, gives the same result.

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

**Upgrade from a pre-ledger runner (d70b959).** An absent ledger must **not** mean "all free".
The marker state machine (§3.4) drives the migration:
1. Write the marker `migrating(pre-ledger)` with `slot_count = vm.slots`.
2. For each slot `s` without a durable record, write `fenced(g_s, reason migration)`, with a
   fresh generation and **no** `process`. Each write is idempotent, and a restart resumes.
3. Write the marker `initialized`. This is durable only after every record of step 2 is.
4. Run the pre-ledger recovery as today (records give pids to kill and drives to keep), then
   probe every migration slot:
   - **Linux:**
     - every cgroup under `vms/` is an orphan (§6). Kill and remove each, then verify `vms/` is
       empty;
     - with `vms/` empty in the accessible delegated hierarchy, and no process with any slot
       uid, the migration slots are gone, because every pre-ledger VMM ran in a per-VM cgroup
       under that `vms/`;
     - with cgroups off before the upgrade, migration refuses, and the slots stay fenced until
       the operator restarts with cgroups on (they are mandatory in system mode).
   - **macOS:** the §12.3 rule per pool uid, for a helper that is not the runner's child. Until
     §12.4 passes, macOS migration slots are released only by operator recovery (§10).
5. A fenced job record from d70b959 (`fenced: true`) is honoured: its slot keeps its
   migration fence until the evidence says gone.

Admission opens after step 3. It counts every migration slot as `used`, so it admits nothing
until releases happen.

**Rollback to a pre-ledger runner (approved).** d70b959 ignores `state/slots/` and cannot be
made to honour it, so rollback is allowed only when no reservation remains for it to bypass. The
procedure, which goes into `docs/runbook.md` in the runtime PR:
1. **Stop admission.** `hull-vm-runner ledger drain`, through the admin API, sets the runner's
   `draining` flag on the event loop. T1 also runs only on the event loop and checks the flag
   first. So once the call returns, no T1 can follow, and launches already past T1 complete or
   fail normally. `draining` shows in `/v1/health`.
2. **Quiesce.** Wait until every record is `released`, with every fence resolved by the approved
   evidence (§8, §12). Nothing is forced. Then stop the runner.
3. **Verify, without a race.** `hull-vm-runner ledger status --require-empty`:
   - it takes `LEDGER.lock` exclusively, so a running runner, which holds it, makes the command
     fail, and no runner can start while the command holds it;
   - it then validates every record and requires all of them `released`, the marker
     `initialized`, no orphan cgroup or slot-uid process (Linux), and no pool-uid process
     (macOS);
   - it then writes the marker `rolled_back`, durably, still under the lock.

   The older runtime can then meet no incompatible state. d70b959 reads none of
   `state/slots/`, and the run, build and job records it does read have no ledger-only fields
   that change its behaviour, which the runtime PR checks by test.
4. **Preserve.** `state/slots/`, `ADMIN.log` and the recovery evidence stay where they are.
   Nothing is deleted, downgraded or reinterpreted.
5. **Authorize.** `--require-empty` requires `--operator-confirmed`. The invocation and its
   output go to `ADMIN.log`.

If step 2 or 3 cannot be completed, **rollback is refused**.

**After any interval in which a pre-ledger runner may have run**, ownership is re-established
conservatively:
- **After the procedure** (marker `rolled_back`), the next ledger runner start migrates again
  (`after-rollback`). Every slot is re-fenced with a fresh generation, as in the upgrade above,
  and released only on evidence.
- **Without the procedure**, for example the old runtime installed by hand, the marker says
  `initialized`, but slots may be in use. Step 5 of §7 runs at every start and fences any slot
  whose identity is not quiet. The Linux orphan check finds a pre-ledger VMM's cgroup, which is
  named by run id, not by generation. This is evidence, not a guess: the slot stays fenced until
  it is gone.

## 10. Administrative recovery

`hull-vm-runner ledger status` is read-only. It lists every record, its state, generation, age,
attempts and last evidence result.

`hull-vm-runner ledger probe SLOT` asks the running runner for an immediate probe (§8).

`hull-vm-runner ledger release SLOT --generation G` is root-only and requires the runner to be
stopped (it takes `LEDGER.lock`). It:
- re-runs the platform's evidence predicate for `(SLOT, G)` itself, through the same code as the
  runner;
- refuses unless the result is `gone`;
- then performs the same durable `releasing → released` sequence.

**Operator recovery never bypasses the termination requirements.** Where the slot's own evidence
is insufficient, the slot stays fenced unless `--host-quiescent` is given. That flag does not
take the operator's word. The tool, holding `LEDGER.lock` with the runner stopped, establishes
one of two conditions itself, and refuses if any part fails or cannot be determined:
- **A reboot since the generation.** The current boot identity differs from the record's
  `boot_id`.
  - **Linux:** `/proc/sys/kernel/random/boot_id` is regenerated by the kernel each boot. Trusted
    OS semantics.
  - **macOS:** `kern.bootsessionuuid`. That it is regenerated on every boot and nothing else
    changes it is **not yet established**; §12.4 checks it across a reboot. Until then this
    condition is unavailable on macOS, and the fence stays.
  - A record whose generation is unknown (missing or unreadable) has no `boot_id` to compare, so
    this condition cannot apply to it.
  - Wall-clock time and uptime are never used.
- **A quiet host**, all of the following, checked by the tool. A stopped runner alone is not
  quiescence.
  - no process runs the runner's executable other than the tool itself. That covers gated
    children, which are runner forks and may still be root before authorization, and a second
    runner instance;
  - no process with the pid and start time of any outstanding T2 record. That covers a child
    that received the authorization byte and has not yet dropped privileges;
  - **Linux:** the delegated subtree's `vms/` has no populated cgroup, and no process has any
    slot uid. The jailer and Firecracker are covered by the cgroup and the uid.
  - **macOS:**
    - no process with any pool uid;
    - no `com.apple.Virtualization.VirtualMachine` process whose uid is a pool uid, from a
      complete `proc_listpids` snapshot;
    - and each pool domain torn down or proven absent (§12.2).

There is no `--force`, and no other release path.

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
  - write failure at any write, including the unknown-durability case (§5: a failed write may
    or may not have taken effect);
  - migration steps and the marker transitions (§3.4), with crashes between any two;
  - a raised and a reduced `vm.slots` and `max_runs`;
  - a pre-ledger interval: an environment actor that may start VMs on released slots;
  - **the parse worker and every platform evidence provider as adversaries**: each response is
    nondeterministic, which covers correct, malformed, stale (another request, slot, seq or
    generation), unsuccessful, or a forged value of any field.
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
  9. **Migration:** admission never opens before the marker is `initialized`, and `initialized`
     implies a durable record for every slot `< slot_count`. A missing or unreadable record never
     makes a slot allocatable.
  10. **Parse-worker boundary:** no worker response authorizes a launch, changes a slot's
      evidence result, selects a uid or cgroup, or makes a slot allocatable, unless the response
      equals the true file content (the canonical round trip, modelled as an injective encoding).
  11. **Rollback:** `rolled_back` is written only with the lock held and every record `released`,
      and no T1 follows `drain`.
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
  - apply a stale reclamation completion;
  - open admission while the marker is `migrating`;
  - treat a missing record as released;
  - accept a worker response without the round-trip comparison;
  - take the pool uid or cgroup path from the record;
  - write `rolled_back` without the lock, or accept a T1 after `drain`;
  - let a failed `released` write make the slot allocatable.

**Implementation-level (CBMC, production code included unchanged):**
- the pure transition function (`ledger_step(state, event) → state'`, refusing everything
  outside §4);
- the reclamation sequencer (`reclaim_step`, the ordered evidence predicate as a pure function
  of step results);
- the teardown result classifier (§12.2) and the snapshot completeness check (§12.3), as pure
  functions of the command result and the `proc_listpids` return values;
- the reconstruction from parsed records;
- the record and marker validators, and the response binding and canonical comparison (§3.3),
  over bounded inputs;
- the marker state machine (§3.4);
- the capacity computation.

The persistence, the probe scheduling and the platform calls are reviewed and tested, not proved.
Any libc behaviour these proofs model goes through the shared, differentially validated model
library (the libc-model remediation PR), and the results are stated as conditional on it.

**Kept apart in the record:**

| Kind | Covers |
|---|---|
| Proved, abstract | the protocol model above, including ordered reclamation |
| Proved, implementation (C) | the pure functions above, conditional on the validated libc models |
| Trusted OS semantics | `fsync` (Linux) and `F_FULLFSYNC` (macOS) and `rename` durability on ext4 and APFS (§5), never proved by the abstract persistence model; Linux `boot_id` per boot; `pipe` EOF on the last writer's close; O_CLOEXEC; cgroup v2 `populated` and rmdir/EBUSY; `clone3(CLONE_INTO_CGROUP)` placement; boot_id |
| Trusted platform behaviour, undocumented (macOS) | §12.1's four assumptions about launchd and Virtualization.framework |
| Experimentally validated | the Linux spike (kernel 7.2.15 and 7.0.0, jailer v1.18.0); the macOS VZ spike (26.6.2, unprivileged and privileged, §12) |
| Remaining unverified | §12.4's items until the macOS-system qualification passes; macOS `kern.bootsessionuuid` per boot; filesystems other than ext4 and APFS; any platform version not qualified |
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
    message are pinned by the qualification (§12.4) and matched exactly *(superseded by
    §12.5: no such result exists; exit 0 covers an absent domain)*;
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
    the sequencer then waits for the domain to be positively gone before any launch *(amended
    by §12.5: launchd gives no positive signal; the sequencer waits an observed settle and
    enumerates again)*;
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
2. **Pool domain torn down or proven absent:** §12.2 returns `torn_down` or `absent` *(amended
   by §12.5: `torn_down` only, after a bounded retry of the transient result)*.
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

*Amendment (pending review, 2027-01-01; the 2026-12-31 C audit's M5; superseded for candidate
qualification by §12.5):* in report-only mode
the runner **observes only**. The re-probe schedule and the startup pass run the read-only
steps (step 1, and a complete snapshot of U's processes) and log what steps 2 and 3 would tear
down or kill, with the pids. They never tear down a pool domain and never kill a process.
Steps 2 and 3 run only for an operator's `ledger release` (§10, the runner stopped), and even
then report-only releases nothing on that evidence. Reason: nothing on macOS is torn down or
killed automatically before §12.4's evidence is accepted.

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
6. that `kern.bootsessionuuid` changes across a reboot and is otherwise stable. This needs a
   reboot of the Mac, which is in the window only if you approve it, and §10's reboot condition
   stays unavailable on macOS until then;
7. whether any process or VM resource survives the protocol: processes with uid U, VM services,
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

### 12.5 Amendment: window 1 findings (pending review, 2027-01-02)

**Where this comes from.** The first system-mode window of §12.4 ran on 2027-01-02 on macOS
26.6.2 (25G83), with candidate 3bf4335. The record is
`qual-74-3bf4335/mac-w1/RECORD-w1.md`, kept outside the repository. It ran:
- 13 launches on the four real pool accounts, with the candidate's `hull-vm-sandbox --no-root`
  and `hull-vm-vz`, started as the candidate starts them: 11 from a launchd job and 2 from an
  operator's sudo session;
- bootout pins, concurrent bootouts, bootout of a live VM, and the authorizer killed before
  authorizing;
- the candidate's own commands.

Mark accepted the evidence and decided:
- automatic release is enabled for the next qualification candidate (not for production);
- a bounded retry of the transient result is approved;
- this section is drafted.

**What is observed, what is documented, what is assumed.**
- *Documented* by Apple's launchctl(1) or POSIX, and relied on only for this:
  - `launchctl bootout user/<uid>` removes that user domain's services;
  - `kill(pid, 0)` and `ESRCH`;
  - `waitpid` and its status encoding.
- *Observed* on 26.6.2 in window 1 and the spikes (§12.1), and *not* documented by Apple:
  - the VM service is `com.apple.Virtualization.VirtualMachine` in launchd's process-scoped
    domain of the helper, `pid/<helper>`. It runs with the helper's uid, its parent is launchd,
    and its responsible process is the helper. It is not in `user/<uid>`.
  - When the helper exits, launchd tears down `pid/<helper>`, and the service ends ("exited
    during teardown of process-scoped services after host exited"). In window 1 it was gone at
    the first check, 1 s after the helper's exit, in every case: natural end ×4, helper SIGKILL
    ×4, and the helper killed while bootout had been tried ×2.
  - `launchctl bootout user/U` does **not** end a running VM. Twice, bootout of the pool
    domain of a running VM exited 0. The helper and the service kept running, with the console
    open, until the harness killed the helper 22 s later.
  - What bootout does remove is the per-user agents that the helper's lookups start in
    `user/U`: distnoted, lsd, trustd (and secd). They outlive the helper indefinitely. After
    bootout, no uid-U process remained within 0.1 s.
  - Bootout exits 0 whether it tore the domain down or the domain was absent. Of 38 bootouts
    by the harness, 34 exited 0, including empty domains and domains booted out a second
    earlier. The other 4 are described next. There is no separate "absent" result to pin.
  - A bootout that arrives while launchd is still tearing the domain down exits 124, with the
    output `Boot-out failed: 124: Domain is tearing down`.
    - This happened to 4 of 7 second bootouts of the same domain issued at once or
      concurrently. It also happened in the candidate's own admin command, which booted the
      same domain out twice 3 ms apart and refused.
    - One second later the result was 0 every time.
  - No bootout took longer than 0.13 s.
  - A helper started while the domain is still tearing down fails in Virtualization.framework
    (the pre-ledger runner's experience; hence its 0.5 s settle, qualified in production
    0002a4c).
  - RunningBoard names a launchd-started helper by its pool uid (`anon<hull-vm-vz>(7100)`). A
    helper started from an operator's sudo session is named by the operator's audit uid (501).
    This explains §12.1's uid 501 observation, which came from a sudo session. Only
    launchd-started runs represent production.
- *Assumed* (trusted, not proved): §12.1's four assumptions, plus:
  - 5. the observed exit codes and the 124 message stay as they are. A change makes every
    teardown `failed` (fail closed), not wrongly `torn_down`;
  - 6. the 0.5 s settle is enough for launchd to drop a domain. If it is not, a VM fails to
    start, and its slot is fenced and reclaimed again; it is never released on weaker evidence.

**Amended §12.2 classification** (replacing the `absent` rule):
- `torn_down`: exit 0, an absent domain included;
- `tearing_down`: exit 124 with exactly the output above. It is transient. It is retried every
  100 ms, and no retry starts after 2 s from the first attempt (monotonic clock). If it is still
  the result at the deadline, the teardown is `failed`;
- `failed`: everything else. This includes the wrapper's own timeout, which is recorded as a
  timeout and never read as an exit status, a signal, any other code, and 124 with any other
  output.

Only `torn_down` lets reclamation continue. Every run is audited, with its attempt number.

**Amended §12.3:**
- **Step 2** is the domain torn down (`torn_down` only). It is a precondition for step 3, not
  evidence that the VM ended: the VM ends with its helper (step 1).
- **Step 3** stays the final observation: a complete `proc_listpids` enumeration with no
  uid-U process. After it, the sequencer waits 0.5 s for launchd to drop the domain, then takes
  the enumeration again, which must also be complete and empty.
  - The settle adds to the steps; it replaces none of them. So the rule that elapsed time never
    stands in for a step still holds.
  - The settle is a bound observed on macOS 26, not a signal from launchd.
- **No teardown is reused as evidence**, not even within one operator command: a process may
  have run, and been killed, since. With automatic release, §10's quiet-host check is reached
  only when the sequencer's own evidence did not hold, so its own teardown is not redundant. A
  teardown right after another meets "tearing down" and is retried (above), which removes the
  3bf4335 refusal. §10's quiet-host check takes the same final observations as the sequencer:
  every pool uid torn down, complete empty enumerations, the settle, and a second enumeration.

**Release:**
- Report-only is superseded for the qualification candidate: every caller acts. That is the
  re-probe schedule, the startup pass, and an operator's `ledger release` (§10).
- Every caller needs the same evidence before the durable `releasing` and `released`:
  - the slot and generation valid;
  - the helper's termination established;
  - the domain torn down (bounded);
  - the complete empty enumerations;
  - no ambiguity.
- There is no force option, and no override for uncertain evidence.
- Production keeps its qualified release until a candidate with this is qualified (window 2)
  and approved.

**What bootout is not.** Bootout does not terminate a VM, and it is not containment. The macOS
evidence stays protocol-backed: the helper's identity, launchd's lifecycle, and the kernel's
process accounting through `proc_listpids`. It is weaker than Linux's kernel-backed evidence,
where the per-VM cgroup is empty and removed (§8). Nothing on macOS claims the Linux guarantee.

**§12.4 status after window 1:**
- Items 1-5 and 7 are observed, with the results above.
- Item 6 (the reboot) is outstanding until Mark runs the post-reboot check. Window 1's
  unchanged boot session ID says nothing about a reboot.
- Left to window 2, with the new candidate:
  - the runner-level cases (runner kill -9 with a VM live, pending authorization, repeated
    recovery);
  - the fault-injected cases (failed and persistent teardown, unexpected results, incomplete
    enumeration, remaining processes);
  - automatic reuse over many more lifecycles than there are pool accounts.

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

| 10 | Final persistence requirements (2026-12-30, second round): **approved and incorporated**. They cover:<br>- the exact schema with bounds, and the marker state machine (§3);<br>- duplicate keys rejected, and descriptor-bound validation (§3.2);<br>- the parse-worker binding and canonical round trip (§3.3);<br>- per-platform durability (§5);<br>- missing record = fenced, and released records kept (§2, §7);<br>- boot-identity and quiescence rules (§10);<br>- race-free rollback, and re-establishing ownership after any pre-ledger interval (§9);<br>- the extended formal model (§11). |

No further general architectural iteration is planned. A concrete correctness problem or an
unsupported platform assumption found during implementation or qualification is escalated.
