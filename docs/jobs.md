# Guest jobs: `hull-vm-jobs/1`

Disposable, offline guest jobs for Hull Forge: stage a tree once, run fixed Hull subcommands in
their own VMs over private copies of it, collect declared artifacts, and clean up with a
receipt. The contract was agreed with Forge on 2026-12-19 (decisions D1–D8). This page is the
reference for what the runner implements. The routes sit beside `/v1/runs`, which is unchanged.

**Status.** Implemented:
- capability discovery;
- operation records with replay, conflict and recovery from a crash before admission;
- inputs, with every check that runs before staging;
- jobs on the process backend, on Firecracker (KVM) and on VZ (macOS), where the guest
  init's job mode runs the steps in a VM booted from the build image. A backend runs jobs only
  once its job path is qualified (`HvBackend.jobs`). The VZ helper relays the job ports for a
  job VM, as it relays the egress port for a run. Covered: admission, the J2–J5 journal and its
  recovery, the deadline, cancel, and delete with a cleanup receipt (below);
- stdout and stderr as two capped streams, read by byte offset (below, "Output");
- events with cursors and long-poll (below, "Events");
- exports: the `exporting` state and `GET /v1/jobs/{j}/artifacts/{name}` (below,
  "Artifacts").

## Transport

- **Socket and identity:** the runner's local HTTP API on its Unix socket. Callers are
  identified by peer credentials and authorised by membership of the socket group, as for
  every route.
- **Protocol header:** every request, GET included, carries `Hull-VM-Protocol: hull-vm-jobs/1`.
  A missing header or an unknown major gets `400 unsupported_protocol`, before anything else is
  evaluated. Minor versions (`hull-vm-jobs/1.N`) are additive. Every reply carries the header
  too.
- **Bodies:** a request with a body also carries `"protocol"`, equal to the header. Bodies are
  JSON objects of at most 64 KiB. Unknown fields are refused, not ignored; clients ignore reply
  fields they don't know.
- **Query strings:** routes that take no query parameters refuse any.
- **Errors:** `{"ok":false,"error":<name>,"code":<RC>,"reason":<stable name>,"detail":…}`.

| Reason | Meaning |
|---|---|
| `unsupported_protocol` | protocol header missing, unknown major, or the body disagrees |
| `unsupported_profile` | no such profile on this host |
| `limit_not_enforceable` | a `mandatory` limit this host does not enforce |
| `limit_over_ceiling` | a requested limit above the profile's or host's maximum: a distinct reason, never folded into another (an addition to the agreed list, acknowledged: docs/forge-contract.md) |
| `over_quota` | inputs, input bytes or operation records exhausted |
| `op_conflict` | the op id was used with a different verb or payload |
| `not_found` | unknown, or another caller's: never disclosed |
| `runner_restarted_before_admission` | the runner restarted between J1 and J2: nothing remains |
| `too_large` | the input went over its import cap while staging; nothing is kept |
| `input_binding` | the job's profile, limits or mandatory list differ from its input's |
| `bad_program`, `bad_argv`, `bad_env` | outside the profile's program table, argument rules or environment keys |
| `no_slots` | no free VM slot, or the host's VM limit is reached; retry later with a new op |

## Operation records

Every mutation carries `op`: 16 to 64 characters of `[A-Za-z0-9_-]`, chosen by the client.

**What a record is bound to.** The key is (caller uid, `op`). The record holds:
- the verb (method and route, such as `POST /v1/inputs`);
- the request digest: `sha256:` over the verb, a newline, and the canonical body (keys sorted
  bytewise, no whitespace, numbers re-encoded as parsed; a body that repeats a key is refused);
- its state, its object and its receipt.

**Rules:**
- **Same uid, op, verb and digest:** the original operation. A pending one answers `202` with
  its state, and a finished one returns its original receipt and status. Nothing is done
  again. A done one's reply also says `cleaned_up` (true or false), with the `cleanup` note
  once its object is gone.
- **Same uid and op, another verb or digest:** `409 op_conflict`, and nothing happens.
- **Another uid** has its own namespace.

**Journal.** Each step is written and synced before it takes effect:

| Point | Record | Meaning |
|---|---|---|
| J1 | `pending`, with its object id assigned in advance | intent; nothing allocated |
| J2 | `done` with the receipt, or `failed` with the refusal | the outcome |

A job has its own journal (below) for J2 to J5.

Records live in `state/ops/<uid>/<op>.json` (0600). Each caller may hold at most 1024
(`quotas.operations_per_user`), accounted with **obligation-aware admission**
(`quotas.operations_accounting: "obligation_aware"`). Every uncleaned job without an in-flight
`DELETE` carries an exact retirement obligation: `2` while active and uncancelled (`1` cancel
+ `1` delete, distinct durable receipts) and `1` once terminal or already cancelling (`1`
delete); cleaned jobs and jobs with an in-flight `DELETE` carry `0`. Ordinary admission
requires `ops + obligations + cost <= 1024` (`cost = 1` for `POST /v1/inputs`; `cost = 3` for
`POST /v1/jobs` because it adds 1 op and 2 obligations). Every authorized retirement increases
`ops` by 1 and decreases `obligations` by 1 or 2, preserving `ops + obligations <= 1024` so
ordinary admission exhaustion can never block retiring any number of admitted uncleaned jobs.
At saturation (`ops + obligations >= 1024`), shape, ownership (`not_found` for unknown or
foreign jobs) and retirement eligibility are checked before creating any operation record, so
unauthorized or redundant cleanup requests consume zero slots; the hard ceiling of 1024 is
never exceeded. Idempotent replay of an existing operation always succeeds even at the hard
ceiling.

**At startup, before the API serves:**
- a `pending` record becomes `failed` (`runner_restarted_before_admission`), and anything it
  began is removed. The exception is a record whose job exists: J2 wrote the job before the
  operation, so the operation becomes `done` with the job's receipt. A pending cancel or delete
  finishes against its job, which recovery has ended by then;
- inputs don't survive a restart, so a `done` input's record keeps its receipt and gains
  `cleanup: {"reason":"runner_restarted"}`;
- terminal records are reconciled idempotently without fabricating historical timestamps, and
  a failed `op_write()` rolls back the in-memory update so unpersisted state is never treated
  as committed:
  - `DELETE /v1/jobs/{j}` only reaches `done` (HTTP 200 with receipt) after `job_clean()`
    finishes, so its durable `finished` timestamp anchors its 24-hour retention when a 200
    receipt is present (or recovery time conservatively if missing);
  - `POST /v1/jobs/{j}/cancel` is never marked cleaned while its job remains uncleaned; once
    the job is cleaned, its retention is anchored to `max(finished, job.cleaned_at)` (or
    conservatively to recovery time if the job record is already absent);
  - `POST /v1/jobs` whose job was cleaned before a crash copies the job's durable cleanup
    receipt and `cleaned_at` (or retains conservatively from recovery time if the job record
    is absent);
  - `failed` records with a missing timestamp are anchored conservatively to recovery time;
- GC runs at the end of recovery so already-expired historical records are reaped before the
  API serves.

**A recorded success is not an available object.** The original result is preserved, so a
retry after a restart (or after expiry) still returns `ok: true` and the old `input` id, with
`cleaned_up: true` and the `cleanup` note. Every success carries `cleaned_up`: false while the
object exists. A client that sees `cleaned_up: true` stages the input again under a **fresh**
op id, and gets a new input. Re-sending the old op only replays the old result. Client
contract tests must cover this sequence:
1. stage an input (op A): `ok`, input I1, `cleaned_up: false`;
2. restart the runner;
3. retry op A: `ok`, input I1, `cleaned_up: true`; `GET /v1/operations/A` agrees;
4. stage again under op B: a new input I2, `cleaned_up: false`.

A record stays for 24 hours after its object is cleaned up, or after it failed.

`GET /v1/operations/{op}` returns
`{op, state, verb, request_digest, object?, input?, job?, cleaned_up, receipt?, cleanup?}`, or
`404 not_found`. For a cancel or a delete, `cleaned_up` says whether the job it named has been
cleaned. Their replays return the original receipt unchanged.
`404` means the runner never recorded the operation, and only then may the client resend, with
the same op.

## Capabilities: `GET /v1/jobs/capabilities`

- the protocols, and the routes this runner serves;
- the host: backend, confinement, hypervisor, and whether jobs run in a VM;
- for each limit, its enforcement here (below), plus a default and a maximum for valued limits;
- the profiles, each with its image digest, program table, environment keys, import caps and
  export caps;
- retention, quotas, and the op id rules.

**Limits.** "Host" means the runner or the host kernel enforces it, outside the guest's control.
The core decides from facts the privileged side reports (`hv_priv_facts`), never from backend
names.

| Limit | Valued | Linux KVM (jailer, cgroups) | macOS VZ (sandbox) | process backend (tests) |
|---|---|---|---|---|
| `wall_ms` | default 10 min, max 1 h | host | host | host |
| `mem_mib`, `vcpus` | the build guest's size (default and max) | host | host | unsupported |
| `disk_mib` | default 1024, max 4096 | host | host | unsupported |
| `stdout_bytes`, `stderr_bytes` | 1 MiB | host | host | host |
| `export_bytes` | 64 MiB | host | host | host |
| `vmm_memory`, `vmm_cpu`, `vmm_pids` | mandatory only | host | unsupported (D8) | unsupported |
| `guest_pids` | mandatory only | guest | guest | unsupported |

A limit in `mandatory` must be host-enforced here. A guest-enforced one is never reported as
host.

**Profile `hull-build-test-v1`:**
- the signed build guest image. Its `image.sha256` is the install's pin
  (`vm.build_rootfs_sha256`), advertised from the moment the runner serves. Each job's VM is
  prepared only after the image passed a check against it (docs/runbook.md, "The build image's
  pin"). If the image fails its check, `jobs` is `false` until a restart, new jobs are refused
  (`unsupported_profile`), and a job whose check failed is `aborted` (`image_mismatch` or
  `image_unreadable`: a setup failure on the host). A dev runner without a pin advertises the
  image's digest once it has hashed it, `null` before;
- the program `hull` with exactly `["test","."]` and `["build","."]`;
- environment keys `LANG`, `LC_ALL` and `TZ`;
- an import cap of 256 MiB, 8192 entries and depth 32;
- at most 16 exports.

## Inputs: `POST /v1/inputs`

```json
{"protocol":"hull-vm-jobs/1","op":"forge-p3-input-000001","path":"/home/u/fixture",
 "profile":"hull-build-test-v1","limits":{"wall_ms":300000},"mandatory":["wall_ms"]}
```

The request carries the profile, limits and `mandatory` list of the job it's for, so nothing
is read until that job could be admitted. The checks run in this order, and each one refuses
with no effect:
1. protocol;
2. caller;
3. operation (new and J1 written, a replay, or a conflict);
4. shape (no unknown fields, `path` absolute and clean, limits positive integers, `mandatory` of
   known names);
5. profile;
6. enforceability;
7. ceilings, with defaults filled in;
8. quota (inputs and their bytes, sharing `limits.max_stages_per_user` and
   `max_stage_mib_per_user`, plus at most 2 staging at once).

A refusal after J1 is the operation's recorded outcome.

**Staging.** Only then does the sealed stage worker read the tree as the caller. The reading
(privileged) side enforces the cap, `min(profile import cap, disk_mib)`, along with the entry
and depth caps (D3: the private copy is charged to the job's disk). Going over stops the read
and removes everything staged.

**The receipt** (`200`):
- `input` and its `manifest` digest;
- `files` and `bytes`;
- `profile`, the effective `limits`, `mandatory`, `enforcement` for every limit, and
  `import_cap_bytes`;
- `expires_in_s`, and `cleaned_up: false`.

An input is immutable, private to its caller, and expires after one hour. Job admission will
check steps 1–8 again and refuse a job whose profile or limits differ from its input's binding.

## Jobs

### `POST /v1/jobs`

```json
{"protocol":"hull-vm-jobs/1","op":"forge-p3-job-000001","profile":"hull-build-test-v1",
 "input":"i-9a1b2c3d4e5f","program":"hull","argv":["test","."],"env":{"LANG":"C.UTF-8"},
 "limits":{"wall_ms":300000},"mandatory":["wall_ms"],"on_output_limit":"stop",
 "exports":["app"]}
```

Admission runs these checks, each a refusal with no effect, and all of them before anything is
allocated:
1. protocol, caller, and the operation, as for an input;
2. the shape: no unknown fields (`network` is not a v1 field); `program` and `argv` from the
   profile's table; `env` keys from the profile, each value 1 to 32 characters of
   `A-Za-z0-9._-+/@:`; `on_output_limit` is `"stop"`; at most 16 `exports`, each a relative
   path with no `.` or `..` component;
3. the profile, enforceability and ceilings again (capacity can change after staging);
4. the guest image supports jobs (above);
5. at most one active job per user (`over_quota`);
6. the input exists, belongs to the caller (`not_found` otherwise), and matches its binding
   (`input_binding`);
7. a VM slot, within the host's VM limit (`no_slots`). The slot is taken here.

It answers `202` at J2 and never waits for the job:
`{ok, op, job, state:"admitted", profile, input, program, argv, env, limits, mandatory,
on_output_limit, exports, enforcement}`. A retry with the same op returns the same job.

### Lifecycle and journal

`state/jobs/<id>/job.json` (0600) is written and synced at each step, before it takes effect:

| Point | State | Meaning |
|---|---|---|
| J2 | `admitted`, with the limits and receipt; then the operation is `done` | the job exists |
| J3 | `starting`, with its slot, before the VMM is prepared | a VM may exist |
| J4 | `running`, with the VMM's record (pid and start time) | the VM exists, identified exactly |
| | `exporting` (a job that declared exports and ended on its own) | the outcome is decided; its exports are being collected |
| J5 | terminal, with its outcome and artifacts | the result is recorded |

Between J2 and J3 the runner copies the input into the job's source drive and checks the copy
against the input's manifest (`input_changed` otherwise). It also makes the job's own writable
drive, sized `disk_mib`. The guest copies the source into `/work` on that drive and runs the
program there, so two jobs on one input never share anything writable. The guest's steps are
`guest/build/hull-vm-job.c`. The process backend runs them as `hull-vm-job`, built beside the
runner.

**The guest's command line.** The runner writes the job's part of it, `hullvm.mode=job`,
`hullvm.job=test|build` and one `hullvm.env.<KEY>=<value>` per key set (`jobs.c`,
`job_prep_done`). The guest validates it regardless, without relying on any length limit
upstream of it:
- the init reads `/proc/cmdline` to its end (a short read is not the end; an interrupted read
  is retried). A line it cannot read, or one longer than 4095 bytes, is not used at all:
  neither the init's own settings nor the job steps get any of it. The guest then keeps its
  defaults (run mode), finds no `pkg` drive in a job VM and powers off without a `result.json`
  (`no_result`). An empty line is no job spec either;
- the job steps (`hvj_parse`) refuse, with step `spec`, a line they cannot copy whole (over
  4095 bytes), a second `hullvm.job` (the last one used to win), a repeated or unknown
  `hullvm.env` key, and a value outside `A-Za-z0-9._-+/@:` or over 32 characters. A refusal
  takes nothing from the line.

Neither length limit can be reached through the runner today. `guest_args` is 256 bytes
(`HvVmSpec`), and `job_prep_done` refuses a job whose settings do not fit (`guest_args`); the
longest a job can produce, `build` with all three keys at 32 characters, is 203 bytes. The
drivers add their own console, root device and `hullvm.exit` (under 130 bytes) into a
1024-byte buffer, and a VMM may append its own device arguments. The kernel keeps at most
`COMMAND_LINE_SIZE - 1` bytes of a boot command line, and `COMMAND_LINE_SIZE` is 2048 on both
guest architectures in the pinned kernel, Linux 7.2.15 (`arch/x86/include/asm/setup.h:7`,
`arch/arm64/include/uapi/asm/setup.h:25`). `/proc/cmdline` is that line and a newline
(`fs/proc/cmdline.c`). A bootconfig could add to it (`init/main.c`, `setup_command_line`);
the drivers pass no initrd. The guest's checks do not depend on any of this.

**Outcomes** (the terminal `state`):
- `exited`, with `exit_code`;
- `signalled`, with `signal`;
- `cancelled`;
- `timed_out` (`reason: wall_ms`): the deadline runs from J4 whether or not a client is
  connected;
- `output_limited` (`reason: stdout_bytes` or `stderr_bytes`): a stream passed its cap
  (below, "Output");
- `aborted`, with a `reason`: `runner_restarted`, `runner_shutdown`, `no_result` (the guest
  wrote no complete report), `guest_setup_failed`, or a setup failure on the host;
- `unknown` (`reason: vmm_not_confirmed_gone`), with its slot fenced: never reused until the VMM
  is confirmed gone.

**Which outcome wins.** Three things stop a job from the host: a cancel, the deadline, and
the first byte over an output cap. The runner records exactly one stop, the first on its
event loop, and journals it at once (`stopping`). Whatever follows changes nothing: a later
cancel, a later deadline, the guest's own exit status. If the guest exits before any stop:
- the runner first reads what the guest left in its streams; a byte over a cap there makes
  the outcome `output_limited` (the guest wrote it before it exited);
- otherwise the outcome is the guest's, from `result.json`;
- a cancel that arrives after the guest exited changes nothing.

J5 is written once. Cleanup runs once, however many deletes or expiries reach it, and keeps
the outcome: a cleaned job still reports it. A restart after a stop was journaled, but before
J5, ends the job with that stop (`recovered: true`) once its VMM is confirmed gone.

The exit status comes from `result.json`, which the guest writes atomically as its last act.
It is extracted from the job's drive as the job's slot uid, under a 64 KiB cap, and parsed by
the parse worker, never as root. It is the guest's own report, as untrusted as any guest output.

**A guest setup failure says which step.** With `guest_setup_failed`, the runner's log line
`a job's guest could not set it up` names the step the guest reported: `spec`, `streams`,
`workspace`, `copy`, `fork` or `wait`, or `other` for anything else. For `streams`, the
guest's two stream connects are made once each, with no retry, and the line also says which
stream did not connect (`stdout`, `stderr` or `both`), each connect's errno (0 if it
connected) and how long each connect took in milliseconds. An out-of-range number is logged
as -1. The guest prints the same on its console, and the macOS helper logs there any guest
stream it refused because the runner's listener did not accept, with the errno. This is
diagnostics only: the outcome and the API are unchanged.

When a job ends, its VMM, slot and drives are released. Its journal, output and console log
stay until
the job is deleted, or for one hour (`retention.job_s`), when it is cleaned automatically
(`reason: expired`). An input expires one hour after its last job ends.

### Recovery (§2.1 of the contract)

At startup, before the API serves, every job a previous runner left is ended. None is launched
again. First, before the startup purge and the backend's sweep remove what VMs left, each job
left starting, running or exporting has its VMM reaped by its recorded pid and start time,
and its out drive is kept: the backend moves it back to `jobs/<id>/drives/` once the VMM is
confirmed gone, and only if it is a plain file with one link (`HvKeep`). Then:
- `admitted` (J2, never started): `aborted`, `runner_restarted` (or `cancelled`, if a cancel
  was journaled first);
- `starting` or `running` (J3 or J4): if its VMM could not be confirmed gone, the job is
  `unknown` and its slot fenced. Otherwise the runner looks for `result.json` on the kept
  drive, as the job's slot uid. A complete one establishes the outcome, with
  `recovered: true`. With none, the job is `aborted`, `runner_restarted`;
- `exporting`: as `running`. The guest has already exited, so its result is on the drive,
  and recovery collects the exports again from the start;
- terminal: nothing to do. Leftover drives are reclaimed.

A retry with the job's op returns the same job, and no second VMM starts.

The process backend never moves its drives. Firecracker and VZ move them into the VM's root
(the jail), which the sweep removes, so on those backends the kept drive is what makes a
recovered result possible.

### Output

The guest's program runs with stdin empty and its stdout and stderr on two guest-initiated
streams, to host ports 1101 and 1102 (the guest contract, docs/architecture.md). The bytes are
raw. The runner counts and stores them but never parses them. Each stream goes to its own
spool, `state/jobs/<id>/stdout` and `stderr` (0600, owned by the runner).

**Caps.** Each stream has its own cap, `stdout_bytes` and `stderr_bytes`. They are not shared.
- A stream that reaches its cap exactly keeps all of it.
- The first byte past the cap is not kept, and nor is anything after it. The job is stopped
  (`output_limited`, `reason` naming the stream) and killed. The rest of the stream is read
  to its end and only counted, so the guest never blocks while it is being stopped.
- `truncated` counts the bytes received past the cap before the stream closed. It is at least
  1 when the cap was passed. It is a lower bound of what the program tried to write.

**No reader needed.** The runner reads both streams on its event loop as fast as they arrive,
whether or not a client is reading. Its buffering is one fixed 16 KiB read buffer, and what a
client has not read is the spool, never more than the cap. A slow or absent client never holds
a job up: the job reaches its terminal state on its own.

**Reading by offset.** `GET /v1/jobs/{j}/output/{stdout|stderr}?offset=N&max=M` returns
`{ok, job, stream, offset, next, data, bytes, truncated, complete, state}`:
- `data`: base64 of the kept bytes from `offset`, at most `max` of them (default 64 KiB, at
  most 256 KiB);
- `next`: the offset to resume from (`offset` plus the bytes returned);
- `bytes`: how many bytes the stream has kept so far;
- `complete`: nothing more will be kept (the stream closed, or the job ended).

A spool only grows, and it stays until the job is cleaned up. So a client that resumes at the
`next` it was given gets the following bytes, with no gap and nothing twice, however late it
comes back. Reading an earlier offset again returns the same bytes. An offset past `bytes` is
refused (`bad_offset`), so a gap cannot be asked for. After cleanup the output is gone:
`cursor_expired`.

`GET /v1/jobs/{j}` reports both streams as `output: {stdout: {bytes, truncated}, stderr: {…}}`.
The job's journal keeps the same counts from J5 on.

This route is an addition to the contract. The events carry the same bytes, with the same
per-stream offsets.

### Events

`GET /v1/jobs/{j}/events?after=N&wait_ms=W` returns the events after `seq` N, in order:
`{ok, job, events, next, more, state, final_seq}`.
- `next`: the cursor to send as `after` next time (the last `seq` returned, or N if none).
- `more`: there are events after `next` now that did not fit this reply (at most 512 events,
  and at most 256 KiB of output).
- `final_seq`: the `seq` of the end event once there is one, else `null`.

Event types:

```json
{"seq": 1,  "t_ms": 0,    "type": "state",  "state": "admitted"}
{"seq": 4,  "t_ms": 2215, "type": "output", "fd": 1, "offset": 8192, "data": "<base64>"}
{"seq": 9,  "t_ms": 9800, "type": "end",    "outcome": "exited", "reason": null, "exit_code": 0,
 "signal": null, "recovered": false, "truncated": {"stdout": 0, "stderr": 0}, "final_seq": 9}
```

- **Order:** `seq` starts at 1 and has no gaps. States come in order: `admitted`, `starting`,
  `running`. A job that ends before it starts skips the later ones. The end is the last event
  and there is exactly one. Every output event comes before it. `t_ms` counts from admission.
- **Output:** every byte a stream kept is in exactly one output event, in order. `offset` is
  the byte offset in that stream, the same one `/output/{stream}` uses. Bytes past a cap are
  in no event. Across streams, `seq` is the order in which the host recorded the bytes, not
  the order in which the guest wrote them. Output is collected into events every 100 ms while
  the job runs, at most 64 KiB per event. So the number of events depends on the job's wall
  time and caps, not on how it writes.
- **The end** reports the outcome as `GET /v1/jobs/{j}` does, after J5 is written. **EOF is
  never success:** only the end event, or a terminal state, says how a job ended.

**Waiting.** With `wait_ms` (at most 30000) and no event after N yet, the reply waits. It
returns as soon as there is a new event (output, a state, or the end), or when the wait is
over, with `events: []`. A wait on a job that has ended returns at once. A client that
disconnects changes nothing for the job. The runner holds at most 64 waits at a time. Past that
a request is answered at once, as if `wait_ms` were 0.

**Cursors.** Events are kept until the job is cleaned up. A cursor past the last event is
refused (`bad_cursor`). After cleanup, every cursor gets `cursor_expired`, with `earliest: null`.

**Storage and recovery.** The log is `state/jobs/<id>/events` (0600): one fixed 32-byte record
per event. An output record names its range of the spool and holds no bytes. The runner keeps
it open only while the job can still add events. After a restart, recovery keeps the events
written before the crash. It turns output the spools kept but no event holds yet into events,
then adds the end for the outcome recovery established. A record torn by the crash is dropped,
so seqs stay dense.

The end event's `reason`, `signal` and `recovered` fields and the `bad_cursor` refusal are
additions to the contract's example.

### Artifacts

A job declares up to 16 `exports`, relative paths under `/work`. When its program ends on its
own (`exited` or `signalled`, with no stop recorded), the job enters `exporting`, and the
runner collects them in the order declared:
- **Extraction:** each is read from the job's drive as the job's slot uid, like `result.json`.
  It must be a plain file reached through no link. A link, a directory, a device, or a path
  through a link is `refused` (`not_a_file`). An absent path is `missing`.
- **Cap:** `export_bytes` bounds all the exports together. One that does not fit what is left
  is `refused` (`export_bytes`), and a later one that fits is still exported.
- **Storage:** each exported file is copied into `state/jobs/<id>/artifacts/<index>` (0600,
  the runner's own file, opened without following links) and hashed (SHA-256). The guest's
  file is never served.
- **Outcome:** exporting never changes the outcome. It was decided before `exporting`, and J5
  records it with the artifacts. A cancel during `exporting` changes nothing, because the guest
  has already exited.

A job stopped by the host (`cancelled`, `timed_out`, `output_limited`), or one that ended
without a result (`aborted`), has no artifacts: `artifacts` is `[]`.

`GET /v1/jobs/{j}` lists them as `artifacts: [{name, state, bytes?, sha256?, reason?}]`, one per
declared export, in order. `state` is `exported` (with `bytes` and `sha256`), `missing`, or
`refused` (with `reason`). The list is `[]` until they are collected.

`GET /v1/jobs/{j}/artifacts/{name}` returns the bytes of one exported file, with
`Content-Length`, `X-Hull-VM-SHA256` (equal to the listed `sha256`) and `Content-Type:
application/octet-stream`. `{name}` is the declared export path as a single percent-encoded
path segment (`out%2Freport.json`). Refusals:
- `not_found`: an undeclared or malformed name;
- `not_ready`: the job has not finished exporting;
- `not_exported`: the export is `missing` or `refused`, or the job has no artifacts;
- `artifact_removed`: after cleanup. `DELETE` and expiry remove the artifacts, and the cleanup
  receipt counts them (`artifacts_removed`).

Events: `exporting` is a state event. Every output event comes before it (output read before a
state is always recorded first), and the end follows it.

**Phase C, before real guests export:** the raw ext4 extractor (`debugfs`, Firecracker and VZ)
refuses links, directories and devices the way the process backend does, and quotes paths
(`disk_ext4.c`, the unit test `ext4.extract_refuses_links_dirs_and_devices`). It also puts the
drive back in the jail after each extraction, so a job's result and then each export can be
read from it.

The `{name}` encoding, the per-export `state`, and the refusal reasons are additions to the
contract.

### Other routes

- `GET /v1/jobs/{j}`: `{ok, job, op, state, terminal, profile, input, program, argv, env,
  limits, mandatory, exports, enforcement, reason, exit_code, signal, recovered, admitted_at,
  started_at, ended_at, elapsed_ms?, output, events, final_seq, artifacts, cleaned_up, cleanup?}`
  (`artifacts`: above, "Artifacts")
  (`events`: how many there are; `final_seq`: the end's seq, or `null`), or `404 not_found` for
  an unknown or foreign job.
- `POST /v1/jobs/{j}/cancel`, body `{protocol, op}`: records intent and answers `202`
  (`cancel: requested`, or `already_terminal`). The outcome is the job's terminal state.
- `DELETE /v1/jobs/{j}`, body `{protocol, op}`: cancels a job that has not ended, removes its
  files and answers `200` once all of them are gone:
  `{ok, op, job, state, cleanup:{reason, vm, slot, drives_removed, bytes_reclaimed,
  artifacts_removed, at}}`.
  `bytes_reclaimed` counts what the runner removed from the job's directory. A repeated delete
  returns the same receipt. The journal stays, with the receipt, for 24 hours. The job's
  admission record gains the same `cleanup` and `cleaned_up: true`.

The verb of a cancel or a delete includes the job id (`DELETE /v1/jobs/j-…`), so one op cannot
name two jobs.

## Tests

- `runner/tests/e2e_process.sh`, section "hull-vm-jobs/1":
  - protocol refusals;
  - capabilities on the process backend;
  - replay of a canonically equal body;
  - `op_conflict`;
  - every refusal recorded and replayed;
  - the import cap stopping the read;
  - a runner killed between J1 and J2, with the dev-only test hook
    `HULL_VM_TEST_INPUT_HOLD_S`, which is refused in system mode.
- `runner/tests/e2e_process.sh`, section "jobs":
  - every refusal before allocation (binding, argv, env, exports, `network`, an unknown input);
  - `hull test .` and `hull build .` as independent jobs on one input, with the input
    unchanged; a failing program's exit status;
  - one VMM start per job, counted;
  - replay, `op_conflict`, and the operation lookup;
  - delete with a receipt, its replay, and the admission record's `cleaned_up`;
  - one active job per user, cancel with no orphan, the deadline, and delete of a running job;
  - crash window (a) and (b), with `HULL_VM_TEST_JOB_HOLD_S` (a test hook; in system mode only the qualification drop-in sets it)
    holding J5. In each, a retry with the same op returns the same job and no second VMM
    starts. In (b), a cancel after the guest exited leaves the outcome `exited`.
- `runner/tests/e2e_process.sh`, section "job output":
  - exactly at both caps: everything kept, the job's own outcome, read after it ended with no
    reader attached while it ran;
  - one byte over stdout's cap: `output_limited`, exactly the cap kept, the rest counted; the
    outcome kept through cleanup; `cursor_expired` after it;
  - over stderr's cap while the job would go on: stopped at once, stdout intact, nothing left
    running;
  - a reader resuming at each `next` while the job writes in pieces gets the whole output with
    no gap or duplicate; a re-read at an earlier offset returns the same bytes; `bad_offset`,
    `bad_query`, an unknown stream;
  - races: cancel first (`cancelled`); the output limit first, then a cancel (`output_limited`,
    stable); the guest exiting with the excess still unread (`output_limited`). Each with one
    J5 and at most one cleanup, counted in the runner's log.
- `runner/tests/e2e_process.sh`, section "job events":
  - a job that ended, read from 0: the states in order, its output, one end at `final_seq`;
    seqs dense; offsets contiguous per stream; the output exactly what each stream kept;
  - `final_seq` on `GET /v1/jobs/{j}`; a wait after the end returns at once; `bad_cursor`,
    `bad_query`, and `cursor_expired` after cleanup;
  - an `output_limited` end, with exactly the cap in its events;
  - 600000 bytes over several replies, with no gap or duplicate and no event over 64 KiB;
  - long-poll: a client that hangs up does not cancel the job; a wait with nothing new
    returns empty when it is over; a waiting client gets output as it arrives, and is woken by
    the end;
  - the same cursor returns the same events while they are kept; the events' bytes equal the
    output route's, and the end equals the job's status;
  - 70 waits on a running job: 64 held and 6 answered at once; status and cancel unaffected;
    the end wakes all 64;
  - 20 more finished jobs leave the runner's descriptor count unchanged (a regression control:
    resources follow active jobs and requests, never finished ones);
  - crash windows (a), (b) and (c): the events written before the crash stay, and recovery ends
    them (`aborted` in (a); in (b), the output and `exited`, `recovered`). After two more
    restarts, one of them a crash, the events are the same: nothing is added twice.
- `runner/tests/e2e_process.sh`, section "artifacts":
  - plain files exported with their bytes and SHA-256; an absent one `missing`; a link, a
    directory, a path through a link to a directory inside `/work`, and one to `/etc`:
    `refused`;
  - the route's bytes, `Content-Length` and `X-Hull-VM-SHA256`; a binary intact; `not_exported`
    and `not_found`;
  - `exporting` in the events, before the end;
  - delete removes them (`artifacts_removed`), then `artifact_removed`;
  - `export_bytes` over all the exports, in order (kept, refused, kept), with the outcome
    unchanged;
  - none for a cancelled or an `output_limited` job;
  - crash window (b) collects the exports in recovery. Crash window (c), with
    `HULL_VM_TEST_EXPORT_HOLD_S` (as `HULL_VM_TEST_JOB_HOLD_S`) holding a job in
    `exporting`: `exited`, `recovered`, its export collected by recovery, and `exporting` then
    the end in its events.
- `runner/tests/e2e_process.sh`, section "operation lifecycle, historical recovery and quota bounds (#76)":
  - `DELETE /v1/jobs/{j}` and `POST /v1/jobs` record expiration after `RECORD_KEEP_S` (using dev-only `HULL_VM_TEST_OPS_PER_USER` and `HULL_VM_TEST_RECORD_KEEP_S`, both refused in system mode), with idempotent replay before expiration;
  - `POST /v1/jobs/{j}/cancel` stays uncleaned while its job exists and expires only after job cleanup + retention;
  - recovered pending cancel across restart, historical leaked `DELETE`/`cancel` reconciliation, mid-reconciliation crash idempotence, and startup reaping of already-expired historical records;
  - worst-case multi-job obligation saturation (`1` input + `2` uncleaned terminal jobs + `1` active job => `ops=4, obligations=4, limit=8`), unauthorized/unknown `DELETE` refused (`not_found`) with zero slot consumption, all 3 jobs retiring cleanly with 4 distinct durable receipts (`5/8..8/8`), hard ceiling (`8/8`) bounding new ops while replay still succeeds, and persistence-failure rollback when `ops/<uid>` is unwritable;
  - concurrent pending admission across a GC tick, and bounded operation-record consumption across repeated live job lifecycles.
- `runner/tests/test_units.c` (`jobs.*`, `op_lifecycle.*`, `spool.*`, `evlog.*`): the canonical form, limit
  names, enforcement by host facts, admission's refusals, the guest's reading of its command
  line (every line the runner writes for a job, after each driver's arguments; duplicates;
  exactly 4095 bytes and one more; the read to the end in short pieces, interrupted by a
  signal, and failing), the spool's cap (exactly the cap, one byte over, far over, a writer still connected, an
  existing file refused), and the event log (dense seqs, a torn tail dropped, nothing after the
  end, an existing file refused on create).
- `runner/tests/e2e_kvm.sh`, section "guest jobs", the same steps in a real job guest on
  Firecracker and on VZ (the image's job mode):
  - capabilities: jobs in a guest VM, the build image by digest, guest RAM host-enforced;
  - `hull test .` exits 0, its stdout (`3/3 tests passed`) over the guest's vsock stream, and
    its events (dense seqs, its states, output, one end);
  - `hull build .` exits 0 with `app` exported from the guest's ext4 drive, and the artifact
    route serves that ELF with the SHA-256 the job lists;
  - an 8-byte output cap: `output_limited`, exactly the cap kept;
  - a cancel while the guest runs: `cancelled`;
  - no VMM and no VM root (jail or VZ work directory) left afterwards.
  With `CRASH=1`, the runner is also SIGKILLed with a job held after its guest exited, before
  J5 and while exporting. Each job must be recovered from its kept out drive, on every target.
- **Not covered by the process backend:** another uid. Dev mode serves a single uid, so that
  waits for the system-mode suites.
