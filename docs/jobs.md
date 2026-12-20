# Guest jobs: `hull-vm-jobs/1`

Disposable, offline guest jobs for Hull Forge: stage a tree once, run fixed Hull subcommands in
their own VMs over private copies of it, collect declared artifacts, and clean up with a
receipt. The contract was agreed with Forge on 2026-12-19 (decisions D1–D8). This page is the
reference for what the runner implements. The routes sit beside `/v1/runs`, which is unchanged.

**Status.** Implemented:
- capability discovery;
- operation records with replay, conflict and recovery from a crash before admission;
- inputs, with every check that runs before staging;
- jobs on the process backend: admission, the J2–J5 journal and its recovery, the deadline,
  cancel, and delete with a cleanup receipt (below);
- stdout and stderr as two capped streams, read by byte offset (below, "Output").

Not yet:
- events with cursors, exports and `GET /v1/jobs/{j}/artifacts/{name}`. Until then
  `artifacts` is empty;
- the guest init's job mode (phase C). Until the signed images have it, hosts that boot real
  guests (KVM, VZ) refuse `POST /v1/jobs` with `unsupported_profile`, and capabilities say
  `"jobs": false` on the profile.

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
| `limit_over_ceiling` | a requested limit above the profile's or host's maximum: a distinct reason, never folded into another (an addition to the agreed list, for Forge to acknowledge) |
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

Records live in `state/ops/<uid>/<op>.json` (0600). Each caller may hold at most 1024.

**At startup, before the API serves:**
- a `pending` record becomes `failed` (`runner_restarted_before_admission`), and anything it
  began is removed. The exception is a record whose job exists: J2 wrote the job before the
  operation, so the operation becomes `done` with the job's receipt. A pending cancel or delete
  finishes against its job, which recovery has ended by then;
- inputs don't survive a restart, so a `done` input's record keeps its receipt and gains
  `cleanup: {"reason":"runner_restarted"}`.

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
- the signed build guest image;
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
| J5 | terminal, with its outcome | the result is recorded |

Between J2 and J3 the runner copies the input into the job's source drive and checks the copy
against the input's manifest (`input_changed` otherwise). It also makes the job's own writable
drive, sized `disk_mib`. The guest copies the source into `/work` on that drive and runs the
program there, so two jobs on one input never share anything writable. The guest's steps are
`guest/build/hull-vm-job.c`. The process backend runs them as `hull-vm-job`, built beside the
runner.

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

When a job ends, its VMM, slot and drives are released. Its journal, output and console log
stay until
the job is deleted, or for one hour (`retention.job_s`), when it is cleaned automatically
(`reason: expired`). An input expires one hour after its last job ends.

### Recovery (§2.1 of the contract)

At startup, before the API serves, every job a previous runner left is ended. None is launched
again:
- `admitted` (J2, never started): `aborted`, `runner_restarted` (or `cancelled`, if a cancel
  was journaled first);
- `starting` or `running` (J3 or J4): the VMM is reaped by its recorded pid and start time
  (the startup sweep has already ended every VMM it could find). If that cannot be confirmed,
  the job is `unknown` and its slot fenced. Otherwise the runner looks for `result.json` on the
  job's drive, as the job's slot uid. A complete one establishes the outcome, with
  `recovered: true`. With none, the job is `aborted`, `runner_restarted`;
- terminal: nothing to do. Leftover drives are reclaimed.

A retry with the job's op returns the same job, and no second VMM starts.

**Known gap, KVM (phase C):** the Firecracker backend moves a VM's drives into its jail, and
the startup sweep removes jails. So on KVM a job that wrote its result before the crash is
reported `aborted`, not `recovered`. Keeping the out drive through recovery is part of phase C.
The process backend keeps its drives, and both variants are tested there.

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

This route is an addition to the contract. The events (next change) will carry the same bytes,
with the same per-stream offsets.

### Other routes

- `GET /v1/jobs/{j}`: `{ok, job, op, state, terminal, profile, input, program, argv, env,
  limits, mandatory, exports, enforcement, reason, exit_code, signal, recovered, admitted_at,
  started_at, ended_at, elapsed_ms?, output, artifacts, cleaned_up, cleanup?}`, or `404 not_found` for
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
  - crash window (a) and (b), with `HULL_VM_TEST_JOB_HOLD_S` (dev only, refused in system mode)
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
- `runner/tests/test_units.c` (`jobs.*`, `spool.*`): the canonical form, limit names,
  enforcement by host facts, admission's refusals, the guest's reading of its command line,
  and the spool's cap (exactly the cap, one byte over, far over, a writer still connected, an
  existing file refused).
- **Not covered by the process backend:** another uid. Dev mode serves a single uid, so that
  waits for the system-mode suites.
