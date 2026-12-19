# Guest jobs: `hull-vm-jobs/1`

Disposable, offline guest jobs for Hull Forge: stage a tree once, run fixed Hull subcommands in
their own VMs over private copies of it, collect declared artifacts, and clean up with a
receipt. The contract was agreed with Forge on 2026-12-19 (decisions D1–D8). This page is the
reference for what the runner implements. The routes sit beside `/v1/runs`, which is unchanged.

**Status.** Implemented:
- capability discovery;
- operation records with replay, conflict and recovery from a crash before admission;
- inputs, with every check that runs before staging.

Not yet:
- `POST /v1/jobs` and the other job routes;
- the guest's job mode;
- events, exports, cancel, and delete with a receipt.

Until those land, capabilities list only the routes that exist.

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

Records live in `state/ops/<uid>/<op>.json` (0600). Each caller may hold at most 1024.

**At startup, before the API serves:**
- a `pending` record becomes `failed` (`runner_restarted_before_admission`), and anything it
  began is removed;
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
`{op, state, verb, request_digest, object?, input?, cleaned_up, receipt?, cleanup?}`, or
`404 not_found`.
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
- `runner/tests/test_units.c` (`jobs.*`): the canonical form, limit names, enforcement by host
  facts, and admission's refusals.
- **Not covered by the process backend:** another uid. Dev mode serves a single uid, so that
  waits for the system-mode suites.
