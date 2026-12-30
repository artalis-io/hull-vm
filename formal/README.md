# Formal checks

These are bounded proofs of specific properties of hull-vm's C code, run by `tools/formal.py`
(`make -C runner formal-check`). Each proof is evidence for its stated property within its stated
bound, and nothing more. None of this is a build or runtime dependency.

The layout is the same as in the sibling projects. There is one directory per area:

| File | What it is |
|---|---|
| `harness.c` | Includes the production `.c` file **unchanged**. One entry function per check. The header comment states each property, every stub's contract and the bounds. The libc models come from the shared library in `models/` ("Assumptions: models"). |
| `checks.json` | CBMC flags, the checks (entry, string length `length`, optional `unwind`, `unwindset`, `flags`, `defines` for the check's own build of the harness, and `expect`: `reachable` for a witness, `covered` for a coverage check) and **mutants**: one-line edits to a copy of the sources, each of which must make its named check fail. A check that no mutant fails proves less than it seems to. |
| `source-map.json` | The reviewed SHA-256 of each source file the area stands for, which includes every repository file the harness is built from (headers too), and the list of review entries that accepted those pins. Any change to those files fails CI and the run until someone reconciles the harness and runs `tools/formal_pins.py review` ("Pins" below). |

`known-defects/` holds reproductions of known defects of the pinned CBMC, each classified in `defects.json` with the verdicts it gives today. `tools/formal.py` runs them before any area and fails if a verdict changes or the pin moves ("Known tool issues").

`tools.json` pins each tool by version and SHA-256. Only CBMC is pinned today. Lean or TLA+
areas, if added, belong in this tree and get pinned here.

## Areas

| Area | Source | Property | Bound |
|---|---|---|---|
| `parse-worker` | `runner/src/parse_worker.c` | The summary the sealed worker hands to the root runner:<br>• `plain` accepts exactly NUL-terminated strings within their limit;<br>• `names_ok` accepts exactly non-empty, bounded, NUL-free keys;<br>• `count_nodes` returns exactly the node budget left, or 0 for too many nodes (one check per root kind; **provisional**, see "Known tool issues");<br>• `kv_scalar` writes a string only for a checked JSON string.<br>Memory safety throughout. | Strings of 4 bytes. Trees of depth ≤ 1 with ≤ 2 children. 5 mutants. |
| `guest-args` | `guest/init/hull-vm-init.c` (`num`, `parse_cmdline`) | How PID 1 of every guest parses the `hullvm.*` boot arguments:<br>• `num` takes only a whole decimal string, and only within its range;<br>• for any line, every setting stays in its domain (port 1–65535, input 0–1, exit reboot or power-off, mode terminated, …);<br>• real values are taken and bad ones refused.<br>Memory safety throughout. Not covered: `read_cmdline` (its 4 KiB buffer is beyond CBMC); review and every KVM boot cover it. | `num`: any 6-byte string. Any 8-byte line. `hullvm.<key>=` plus any 4 bytes, for each of the 8 keys. 5 mutants. |
| `drive-label` | `guest/init/hull-vm-init.c` (`find_label`) | How every guest finds its drives by ext4 label:<br>• the result, `errno` and `/dev/<name>` are exactly as specified for any name, open or read outcome, magic and volume name;<br>• `.*`, `loop*` and `ram*` are skipped;<br>• every fd and the directory are closed.<br>Memory safety throughout. **Not covered: two or more devices, where uniqueness (`EEXIST`) lives.** See "Known tool issues". | 0 or 1 devices, names of 4 bytes, any 16-byte volume name. 4 mutants. |
| `admission` | `runner/src/admission.c` | The runner's admission accounting:<br>• runs check the owner's limit first, then the host's;<br>• builds check the host's limit first, then the owner's build limit;<br>• `hv_inflight_add` changes exactly one entry, and a refused add (a full table) changes nothing;<br>• across any lifecycle, each owner's count equals its outstanding acquisitions, and everything is free once each is released once;<br>• `hv_limit_enforcement` is exactly its table for any host facts;<br>• `hv_admit_limits` (hull-vm-jobs/1 A1): a mandatory limit the host does not enforce is refused as `limit_not_enforceable` before any ceiling is looked at, naming the lowest such limit, with `eff` untouched; else a requested value outside 1..max is refused as `limit_over_ceiling`, naming the lowest; else every valued limit is the requested value or the table's default.<br>Memory safety throughout. | Any ints for the decisions; any int64 values, any table and any facts for the limits. The whole 64-entry table for single steps. 3 owners and 6 operations for the lifecycle. 16 mutants. |
| `slots` | `runner/src/slots.c` | The VM slot table and the production release decisions:<br>• exact allocation and release;<br>• no two holders share a slot;<br>• **a slot held by a live VMM is never free or held by another run**;<br>• **no leak at any quiescent state**;<br>• both orders (finalize then exit, exit then finalize) reach reuse of the released slot (witnesses).<br>Memory safety throughout. | 4-entry table for single steps. 1–2 slots, 3 runs and 8 events for the lifecycle. 8 mutants. |
| `ledger` | `formal/ledger/model.c`: **an abstract model of the slot-ledger protocol, not production code** (docs/proposals/2026-12-30-slot-ledger.md §11) | A protocol proof, with every provider adversarial (durable writes with unknown durability, fork, kill, the parse worker, each evidence step, the quiet and quiescence checks), crashes anywhere, migration, rollback, a pre-ledger runner, reboots and records deleted or corrupted while the runner is down:<br>• P1 authorization only with a durable launched record, never during reclamation;<br>• P2 one live process per slot;<br>• P3 a slot with a live process is never allocatable;<br>• P4 an allocatable slot has a durable released record of its generation;<br>• P5 stale completions discarded;<br>• P6 recovery idempotent;<br>• P7 admission only under `max_runs` and `vm.slots`, not draining, marker initialized;<br>• P8 release only after the ordered evidence steps succeeded;<br>• P9 initialized implies a record for every slot;<br>• P10 no forged parse-worker answer accepted;<br>• P11 rollback only stopped, all released and quiet;<br>• both a crash-reclaim-reuse and a migration-release path reachable (witnesses).<br>It does **not** prove filesystem durability, launchd or Virtualization.framework behaviour, or the C implementation: the implementation-level proofs come with the runtime PR. | 2 slots, 2 processes per slot, 8 events (safety), 6 then two recoveries (idempotence); scripted witnesses. 21 mutants. |
| `hvj-parse` | `guest/build/hull-vm-job.c` (`hvj_parse`, `hvj_value_ok`, `hvj_fits`) | How the job guest reads `hullvm.job` and `hullvm.env.*` (F3). **Not fully verified.** Each property below holds only at the bound it names. Beyond those bounds there is an argument, not a proof (`docs/audits/2026-12-30-hvj-parse.md`).<br>**At the production copy (4096 bytes), on fixed lines:**<br>• NULL and `""` are refused;<br>• lines of 4094 and 4095 bytes are accepted with their values;<br>• lines of 4096 and 4097 bytes are refused, even when their first 4095 bytes are valid;<br>• all three keys are taken;<br>• a repeated `LC_ALL` or `TZ` is refused;<br>• every refusal leaves `*s` cleared.<br>**At a 66-byte copy (`HVJ_VERIFY`), over all inputs of the constructions:**<br>• the result, the job and every value are those of an independent specification (`spec.h`): accepted exactly when it accepts;<br>• `*s` is defined on every return, and all zero on every refusal (#72);<br>• an accepted value is valid;<br>• a repeated `LANG` is refused;<br>• a second `hullvm.job` is refused, whatever either value (#72);<br>• 32 bytes is the longest value;<br>• every line of 66 bytes or more is refused;<br>• the boundary at 65/66 bytes;<br>• `hvj_fits(r, size)` is exactly `0 <= r < size` for any `int` and any size: the negative branch, which `hvj_parse` cannot reach through the snprintf model.<br>Memory safety throughout. **CBMC fault: the symbolic checks exclude `LC_ALL` and `TZ`** ("Known tool issues"). | 4096: 7 fixed lines. 66: any 12 bytes, and structured lines with 2–8 arbitrary bytes (33 from the value set), 68 for `check_long`; any `int` and size for `check_fits`; 32 or 33 value bytes for `check_value_ok`. 7 witnesses, 8 coverage checks, 17 mutants. |
| `slots` | `runner/src/slots.c` | When a run ends its slot hold (the slot ledger allocates and releases slots: `ledger`, `ledger-core`), with the ledger as a ghost:<br>• **no hold ends while its VMM is alive**, and a run whose VMM is alive still holds its slot;<br>• each hold ends at most once; no two runs hold one slot;<br>• **no leak and no fence at any quiescent state**;<br>• both orders (finalize then exit, exit then finalize) reach reuse of the slot (witnesses).<br>Memory safety throughout. | 1–2 slots, 3 runs and 8 events. 4 mutants (ending the hold at exit before finalize is not one: on_vm_exit then finalizes in the same step). |
| `ledger-core` | `runner/src/ledger.c` (the slot ledger's pure core) | Implementation-level, the production file unchanged:<br>• `hv_ledger_step` allows exactly the ten transitions of the proposal's §4, sets nothing otherwise, and only releasing reaches released;<br>• `hv_ledger_allocatable` is true for released only;<br>• `hv_ledger_rec_valid` accepts exactly the records meeting §3.2's specification, written independently in the harness (sound and complete);<br>• the 512-byte path bound.<br>Memory safety throughout. **Not covered:** the encoder and `hv_ledger_accept`, which use `snprintf` (unconstrained in CBMC 6.11.0) until the validated model lands; unit tests cover them. | Any value for every number and enum; any 32- and 36-byte generation and boot id; owner ids and paths of any 4 bytes; fixed 512- and 513-byte paths. 15 mutants. Dropping `launched` from the unowned-state check is not a mutant: a launched record always has a process, and the unowned branch refuses any process, so that line is a second guard and the mutated validator accepts the same records. |

Target 5 (admission and slot accounting) checks the production functions. Each was extracted from
`manager.c` in its own reviewed and qualified refactor: #1, #3, #4 and #5.

## Bounds

Each proof holds only within these bounds.

| Area | Strings | Structures | Loops |
|---|---|---|---|
| `parse-worker` | 4 bytes (`plain`, `names_ok`, `kv_scalar`); 2 bytes (`count_nodes`) | JSON trees of depth ≤ 1, each node with ≤ 2 children | unwind length + 2; `count_nodes` recursion depth 2, proven enough |
| `guest-args` | `num`: any 6-byte string, any range within `int`. Lines: any 8 bytes; `hullvm.<key>=` plus any 4 bytes (not NUL), for each of the 8 keys; one fixed line | ≤ 4 tokens per line, proven enough | unwind 8 to 28 per check |
| `drive-label` | names of 4 bytes; volume names of 16 bytes (any) | 0 or 1 devices | unwind 18 |
| `admission` | — (any ints) | the whole 64-entry table (single steps); 3 owners, 6 operations (lifecycle) | unwind 2 (decisions), 66 (table) |
| `slots` | — | 4 entries (single steps); 1–2 slots, 3 holders, 8 operations; 3 runs, 8 events (release lifecycle) | unwind 6 to 10 |
| `ledger` | — | 2 slots, 2 process entries per slot; any 8 events (`check_safety`), any 6 then two recoveries (`check_recovery_idempotent`); witnesses scripted | unwind 10 (safety), 8 (idempotence), 6 (witnesses) |
| `hvj-parse` | Copy of 4096 bytes: 7 fixed lines (NULL, `""`, 4094–4097 bytes, every key, repeated keys). Copy of 66 bytes: any 12 bytes; `hullvm.job=` + any 6; `hullvm.job=build hullvm.env.LANG=` + any 4; `hullvm.job=test hullvm.env.` + any 8; two `LANG` values of 2 bytes each; two job values of 5 bytes each; values of 31–33 bytes from a 16-byte set; a 63-byte valid line + any 4; any 68 bytes with no NUL in the first 66. **No line with an `LC_ALL=` or `TZ=` token** in the 66-byte checks. | ≤ 6 tokens per line (`hvj_parse.1`, proven enough) | unwind 14 to 70 (line length + 2); 4100 at 4096 |
| `slots` | — | 1–2 slots, 3 runs, 8 events (release lifecycle) | unwind 10 |
| `ledger-core` | owner id and cgroup path: any 4 bytes; generation 32, boot id 36 (any bytes); 512 and 513 (fixed) | one record | unwind 12 (step), 515 (paths) |

`admission` runs with `--sat-solver cadical` (CaDiCaL, built into the pinned CBMC 6.11.0). It is the same formula and the same verdicts; only the SAT back end differs. With the default MiniSat, `check_inflight_add` took 27 minutes to prove on the x86_64 qualification host, and one mutant (`add-matches-free-entry`) did not finish within the one-hour limit. With CaDiCaL, the proof takes about 4 minutes and the mutant is refuted in seconds.

## Outside the bounded proofs

These are covered by tests instead:

| What | Why it is outside | Covered by |
|---|---|---|
| `read_cmdline` (open `/proc/cmdline`, `hvj_read_all` to the end, then `parse_cmdline` only on a whole line of ≤ 4095 bytes) | Its 4 KiB buffer exhausts CBMC (103 GB) even on a fixed line | Unit tests of `hvj_read_all` (exact fit, one byte over, short reads, a signal, read errors) and every boot in the KVM acceptance suite |
| Duplicate-label refusal (`find_label` with two or more devices: `EEXIST`) | CBMC 6.11.0 is unsound there (see below) | The KVM regression test `DUP_LABEL=1` (`runner/tests/e2e_kvm.sh`): a run with two drives labelled `data` must be refused with `EEXIST` |
| The ledger's duplicate-generation fence (two records with one generation: both fenced) | The model draws generations from a counter (the assumption that `getentropy` never repeats one), so a duplicate never arises and no check can depend on the fence | The runtime PR's unit tests, and the implementation-level proof of reconstruction |
| `hvj_parse` on symbolic lines with the production 4096-byte copy | Out of memory beyond 4 bytes of input (`docs/audits/2026-12-30-hvj-parse.md`) | The 66-byte proofs, the generalization argument (the audit), and the native test `runner/tests/test_hvj.c` and fuzzer `runner/fuzz/fuzz_hvj.c` at 4096 bytes, against the same specification |
| `hvj_parse` with `LC_ALL` or `TZ` on symbolic lines | CBMC 6.11.0 drops the value's write ([diffblue/cbmc#9925](https://github.com/diffblue/cbmc/issues/9925), see below) | The fixed lines `real_env_keys` and `real_dup_env` at 4096; the native test and fuzzer |

## Lifecycle assumptions (target 5)

Two kinds of property here hold only under an assumption about `manager.c` that the harness does
not check. Each harness header states its assumption in full.

| Area | Assumption | How it was established |
|---|---|---|
| `admission` | Each table's owner releases each successful in-flight acquisition exactly once, and releases nothing it did not acquire. `manager.c` staging: suspend failure, submit failure or `stage_done`; building: submit failure, `build_fail` or the success path. `jobs.c` input staging (its own table): suspend failure, submit failure or `input_done`. | Review of every acquire and release site (#1; re-checked with `jobs.c` at `34c097b`). `source-map.json` pins `manager.c` and `jobs.c`. |
| `slots` (holds) | Builds and jobs end their holds once, only after the VMM was reaped or never started; an earlier end cannot free the slot (the ledger fences it on evidence). | Review on the slot-ledger branch (harness header): `build_cleanup_vm`; `h_jobs`, `job_finish`, `hv_jobs_shutdown` and recovery (the hold restored from the journal, extraction only while the ledger names that generation). |
| `slots` (release) | `vm_gone` is set only when no VMM process is alive. | An audit of every production site (harness header): `on_vm_exit`; launch failures before `be->start`; `be->start` failing, which happens only before or at `fork` in all three backends. **Shutdown is outside the claim:** it sets `vm_gone` after a bounded wait; the ledger then releases the slot only on evidence, and a restarted runner settles every outstanding slot on evidence before serving. Re-checked at `34c097b`, with jobs: a job's slot is freed only before its VMM starts, after the start fails, or after its exit is seen; a VMM not confirmed gone at recovery keeps its slot fenced. `source-map.json` pins `manager.c`, `jobs.c` and the backends, so a change there needs the audit again. |

**Event-loop ownership.** Neither the in-flight counters nor the slot table is synchronized. Every
caller runs on the manager's event loop thread. The sequential harnesses are therefore the only
interleavings that exist.

**Liveness.** Not claimed: that a VMM eventually exits, or that its exit event is delivered.
`slots`' no-leak property holds at every quiescent state reached, once those events have occurred.

**Witnesses** (`"expect": "reachable"` in `checks.json`) must be refuted by CBMC: exactly one
failed property, the witness's own assertion. That shows the scenario is reached within the bound,
so the safety checks are not vacuous for it.

## Evidence: manual runs, not CI

CI does not run these checks. They take minutes and up to 9 GB per check, and the pinned CBMC is
a Linux x86-64 build. A run is manual, and its record names:
- the exact tree;
- the CBMC version;
- the host;
- every check's property count;
- every mutant's result.

Records are kept apart from CI results in `docs/qualification.md`, and are only valid for the
tree they name.

CI does run the libc models' differential test against glibc 2.39 (the `libc-models` job,
`formal/models/difftest.sh`; "Assumptions: models"), and with it the glibc half of the
built-in models' properties (`formal/models/builtins/props.c`). It takes under a minute and
runs no proof.

## Pins

CI runs `tools/formal_pins.py check` (the `formal-pins` job). It runs no proof and takes under a
second. It fails, naming the area and the file, when:
- a pinned file is missing or has changed (a stale pin);
- an area has no readable `source-map.json`, or pins nothing;
- the harness is built from a repository file (source or header) the area does not pin, directly
  or through another file's `#include`;
- an area's pins are not those of its last review entry (pins edited by hand), or an entry has
  no note or does not name a file whose pin it changes.

Nothing refreshes pins automatically. After a pinned source changes:
1. Reconcile the area. Check that the harness's stated assumptions and stubs still describe the
   changed code, and that the properties still say what the code must do. Change the harness if
   they don't.
2. Run `tools/formal_pins.py review AREA --note "..."`. This re-pins that one area and records a
   dated review entry. The note must name every file whose pin changes.
3. Run the proofs (`tools/formal.py`, below) before the result counts as evidence. The pin check
   says only that a review was recorded, not that the proofs hold.

Every repository file a harness is built from is pinned: sources and headers, quoted or
`<angled>`, vendored ones (Keel's and Hull's headers) included. This is the cost of failing closed:
most runner work touches `hv.h`, and each such change needs a recorded review of the areas that
include it. The shared libc models (`formal/models/`, included by a relative path) are pinned in
every area that includes them, so a model change needs each of those areas reviewed and proved
again. The closure ignores the preprocessor, so it over-approximates: a header included only
under an `#if` that the proof build does not take is still pinned. System headers (libc, and
CBMC's own library models) are outside the pins. The pinned CBMC (`tools.json`) stands for them.

A review entry is a record, not a proof that the reconciliation happened. The check makes
skipping one visible. Pins that differ from the last entry fail. An entry that changes a pin
without naming the file fails, and a directory path ending in `/` names a vendored tree. On a
pull request, CI also refuses any change to entries the base branch already had (`--base`), so a
past entry cannot be rewritten to cover a new pin.

`python3 tools/tests/test_formal_pins.py` tests each failure mode on a throwaway tree.

## Running

```sh
python3 tools/formal.py --fetch ~/formal-tools     # pinned CBMC .deb, SHA-256 checked; prints HV_CBMC=
HV_CBMC=~/formal-tools/cbmc/usr/bin/cbmc make -C runner formal-check
```

The pinned build is for Linux x86-64. The report goes to `runner/build/<platform>/formal/report.json`,
with one log per CBMC command.

## Assumptions: models

Every stub is an assumption. A wrong stub proves the wrong thing. **Each area's guarantees are
therefore conditional on the fidelity of its models:** a result holds within its bound, and
only as far as the models below match what the production code really calls (the guest's
glibc 2.39, Hull's library, the kernel) on the inputs involved. A proof does not check its
models. The differential test below checks the libc models against glibc, but over bounded
inputs, so it raises confidence and is not a proof of equivalence.

| Area | Hand-written models | CBMC's own library models it also relies on (`models/builtins/inventory.sh`) |
|---|---|---|
| `guest-args` | `strtol` (`__isoc23_strtol`), `strtok`, `snprintf` `"%s"` | `strchr`, `strcmp`, `strncmp` (the `parse_cmdline` checks); `strlen` (`check_num`'s harness); `__errno_location` |
| `drive-label` | `snprintf` text plus `%s`, `strncmp`; the filesystem (`opendir`, `readdir`, `closedir`, `open`, `pread`, `close`) | `memcpy`, `strcmp`, `__errno_location` |
| `admission` | `hv_err_set` | `strcmp` (`check_admit_limits`'s harness) |
| `parse-worker` | `sh_json_type`, `sh_json_write_kv_string`, `sh_json_write_kv_null` | `strlen` (`plain()`: `check_plain`, `check_names_ok`, `check_kv_scalar`) |
| `slots` | none | none |
| `hvj-parse` | `strtok_r`, `snprintf` `"%s"` | `strncmp`, `strcmp`, `strchr`, `strlen`, `memset` |

A function with no model at all fails its check, because CBMC reports `no-body`. So a missing
model cannot pass unnoticed. CBMC 6.11.0's own `snprintf` is unconstrained (its output and
return value are arbitrary), and it has no `strtok_r` at all. A proof that needs either uses the
models here, not CBMC's.

### The shared libc models (`formal/models/`)

The libc models live in one library, `libc_models.c`. A harness selects the ones it uses
(`HVM_MODEL_*`, see `libc_models.h`) and includes the library after the production file. Only
the selected models are compiled. `source-map.json` pins the library in each area that includes
it, so a change to a model needs that area reviewed and proved again. Each model asserts the
subset it supports. A call outside that subset fails the check; it does not prove something
about a function glibc does not have.

| Model | Contract and preconditions | Semantics | Unsupported (what happens) | Properties that depend on it |
|---|---|---|---|---|
| `HVM_MODEL_STRTOL10`, as `__isoc23_strtol` (glibc 2.38 and later name `strtol` so under `_GNU_SOURCE`, and CBMC does not model it) | `s` is a string. `end` may be NULL. Base 10. | C locale: leading `isspace` (`' '`, `'\t'`–`'\r'`), one optional sign, decimal digits. With no digits: 0, `*end = s`, `errno` unchanged. On overflow: `LONG_MAX` or `LONG_MIN`, `errno = ERANGE`, `*end` after the last digit. Otherwise the value, `*end` after the last digit, `errno` unchanged. | Any base but 10 (asserted). Locales other than C (the init never calls `setlocale`). A glibc older than 2.38 calls `strtol`, which this model does not replace. | `guest-args`: all of `check_num`; the domain of every numeric key (`check_key_port`, `_ingress`, `_egress`, `_control`, `_input`, `_test_exit_s`, `check_parse_cmdline_bytes`); the values in `check_parse_cmdline_values` (port 7, input 1, `x9` refused). Mutants `num-no-end-check`, `num-no-lower-bound`, `port-lower-bound`, `input-range`. |
| `HVM_MODEL_STRTOK` | The first call passes a string. | glibc's: `strtok` is `strtok_r` on a hidden saveptr. Skips leading delimiters, ends the token at the next one (writing a NUL), and continues after it. Once the string is used up, the state is its terminating NUL, so every later call returns NULL. | `strtok(NULL, d)` before any `strtok(s, d)` (asserted; glibc dereferences NULL). | `guest-args`: every `parse_cmdline` check (`check_parse_cmdline_bytes`, the eight `check_key_*`, `check_parse_cmdline_values`): which tokens are seen, and the scan's memory safety. Mutant `port-ignored`. |
| `HVM_MODEL_STRTOK_R` | The first call passes a string. | glibc 2.39's `strtok_r`, saveptr included: a non-NULL `s` ignores `*save`. With no token left, `*save` is the terminating NUL and the result NULL. After a token, `*save` is the byte after its NUL, or the terminating NUL at the end of the string. | `strtok_r(NULL, d, save)` with `*save == NULL` (asserted; glibc dereferences NULL). | `hvj-parse`: every check: which tokens `hvj_parse` sees, and the scan's memory safety. Mutant `space-only-first-delim`. |
| `HVM_MODEL_SNPRINTF_S` | The format is `"%s"`. The argument is a string. `size` is at most the destination's writable room (asserted: `__CPROVER_w_ok`). | Copies at most `size - 1` bytes and terminates. With `size` 0, `dst` is not touched and may be NULL. Returns the string's length. | Any other format (asserted). A NULL argument: the model faults, and glibc prints `(null)` (C leaves it undefined). Outputs longer than `INT_MAX` bytes (not tested; the init's strings are at most 4095 bytes). | `guest-args`: `g_mode` NUL-terminated within its 16 bytes (`check_key_mode` and every `domains()`), and `mode=build` taken (`check_parse_cmdline_values`). `hvj-parse`: the truncation refusal, which reads the return value (every check; mutants `truncated-accepted`, `truncated-accepted-4096`, `copy-one-short`), and each value's copy into `env[i]` (`check_value_max`, mutant `value-copy-short`). |
| `HVM_MODEL_SNPRINTF_LIT_S` | The format is literal text and exactly one `%s`. The argument is a string. `size` is at most the destination's writable room (asserted). | Writes at most `size - 1` bytes of the output and terminates. With `size` 0, nothing is written. Returns the full output length. | Any other conversion, `%%`, no `%s`, or two (asserted). A NULL argument, and outputs longer than `INT_MAX` bytes, as above. | `drive-label`: `dev` is exactly `/dev/<name>` (`check_find_label_1`); the bounds of `p` and `dev`. |
| `HVM_MODEL_STRNCMP` (chosen because CBMC 6.11.0's own once gave an impossible result here; at the current checks it no longer does, see "CBMC's own library models", B4) | `a` and `b` are readable up to `n` bytes or their first NUL. | Compares at most `n` bytes as `unsigned char` and stops after the first NUL. Returns -1, 0 or 1. glibc returns other values with the same sign, which is all the C standard gives. | None. | `drive-label`: `.*`, `loop*` and `ram*` are skipped (`check_find_label_1`). Mutant `label-no-skip-loop`. |

**Fortification.** The guest init is built with `-D_FORTIFY_SOURCE=3`, so its `snprintf` is
glibc's `__snprintf_chk`. That aborts when `size` exceeds the destination's known size, which
is the condition the snprintf models assert. `tools/formal.py` builds with
`-D_FORTIFY_SOURCE=0`, so the proofs see plain `snprintf`. The differential test runs both
ways.

**Validation: the differential test** (`formal/models/difftest.c`, run by
`formal/models/difftest.sh`, and in CI as the `libc-models` job on ubuntu-24.04, glibc 2.39).
Each model is compiled as ordinary C under its own name (`HVM_RENAME`) and called beside the real
function, on the same input in separate buffers. The test compares return values, every output
byte (with canary bytes after each buffer), terminators, `*end` and saveptr positions (for
`strtok`, the model's state against `strtok_r`'s saveptr), and `errno`. Before each call, `errno`
is set to a sentinel, so an `errno` the call should leave alone is checked too. It runs three
builds:
- **plain:** dynamic and unfortified, as CBMC sees the code;
- **guest flags:** static PIE with `_FORTIFY_SOURCE=3`, as the guest init is built;
- **guest libc:** the same flags, linked against the exact `libc.a` the guest init is built
  with (`libc6-dev` from `guest/images/debs.lock`, SHA-256 checked).

| Model | Exhaustive | Boundary and adversarial | Rejected (the model must abort) |
|---|---|---|---|
| `strtol` | Every string of 0–2 bytes over all 255 non-NUL bytes. Every string of up to 7 bytes over `" \t\r+-0179a"`. 11,176,392 inputs. | `LONG_MAX`, `LONG_MIN` and their neighbours, `INT_MAX`/`INT_MIN` ± 1, 65535/65536, 3600/3601, 20-digit and longer values, runs of up to 40 digits, leading zeros, all crossed with whitespace and sign prefixes (`"--"`, `"+-"`, `"\xa0"`, …) and suffixes; signs alone, empty strings, `0x10`, `1e3`, non-ASCII digits, 4 KiB of leading whitespace; `end` NULL | Bases 0, 1, 2, 8, 9, 11, 16, 36, 37, -1 |
| `strtok`, `strtok_r` | Every string of up to 8 bytes over `"ab \n\t"`, with each of 8 delimiter sets (the init's `" \n"`, `""`, `" "`, `"\n"`, `"a"`, `" \n\t"`, `"ab"`, `"\x80\xff"`). Every 0–2-byte string with `" \n"` and `"\x80\xff"`. Every string of up to 4 bytes over `"a \n"` with every pair of delimiter sets alternating between calls. 4,044,554 sequences, each continued twice past the end. | 4094–4096-byte lines of delimiters only, no delimiters, alternations and a token at either end; delimiters only, leading and trailing delimiters, high bytes; a non-NULL `s` with a stale `*save` | `strtok(NULL, d)` with no earlier string; `strtok_r(NULL, d, &save)` with `save` NULL. glibc's `strtok_r` faults there (SIGSEGV), as the test also shows. |
| `snprintf "%s"` | Every 0–2-byte string × sizes 0–4. Every string of up to 6 bytes over `"a%\n\x80\xff"` × sizes 0–8. 502,184 calls. | Sizes 1–3, 15–17, 32–34, 299–301 and 4095–4097, each with lengths 0, 1, size − 1, size and size + 1; size 0 with a NULL destination; sizes `INT_MAX`, `INT_MAX + 1` and `SIZE_MAX / 2` (unfortified build); `%` and `%n` in the argument | 13 other formats; a NULL argument; a size past the end of the address space |
| `snprintf text%stext` | Every format `<pre>%s<post>`, with pre and post each up to 3 bytes over `"a/ "`, × every argument of up to 3 bytes over `"ab"` × sizes 0–10. 264,000 calls. | `"/dev/%s"` and `"%s"` into 300 bytes with outputs of 290–305 bytes; 4 KiB literal prefixes; size 0 with a NULL destination; `%s`, `%d%n` and `%%` in the argument | 12 other formats (`""`, `"lo"`, `"%%"`, `"%s%s"`, `"a%"`, `"%%s"`, …); a NULL argument; a size past the end of the address space |
| `strncmp` | Every pair of 4-byte arrays (then a NUL) over `{0, 'a', 'b', 0x80, 0xff}` × n 0–6: 2,734,375 comparisons, by sign. | Device names (`loop`, `loop0`, `ram`, `ra`, `.`, …) against each other with n 0, 1, 3, 4, len − 1, len, len + 1, `INT_MAX + 1` and `SIZE_MAX`; 15–4095-byte equal strings and strings differing in the last byte | Not applicable (no subset) |

Each model also gets 200,000 seeded random inputs of any bytes (seed `0x68756c6c2d766d31`;
`--seed` and `--random` change them, and both are printed). Results are recorded in
`docs/qualification.md`. A mismatch is a finding: either the model is fixed and its areas are
proved again, or the difference is put in the contract above.

### CBMC's own library models

The proofs also go through CBMC 6.11.0's own models of `strlen`, `strchr`, `strcmp`,
`strncmp` and `memcpy` (and, for `hvj_parse`, `memset`). They were assessed in
`docs/audits/2026-12-30-cbmc-builtin-models.md`, and each is **adequate** for the properties
that depend on it. No custom model replaces them. The evidence comes in three kinds:

- **Proved of CBMC's model** (`models/builtins/cbmc.sh`, manual, the pinned CBMC):
  - the properties in `models/builtins/props.c` for every byte value and every `size_t`, at
    lengths 4 and 8, with signed and unsigned `char`;
  - CBMC reports the reads and writes glibc's contract forbids (`oob.c`): no terminator, NULL,
    `n` past the object, overlapping or short `memcpy`, `memset` past the end;
  - the edges the contract allows verify (`oob.c`);
  - the models give the C result on `strtok`-cut tokens (`context.c`);
  - wrong versions of each function fail their property (`mutants.c`).
- **Tested of glibc 2.39** (`difftest.sh`, CI's `libc-models` job): the same properties on
  every input over a small alphabet that includes `0x80` and `0xff`, 269,541,628 inputs. This
  runs plain, with the guest init's flags, and against the guest's own `libc.a`.
- **Trusted:** that the pinned binary embeds the library source at the `cbmc-6.11.0` tag, that
  the properties are the ones the proofs need (by review), and glibc beyond the tested inputs.

| Function | CBMC 6.11.0's model (`src/ansi-c/library/string.c`) | Call sites reached by a proof | Preconditions the proofs rely on |
|---|---|---|---|
| `strlen` | Counts to the first NUL; every read bounds-checked | `parse_worker.c` `plain()`; `guest-args` `check_num`'s harness | Arguments terminated (true at every site) |
| `strchr` | `src[i] == (char)c`, then stops at NUL; `strchr(s, 0)` is the terminator | `hull-vm-init.c` `parse_cmdline` (`'='`) | Arguments terminated: a found byte ends the scan, so an unterminated array after it is not reported (B2) |
| `strcmp` | Bytes as `unsigned char`; returns -1/0/1; stops at a difference or a common NUL | `parse_cmdline`'s keys and `"poweroff"`; `find_label`'s volume name; the `guest-args` and `admission` harnesses' assertions | Only zero or non-zero is used (glibc's magnitudes differ, B5); arguments terminated (B2) |
| `strncmp` | `n == 0` reads nothing and returns 0; otherwise as `strcmp`, at most `n` bytes | `parse_cmdline`'s `"hullvm."` prefix (`drive-label` uses `HVM_MODEL_STRNCMP`) | As `strcmp`. No check that uses it runs with `--no-simplify` ([#9777](https://github.com/diffblue/cbmc/issues/9777)). |
| `memcpy` | Asserts no overlap, `r_ok(src, n)` and `w_ok(dst, n)`; copies with array primitives | `find_label`'s `memcpy(vol, sb + 120, 16)` | Built with `_FORTIFY_SOURCE=0` (the plain model). It rejects `memcpy(NULL, NULL, 0)` and overlap, which is stricter than glibc's behaviour and as strict as its contract (B3). |
| `memset` (`hvj_parse`, not yet proved) | Asserts `w_ok(s, n)`; sets `(unsigned char)c` | `hull-vm-job.c` `memset(s, 0, sizeof *s)` | None beyond that. A zeroed pointer member reads back as NULL (`ok_memset_struct`). |

`__errno_location` (`errno.c`) returns one thread-local `int`. It was reviewed, not tested.

**drive-label's `strncmp` (B4).** With CBMC's own `strncmp` in place of `HVM_MODEL_STRNCMP`,
`check_find_label_0` and `_1` verify, and the `label-no-skip-loop` mutant is still rejected. At
two devices, both models fail on the same assertions. So the hand-written model is not needed
at the current checks, and it does not fix the 2-device fault. It stays until the next
`drive-label` change, which should go back to CBMC's own and prove the area again.

### The other models (per harness)

These are not libc semantics, so the differential test does not cover them. They are validated
by review against the real code, as stated.

| Area | Model | Contract | Unsupported | Properties that depend on it | Validation |
|---|---|---|---|---|---|
| `drive-label` | `opendir`, `readdir`, `closedir` | `/sys/block` opens or fails (any). It lists 0 or 1 entries (`check_find_label_0`, `_1`), each with any name of 4 bytes, then NULL. `closedir` is counted. | Two or more entries (checked only up to 1; see "Known tool issues"); `readdir` errors; names longer than 4 bytes. | Everything in the area | Review. The KVM suite boots with real devices, and `DUP_LABEL=1` covers two devices. |
| `drive-label` | `open`, `pread`, `close` | `open` succeeds or fails for each device. `pread` must be at offset 1024 for 136 bytes (asserted). It returns -1, a short count or 136, with the device's magic at bytes 56–57 and its volume name at 120–135. `close` is counted. | Other offsets or sizes (asserted) | Everything in the area | The superblock layout is checked on real images. `difftest.sh` runs `mkfs.ext4 -L` with the labels `data`, `pkg`, empty and 16 bytes, and reads them the way `find_label` does. |
| `admission` | `hv_err_set` | Records the code, the reason, the first variadic argument (the limit's name, which both formats print first) and the number of calls, and sets `e->code`. | The detail text (`util.c` formats it; not claimed) | `check_admit_limits`: refusal code, reason, the named limit and "set exactly once" | Review against `runner/src/util.c` `hv_err_set`. |
| `parse-worker` | `sh_json_type` | `v->type`, and `SH_JSON_NULL` for NULL | None | `names_ok`, `count_nodes` and `kv_scalar` (every check) | Review against `sh_json.h`, which documents the same contract. |
| `parse-worker` | `sh_json_write_kv_string`, `_null` | Records the call and the string written; returns 0 | The JSON writer's output and errors (outside the area) | `check_kv_scalar` | Review. The writer is Hull's and is outside the area. |

Lifecycle assumptions (`manager.c`, `jobs.c`) are not models of a function. They are stated
under "Lifecycle assumptions" above.

## Known tool issues

CBMC 6.11.0 reports a counterexample that cannot happen for the `count_nodes` checks: through
the recursive call, a child pointer is read back as `NULL + 1`. A native build of the same harness
runs every case in the bound and passes, including that counterexample, so the fault is in the
tool. Those checks therefore:
- run with `--no-simplify`, which gives the correct result;
- bound the recursion to the tree's depth (`--unwindset count_nodes:2`), with
  `--unwinding-assertions` proving that bound is enough;
- keep one entry per root kind (leaf, array, object). Without the split, CBMC must model both
  readings of the value union, and the run takes hours.

The `count-no-decrement` mutant runs under the same settings and is still rejected.

The same CBMC fault blocks `drive-label` for two or more devices:
- CBMC reports failures that cannot happen. A native build of the harness, replaying CBMC's
  2-device counterexample with the real C library, holds every assertion. CBMC's own trace shows
  `dev` equal to the expected path while it reports the comparison as failed.
- `--no-simplify` aborts on an internal invariant violation.
- An earlier symptom was `strncmp("", "loop", 4) == 0`; the harness now stubs `strncmp` to the C
  standard. With CBMC's own `strncmp`, `check_find_label_2` fails on the same two assertions
  as with the stub, so the fault is not in `strncmp`'s model (`models/builtins/cbmc.sh`;
  "CBMC's own library models", B4).

`check_find_label_2` and `check_find_label_3` stay in the harness but out of `checks.json` until
a CBMC release checks them soundly. Uniqueness is therefore not proven. The `DUP_LABEL=1` KVM test
covers it instead.

**A lost write through a row pointer: [diffblue/cbmc#9925](https://github.com/diffblue/cbmc/issues/9925)
(`hvj-parse`).** CBMC 6.11.0 is unsound for one construct: a write through a pointer to a row of
a two-dimensional `char` array that is a struct member at a nonzero offset, with a symbolic row
index. The write is lost for every row but row 0, on the stack and on the heap. The SSA lowers
it to updates of row 0, guarded by `i * stride == j`. So the fault is not only a false alarm: a
false assertion can verify. In `hvj-parse`, this is `hvj_parse`'s `snprintf(s->env[i], ...)` for
`LC_ALL` (row 1) and `TZ` (row 2).

Every option tried keeps the fault: `--no-simplify`, field sensitivity, `--arrays-uf-*`,
`--refine` and CaDiCaL. These forms are handled correctly:
- a direct `s.rows[i][0] = ...`;
- a constant row;
- the array at offset 0;
- a one-dimensional member;
- a plain two-dimensional global.

- **Workaround.** `hvj-parse`'s symbolic checks assume that the line has no `LC_ALL=` or `TZ=`
  token (`run()` in its harness), so only row 0 (`LANG`) is ever written through such a pointer.
  `LC_ALL` and `TZ` are covered by:
  - its fixed 4096-byte lines (`real_env_keys`, `real_dup_env`), where the row is a constant,
    which CBMC handles;
  - the native test and the fuzzer.
- **Regression.** The reproduction filed upstream is kept as `formal/known-defects/cbmc-9925.c`
  and classified in `formal/known-defects/defects.json`. Before any area, `tools/formal.py` runs
  it and requires today's verdicts:
  - `false_success` verifies (the defect);
  - `row_pointer_write` fails;
  - the three controls verify.

  A different verdict fails the run, and so does a pinned CBMC other than 6.11.0. When an
  upstream fix flips the first two, flip their expectations and revisit the `LC_ALL`/`TZ`
  exclusion.
- **Where the construct occurs.** I audited 2026-12-30, by `tools/formal_pins.py`'s include
  closure, the files compiled into each harness:
  - `HvJobSpec.env` (`guest/build/hull-vm-job.c`) is the only array of this shape that code
    compiled into a harness writes through a row pointer.
  - `hvj-parse`'s own `spec.h` has one too, but writes it only by direct index.
  - The declarations `hv.h` `drive_paths[4][512]` and `hv_cgroup_jailer_args(..., char
    store[4][96], ...)`, and Keel's `http_cors.h` `allowed_origins`, are included in the
    `admission`, `parse-worker` and `slots` harnesses. No code compiled into those harnesses
    writes them; the writers, `backend_proc.c` and `cgroup.c`, are not compiled into any harness.
  - `backend_fc.c`, `backend_vz.c` and `jobs.c` have two-dimensional `char` arrays. They are
    pinned only for assumption review, not compiled into any harness.

  A harness that adds such a write needs the same treatment.

This is one known defect. It does not make the rest of the toolchain free of soundness defects:
see the other faults in this section.

### Reported upstream

Each fault was reduced to a standalone program. Each still occurs on CBMC 6.11.0 and on `develop`
at `df49d430` (2026-12-14). Each report gives the command, the versions and the native replay.

| Fault | Report |
|---|---|
| A wrong verdict under the default simplifier: a recursive walk of a tagged union reads a NULL child | [diffblue/cbmc#9776](https://github.com/diffblue/cbmc/issues/9776) |
| A wrong verdict under `--no-simplify`: `strncmp` on a struct's `char[256]` member | [diffblue/cbmc#9777](https://github.com/diffblue/cbmc/issues/9777) |
| `--no-simplify` aborts in `lower_byte_update` ("constant size-of should imply fixed bit width") | an existing issue, [diffblue/cbmc#7893](https://github.com/diffblue/cbmc/issues/7893); reproducer added |
| A wrong verdict under any options: a write through a pointer to a row of a two-dimensional `char` struct member at a nonzero offset, symbolic row, is lost (`hvj-parse`) | [diffblue/cbmc#9925](https://github.com/diffblue/cbmc/issues/9925); kept as the regression `formal/known-defects/cbmc-9925.c` |

**A caveat on the workaround.** The `count_nodes` checks rely on `--no-simplify`. In #7893, a
maintainer notes that parts of CBMC assume the simplifier's normal form, so `--no-simplify` is not
necessarily a supported mode, and #9777 shows it can give a wrong verdict. For the `count_nodes`
checks, the native replay of every case in the bound agrees with the `--no-simplify` result. Each
`count_nodes` mutant is also rejected under the same settings.

**The three `count_nodes` checks are provisional evidence**
(`check_count_nodes_leaf`, `_array`, `_object`), because they depend on `--no-simplify`, whose
support status is unclear. They stay provisional until #9776 is fixed and they pass without
`--no-simplify` on a pinned CBMC. Rerun them that way whenever the pin moves. The other 16
checks do not use `--no-simplify`.

