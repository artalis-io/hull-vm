# Formal checks

These are bounded proofs of specific properties of hull-vm's C code, run by `tools/formal.py`
(`make -C runner formal-check`). Each proof is evidence for its stated property within its stated
bound, and nothing more. None of this is a build or runtime dependency.

The layout is the same as in the sibling projects. There is one directory per area:

| File | What it is |
|---|---|
| `harness.c` | Includes the production `.c` file **unchanged**. One entry function per check. The header comment states each property, every stub's contract and the bounds. |
| `checks.json` | CBMC flags, the checks (entry, string length `length`, optional `unwind`, `flags`) and **mutants**: one-line edits to a copy of the sources, each of which must make its named check fail. A check that no mutant fails proves less than it seems to. |
| `source-map.json` | The reviewed SHA-256 of each source file the area stands for, which includes every repository file the harness is built from (headers too), and the list of review entries that accepted those pins. Any change to those files fails CI and the run until someone reconciles the harness and runs `tools/formal_pins.py review` ("Pins" below). |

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

`admission` runs with `--sat-solver cadical` (CaDiCaL, built into the pinned CBMC 6.11.0). It is the same formula and the same verdicts; only the SAT back end differs. With the default MiniSat, `check_inflight_add` took 27 minutes to prove on the x86_64 qualification host, and one mutant (`add-matches-free-entry`) did not finish within the one-hour limit. With CaDiCaL, the proof takes about 4 minutes and the mutant is refuted in seconds.

## Outside the bounded proofs

These are covered by tests instead:

| What | Why it is outside | Covered by |
|---|---|---|
| `read_cmdline` (open `/proc/cmdline`, one read of ≤ 4095 bytes, the terminator, then `parse_cmdline`) | Its 4 KiB buffer exhausts CBMC (103 GB) even on a fixed line | Every boot in the KVM acceptance suite |
| Duplicate-label refusal (`find_label` with two or more devices: `EEXIST`) | CBMC 6.11.0 is unsound there (see below) | The KVM regression test `DUP_LABEL=1` (`runner/tests/e2e_kvm.sh`): a run with two drives labelled `data` must be refused with `EEXIST` |
| The ledger's duplicate-generation fence (two records with one generation: both fenced) | The model draws generations from a counter (the assumption that `getentropy` never repeats one), so a duplicate never arises and no check can depend on the fence | The runtime PR's unit tests, and the implementation-level proof of reconstruction |

## Lifecycle assumptions (target 5)

Two kinds of property here hold only under an assumption about `manager.c` that the harness does
not check. Each harness header states its assumption in full.

| Area | Assumption | How it was established |
|---|---|---|
| `admission` | Each table's owner releases each successful in-flight acquisition exactly once, and releases nothing it did not acquire. `manager.c` staging: suspend failure, submit failure or `stage_done`; building: submit failure, `build_fail` or the success path. `jobs.c` input staging (its own table): suspend failure, submit failure or `input_done`. | Review of every acquire and release site (#1; re-checked with `jobs.c` at `34c097b`). `source-map.json` pins `manager.c` and `jobs.c`. |
| `slots` (table) | A holder frees only its own slot, once, and then forgets it (`slot = -1`). | Review; the release lifecycle below checks this for runs through the production release functions. Jobs (`jobs.c`: `h_jobs`, `job_finish`, recovery's `hv_manager_slot_take`) by review at `34c097b`. |
| `slots` (release) | `vm_gone` is set only when no VMM process is alive. | An audit of every production site (harness header): `on_vm_exit`; launch failures before `be->start`; `be->start` failing, which happens only before or at `fork` in all three backends. **Shutdown is outside the claim:** it sets `vm_gone` after a bounded wait, but the dying runner cannot reuse a slot, its table goes with it, and a restarted runner's recovery kills stale VMMs before serving. Re-checked at `34c097b`, with jobs: a job's slot is freed only before its VMM starts, after the start fails, or after its exit is seen; a VMM not confirmed gone at recovery keeps its slot fenced. `source-map.json` pins `manager.c`, `jobs.c` and the backends, so a change there needs the audit again. |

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
include it. The closure ignores the preprocessor, so it over-approximates: a header included only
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

## Assumptions: stubs

Every stub is an assumption. A wrong stub proves the wrong thing. The harness header states each
stub's contract, and these are all of them:

| Area | Stub | Contract | Why not CBMC's own |
|---|---|---|---|
| `parse-worker` | `sh_json_type` | `v->type`; NULL gives `SH_JSON_NULL` | libhull's accessor, outside the area |
| `parse-worker` | `sh_json_write_kv_string`, `_null` | record the write, nothing else | the JSON writer is outside the area |
| `guest-args` | `strtol` (glibc's `__isoc23_strtol`) | C standard, base 10 (asserted): leading space, one sign, digits; `ERANGE` with `LONG_MAX`/`LONG_MIN` on overflow; `*end` is the first byte not used, or `s` when there are no digits | glibc renames `strtol` under `_GNU_SOURCE`; CBMC has no model of the new name |
| `guest-args` | `strtok` | C standard: skip leading delimiters, end the token with a NUL, remember the rest | CBMC's model makes the formula too large |
| `guest-args` | `snprintf` | the format `"%s"` only (asserted): at most size − 1 bytes, always terminated | CBMC's `vsnprintf` model makes the formula too large |
| `drive-label` | `opendir`, `readdir`, `closedir`, `open`, `pread`, `close` | the devices the check describes (`pread` at offset 1024 for 136 bytes, asserted); `close` and `closedir` counted | the filesystem |
| `drive-label` | `snprintf` | literal text plus exactly one `%s` (asserted): at most size − 1 bytes, always terminated | as above |
| `drive-label` | `strncmp` | C standard | CBMC 6.11.0's gives wrong results there (see below) |

A function with no model at all fails its check, because CBMC reports `no-body`. So a missing stub
cannot pass unnoticed.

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
  standard.

`check_find_label_2` and `check_find_label_3` stay in the harness but out of `checks.json` until
a CBMC release checks them soundly. Uniqueness is therefore not proven. The `DUP_LABEL=1` KVM test
covers it instead.

### Reported upstream

Each fault was reduced to a standalone program. Each still occurs on CBMC 6.11.0 and on `develop`
at `df49d430` (2026-12-14). Each report gives the command, the versions and the native replay.

| Fault | Report |
|---|---|
| A wrong verdict under the default simplifier: a recursive walk of a tagged union reads a NULL child | [diffblue/cbmc#9776](https://github.com/diffblue/cbmc/issues/9776) |
| A wrong verdict under `--no-simplify`: `strncmp` on a struct's `char[256]` member | [diffblue/cbmc#9777](https://github.com/diffblue/cbmc/issues/9777) |
| `--no-simplify` aborts in `lower_byte_update` ("constant size-of should imply fixed bit width") | an existing issue, [diffblue/cbmc#7893](https://github.com/diffblue/cbmc/issues/7893); reproducer added |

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

