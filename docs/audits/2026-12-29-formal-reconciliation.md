## Formal reconciliation: hull-vm

**Date:** 2026-12-29
**Tree reviewed:** `34c097b` (main after #62). The branch changes only `formal/` and this report.
**Why:** the Forge contract acknowledgement (`docs/forge-contract.md`) owes a formal proof of
`hv_admit_limits` (A1) together with the `formal/admission` reconciliation. Since the areas were
last reviewed (`7348a6e`, 2026-12-15), `jobs.c` (#35 onwards) has taken VM slots and in-flight
counters outside both harnesses' stated assumptions, and four of the five areas' pinned sources
have changed. A changed pin fails `tools/formal.py` until the harness is reviewed again.

### What changed in each area

| Area | Pinned source changed since review | Review result | Change |
|---|---|---|---|
| `admission` | `admission.c`: 77 lines added (the hull-vm-jobs/1 limits), none removed | The old functions are unchanged. The new `hv_limit_enforcement` and `hv_admit_limits` had no proof. | Two new checks (A1), eight new mutants; `jobs.c`'s input staging added to the lifecycle assumption; `manager.c` and `jobs.c` pinned. |
| `slots` | `manager.c`, all three backends | The `vm_gone` sites are the same in kind; every backend's start still fails only before or at `fork`. `jobs.c` holds slots outside `slots.c`'s release functions and was never audited. | Audit re-checked and extended to `jobs.c` (harness header); `jobs.c` pinned. |
| `guest-args` | `hull-vm-init.c` (job mode, #47; errno kept, #61) | `num` and `parse_cmdline` are unchanged. The init now includes `hull-vm-job.c`. | Re-pinned after the run. |
| `drive-label` | `hull-vm-init.c` | `find_label` is unchanged. | Re-pinned after the run. |
| `parse-worker` | none | — | — |

### A1: `hv_admit_limits`

`check_admit_limits` takes any host facts, any table of defaults and ceilings, any requested
values (any `int64`) and any `req_set` and `mandatory` flags. It proves:

- **Refusal precedence.** If a mandatory limit is not host-enforced, the refusal is
  `limit_not_enforceable` for the lowest such limit, whatever the requested values, and `eff` is
  not written. Only otherwise is a requested value outside 1..max refused, as
  `limit_over_ceiling` for the lowest such limit. Both are `HV_REFUSED` and return -1, and the
  error is set exactly once.
- **Boundaries.** A requested value is accepted exactly when 1 <= value <= max, for any `int64`.
- **Default substitution.** On success, no error is set, and every valued limit is the requested
  value if one was given, otherwise the table's default.
- **Host and profile ceilings.** The ceiling is the table's max for any table, so every
  facts-derived ceiling is covered (guest memory and vCPUs, from the build guest's size).

`check_limit_enforcement` proves that `hv_limit_enforcement` is exactly its table for any facts
and any limit index, out-of-range ones included.

Eight mutants each make their named check fail: the two loops swapped, each ceiling bound off by
one, the default replaced by the ceiling, guest-enforced mandatory limits accepted, mandatory
checked only for valued limits, the highest refusal named, and VMM caps decided from `guest_vm`.

**Not claimed:**
- what `eff` holds after a `limit_over_ceiling` refusal (both callers, `h_inputs` and `h_jobs`,
  discard it on -1);
- that `hv_jobs_init`'s defaults are within 1..max. They are constants, apart from memory and
  vCPUs, which come from `vm.build_mem_mib` and `vm.build_vcpus`.

### Findings

| # | Severity | Where | Finding |
|---|---|---|---|
| F1 | Medium (doc/code mismatch) | `jobs.c` `job_recover_live`, `hv_jobs_recover`; `docs/jobs.md` "Outcomes" | A job whose VMM is not confirmed gone at recovery gets its slot fenced. `docs/jobs.md` says the slot is "never reused until the VMM is confirmed gone", but no code path ever confirms it later. Nothing clears `fenced`; each restart takes the slot again; record cleanup skips fenced jobs. The slot is lost until someone removes the job record by hand. This is safe: the slot is never shared. But each such event shrinks capacity, and the documentation implies the slot comes back. Decide whether to document the permanent fence (and an operator procedure) or add a confirmation at a later recovery (a code change that needs qualifying). |
| F2 | Low (decision) | `jobs.c` `hv_jobs_vms`, `manager.c` `vms_total` | A fenced job is left out of `vms_total`, so the `max_runs` host limit does not count a VMM that may still be alive. The slot table still prevents two VMs sharing an identity. With `vm.slots` above `max_runs` (the Linux defaults: 1000 jail uids against 64 runs; the macOS sandbox has 16 uids), the host could run `max_runs` new VMs alongside fenced ones. Decide whether fenced jobs count against `max_runs`. |
| F3 | Gap | `guest/build/hull-vm-job.c` `hvj_parse` | The job steps parse `hullvm.job` and `hullvm.env.*` from the guest's command line with their own parser (#47). Unlike `parse_cmdline` (`guest-args`), it has no bounded proof. It is a candidate for a new area. |
| F4 | Process | `formal/*/source-map.json` | Four of five areas had stale pins for two weeks, across 41 merges, because CI does not run the formal checks. Consider a CI job that runs only the source-map check, which is cheap, so a stale pin shows up in the PR that causes it. |

### Checked and fine

- **In-flight counters.** Every acquisition and release, re-checked:
  - `manager.c` staging: `h_stage`; suspend failure, submit failure, `stage_done`.
  - `manager.c` building: `h_build`; `build_fail`, `build_extract_done`.
  - `jobs.c` input staging: `h_inputs`; suspend failure, submit failure, `input_done`.

  A refused acquisition is never released.
- **`vm_gone`.** It is set only in `on_vm_exit`, in the three failure paths of
  `launch_prepare_done` (all before a process exists) and at shutdown (outside the claim).
- **Job slots.**
  - **Allocation and release.** `h_jobs` allocates, and frees on a failed journal write before
    the job exists. `job_finish` runs once and frees the slot unless it is fenced. It is reached
    only before the VMM starts, after the start fails, or after `job_vm_exit`. `job_stop` only
    kills.
  - **Recovery.** Recovery takes a slot only if it is in range and free. It either frees the slot
    after extracting from a VMM confirmed gone, or keeps it fenced.
  - **Shutdown.** Shutdown forgets the slot without freeing it, because the table goes with the
    runner.

### Evidence

See the qualification record for this change (`docs/qualification.md`). It names the tree, the
pinned CBMC, the results and the mutant verdicts.
