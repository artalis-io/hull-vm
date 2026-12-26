# Hull-VM → Forge integration contract

**Version 1, acknowledged at `e0378d0`.**

[docs/jobs.md](jobs.md) is the normative contract (`hull-vm-jobs/1`). This file records which
revision Forge acknowledged and what is still owed. It restates nothing: where the two disagree,
`docs/jobs.md` at the revision named here wins.

| | |
|---|---|
| Normative text | `docs/jobs.md` at `e0378d0` (blob `2657bdcebb2251f99fddad718175c3d795faff29`) |
| Protocol | `hull-vm-jobs/1` |
| Acknowledged | 2026-12-26, by Forge |

## The acknowledgement

> A1–A5 are accepted as the normative runner contract at `e0378d0`. Contract acknowledgement is
> complete. Implementation qualification, formal assurance and Forge consumer conformance remain
> separately tracked obligations. This acknowledgement does not extend to subsequent semantic
> changes.

A semantic change to anything below needs a new version of this file and a new acknowledgement.
An editorial change to `docs/jobs.md` does not.

## The assertions (§10 of the agreed contract)

| | Assertion | Normative text at `e0378d0` | For Forge |
|---|---|---|---|
| A1 | `limit_over_ceiling` is a distinct refusal reason | "Transport", the reason table | Keep `limit_over_ceiling` and `limit_not_enforceable` distinct and typed. Neither triggers an automatic retry with weaker limits. |
| A2 | A recorded success is not an available object (inputs do not survive a restart) | "Operation records" | A success receipt is not a valid input handle. On `cleaned_up: true`, stage again under a fresh op id. |
| A3 | `GET /v1/jobs/{j}/output/{stdout\|stderr}` | "Output" | Keep a cursor per stream. `truncated` is a lower bound, not the count of discarded bytes. |
| A4 | Event details: end fields, reply caps, `bad_cursor`, wait caps | "Events" | Never infer success from EOF, an empty reply or a disconnect. Reconcile against the end event or the terminal state. |
| A5 | Artifact details: name encoding, per-export states, refusals | "Artifacts" | Outcome and artifact availability are independent. A job that exited 0 can have `missing` or `refused` exports. |

## Separately tracked obligations

| Obligation | Owner | Status at `e0378d0` |
|---|---|---|
| A1 qualification | Hull-VM | Unit-tested. A formal proof of `hv_admit_limits` (refusal precedence, default substitution, boundaries, host and profile ceilings) is owed, with the `formal/admission` reconciliation. |
| A2 qualification | Hull-VM | Tested on the process backend. Restart and replay on installed KVM and VZ configurations is owed. |
| A3–A5 qualification | Hull-VM | Qualified on the process backend, KVM (both hosts) and VZ (docs/qualification.md, #47, #50, #52). |
| Consumer conformance | Forge | Forge's own contract tests for A1–A5, negative paths included, and A2's four-step sequence. Runner qualification does not show that Forge consumes the protocol correctly. |
