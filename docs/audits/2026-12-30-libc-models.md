## The CBMC proofs' libc models, against glibc: hull-vm

**Date:** 2026-12-30
**Base:** `8ace1a6`, the head of #64 (the formal pin check), which is stacked on `main` at
`2972741`. This branch changes only
`formal/`, `tools/`, CI and documentation. It changes no runtime, guest or image file.
**Why:** the #63 qualification record says the `guest-args` and `drive-label` results go through
hand-written libc models that had never been checked against the guest's libc. For F3, a probe
found that CBMC 6.11.0's own `snprintf` is unconstrained and that CBMC has no `strtok_r`. So the
models carry those results, and a proof of `hvj_parse` would rest on them too.

### What was done

- **One shared model library**, `formal/models/libc_models.c`. The harnesses' models were moved
  into it unchanged, apart from two renamed statics. `guest-args` and `drive-label` select their
  models from it. A `strtok_r` model, as glibc 2.39 implements it, was added for `hvj_parse`.
- **An inventory** of every model in all five areas: contract, preconditions, semantics, what is
  not supported, the properties that depend on it, and its validation (`formal/README.md`,
  "Assumptions: models").
- **A differential test**, `formal/models/difftest.c`. Each libc model is compiled under its own
  name and compared with glibc. The comparison covers return values, output bytes, terminators,
  `*end`, saveptr and `errno`, over exhaustive, boundary, seeded random and adversarial inputs.
  For inputs outside a model's subset, the test checks that the model aborts. It runs three ways:
  - unfortified, as CBMC sees the code;
  - with the guest init's flags (static PIE, `_FORTIFY_SOURCE=3`);
  - linked against the guest's own `libc6-dev` (`2.39-0ubuntu8.13`, from `debs.lock`).

  CI runs it as the `libc-models` job. Bounds and counts are in `formal/README.md`. The
  authoritative run is recorded in `docs/qualification.md`.

### Findings

| # | Severity | Model | Finding | Resolution |
|---|---|---|---|---|
| M1 | Low (model fidelity) | `strtok` (`guest-args`) | `strtok(NULL, d)` before any `strtok(s, d)` returned NULL in the model. glibc dereferences NULL there (undefined behaviour), so a proof through the model would not have caught a parser that crashes PID 1 that way. The model also forgot its position at the end of the string (NULL), where glibc keeps a pointer to the terminating NUL. Both readings return NULL from then on, so that part was not observable. `parse_cmdline` always starts with `strtok(line, ..)`, so no proven property was wrong. | Fixed. The model asserts the first call has a string. Its state is now glibc's: `strtok` is `strtok_r` on a hidden saveptr, and the test compares the model's state with that saveptr after every call. |
| M2 | Low (model fidelity) | both `snprintf` models | Neither model bounded `size` by the destination. Unfortified glibc 2.39 truncates when `dst + size` passes the end of the address space: `snprintf(d, size, "%s", "qqq")` returns 3 and writes `"qq"`. Fortified (the guest init), it aborts when `size` exceeds the destination's known size. Every production call passes the destination's `sizeof` (`g_mode`, `p`, `dev`, `line`, `env[i]`), so no proven property was wrong. | Fixed. Both models assert that `size` is at most the destination's writable room. In CBMC this is `__CPROVER_w_ok`, which is the condition `_FORTIFY_SOURCE=3` enforces at run time. Natively, the model checks only the wraparound, and the test checks that it aborts there. |
| M3 | Info | `strncmp` | glibc returns differences other than -1/0/1. The C standard gives only the sign, the model returns -1/0/1, and `find_label` tests only `== 0`. | Documented. The test compares signs. |
| M4 | Info | `snprintf` | glibc prints `(null)` for a NULL `%s` argument. The model faults. C leaves this undefined. | Documented. The model is the stricter of the two. The test checks that it faults. |
| M5 | Info | build flags | `tools/formal.py` builds with `-D_FORTIFY_SOURCE=0`, but the guest init is built with `=3`, so its `snprintf` is `__snprintf_chk`. | Documented. The test runs both ways. Apart from M2's oversized sizes, which only the unfortified build can take, the results agree. |

Apart from M1 and M2, before they were fixed, no model differed from glibc on any input run,
in any of the three builds. The ext4 superblock offsets that `drive-label`'s `pread` model uses
(the magic at bytes 56–57 and the volume name at 120–135 of the 136 bytes at 1024) match real
`mkfs.ext4 -L` images.

M1 and M2 add assertions, so the property counts of `guest-args` and `drive-label` change. The
re-proof is in `docs/qualification.md`.

**Conditional guarantees.** Each area's results hold only as far as its models are faithful.
The differential test makes the libc models' fidelity much more likely on the guest's glibc, but
it is bounded and is not a proof. CBMC's own models of `strchr`, `strcmp`, `strncmp` (in
`guest-args`), `strlen` and `memcpy` remain part of each area's trust base. So does the
pinned CBMC itself (see `formal/README.md`, "Known tool issues", for the faults found so far).

### F3: should `hvj_parse` be simplified before it is proved?

`hvj_parse` (`guest/build/hull-vm-job.c`) reads `hullvm.job=test|build` and
`hullvm.env.{LANG,LC_ALL,TZ}=<value>` from the guest's command line:
1. It copies the line into `char line[4096]` with `snprintf("%s")`, and refuses a line that does
   not fit, using the return value.
2. It splits the copy with `strtok_r(.., " \n", ..)`.
3. It matches prefixes with `strncmp` and keys with `strcmp`, and finds `=` with `strchr`.
4. It refuses an unknown or repeated key and a bad value (`hvj_value_ok`, at most 32 bytes from a
   fixed set).
5. It copies the value into `env[i][33]` with `snprintf("%s")`.

It runs as the guest's unprivileged uid, on a line the host wrote. **It has no numeric field.**
There is no `strtol`, so the numeric properties `guest-args` proves for `num` (range, overflow,
`ERANGE`, `*end`) do not apply to it. The properties a proof would target are:
- memory safety for any line;
- 0 exactly when the job is `test` or `build` and every `hullvm.env.*` token is a known key, once,
  with a valid value;
- each `env[i]` is empty or a valid, NUL-terminated value;
- a line of 4096 bytes or more is refused.

This review did **not** change the parser. The options:

| | A. Prove it as it is | B. Simplify the parser first | C. Only make the copy's size a compile-time parameter |
|---|---|---|---|
| Change to the guest | None | Rewrite `hvj_parse`: walk the `const` line with pointer and length, compare with `memcmp` against known lengths, copy the value with a bounded `memcpy` after `hvj_value_ok`. There is no copy of the line, no `snprintf`, no `strtok_r` and no `strchr`. | `#ifndef HVJ_LINE_MAX` around the 4096. The binary should be byte-identical, which can be checked by building the init both ways. |
| What the proof trusts | The `snprintf "%s"` model (its return value decides truncation) and the `strtok_r` model, both now checked against glibc. CBMC's `strncmp`, `strcmp` and `strchr`. | CBMC's `memcmp` and `memchr`, or nothing, if written with plain loops. | As A. |
| Feasibility | Unknown. A 4096-byte local array is what made `read_cmdline` infeasible, at 103 GB. There, `read()` filled all of it with arbitrary bytes. Here only the input's bytes are copied and the scans stop at the NUL, so it may fit. That has to be tried. The refusal of a 4096-byte line needs a 4096-byte input, so it would probably stay a fixed-line check or a review item. | Good. The state is the input and a few indices, and the bound is the input's length. | Good. With a small `HVJ_LINE_MAX` in the harness, the truncation refusal is inside the bound too. |
| Cost and risk | None to the guest. | A change to qualified guest code. The images must be rebuilt, the image pins updated, and job mode qualified again on KVM (both architectures) and VZ. There is a risk of new divergence from the runner, which writes the line (`jobs.c`), and from `parse_cmdline`'s tokenizing. Removing the copy also removes the 4095-byte limit: that is a behaviour change, and someone has to decide it. Equivalence with today's tokenizing (consecutive delimiters, `"\n"`, empty tokens) would need its own differential test against the old parser. The `strtok_r` model and `difftest.c` are the oracle for that. | A one-line source change to the guest. If the binary is byte-identical, the release images need no re-qualification. That is an argument made from the build, and it should be recorded. |
| What stays outside | The 4096-byte refusal; CBMC's string models | Whatever the rewrite gets wrong in the parts no property covers | As A, without the bound problem |

**Recommendation.** Try A first, at the bounds `guest-args` uses (any 8-byte line, and
`hullvm.job=` or `hullvm.env.<KEY>=` followed by any 4 bytes). It needs no guest change. Its
two libc dependencies are now modelled and checked against glibc, and it shows whether the
4 KiB copy is a real obstacle. If the copy is the obstacle, take C and record that the init
binary is byte-identical. B buys the smallest trust base, but it costs a guest change, image
rebuilds and a full job-mode qualification, and it brings a behaviour decision (the line limit).
Take B only if the project decides to remove libc string parsing from the guest's parsers in
general (`parse_cmdline` would be next).
