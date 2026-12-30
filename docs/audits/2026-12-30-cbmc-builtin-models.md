## CBMC's own string and memory models, against the proofs' needs: hull-vm

**Date:** 2026-12-30
**Base:** `4707b30`, the head of #68 (the libc models' differential test), which is stacked on
`main` at `1835704`. This branch changes only `formal/` and documentation. It changes no
runtime, guest or image file, and no area's harness, checks or pins.
**Why:** #68 left CBMC 6.11.0's own models of `strchr`, `strcmp`, `strncmp`, `strlen` and
`memcpy` in the areas' trust base, "trusted without a test". A proof of `hvj_parse` would add
`memset`. This review asks whether those models are adequate for the properties that depend on
them. It does not try to verify the C library.

### What was done

- **Inventory.** `formal/models/builtins/inventory.sh` lists, for every check in every
  `checks.json`, the functions the check reaches whose bodies come from CBMC's library. A
  function counts when it has no body under `--no-library` and has one without it. The call
  sites below come from that list and from reading the sources.
- **CBMC's models, read at the tag.** `src/ansi-c/library/string.c` at `cbmc-6.11.0` (commit
  `820ff0f5`, SHA-256 `b13ebb82…801b720`). The proofs do not use `--string-abstraction`, so the
  `#else` branch of each model applies.
- **Properties, checked both ways.** `formal/models/builtins/props.c` states the semantics the
  call sites need: the C standard's contract as glibc 2.39 implements it. Each property is
  checked in two ways:
  - **proved of CBMC's model** (`cbmc.sh`), with every byte and every `size_t` unconstrained.
    The areas' flags are used, and no `--no-simplify`. It runs at `PROP_LEN` 4 and 8, with the
    host's `char` (signed, x86_64) and with `--unsigned-char` (as on aarch64);
  - **tested of glibc** (`difftest.sh`, so CI's `libc-models` job runs it). Every input over an
    alphabet is tried. The alphabet is NUL, `0x01`, `'='`, `'a'`, `'b'`, `0x7f`, `0x80` and
    `0xff`, plus the bytes of the literal compared. The sizes are 0–6, `INT_MAX + 1` and
    `SIZE_MAX`. That is 269,541,628 inputs at `PROP_LEN` 4. The test runs plain, with the guest
    init's flags (static PIE, `_FORTIFY_SOURCE=3`), and linked against the guest's own `libc.a`
    (`libc6-dev 2.39-0ubuntu8.13`, `debs.lock`, SHA-256 checked).
- **The properties can fail.** `mutants.c` has five wrong versions: signed-char `strcmp`,
  `strncmp` ignoring `n`, `strchr` without the terminator, `memcpy` one byte short and `memset`
  skipping bytes. Each breaks its property, both natively and in CBMC.
- **Boundaries and preconditions** (`oob.c`, CBMC only). Inputs outside the contract must fail a
  check inside the library function: no terminator, NULL, `n` past the object, overlapping or
  short `memcpy`, `memset` past the end. Edge inputs inside the contract must verify: a
  terminator in the last byte, `n = 0` with NULL, `n = SIZE_MAX`, adjacent `memcpy`, and a
  token shorter than the prefix.
- **In context** (`context.c`, CBMC only). `strncmp`, `strchr`, `strcmp` and `strlen` are
  checked against the C result on tokens that the `strtok` and `strtok_r` models cut from one
  arbitrary 10-byte line. These are the shapes `parse_cmdline` and `hvj_parse` use them in.
- **drive-label's `strncmp`.** The area's checks were run with its hand-written
  `HVM_MODEL_STRNCMP` and again with CBMC's own `strncmp`, plus the `label-no-skip-loop` mutant.

The authoritative run was on core-1 (x86_64, Ubuntu 24.04, glibc `2.39-0ubuntu8.12` on the host
and the guest's `8.13` `libc.a`), with the pinned CBMC 6.11.0 release `.deb`
(`/home/lab/hvq-formal/tools/cbmc`, binary SHA-256 `a62af25d…6382995`), on tree `930652c`.
Evidence is in `hvq-evidence/cbmc-builtins-930652c/`, with a `MANIFEST.sha256`. A local
Homebrew CBMC 6.11.0 (macOS, arm64) was used only while writing the harnesses.

### Which checks load which built-ins

`inventory.sh` on `930652c`, with the pinned CBMC:

| Area | Checks | CBMC library functions loaded |
|---|---|---|
| `guest-args` | `check_num` | `strlen`, `__errno_location` |
| `guest-args` | `check_parse_cmdline_bytes`, the eight `check_key_*`, `check_parse_cmdline_values` | `strchr`, `strcmp`, `strncmp`, `__errno_location` |
| `drive-label` | `check_find_label_0`, `_1` | `memcpy`, `strcmp`, `__errno_location` (`strncmp` is `HVM_MODEL_STRNCMP`) |
| `parse-worker` | `check_plain`, `check_names_ok`, `check_kv_scalar` | `strlen` |
| `admission` | `check_admit_limits` | `strcmp` |
| `slots`, the rest of `admission` and `parse-worker` | | none |

The #68 inventory missed two of these. It listed `admission` and `parse-worker` as relying on
no CBMC model. It also listed `strlen` for `guest-args` as a whole, where only `check_num`'s
harness uses it (finding B1).

### Per function

Line numbers are on `930652c`. "Proved" means proved of CBMC's model by `cbmc.sh`. "Tested"
means tested of glibc by `difftest.sh`. "Trusted" means neither.

#### `strlen`

**Call sites reached by a proof:**
- `runner/src/parse_worker.c:64`, `plain()`: `strlen(s) == len`, the embedded-NUL test. Reached
  by `parse-worker` `check_plain`, `check_names_ok` and `check_kv_scalar`. It decides
  `plain() == spec_plain()`, the `names_ok` and `kv_scalar` results, and the mutants
  `plain-no-nul-check` and `plain-off-by-one`. It also bears on the scan's memory safety. The
  harness terminates each string at `len`, as `sh_json` does.
- `formal/guest-args/harness.c:108`: the harness's own spec in `check_num`.
- Later: `guest/build/hull-vm-job.c:62`, `hvj_value_ok`.

**CBMC 6.11.0** (`string.c:561`) counts up to the first `s[len] == 0`, with every read
bounds-checked under the areas' flags.

**glibc 2.39:** the number of bytes before the first NUL. The argument must be a string. glibc's
word-at-a-time reads past the NUL are page-safe and not observable.

**Experiments:**
- Proved: `prop_strlen` (the result is the first NUL's index) and `prop_strlen_plain`
  (`strlen(s) == len` exactly when `s[0..len)` has no NUL, given `s[len] == 0`). Tested on
  glibc, three builds.
- `oob.c`: an unterminated array and NULL are reported in `strlen`. A terminator in the last
  byte verifies.
- `context.c`: `strlen` of a value cut by `strtok_r` is proved.

**Verdict: adequate.**

#### `strchr`

**Call sites:**
- `guest/init/hull-vm-init.c:146`: `strchr(k, '=')`, with `k = tok + 7`. It is reached by every
  `guest-args` `parse_cmdline` check. It splits key from value, so every key's domain depends on
  it, and so do the values in `check_parse_cmdline_values` and memory safety.
- Later: `hull-vm-job.c:88`.

**CBMC 6.11.0** (`string.c:960`) compares `src[i] == (char)c` before testing for the
terminator. So `strchr(s, 0)` returns the terminator, and a found byte ends the scan.

**glibc 2.39:** the C standard. `c` is converted to `char`, and the terminator is part of the
string.

**Experiments:**
- Proved: `prop_strchr`. The pointer into the array is at offsets 0..`PROP_LEN`, and `c` is any
  `int` in CBMC. Natively `c` is `'='`, 0, `'a'`, `0x80`, -128, `0xff`, -1, `'=' + 256` and
  `0x7f`. The result is the first occurrence, the terminator for `c == 0`, or NULL. It was
  proved with signed and with unsigned `char`, and tested on glibc.
- `oob.c`: an unterminated array without `'='` is reported. A search for NUL up to the last byte
  verifies.
- `context.c`: proved on `strtok`-cut tokens.

**Verdict: adequate.** One precondition: see B2.

#### `strcmp`

**Call sites:**
- `hull-vm-init.c:150–158`: the key dispatch (`mode`, `port`, `ingress`, `egress`, `control`,
  `input`, `test_exit_s`, `exit`) and `strcmp(v, "poweroff")`. It is reached by every
  `guest-args` parse check, the `port-ignored` mutant, and the `exit=poweroff` value in
  `check_parse_cmdline_values`.
- `hull-vm-init.c:429`: `strcmp(vol, label)`, where `vol` is the 16-byte volume name cut by
  `vol[16] = 0`. It is reached by `drive-label` `check_find_label_0` and `_1`. "Returns 0
  exactly when one device matches" depends on it.
- The harnesses' own assertions: `formal/guest-args/harness.c:182` (`g_mode` is `"build"`) and
  `formal/admission/harness.c:348` and `:353` (the refusal reason, in `check_admit_limits`).
- Not reached: `runner/src/admission.c:74`, `hv_limit_index`, which is called only from
  `jobs.c`.
- Later: `hull-vm-job.c:84`, `:85` and `:92`.

Every site tests only zero against non-zero.

**CBMC 6.11.0** (`string.c:363`) compares as `unsigned char` and returns -1, 0 or 1. At each
index it reads both strings, then stops at a difference or a common NUL.

**glibc 2.39:** the sign of the first differing byte as `unsigned char`. The magnitude is an
implementation detail (x86_64 returns the byte difference).

**Experiments:**
- Proved: `prop_strcmp` (the sign equals the spec, and 0 exactly when the length and bytes are
  equal), `prop_strcmp_literal` (against the call sites' literals and `"a\x80"`) and
  `prop_strcmp_volume` (`find_label`'s copy, cut and compare). All were proved at both `char`
  signednesses, and all were tested on glibc with `0x80` and `0xff` in the alphabet.
- `oob.c`: equal unterminated arrays are reported. A comparison ending at a mismatch, and
  `g_mode[16]` against `"build"`, verify.

**Verdict: adequate.** The magnitude must not matter (B5), and see B2.

#### `strncmp`

**Call sites:**
- `hull-vm-init.c:145`: `strncmp(tok, "hullvm.", 7)`. It is reached by every `guest-args` parse
  check, and it decides which tokens are settings.
- `hull-vm-init.c:416` (`loop`, `ram`) does **not** use CBMC's model. `drive-label` selects
  `HVM_MODEL_STRNCMP`, which is tested against glibc in #68.
- Later: `hull-vm-job.c:82` and `:87`.

**CBMC 6.11.0** (`string.c:464`) returns 0 when `n == 0`, reading nothing. Otherwise it works
like `strcmp` and stops after `n` bytes.

**glibc 2.39:** compares at most `n` bytes, and not past a NUL. With `n == 0` the result is 0.
The arguments may be arrays without a terminator within `n`.

**Experiments:**
- Proved: `prop_strncmp`, with `n` any `size_t` in CBMC and 0–6, `INT_MAX + 1` and `SIZE_MAX`
  natively, and `prop_strncmp_prefix` (a pointer into an array against `"hu."`, `"ab"`,
  `"\x80"`, `"a"`, `"loop"` and `"ram"`). Tested on glibc.
- `oob.c`: `n` past both unterminated arrays is reported. These verify: unterminated arrays
  within `n`, `strncmp(NULL, NULL, 0)`, `n = SIZE_MAX` on strings, and a 2-byte token against
  `"hullvm."` with `n = 7`.
- `context.c`: the `"hullvm."`-shaped and `hvj_parse`-shaped prefix tests are proved on
  `strtok`/`strtok_r`-cut tokens.
- `drive-label` with CBMC's own `strncmp`: see B4.

**Verdict: adequate** for `guest-args` and for `hvj_parse`'s shape. CBMC has one known wrong
verdict involving `strncmp`, [diffblue/cbmc#9777](https://github.com/diffblue/cbmc/issues/9777):
a `char[256]` struct member under `--no-simplify`. No check that uses CBMC's `strncmp` runs with
`--no-simplify`.

#### `memcpy`

**Call sites:**
- `hull-vm-init.c:427`: `memcpy(vol, sb + 120, 16)`. It is reached by `drive-label`
  `check_find_label_0` and `_1`, and it gives the bytes the label comparison sees and the
  bounds of `vol` and `sb`.
- Not reached: `hull-vm-init.c:175` (`read_cmdline`, not covered).

**CBMC 6.11.0** (`string.c:613`) has three preconditions, each a check:
- no overlap (`memcpy src/dst overlap`);
- `__CPROVER_r_ok(src, n)`;
- `__CPROVER_w_ok(dst, n)`.

It then copies `n` bytes with `__CPROVER_array_copy` and `__CPROVER_array_replace`, which are
primitives, not a C loop. With `_FORTIFY_SOURCE` on, the call becomes
`__builtin___memcpy_chk`, which has the same preconditions. The proofs build with
`_FORTIFY_SOURCE=0`, as `tools/formal.py` does.

**glibc 2.39:** copies `n` bytes and returns `dst`. Overlap is undefined, and `string.h`
declares both pointers `__nonnull`. The fortified build (the guest) is `__memcpy_chk`, which
aborts when `n` exceeds the destination's known size.

**Experiments:**
- Proved: `prop_memcpy`. A source at offsets 0..`PROP_LEN` of a larger array and `n` from 0 to
  `PROP_LEN`. It returns `dst`, `dst[0..n)` equals the source, and the rest is unchanged. Tested
  on glibc, fortified too.
- `oob.c`: overlap, a short source, a short destination and the volume copy off by one are all
  reported. The volume copy itself and adjacent regions verify.
- `memcpy(NULL, NULL, 0)` is reported, by `r_ok`, `w_ok` and NULL pointer arithmetic. That is
  stricter than glibc's behaviour, and as strict as its declaration. No proof passes NULL.

**Verdict: adequate.** See B3.

#### `memset` (for `hvj_parse`, no proof yet)

**Call site:** `hull-vm-job.c:77`, `memset(s, 0, sizeof *s)` on `HvJobSpec`, which has a
pointer member.

**CBMC 6.11.0** (`string.c:715`) has one precondition, `__CPROVER_w_ok(s, n)`. It then sets the
bytes with `__CPROVER_array_set` to `(unsigned char)c`.

**Experiments:**
- Proved: `prop_memset`, with `c` any `int` (natively 0, `'A'`, `0x80`, -1 and `0x1ff`). Tested
  on glibc.
- `oob.c`: a write past the end is reported. `ok_memset_struct` proves that the zeroed pointer
  member reads back as NULL and that the last byte is reached.

**Verdict: adequate.**

#### `__errno_location`

CBMC's model (`errno.c`) returns the address of one thread-local `int`. That is all `errno`
needs in these single-threaded harnesses. It was reviewed, not tested.

### Findings

| # | Severity | Function | Finding | Resolution |
|---|---|---|---|---|
| B1 | Low (inventory) | `strcmp`, `strlen` | #68's inventory said `admission` and `parse-worker` rely on no CBMC model. In fact `check_admit_limits` relies on CBMC's `strcmp` (its reason assertions), and `parse-worker`'s `check_plain`, `check_names_ok` and `check_kv_scalar` rely on CBMC's `strlen` (`plain()`). It also listed `strlen` for `guest-args` as a whole, but only `check_num`'s harness uses it, not the production code. `__errno_location` was not listed. | Fixed in `formal/README.md`. `inventory.sh` regenerates the table. |
| B2 | Info (precondition) | `strlen`, `strchr`, `strcmp`, `strncmp` | CBMC checks only the bytes the model reads. A scan that ends early (a found byte in `strchr`, a mismatch in `strcmp`) is not reported, even when the array has no terminator after that point. C requires a string there. So CBMC's memory-safety result is "no read out of bounds", which is weaker than "every argument is a string". At every call site in a proof, the arguments are terminated by construction: `strtok` tokens of a terminated line, literals, `vol[16] = 0`, and the harnesses' `s[len] = 0`. | Documented as a precondition the proofs rely on (`formal/README.md`). `ok_strchr_found_before_end` and `ok_strcmp_stops_at_mismatch` record the behaviour. |
| B3 | Info | `memcpy` | The model rejects overlap and `memcpy(NULL, NULL, 0)`. glibc's x86_64 `memcpy` happens to tolerate both, but its contract and its `__nonnull` declaration do not. The model is the stricter of the two, so the difference can only produce a false alarm, never a false proof. | Documented. |
| B4 | Low (stale rationale) | `strncmp` in `drive-label` | `drive-label` selects `HVM_MODEL_STRNCMP` because "with CBMC 6.11.0's own, the check reports `strncmp("", "loop", 4) == 0`". That no longer holds at the committed checks. With CBMC's own `strncmp`, `check_find_label_0` and `_1` verify, and the `label-no-skip-loop` mutant is still rejected. At two devices (`check_find_label_2`, outside `checks.json`), both models fail in the same way, on the same two assertions about `dev`. So the known fault is not in `strncmp`'s model, and the hand-written model neither is needed at the current bound nor fixes the 2-device case. | Not changed here. The harness and its comment are pinned, and changing them needs a review entry and a re-proof. `formal/README.md` records the finding. Either model is now validated against glibc, so the choice is about the trust base. Recommendation: in the next `drive-label` change, drop `HVM_MODEL_STRNCMP` for CBMC's own, prove the area again with its mutants, and correct the harness comment. |
| B5 | Info (precondition) | `strcmp`, `strncmp` | CBMC returns -1, 0 or 1. glibc returns other values with the same sign. A property that depended on the magnitude would hold of the model and not of glibc. Every call site tests only zero against non-zero, and the properties compare signs. | Documented as a precondition. |
| B6 | Info (coverage) | all | The native test ran only on x86_64, where `char` is signed. The aarch64 guest's `char` is unsigned. CBMC proved every property both ways (`--unsigned-char`), and the call sites compare ASCII bytes, so signedness cannot change their results. glibc on aarch64 was not tested. | Documented. CI's `libc-models` job is x86_64 only. |

No semantic deficiency was found in any of the six models, so **no custom model was added**.

### What is proved, tested and trusted

- **Proved, of CBMC 6.11.0's models, within bounds:**
  - every property in `props.c` for all byte values and all `size_t`, at `PROP_LEN` 4 and 8,
    with signed and unsigned `char`;
  - that the out-of-contract inputs in `oob.c` are reported inside the library function, and
    that the in-contract edges are not;
  - the `context.c` shapes on 10-byte lines.

  The models are loops over the input, or array primitives, with no special case by length,
  but longer inputs were not proved.
- **Tested, of glibc 2.39 (differential validation):** the same properties, on every input over
  the alphabet at `PROP_LEN` 4 (269,541,628 inputs). This ran in three builds, one linked
  against the guest's exact `libc.a`. The comparison is property to property. CBMC's models are
  not C that can run beside glibc, so the property statement is the link between the two.
- **Trusted:**
  - that the pinned binary embeds the library source read at the tag. The property texts the
    run prints (`memcpy src/dst overlap`, …) match it;
  - that `props.c` states what the proofs need. That is by review, against the call sites
    above;
  - glibc beyond the tested inputs (this review does not verify the C library);
  - CBMC's symbolic execution itself (formal/README.md, "Known tool issues").
