# Formal checks

These are bounded proofs of specific properties of hull-vm's C code, run by `tools/formal.py`
(`make -C runner formal-check`). Each proof is evidence for its stated property within its stated
bound, and nothing more. None of this is a build or runtime dependency.

The layout is the same as in the sibling projects. There is one directory per area:

| File | What it is |
|---|---|
| `harness.c` | Includes the production `.c` file **unchanged**. One entry function per check. The header comment states each property, every stub's contract and the bounds. |
| `checks.json` | CBMC flags, the checks (entry, string length `length`, optional `unwind`, `flags`) and **mutants**: one-line edits to a copy of the sources, each of which must make its named check fail. A check that no mutant fails proves less than it seems to. |
| `source-map.json` | The reviewed SHA-256 of each source file the area stands for. Any change to those files fails the run until someone reviews the harness again and runs `tools/formal.py --review`. |

`tools.json` pins each tool by version and SHA-256. Only CBMC is pinned today. Lean or TLA+
areas, if added, belong in this tree and get pinned here.

## Areas

| Area | Source | Property | Bound |
|---|---|---|---|
| `parse-worker` | `runner/src/parse_worker.c` | The summary the sealed worker hands to the root runner:<br>• `plain` accepts exactly NUL-terminated strings within their limit;<br>• `names_ok` accepts exactly non-empty, bounded, NUL-free keys;<br>• `count_nodes` returns exactly the node budget left, or 0 for too many nodes (one check per root kind);<br>• `kv_scalar` writes a string only for a checked JSON string.<br>Memory safety throughout. | Strings of 4 bytes. Trees of depth ≤ 1 with ≤ 2 children. 5 mutants. |
| `guest-args` | `guest/init/hull-vm-init.c` (`num`, `parse_cmdline`) | How PID 1 of every guest parses the `hullvm.*` boot arguments:<br>• `num` takes only a whole decimal string, and only within its range;<br>• for any line, every setting stays in its domain (port 1–65535, input 0–1, exit reboot or power-off, mode terminated, …);<br>• real values are taken and bad ones refused.<br>Memory safety throughout. Not covered: `read_cmdline` (its 4 KiB buffer is beyond CBMC); review and every KVM boot cover it. | `num`: any 6-byte string. Any 8-byte line. `hullvm.<key>=` plus any 4 bytes, for each of the 8 keys. 5 mutants. |
| `drive-label` | `guest/init/hull-vm-init.c` (`find_label`) | How every guest finds its drives by ext4 label:<br>• the result, `errno` and `/dev/<name>` are exactly as specified for any name, open or read outcome, magic and volume name;<br>• `.*`, `loop*` and `ram*` are skipped;<br>• every fd and the directory are closed.<br>Memory safety throughout. **Not covered: two or more devices, where uniqueness (`EEXIST`) lives.** See "Known tool issues". | 0 or 1 devices, names of 4 bytes, any 16-byte volume name. 4 mutants. |

The planned areas are all in place. The admission and slot-accounting refactors come next. They
land first, on their own, so their behaviour can be reviewed before proofs are added for them.

## Running

```sh
python3 tools/formal.py --fetch ~/formal-tools     # pinned CBMC .deb, SHA-256 checked; prints HV_CBMC=
HV_CBMC=~/formal-tools/cbmc/usr/bin/cbmc make -C runner formal-check
```

The pinned build is for Linux x86-64. The report goes to `runner/build/<platform>/formal/report.json`,
with one log per CBMC command.

## Stubs that replace CBMC's library models

The harness header states each stub's contract.
- `guest-args` uses `strtol`, `strtok` and `snprintf` stubs: glibc's
  `__isoc23_strtol` has no CBMC model, and CBMC's `strtok` and `vsnprintf` models make the formula
  too large. The `snprintf` stub covers only the `"%s"` format, and asserts that the format is
  `"%s"`.
- A function with no model at all fails its check (CBMC reports `no-body`), so a missing stub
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
a CBMC release checks them soundly. Uniqueness is therefore not proven. The KVM suite covers it
in practice, since every guest mounts several labelled drives.
