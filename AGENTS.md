# Hull-VM: agent guide

Read `docs/design.md` first. It is the specification. Security boundaries are in
`docs/security.md`. The separation between the runner core and the machine axes (hypervisor,
VMM, confinement, transport, disk format) is in `docs/architecture.md`.

## Build and test

```sh
git submodule update --init runner/vendor/keel
make -C runner test                       # unit + broker tests (macOS and Linux)
runner/tests/e2e_process.sh               # runner end to end without a VM (test-only backend)
(cd cli && npm ci && hull check --types .)
(cd sample && hull check .)
# KVM qualification: docs/runbook.md "Qualify"
```

## Rules

- **Trust and policy decisions stay in the runner**, re-checked on the staged bytes at launch.
  The CLI only displays and approves. Never add a path where approval can override a signature
  result.
- **Never open a caller path with the runner's own authority.** Use `hv_priv_stage` (the sealed
  stage worker, run as the caller).
- **The core reaches privileged operations only through `priv.c`** (`hv_priv_*`): workers as
  another uid, the backend's VM operations, recovery. `make -C runner test` runs
  `tests/check_priv_boundary.sh`, which refuses direct calls from the core's files. This is the
  seam the privilege split (docs/proposals/2026-12-19-runner-privilege-split.md) moves into a
  root helper.
- **Untrusted input is parsed unprivileged or sealed:** `package.sig` and guest output go to the
  helper uid or the stage worker, never to root code.
- **New backends implement `HvBackend` only.** Do not move staging, verification, policy, the
  broker or ingress below it. Keep the core free of backend knowledge (`docs/architecture.md`
  §3: no backend names, paths, preambles or disk tools above the interface). Record new platform
  assumptions in `docs/backends.md`.
- **Audits:** `/c-audit` and `/axis-audit` (`.claude/skills/`); reports go to `docs/audits/`.
- **C:** C11, `-Wall -Wextra -Wshadow -Wformat=2`, clean on clang and gcc. Check every return
  value and bound every buffer. When splicing pre-encoded JSON into an `sh_json` writer use
  `hv_json_splice`, never `sh_json_write_raw` (it adds separators).
- **CLI:** follow hscli conventions (docs/references.md). Data goes to stdout and diagnostics to
  stderr. Exit codes come from `RC`. Pass anything from a package, guest or runner through
  `display()`.
- **Pins:** `HULL_VERSION`, the Keel submodule commit, and `guest/images/deps.lock`. Every
  download is checksum-verified.
- **Qualification evidence** names the exact tree it ran on. Never edit sources during a
  qualification run. A later fix voids earlier results.
- **Commits and PRs carry no AI attribution:** no co-author trailers, no "generated with" lines.
