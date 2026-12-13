# References and adopted practice

## Revisions read (2026-12-12)

| Repository | Revision | Used as |
|---|---|---|
| artalis-io/hull | `origin/main` 8e0502bb. Toolchain, libhull and headers: tag v0.30.3 (Keel submodule `bedc7c63`, Keel v3.6.0) | Package and signature format, verifier, CLI app model, TypeScript, HTTP client, libhull, sh_json, utest.h, mbedTLS headers |
| herdingsparks/hscli | `origin/main` aed8d16d | Primary CLI reference |
| herdingsparks/hsctl | `origin/main` 8add22bb | Host lifecycle and operational tooling (with its pinned copy of herding-sparks `hs-privd`) |
| artalis-io/keel | v3.6.0 `bedc7c63` (submodule) | Runner event loop, HTTP/1.1 over AF_UNIX, timers, thread pool |

## Practices adopted

**From hscli** (CLI behaviour, `cli/`):
- **Structure.** The CLI is a TypeScript Hull app with `app.main`. The manifest and a flat command
  table live in `app.ts`, with `lib/` and `commands/` beside it. `CommandFn(ctx, args) → exit code`.
  Flags are parsed by hand: unknown `--x` is a usage error, and `--` ends options.
- **Output.** Data goes to stdout; diagnostics, prompts and progress to stderr. Errors read
  `hull-vm <cmd>: <cause>: <fix>`. Lines are label-aligned. `display()` escapes control
  characters in everything that came from a package, guest or runner; it is copied with
  attribution.
- **State.** `@state/` through Hull's `state` key. `paths.ts` repeats Hull's state-directory rule
  so messages can name real paths.
- **Build and tests.** `HULL_VERSION` pin. `package.json` pins TypeScript only for
  `hull check --types`. Tests run under `hull test`.

**From hsctl / hs-privd** (host side, `runner/`):
- **Local API.** A root helper behind a Unix socket, `root:<group>` 0660, with SO_PEERCRED as a
  second check. A closed set of operations, bounded requests, and no shell.
- **Error contract.** Replies carry a stable error name plus a number from the shared table
  `0 ok … 13 unmanaged` (`HvCode`, CLI `RC`). Callers decide from the JSON, not the exit status.
- **Logging.** One JSON line per event on stderr (the journal). Secrets never go on argv.
- **Subprocesses.** Absolute tool paths come from configuration, with a fixed `PATH` and bounded
  waits.
- **Recovery.** Idempotent: "run it again". On restart, stale work is reaped, and only if it is
  still the same process.

**From Hull:**
- **Signing.** `package.sig` and `hull verify --developer-key --binary` decide trust. The guest
  starts the app with `--hull-verify-sig`. Keys use the `hull keygen` format.
- **Permissions.** The signed manifest is the permission source.
- **Runner build.** libhull sealing for the staging worker. The release archive is verified with
  `hull verify-release`, as `make toolchain` does in hscli and hsctl.

**From Keel:** C11 with `-Wall -Wextra`; `_init`/`_free` pairing; overflow-aware buffers; utest.h
suites.

## Code copied, with attribution in place

- `cli/lib/display.ts`: `display()` from hscli `lib/display.ts` (AGPL-3.0-or-later).
- `cli/lib/paths.ts`: adapted from hscli `lib/paths.ts`.
- `.github/actions/hull/action.yml`: copied from hscli `.github/actions/hull/action.yml` (pinned
  Hull install from gethull.dev, retried). The CI layout (runner tests on Linux and macOS, a
  sanitizer job, a short libFuzzer job per target) follows Hull's own `fuzz/` and CI practice.
- `runner/third_party/hull/`: `embed.h`, `sh_json.h`, `sh_arena.h` and the mbedTLS headers with
  `hull_config.h`, from Hull v0.30.3 (AGPL-3.0-or-later, mbedTLS Apache-2.0).
- `runner/third_party/utest/utest.h`: from Hull v0.30.3 (public domain).

No hscli or hsctl tests apply directly: neither has a VMM, a broker or a signature path. The
behaviour hull-vm shares with them (exit codes, flag handling, output split) is covered by the
CLI flows in `runner/tests/e2e_kvm.sh`.
