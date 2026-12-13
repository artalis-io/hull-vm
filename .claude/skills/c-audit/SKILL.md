---
name: c-audit
description: Audit hull-vm's C code (runner, guest init, build steps) for security, privilege handling, memory and resource safety. Use when reviewing or hardening C modules.
user-invocable: true
---

# C Code Audit Skill

Perform security, safety and quality audits on hull-vm's C code. The runner runs **as root**,
handles signed but untrusted packages and guest-controlled data, and spawns VMMs and helpers.
The guest init is PID 1 in every VM. Read `AGENTS.md`, `docs/security.md` and
`docs/architecture.md` first: their rules are audit criteria.

**Target:** $ARGUMENTS (default: `runner/src/*.c`, `runner/src/hv.h`, `guest/init/*.c`,
`guest/build/*.c`, `runner/tests/*.c`, `runner/fuzz/*.c`, `runner/Makefile`). Not Keel or
libhull (vendored; audit them upstream).

## Usage

```
/c-audit                        # audit everything above
/c-audit runner/src/broker.c    # one file
/c-audit --fix                  # audit, then apply the auto-fixable fixes
```

Write the report to `docs/audits/YYYY-MM-DD-c-audit.md`.

## Audit categories

### 1. Privilege boundaries (critical, hull-vm specific)

| Rule (AGENTS.md / security.md) | What to check |
|---|---|
| Root never parses untrusted input | `package.sig`, manifests, guest output, build output drives, console bytes: parsed by the helper uid, the stage worker, or the run's slot uid, never in the root process. Trace every `hv_json_parse`, `debugfs`, ELF read, and `read()` of guest or package bytes to its uid. |
| Never open a caller path with root's authority | Caller paths go through `hv_copy_in` (the sealed stage worker, as the caller). Flag any `open`/`stat`/`opendir` on a path from the API in root code. |
| Privilege drop order | `setgroups(0)` → `setgid` → `setuid`, each checked; no return to root; `PR_SET_NO_NEW_PRIVS` where a child execs untrusted code. |
| Trust decisions stay in the runner | No path where approval or the CLI overrides a signature result; trust re-checked on the staged bytes at launch. |
| Test-only behaviour | The process backend, `isolation none`, and test hooks (`HULL_VM_TEST_*`) refused or inert in system mode, or reachable only by root. |

### 2. Filesystem safety (critical)

| Issue | Pattern |
|---|---|
| Symlink following | `open` without `O_NOFOLLOW` on files in dirs writable by a jail uid, the helper or a caller; `stat` vs `lstat`; `chown`/`chmod` by path vs `fchown`/`fchmod` on an opened fd |
| Hard links | Files a less-privileged uid could have linked (`st_nlink == 1`, regular file) before root changes owner or mode |
| TOCTOU | check-then-use by path; prefer `openat`/`O_PATH` walks and fd-based operations |
| Path building | every `snprintf` into a path buffer checked for truncation where truncation changes meaning (`-Wno-format-truncation` is set: the checks must be explicit); `..` and absolute components from untrusted names |
| Modes and umask | files created with explicit modes; secrets 0600/0400; directories traverse-only where intended |
| Recursive removal | `hv_rmtree` and friends: no following links, bounded depth, works on dirs a lower uid controls |

### 3. Process and descriptor safety

| Issue | What to check |
|---|---|
| fd leaks into children | `O_CLOEXEC`/`SOCK_CLOEXEC` everywhere; `hv_close_from3` before exec |
| Child environment | `execve` with a fixed env; signal mask and dispositions reset (`SIGPIPE` default) in the child; `setsid` where needed |
| Exit handling | every child reaped (no zombies); `waitpid` return and `EINTR` handled; exit status decoded with `WIFEXITED`/`WIFSIGNALED` |
| PID reuse | killing or reaping by pid only with an identity check (pid + start time) |
| Signal handlers | async-signal-safe only; `volatile sig_atomic_t` flags; no `printf`/`malloc` in handlers |
| PID 1 (guest init) | never exits except via `reboot`; reaps all children; survives every signal it does not handle; fails closed (`die_poweroff`) on setup errors |

### 4. Memory safety

| Issue | Pattern | Severity |
|---|---|---|
| Buffer overflow | `strcpy`, `strcat`, `sprintf`, `gets`, unbounded loops | Critical |
| Unbounded string ops on untrusted data | `strlen`/`strcmp` on non-terminated buffers (frames, guest bytes) | Critical |
| Unsafe integer parsing | `atoi`/`atol`/`atof` (no error detection): use `strtol` + end + range | High |
| Integer overflow | sizes from frames, manifests, guest data; `a * b` in allocations; `size_t`↔`int`↔`ssize_t` conversions | Critical |
| Use-after-free / double free | runs, relays, ingress and broker objects freed while a callback or timer still refers to them | Critical |
| NULL dereference | allocation results; `sh_json_get` results; optional fields | High |
| Missing terminator | after `read()` into a buffer used as a string | High |
| Leaks | every `malloc`/`hv_strdup`/arena paired with `free`/`sh_arena_free` on every path | Medium |
| Stack size | large stack buffers in deep or recursive paths (copy trees, `relay`); VLAs | Medium |

### 5. Input validation

| What | Check |
|---|---|
| API requests | sizes, counts, string lengths, enums, run ids validated before use |
| Config files | every key typed and range-checked (`config.c`); unknown keys refused |
| Frames from the stage worker | lengths bounded before allocation; file count and total size caps |
| ELF and `package.sig` | bounded reads; offsets and counts checked against the file size |
| Broker | SNI / ClientHello parsing (`sni.c`) bounded; hostnames validated; ports and addresses checked against policy before connect |
| Guest boot args (init) | `hullvm.*` values parsed with checks (no bare `atoi`); unknown keys ignored |

### 6. Network and stream safety

| Issue | What to check |
|---|---|
| SIGPIPE | ignored in the runner; `MSG_NOSIGNAL` where relevant |
| Partial I/O | short reads and writes, `EAGAIN`, `EINTR`, zero-byte reads in `relay.c`, `ingress.c`, `broker.c`, the stage worker, the init's relay |
| Resource caps | per-run stream counts, per-connection buffers, log caps (`max_log_mib`), connect and hello timeouts |
| Event loop | no blocking calls on the loop thread (connects, VMM API calls, subprocess waits) |
| JSON output | `sh_json` writers only; `hv_json_splice` for pre-encoded JSON (never `sh_json_write_raw`, AGENTS.md); guest or package strings never spliced unescaped into logs or responses |

### 7. Resource management

| Resource | Pairing |
|---|---|
| Runs and builds | every slot, jail, cgroup, listener, grant, drive and state dir released on every exit path, including failed start and restart recovery |
| File descriptors | `open`/`socket`/`accept`/`pipe` paired with `close` on all paths |
| Children | started ↔ reaped; watched (`hv_children_watch`) ↔ callback |
| Keel objects | servers, timers, thread pools created ↔ freed |
| Temporary files | removed on error paths |

### 8. Dead code

`if (0)`, `#if 0`, unreachable code after `return`/`_exit`, unused statics and macros. Build
with `-Wunused` (in `-Wall -Wextra`).

### 9. Build hardening

| Check | Where |
|---|---|
| `-std=c11 -Wall -Wextra -Wshadow -Wformat=2`, clean on **gcc and clang** | `runner/Makefile`, the init compile in `guest/images/build-images.sh` (`-Werror` there) |
| `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE`; PIE link; RELRO/now where the platform supports it | `runner/Makefile` |
| Reproducible: `-ffile-prefix-map` | `runner/Makefile` |
| Sanitizers | `make -C runner asan` (ASan + UBSan, tests pass) |
| Fuzzing | `make -C runner fuzz-run` (sni, frames, manifest); suggest targets for new parsers |
| Static analysis | `clang --analyze` / `cppcheck` on `runner/src` if available; note when not run |

## Audit procedure

1. **Locate files** (the target above) and read `AGENTS.md`, `docs/security.md`,
   `docs/architecture.md`.
2. **Mechanical scans**, each recorded with its result (a clean scan is a result):
   - `strcpy|strcat|sprintf\(|gets\(|atoi|atol|atof`
   - `open\(` without `O_CLOEXEC`; `open\(` on writable dirs without `O_NOFOLLOW`;
     `socket\(|pipe\(|accept\(` without CLOEXEC handling
   - `chown\(|chmod\(` by path in root code
   - `sh_json_write_raw`
   - `system\(|popen\(|execvp|execlp` (PATH lookups)
   - `waitpid\(` without status checks; `kill\(` without identity checks
   - `malloc\(.*\*` (multiplication in allocation sizes)
   - unchecked returns of `write|read|send|recv|setuid|setgid|setgroups|chdir|dup2`
3. **Trace the privilege boundaries** (category 1) for: package staging, signature check, launch,
   build output extraction, console logs, guest-initiated streams.
4. **Review resource lifetimes** (category 7) for one run and one build, including failed start,
   stop racing guest exit, and restart recovery.
5. **Review the guest init and build steps** as PID 1 / unprivileged build code (category 3).
6. **Check build hardening** (category 9) and run: `make -C runner test`, `make -C runner asan`,
   `runner/tests/e2e_process.sh`; the fuzzers if the audit touched a parser.
7. **Generate the report.**

## Report format

```markdown
## C Audit Report: hull-vm

**Date:** YYYY-MM-DD
**Tree:** <commit>
**Files scanned:** N
**Issues:** N (Critical: N, High: N, Medium: N, Low: N)

### Scans
| Scan | Result |

### Critical
| # | File:line | Issue | Current code | Suggested fix |
|---|-----------|-------|--------------|---------------|

### High / Medium / Low
...

### Checked and fine
(the boundaries traced and found correct, so the next audit can rely on them)

### Recommendations
```

## Fix mode (--fix)

1. Write the report first.
2. Apply only the auto-fixable issues below, one coherent group at a time.
3. After each group: `make -C runner` (clean, no new warnings), `make -C runner test`,
   `runner/tests/e2e_process.sh`.
4. Report each change and the test results. Anything that touches the guest init or images is
   listed as "needs an image rebuild and a KVM run" (docs/runbook.md "Qualify").

**Auto-fixable:** `strcpy`/`sprintf` → `snprintf` with a size; `atoi` → `strtol` with
validation; missing `O_CLOEXEC`/`O_NOFOLLOW` where the intent is clear; missing allocation NULL
checks; missing `snprintf` truncation checks on paths; integer overflow in size calculations;
unused locals and statics.

**Not auto-fixable (manual review):** privilege boundaries; lifetime and ownership; anything in
the trust, review-binding or policy decisions; logic errors; fd or slot leaks in complex
control flow; architectural changes (use `/axis-audit`).
