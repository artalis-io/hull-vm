# Hull-VM design

Status: **implemented; milestone 1 (Linux x86-64, KVM, Firecracker) qualified 2026-12-12** (docs/qualification.md).
Configuration is JSON (runner.json, trust.json, policy.json; parsed with sh_json): no extra parser in the root process.

Hull-VM is a local terminal tool. It verifies a Hull app package's signature, shows
the permissions the app requests, and, once the user approves, runs the app in a
Firecracker microVM. The guest's HTTP service is published on loopback. The guest
reaches host resources only through a host-side broker that enforces a policy
bound to that run.

## 1. Components

```
  user ── hull-vm (CLI, Hull app, TypeScript) ──HTTP/1.1+JSON over AF_UNIX──┐
                                                                            │ SO_PEERCRED
                                                       hull-vm-runner (C: Keel + libhull, root or dev)
                                                        ├─ stage / verify / review / approve
                                                        ├─ policy (manifest × local policy)
                                                        ├─ broker (HTTPS egress, per run)
                                                        ├─ ingress (127.0.0.1:<port> → vsock)
                                                        └─ backend: Firecracker + jailer
                                                                 │ vsock only (no NIC)
                                              guest: hull-vm-init (C, static, PID 1)
                                                     └─ /pkg/app --verify-sig (Hull runtime)
```

| Component | Language | Why |
|---|---|---|
| `hull-vm` CLI | TypeScript on Hull (`app.main`) | Required. Uses Hull's CLI model as hscli does. Talks to the runner through Hull's `http+unix://` client. |
| `hull-vm-runner` | **C on Keel and libhull**, one native binary plus sealed workers | Built from Hull's own substrate (§1.1). |
| `hull-vm-init` | C, static (glibc), about 800 lines with the build steps | PID 1 in the guest. |
| Sample app | TypeScript on Hull | Required. |

### 1.1 Why the runner is not a Hull app, and why C with libhull

The runner needs the following. Hull v0.30.3 / main 8e0502bb lacks each item, deliberately in most cases:

| Runner needs | Hull app today |
|---|---|
| Listen on a Unix socket and know the caller (SO_PEERCRED) | The server binds TCP. No API exposes peer credentials. |
| Raw byte streams: vsock CONNECT, loopback ingress, TLS SNI peek, and a splice to the origin | No public `hull/net`. The byte stream is private to the SSH stdlib by design (docs/net_module_design.md §2). |
| Supervise jailer and Firecracker: root, credential change, long-lived | The exec broker refuses setuid binaries and every credential change, and caps a command at 60 s (docs/design/exec_broker.md §5–6). |
| Root file operations: jail dirs, chown to per-run uids, mkfs, cleanup | Not in the capability surface. |

Making the runner a Hull app would mean adding a privileged VMM-supervision and raw-socket capability to Hull's app model. That runs against the exec broker's and the net module's security designs, so I do not propose it.

The runner is instead native C on the same substrate Hull is built from, with privilege separation:

- **`hull-vm-runner` (supervisor, root):**
  - **Event loop:** a Keel event loop with Keel's monotonic timers (grant expiry).
  - **API:** the server on `/run/hull-vm/runner.sock`, using Keel's HTTP/1.1 parser and SO_PEERCRED.
  - **Byte streams:** ingress and broker splicing through Keel streams and `connect_op` (async resolve and connect with deadlines).
  - **VM lifecycle:** jailer spawn, wait and kill; jail setup and cleanup.

  It parses nothing richer than its own API's JSON (sh_json, as Hull does) and a TLS ClientHello prefix. Fault and fuzz tests cover both, following Hull's fuzz/ practice.
- **Sealed workers (libhull):** each child seals itself with `hl_embed_sandbox_phase1` → `allow_*` → `hl_embed_seal` before touching untrusted bytes. A sealed child cannot exec or fork, and its filesystem is confined.
  - **stage worker:** runs as the caller's uid. It reads the caller's tree and emits a validated stream.
  - **extract (milestone 1):** build-guest output is read by `debugfs` running as the build's own jail uid (never root, never the shared helper uid), then staged by the stage worker as that uid. A sealed libhull extract worker is planned to replace `debugfs`.
- **Signature verification:** stays `hull verify` (Hull's own tool VM, itself sandboxed), run as the helper uid. Hull's signature code is not a stable libhull ABI (`embed.h` exposes only sha256), so linking `signature.c` internals would be fragile.

Build: link `libhull.a` and `libkeel.a` from the pinned Hull release, whose archives are signed in `hull.sha256` (docs/libhull_flavor.md), plus libm and pthread. Static on Linux. The same code carries to arm64 and macOS later, since Keel and libhull support darwin. Windows needs Keel's IOCP backend, plus a different VMM backend anyway.

Considered and set aside:
- **Go:** simpler socket work, but outside the Hull and Keel stack.
- **Python:** rejected.
- **A Hull-app runner fronted by a tiny C helper:** the helper would still own the socket, peer credentials, splicing and supervision, which is nearly all of the runner.

The earlier Python prototype is retired. Its logic is the specification for the C port (§10).

## 2. Reference practice adopted

Reference revisions:
- Hull `origin/main` 8e0502bb (local toolchain v0.30.3).
- hscli `origin/main` aed8d16d.
- hsctl `origin/main` 8add22bb.

| From | Adopted |
|---|---|
| hscli | **Structure:** TS Hull app: `app.ts` holds the manifest and a flat command table; `lib/` and `commands/` beside it; `CommandFn(ctx, args) → rc`; hand-written flag parsing. **Output:** data on stdout, diagnostics on stderr; errors print as `hull-vm <cmd>: <cause>: <fix>`; `display()` escapes control characters (copied, attributed). **State and config:** `@state/` via Hull's `state` key; `HULL_VERSION` pin. **Build and tests:** `make` / `build.sh` / `toolchain` targets; `hull check --types` plus Node drivers; SHA256SUMS release with `install.sh`. |
| hsctl / hs-privd | Root helper behind a Unix socket, `root:<group> 0660`, with SO_PEERCRED as a second check. A closed verb set, bounded requests, replies carrying a stable error name and a numeric code. Callers decide from the JSON, not the exit status. The exit-code table 0–13 (`ok, failed, usage, exists, not_found, refused, dependency, timeout, busy, locked, verify, priv, unhealthy, unmanaged`). JSON audit lines. Idempotent recovery ("run it again"). Fixed `PATH` for children, absolute tool paths from config. Mutation "fault" suites. |
| Hull | Package format and signature (§4). `hull verify --developer-key --binary` as the trust check. `--verify-sig` at guest start. `hull keygen` key format. Manifest as the permission source. |

hsctl has no VM, Firecracker or network code. Host lifecycle conventions come
from hs-privd. VM specifics come from Firecracker's own documentation.

## 3. Platform roadmap and backend interface

Milestone 1 is Linux x86-64 with KVM and Firecracker v1.18.0 (with its jailer).
Later milestones: Linux ARM64, macOS ARM64 (Virtualization.framework), Windows 11
x86-64 (Hyper-V or WHP).

Package handling, verification, approval, policy, broker and ingress are
backend-independent. The backend interface holds only what Firecracker needs:

```c
typedef struct HvBackend {            /* a vtable, as Hull's backend_vtables.md */
    const char *name;
    int  (*binary_supported)(const char *path, char *why, size_t n);   /* ELF arch vs host */
    int  (*drive_from_tree)(const char *tree, const char *out, const char *label,
                            int ro, int size_mib, uid_t owner, char *path_out, size_t n);
    int  (*prepare)(const HvVmSpec *spec, HvVm *vm);          /* jail, images, config */
    int  (*host_listen_path)(HvVm *vm, uint32_t port, char *out, size_t n);
    int  (*prepare_listener)(HvVm *vm, const char *path);     /* chown to the jail uid */
    int  (*start)(HvVm *vm, KlEventCtx *ev);                  /* pidfd watched by Keel */
    int  (*connect)(HvVm *vm, uint32_t port, HvConnectCb cb, void *ud); /* host->guest */
    int  (*request_stop)(HvVm *vm);                           /* Ctrl-Alt-Del */
    int  (*kill)(HvVm *vm);
    int  (*cleanup)(HvVm *vm);                                /* idempotent */
    int  (*reap_stale)(const HvVmMeta *meta);                 /* after runner restart */
} HvBackend;
```

A test-only `process` backend runs the guest contract as host processes for
non-KVM CI. Config refuses it in system mode.

Linux and Firecracker assumptions that future backends must revisit
(`docs/backends.md`):
- **vsock transport:** host side is a UDS speaking `CONNECT <port>\n`, and guest-initiated streams arrive at `<uds>_<port>`.
- **Drives:** ext4 images built with `mkfs.ext4 -d`; build output extracted with `debugfs`.
- **Jail:** per-run uid isolation through the jailer, cgroup v2.
- **Kernel:** a CI kernel with virtio-vsock, virtio-blk and ext4.
- **Guest binary:** the guest app is a Linux ELF, so on macOS and Windows the guest is still Linux. Package architecture must match the guest.
- **Shutdown:** SendCtrlAltDel as graceful stop, and `reboot=k` making the VMM exit.

## 4. Packages, signatures, trust

**What Hull signs.** `package.sig` carries an Ed25519 signature by `public_key`
over Lua `json.encode` of `{binary_hash, build, files, generated, manifest,
modules_resolved, platform, trampoline_hash}`. Two fields matter most:
- `binary_hash` is the SHA-256 of the built binary, which is the executed payload and embeds the app.
- `manifest` is the permission declaration that hull-vm reviews.

One signature therefore covers both. A legacy `hull.sig` without `binary_hash`
is refused as invalid.

**Package.** A directory holding:
- `app` (Linux ELF);
- `package.sig`;
- the signed source files.

Anything else is ignored and listed in the review.

**Trust.** Trust comes only from the host file `/etc/hull-vm/trust.toml`, as a list of
`{name, public_key, kind = publisher | local-dev}` entries. The key inside
`package.sig` is looked up there; it never establishes trust on its own.

**Decision.** The runner makes it on the staged copy:
1. Check `binary_hash` against the staged binary itself.
2. Run Hull's `hull verify --binary <staged app> --developer-key <trusted key>`.
   - It runs as an unprivileged helper uid, under a timeout.
   - It uses a pinned `hull` binary, checked by SHA-256 against the config.

| Result | Meaning | Launch |
|---|---|---|
| `trusted` | Valid signature, signer in the trust file | Allowed after approval |
| `untrusted` | Valid signature, unknown signer | Denied |
| `missing` | No `package.sig` | Denied |
| `invalid` | Verify fails, binary modified, legacy or malformed signature, development-Hull build | Denied |

Approval can never override any outcome but `trusted`.

**Release Hull only.** A release Hull from gethull.dev writes `platform.gethull` into
`package.sig`: the gethull-signed manifest of the platform archives the app links,
inside the app signature. A Hull built from source has no such layer to embed (it
builds only with `--no-verify-platform`), so nothing attests the runtime linked into
the app. Hull's verifier refuses that shape. When that is its only finding, the
runner reports `invalid` with reason `dev_hull_build` and says so in words; a
release package with the layer stripped also fails the app signature and stays
`signature_invalid`. The way to run code from a development tree is `hull-vm run
<dir>`: it is built by the pinned release Hull in a build guest.

**Guest re-check.** The guest starts `app --verify-sig /pkg/signer.pub`. The Hull
runtime then refuses to start if its runtime manifest or modules differ from the
signed ones.

## 5. Review and approval binding

```
review_digest = sha256(canon{ artifact: digest(staged file set: path, sha256, size, exec),
                              policy:   digest(effective policy + local policy),
                              signature:{status, public_key, signer},
                              input:    {name, size, sha256} | null })
```

`check` and `run` show the review, including the digest. `run` asks
`Approve and launch? [y/N]`, or takes `--approve <review_digest>` for scripted
use. The launch request carries the approved digest.

At launch the runner rebuilds every part from scratch, on the exact tree that
becomes the guest's package image:
1. Copy the staged package into the image tree.
2. Re-hash it.
3. Re-run verify with the current trust file.
4. Recompute policy with the current policy file.
5. Require an equal digest.

Any change returns `review_stale` before anything boots. The caller's original
path is never reopened after staging.

## 6. Flows

**Staging.** The runner never opens a caller path with its own authority:
- It forks a child that drops to the caller's uid and gids, taken from SO_PEERCRED and the group database.
- The child walks the tree by directory fd with `O_NOFOLLOW` and streams a tar of regular files only. Symlinks, devices and FIFOs are refused, never skipped.
- The parent validates every entry (names, counts, sizes) and writes it into `/var/lib/hull-vm/stages/<id>/` with read-only modes.

**`check <dir>`.** Stage, verify, then print the review:
- identity and digest;
- signer and trust result;
- requested permissions and each decision;
- what local policy denies;
- whether the package is launchable.

Exit codes: 0 if launchable, 10 (`verify`) for a signature failure, 5 (`refused`)
for a policy problem.

**`run <package>`.** Check, approve, then launch:
1. The runner prepares the jail and drives.
2. It opens the broker endpoint.
3. It starts the jailer.
4. It probes readiness (an HTTP request over vsock).
5. Only then does it bind `127.0.0.1:<ephemeral>` and print the URL.

On failure, the CLI shows the reason, the diagnostics and the log tail.

**`run <source>`.** The runner stages the source tree and shows the build review:
the build guest has no network, no grants and no host directories. Hull's build
needs no network, so build network access reads "none requested". If a future
workflow needs network, it becomes a separate build permission granted through
the same broker.

After approval:
1. The source is booted in a **build guest**: a separate rootfs with hull and the link toolchain (the gcc driver, collect2, binutils, glibc's link files; no compiler and no shell), and an ephemeral key. Its init runs Hull's normal workflow there: `hull keygen` → `hull sign-platform` → `hull build --sign`, because `hull build` executes app code.
2. The runner extracts the output (debugfs as the build's jail uid, while the build still holds that slot).
3. It checks the ephemeral `package.sig` against the host's copy: `binary_hash` is the built binary's, it names at least one staged source, and every source it names (in `files`, or as a `generated` entry's `source`) has the staged file's hash. Staged files Hull does not embed (tests, package.json) are not required to appear.
4. The CLI re-signs the package with the developer identity in `@state/dev.key`, so the key stays host-side in the user's process. It first proves its encoding is byte-identical by verifying the guest's ephemeral signatures, using Hull's crypto.
5. The signed package is then reviewed like any other package.
   - It passes only if `dev.pub` is listed in trust as `kind = local-dev`.
   - The review says "locally built, locally signed; no claim about upstream provenance".

**`status`, `logs --follow`, `stop`.** These are owner-only: another uid gets
`not_found`, and root may act on any run.
- Logs combine the guest console and the runner's JSON event lines.
- `stop` sends Ctrl-Alt-Del. The guest gives the app 5 s to exit, then the runner kills the VMM if it is still running.

**`allow <run> https://host --ttl 5m` / `revoke`.**
- An origin is `https://<name>:443`.
- It must match the signed manifest's `hosts` and must not match `deny_hosts`.
- The TTL is capped by policy.
- The grant is bound to `(run, host)`, held in memory only, and expires on the runner's monotonic clock.

## 7. Guest and isolation

There is no NIC.

**Drives:**

| Device | Contents | Access |
|---|---|---|
| `vda` | rootfs: init and glibc, nothing else (see "Images") | ro |
| `vdb` | package: app, `package.sig`, `signer.pub` | ro |
| `vdc` | data volume, owned by uid 1000 | rw |
| `vdd` | input file, bind-mounted at `/data/app/input` | ro, optional |

The app runs as uid 1000 in `/data/app` and listens on 127.0.0.1:8080.

**Guest helpers.** Each binds as root, then drops to `nobody`:
- **ingress:** vsock:80 → 127.0.0.1:8080;
- **DNS:** a stub answering every A query with 127.0.0.2;
- **egress:** 127.0.0.2:443 → vsock CID 2:1080.

Hull's own HTTP client therefore calls the usual URL. This was verified: Hull does
not refuse loopback resolution.

When the app exits, the guest powers off.

**Qualification hook.** Hull gives an app no way to end its own process
(docs/qualification.md H8), so that path cannot be reached from an app. For tests,
`HULL_VM_TEST_GUEST_EXIT_S` in the runner's environment makes the runner add
`hullvm.test_exit_s=N` to a run guest's kernel command line. The init then SIGKILLs
the app N seconds after starting it, as if it had exited. The variable can be set
only by root, through a systemd drop-in (`runner/tests/qual-dropin.sh`); it is not a
`runner.json` key or an API field. The runner logs `TEST HOOK` at startup while it is
set. A caller can already end their own run with `stop`, so the hook gives nobody a
new capability.

**Images.** The guests carry no distribution. A Hull app is one ELF that needs the
dynamic loader, `libc.so.6` and `libm.so.6`; Hull itself generates `FROM scratch`
container images for apps (`hull deploy dockerfile`). So:
- the **run** rootfs is `/sbin/hull-vm-init` (static), glibc 2.39 and libgcc_s (for
  thread unwinding), `/etc/{resolv.conf,hosts,hostname,passwd,group,nsswitch.conf}`,
  and empty mount points: no shell, no coreutils, no package manager;
- the **build** rootfs adds `hull` and what `hull build` runs, found by tracing a real
  build: it is compiler-free (it emits its own object file) and execs only `cc`,
  `collect2`, `ld` and `nm`. The compilers proper (`cc1`, `lto1`) are removed.

The files come from Ubuntu 24.04 packages pinned by version and SHA-256 in
`guest/images/debs.lock`, fetched from an immutable `snapshot.ubuntu.com` point in
time and unpacked without dpkg (no maintainer scripts run). `build-images.sh` checks
that every program the guest runs finds its loader and libraries in the image, makes
the ext4 with `mkfs.ext4 -d` and root ownership with `debugfs`, with fixed times and
identifiers. It needs no container for this; one is used only to compile the kernel
and the static init. Two builds of the same tree give byte-identical images (kernel and
both root filesystems). The compilers for the kernel and the init are installed from
the archive at build time, so builds far apart in time can differ there.

**Host.**
- The runner runs as root (a systemd unit).
- Each VM runs under the jailer with its own uid (64000+slot):
  - chroot holding hard-linked kernel and rootfs plus private drives;
  - seccomp from Firecracker;
  - cgroup v2.
- `api.sock` and `v.sock*` live inside that jail. They are owned by the jail uid and unreachable from the guest.
- Run identity is the endpoint a stream arrives on.
- The runner's own socket is `/run/hull-vm/runner.sock`, `root:hull-vm 0660`.

Privileged operations are limited to:
- jail setup;
- starting jailer and Firecracker;
- chown of per-run files;
- killing VMMs;
- cleanup.

The runner touches no network configuration at all, since there is no TAP device.

**Dev mode.** The runner runs as the user, without the jailer; Firecracker needs
`/dev/kvm` access. It is not an isolation boundary and is documented as development only.

**Host privileges and dependencies.**
- Root for the runner.
- A `hull-vm` group for its users.
- `/dev/kvm`.
- e2fsprogs (`mkfs.ext4` ≥ 1.43, `debugfs`).
- Firecracker and jailer v1.18.0, SHA-256 checked.
- CI kernel 6.1.155, SHA-256 `e20e46d0…`.
- A pinned hull v0.30.3.
- Root filesystems built from pinned packages by an operator script (above).

## 8. HTTPS broker

The broker listens on the run's `v.sock_1080` endpoint. For each stream:
1. Read the TLS ClientHello (at most 16 KiB, 10 s timeout) and take its SNI. No SNI or non-TLS is denied.
2. Require an active grant for that SNI on **this** run.
3. Resolve the name on the host, or through a host-configured override used for test fixtures. Non-global addresses are denied unless configured.
4. Check the grant again.
5. Connect to port 443, replay the ClientHello, and splice.

TLS is end to end:
- The broker holds no keys.
- The guest verifies the origin's certificate.
- Every redirect is a new stream and is checked again.

At expiry or revocation, the broker:
- refuses new streams;
- aborts every stream opened under the grant: RST towards the origin, close towards the guest.

Run end closes every grant. A runner restart never revives a grant.

**What callers see.** Measured on Hull 0.30.3:
- the synchronous `httpClient.request` throws `http request failed: connection failed`;
- `httpClient.async.request` **resolves `undefined`** instead of rejecting (a Hull contract gap; see §11);
- streams end with an `io_error` or `closed` code.

**Limit.** The HTTP `Host` header inside TLS is not visible to the broker. Streams
can only reach the granted name's own addresses.

## 9. Lifecycle and recovery

States: `starting → ready → stopping → stopped | exited`, plus `failed`.

Every exit path runs one teardown:
1. Close ingress.
2. Close the broker, ending all grants and aborting its streams.
3. Kill the VMM if it is still alive.
4. Remove the jail and images.
5. Persist the state, keeping the log.

`state.json` per run records the VMM pid and its `/proc` start time. At runner
start:
- Any run left `starting` / `ready` / `stopping` has its recorded VMM killed, but only if the pid and start time still match.
- It is then cleaned and marked `aborted (runner_restarted)`.
- Stages and builds are purged.

## 10. Code layout

```
cli/                 hull-vm CLI (TypeScript Hull app): app.ts, lib/, commands/, tests/
runner/              hull-vm-runner (C11, Keel + libhull): src/*.c, tests/ (utest + e2e scripts)
  vendor/keel/       Keel v3.6.0 (submodule, the commit Hull v0.30.3 builds with)
  third_party/hull/  embed.h, sh_json.h, sh_arena.h, mbedTLS headers (Hull v0.30.3)
guest/init/          hull-vm-init.c (guest PID 1, static)
guest/build/         hull-vm-build.c (the build steps; compiled into the init)
guest/images/        build-images.sh, build-kernel.sh, deps.lock and debs.lock (pins)
sample/              the TypeScript sample HTTP app
packaging/           install/uninstall scripts, systemd unit
docs/                design, runbook, security, backends, permissions, references, qualification
```

## 11. Hull findings

H1–H9 are listed with evidence in docs/qualification.md. The one that shaped the design, H1, has no
detached signing. Hull signs only inside `hull build --sign`. hull-vm builds in the guest with an
ephemeral key; the runner binds that result to the staged sources and binary; the CLI then
re-signs both layers in the developer's process. Before doing so, it proves its canonical encoder
by verifying the build's own signatures. The smallest upstream change would be
`hull sign <app_dir> --key K`, which re-signs an existing `package.sig` through `hull.app_sig`.

No manifest schema extension is needed for milestone 1 (`docs/permissions.md`):
- `hosts`: grantable HTTPS origins;
- `fs.read` covering `input/`: the selected input file;
- other `fs`, `state`, `exec` and unix sockets: guest-only;
- `env`, `ssh`, `net`, network databases and `kv`, `gpu`: denied.

Hull keeps unknown top-level manifest keys inside the signed manifest. A future
`vm` key would be a compatible extension.

## 12. Qualification

Done on core-1, 2026-12-12: 39/39 through the normal CLI against the system runner. What ran,
on which tree, and what is not verified: docs/qualification.md.

## 13. Decisions taken

- Runner in C on Keel and libhull (§1.1). The Python prototype is retired.
- Root on core-1 through a scoped NOPASSWD rule for the install/uninstall scripts and
  `systemctl {start,stop,restart,status} hull-vm-runner` (removable afterwards).
- Re-signing in the CLI now (H1); propose `hull sign` upstream.
- Guest kernel built here: kernel.org 7.2.15 with Firecracker's CI config plus Landlock (H6, H7).
- Licence: AGPL-3.0-or-later, as Hull and hscli.
