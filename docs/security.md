# Security model

## Boundaries

```
untrusted                    trusted host                                 untrusted
package / source  ──stage──▶ runner (root) ──jailer──▶ Firecracker (per-run uid) ──KVM──▶ guest
CLI caller        ──UDS────▶ runner                                         guest ──vsock──▶ broker
```

- **The guest is untrusted, including guest root.** Its only channels are three vsock streams,
  all on the run's own host endpoint:
  - ingress: host → guest port 80;
  - egress: guest → host port 1080, i.e. the broker;
  - the console.

  There is no network device and no shared host directory. The guest sees four block images:
  root (ro), package (ro), data (rw, its own) and the input (ro, optional).
- **The package is untrusted until verified.** The runner decides trust on its staged copy,
  using Hull's verifier and the host trust file. A key inside `package.sig` is never trusted on
  its own. Approval cannot override a failed signature check.
- **The caller is identified by the kernel.** SO_PEERCRED is checked behind the socket's group
  permission. Runs, stages and builds belong to the uid that created them.

## What root does

The runner runs as root (systemd) and does only the following:
- create each VM's jail, and chown its private files to the run's uid (64000 + slot);
- start the jailer, which chroots, enters a cgroup and drops to that uid before exec'ing
  Firecracker;
- kill VMMs and remove jails;
- create the runner socket.

It touches no network configuration and mounts nothing.

Untrusted input is parsed by unprivileged or sealed processes:
- **The caller's tree:** read by `hull-vm-runner stage-worker`. It runs as the caller's uid and is
  sealed with libhull (phase-1 pledge, then Landlock/Seatbelt confined to that one tree, no
  exec/fork). It walks by directory fd with `O_NOFOLLOW` and refuses links, devices and FIFOs.
- **`package.sig` and the package:** checked by Hull's `hull verify`, run as `nobody`.
- **The build guest's output image:** extracted by `debugfs` running as `nobody`, then staged by
  the sealed worker.

The runner itself parses only its own API's JSON (sh_json, with bounded bodies) and the TLS
ClientHello prefix (`sni.c`, bounds-checked, with tests for every truncation and every inflated
length).

## Approval binding

`review_digest = sha256({artifact, input, policy, signature})`. At launch the runner rebuilds all
four parts on the exact tree that becomes the package image:
- the files are re-hashed;
- the signature and trust decision run again with the current trust file;
- the policy is recomputed from the current policy file.

Any difference refuses the launch (`review_stale`). The caller's path is read once, by the stage
worker, and never reopened.

## HTTPS broker

A stream is spliced only with all of the following in place:
- a TLS ClientHello with an SNI;
- an active grant for that name on *this* run;
- a host-side resolution to a global address (or a host-configured override);
- a grant still active after resolution and after connecting.

TLS is end to end. The broker holds no keys, the guest's Hull client verifies the origin
certificate, and redirects are new streams. Expiry (monotonic clock) and revocation abort every
stream opened under the grant (RST). Run end ends every grant. Grants are never persisted.

**Limits.**
- The broker sees the SNI, not the HTTP `Host` inside TLS. A client could send a different
  `Host` to the granted origin's servers, but it can only ever reach that origin's addresses.
- Only port 443 is brokered.
- Names only: IP literals are not grantable.
- **Cancellation as callers see it:** a new connection fails before or during the TLS handshake.
  The sample's `fetch` reports `connection failed`, from Hull's synchronous client or `undefined`
  from `httpClient.async.request` (Hull H3). An in-flight response body ends with an `io_error`
  from the stream's `read()`.

## Loopback publication

The guest's HTTP service is bound on `127.0.0.1:<ephemeral>` only, and only after readiness. Any
local user can connect to a loopback port, so the URL is not a credential.

## Input file

The file is staged read-only and appears in the guest at `input/<name>`. The app can keep bytes it
has read for the rest of the run, and send them anywhere a grant lets it. The CLI help says so.

## Dev mode

`mode: "dev"` (the runner as a user, Firecracker without the jailer) is for development. It is not
the isolation setup this document describes.
