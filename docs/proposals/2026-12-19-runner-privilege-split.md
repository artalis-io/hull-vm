# Proposal: contain the runner's parsers and relays in an unprivileged front, behind a narrow root protocol

Status: **decisions made 2026-12-19** (end of this document); revised for review. Nothing here
is built. Step 0 is PR #31. Roadmap item 3, after the 0.5.0 release and the automated KVM
qualification.

**The milestone:** a compromise of any code that handles caller requests, guest streams or
package contents stays inside an unprivileged process. That process can reach root only
through a narrow privileged protocol, and every verb of that protocol is specified below by
what it lets root do. Qualification tests that boundary (§9).

## Why

The runner is one root process of about 10,000 lines of C (`runner/src`), plus Keel and
libhull. docs/security.md lists what root does: build jails, set ownership, start the jailer,
kill VMMs, create the socket. The same process also does everything else:

| Attack surface | Who can reach it | Code |
|---|---|---|
| HTTP and JSON parsing of every API request (8 MiB bodies) | any member of `hull-vm` | Keel's HTTP server, `body_json`, the `h_*` handlers in `manager.c` |
| The TLS ClientHello and SNI of every guest egress stream | **the guest** | `broker.c`, `sni.c` |
| DNS resolution and outbound connects for grants | the guest, through granted names | `broker.c` |
| Ingress relays and readiness probes | any local user (loopback), and the guest | `ingress.c`, `relay.c` |
| The parse worker's summary, which embeds the package's re-encoded document and manifest (up to 16 MiB) | the package author | `verify.c`, `policy.c` |
| A build guest's `built/package.sig`, parsed directly | **the build guest** | `sign_work` (`manager.c:1951`) |
| `mkfs.ext4` and `debugfs -w` over trees of caller bytes | callers | `images.c` |
| Root `connect()`s by path into the slot-writable jail (`v.sock`, `api.sock`) | the VMM's uid | `backend_fc.c`, `backend_vz.c`, `dial.c` |
| Console bytes, served back as log lines | the guest | `logsink.c`, `log_tail_json`, `log_chunk_json` |

Each is bounded and tested, and `sni.c` and the stage frames are fuzzed. But a single memory
error in any of them is a host root compromise. Today's containment is the systemd unit,
which keeps `CAP_SYS_ADMIN`, `CAP_SETUID`, `CAP_CHOWN` and `CAP_DAC_OVERRIDE`. On macOS there is
no containment of the root runner at all (docs/security.md, "The root runner itself").

The work that needs root is small and has a closed shape:
- switch to a caller's, the helper's or a slot's uid to run a worker;
- build and remove jails and per-VM cgroups;
- start the jailer or the sandbox wrapper;
- kill a VMM of another uid;
- move a drive into a jail and give it to the slot uid.

None of it needs to parse anything an attacker wrote.

## 1. The split

```
caller ──UDS (root:hull-vm 0660)──▶ front (unprivileged account) ──socketpair──▶ privd (root)
guest ◀──vsock fds── front                                                         │
                                                              jailer / sandbox wrapper ◀┘
```

**The front**, `hull-vm-runner front`, runs as a dedicated system account (§5). It does
everything that does not need root:
- **The API:** authorization (`SO_PEERCRED` works unprivileged), every handler, state files,
  log serving and garbage collection.
- **The core:** staging control, the review binding, trust and policy decisions, and the
  approval checks.
- **Networking:** the broker (SNI, DNS, outbound connects), ingress and the relays.
- **Bookkeeping:** slots and the readiness probes.
- **Images and drives:** building drive images (`mkfs.ext4` and its `debugfs -w` need no root;
  they set ownership by option).
- **Stage output:** writing staged files from a stage worker's frames into its own state
  directory.

**privd**, `hull-vm-runner privd`, is the root parent (§6). It starts the front, then answers
only the requests of §3, on one inherited socketpair. It:
- **takes no data it would parse beyond a fixed-size request:** descriptors and bounded scalars
  only;
- **derives every path itself,** from its configuration and its own records;
- **holds no network socket,** and accepts no connection.

This extends AGENTS.md's rule ("never parse untrusted input as root") from parsing to all
request handling. It is hs-privd's pattern from docs/design.md §2: a closed verb set, bounded
requests, stable error names.

**The difference from the alternative docs/design.md set aside** (a Hull-app runner fronted by
a tiny C helper): there, the helper would have kept the socket, the peer credentials and the
splicing. Here, the front stays the same C code. It loses root, and the helper keeps only what
needs root.

## 2. Identity, ownership and what the front may do for a caller

A caller's uid, read with `SO_PEERCRED`, establishes **who is connected**. It does not
authorize a particular action. The front decides what a caller may do: the review binding,
trust, policy and per-user limits, exactly as today. privd's own checks bound what a
**compromised** front can do with the identities it holds:

- **Where a connection was accepted: privd accepts it.**
  - privd, not the front, holds the API listener; the front never receives it.
  - privd accepts each connection itself and reads its peer credentials at accept time
    (`SO_PEERCRED`, plus the uid's groups from the user database).
  - It records the connection in its own table: a connection id (a random 64-bit value), the
    peer uid and groups, and a retained duplicate of the descriptor.
  - It hands the front the descriptor and the id together.
  - So the API listener's provenance never depends on the front vouching for it: a connection
    is genuine if and only if it is in privd's table. No `getsockname` comparison is needed, and
    a socket the front made or received elsewhere has no id.
  - privd does nothing else on that path: no read, no parse. Each accept costs one `accept4`,
    one `getsockopt` and one `sendmsg`.
  - privd caps accepted connections, at 64 per uid and 1024 in total, and refuses the rest at
    accept.
- **Connection identity.**
  - Only `STAGE` acts with a caller's identity. It takes a connection id, never a uid or a
    descriptor.
  - privd looks the id up in its table and checks, on its own retained descriptor, that the
    peer has not hung up (`poll` for `POLLHUP`/`POLLRDHUP`).
  - It refuses uid 0, and a uid that is not a member of the socket group.
  - The front reports a finished connection with `CLOSE id`. privd also drops an entry on its
    own once it sees the hang-up. An unknown, closed or hung-up id is refused.
- **Ownership records.**
  - privd records an owner uid, taken from the connection id the front presents with the
    request, for:
    - every stage job: `STAGE`;
    - every slot: `PLACE`.
  - Every later verb on that object is refused unless the object is in the expected state. The
    owner appears in privd's audit line for each verb.
  - privd enforces the host-wide caps as a backstop to the front's limits: `vm.slots`, and at
    most `limits.max_active_runs_per_user` slots per owner.
- **What the front can do for a connected caller, and nothing more:**
  - read the files that caller can read, through a stage worker running as them, while that
    caller is connected;
  - run VMs counted against that caller, with drives the front built.

  It cannot act for a user who is not connected to it, or as root. It cannot keep using a
  caller's identity after the caller hangs up.

## 3. The privileged protocol

**Requests** are one fixed-size record, 128 bytes:
- version, verb, request id;
- up to 6 unsigned 32-bit scalars;
- a run id field (exactly 16 bytes, `[a-z0-9-]`, for audit lines only; never used to build a
  path);
- 0 to 4 descriptors by `SCM_RIGHTS`, whose count and type are fixed per verb.

A record of the wrong size, an unknown verb, a scalar out of range, or a descriptor count
that does not match is refused (`usage`), and privd closes every descriptor it received.
**Replies** are fixed records too (an `HvErr` code and name, 0 to 2 descriptors). privd's
parser is that one record layout; it is fuzzed like `fuzz_frames`.

**Objects privd acts on**, and how it validates them:
- **Slots:**
  - an index checked against `vm.slots`;
  - privd's table holds, per slot: state (free, placed, configured, running, exited), owner,
    pid, starttime, jail directory descriptor;
  - the uid and gid are `jail_uid_base + slot`, computed, never taken from a request.
- **Paths:**
  - privd opens `jail_base` (or the sandbox base) once at start, after the trusted-path check
    (root-owned chain, no group or other write);
  - every jail operation then works from that descriptor (`openat`, `mkdirat`, `renameat`,
    all with `O_NOFOLLOW`, plus `O_DIRECTORY` for directories);
  - the names are fixed: `<vmm>/<slot>/root`, and the drive and socket names in the table
    below.
- **The jail's contents are hostile** once a VMM has run in it, because the slot uid can write
  there.
  - privd never connects, binds or opens by name inside a jail as root.
  - Socket operations run in a short-lived child that has dropped to the slot uid. The
    descriptor comes back over a socketpair, so a planted link reaches only what the slot uid
    could reach anyway.
  - Files privd must read (the out drive) are opened with `O_NOFOLLOW|O_NONBLOCK` from the
    jail descriptor, and must be regular files with one link, owned by the slot uid.
- **Processes:**
  - only the pid privd recorded at `START`;
  - before any signal, privd checks the pid's starttime and that it runs as the slot uid or as
    root (the jailer, before its drop).
- **Descriptors from the front** are checked by `fstat` for their role. Examples: a regular
  file of at most the role's size, not executable, owned by the front's uid; a directory owned
  by the front's uid, not writable by others; a pipe. Anything else is refused.

**The verbs**, each with what it lets root do:

| Verb | Inputs | privd checks | Root does |
|---|---|---|---|
| `STAGE` | connection id, kind (tree or file), path fd (a pipe holding the caller's path), out pipe fd | §2's connection checks; both pipes | Spawns the stage worker as the caller (uid, gid, groups), with a fixed argv, the path pipe as stdin and the frame pipe as stdout. The worker reads the path and opens it as the caller; privd never reads the path. |
| `HELPER` | helper id (enum), descriptors per the helper's role list, slot (for the slot-uid helpers) | id in the fixed table; descriptor roles; slot state *exited* and owned for slot-uid helpers | Runs one fixed program as the helper uid or the slot's uid, with a fixed environment, timeout and output caps. Returns the exit status. The table: `parse-worker sig` (stdin: package.sig, ≤4 MiB, regular), `parse-worker result` (stdin: result.json, ≤64 KiB), `hull verify` (fd 3: the staged package directory, fd 4: the developer key file; argv paths are fixed names under `/proc/self/fd/3`). Nothing else can be run. |
| `PLACE` | slot, connection id | slot free; per-owner cap; §2 | Recreates `<vmm>/<slot>/root` empty from the jail-base descriptor, `root:slot_gid 0750`. Creates the per-VM cgroup's parent entry (the jailer creates the cgroup itself). |
| `GIVE` | slot, role (enum), image fd | slot placed; role not given yet; regular file owned by the front, size within the role's cap | Copies the image into the jail under the role's fixed name, owned by the slot uid, 0600. The kernel and root filesystem are not roles the front can give: privd links its own configured images. |
| `CONFIG` | slot, vcpus, mem_mib, boot flags (bits) | slot placed; ranges from the configuration | Writes `vm.json` / `vz.json` itself, from these scalars and its own paths. |
| `START` | slot | slot configured | Starts the jailer (Linux) or the sandbox wrapper (macOS) with an argv built from the configuration. Records pid and starttime. Returns the console pipe's read end. |
| `LISTEN`, `DIAL` | slot, port (`LISTEN`: 1080, egress; `DIAL`: 80, ingress, or the control port) | slot placed (`LISTEN`) or running (`DIAL`) | In a child dropped to the slot uid: bind `v.sock_1080`, or connect to `v.sock` and do the `CONNECT <port>` exchange. Returns the descriptor. |
| `STOP`, `KILL` | slot | slot running; pid identity | `STOP`: in a slot-uid child, `PUT /actions` (Ctrl-Alt-Del) to `api.sock`; on macOS, SIGTERM to the helper. `KILL`: SIGKILL. |
| `EXTRACT` | slot, out pipe fd | slot exited; the out drive regular, one link, slot-owned | Runs `debugfs` as the slot uid on that descriptor, with the size caps, into a fresh slot-owned directory. Then the stage worker as the slot uid over it, frames to the pipe. |
| `REMOVE` | slot | slot placed or exited | Removes the jail from the jail-base descriptor (the existing link-safe `rmtree_at`) and the cgroup. Frees the slot. |
| `EXPOSE` | slot | slot running | Makes the slot's cgroup readable (`hv_cgroup_expose`). |

`SIGCHLD` for VMMs arrives in privd, which sends an `EXITED slot, status` event record and
moves the slot to *exited*. Accepted connections reach the front as `ACCEPTED id` event
records, each carrying the descriptor. `CLOSE id` (front to privd) ends a connection's entry.

**What does not need root any more:**
- building drive images;
- writing staged files;
- the broker's DNS and connects;
- every connect or bind inside a jail, which now happens as the slot uid.

## 4. Recovery

privd's records are fixed-size binary entries:
- one file per slot under `/var/lib/hull-vm-priv` (root, 0700), written atomically;
- the fields: slot, owner, pid, starttime, state;
- no path, no string from the front.

At start, before the front exists, privd runs recovery. For each record whose pid still
matches its starttime and runs as the slot uid (or as root, if the jailer died before
dropping), it kills the process. It then removes the slot's jail (path derived from the slot)
and the per-VM cgroups. It kills every process found in the `vms` cgroup subtree. Finally it
clears the records. The front then marks the runs that were live as aborted, from its own
state, without killing anything.

## 5. Accounts and files

| | Linux | macOS (later, §8) |
|---|---|---|
| Front | system account `hull-vm-runner` (no shell, no home), primary group `hull-vm-runner` | hidden role account `_hullvmrunner` |
| Helper | dedicated `hull-vm-helper`, replacing `nobody` | `_hullvmhelper` |
| Callers | group `hull-vm`, as today | as today |

- **The front's state:** `/var/lib/hull-vm`, owned by the front, 0700 (stages, builds, runs,
  logs). Staged packages are readable by a group that only the helper and the front are in, so
  `hull verify` can read them. This replaces today's root-owned, helper-gid seal. privd treats
  their contents as untrusted: it only ever receives descriptors to them, checked for the
  operation's role.
- **privd's files:** jails at `/srv/hull-vm/jail`, as today; slot records in
  `/var/lib/hull-vm-priv`; the configuration, trust and policy files, root-owned as today. The
  front reads those files; it cannot write them.
- **The API socket** comes from the service manager. On Linux that is a `hull-vm-runner.socket`
  unit, `root:hull-vm 0660`. privd keeps the listener and accepts on it (§2). The front serves
  HTTP on the accepted descriptors it receives. Keel needs a way to adopt an already-accepted
  connection, which step 2 adds if it is missing.

## 6. The service contract

One unit, `hull-vm-runner.service`, with privd as its main process:

| Event | Behaviour |
|---|---|
| **Start** | privd runs recovery (§4), then starts the front: it drops to the front account, applies §7's confinement, and execs `hull-vm-runner front` with the socketpair and the API socket. |
| **Front exits or crashes** | privd kills every VMM and the jailers, removes every jail, logs the front's status, and exits non-zero. systemd restarts the unit (`Restart=on-failure`), and recovery finds nothing left. Every run has ended and no grant survives, as with today's runner restart. |
| **privd crashes** | The front sees the socketpair close and exits. VMMs are still in the unit's cgroup, so systemd's `KillMode=mixed` kills them. On restart, recovery removes their jails and records. |
| **Stop** (`systemctl stop`) | privd asks the front to shut down (the front stops runs as today), then kills what is left. |
| **The front hangs** | privd does not watch the front's progress; the existing per-request timeouts stay in the front. A hung front is stopped by the operator. A watchdog is left out until there is a reason for it. |

Runs survive neither a front restart nor a privd restart. Keeping VMs across a front restart
would need grants and relays rebuilt from the front's state, and is not attempted. The
CRASH and REAPER suites keep their "nothing revived" checks. New checks cover each row above.

## 7. The front's own confinement (Linux)

With root gone, the front can be confined far more tightly than the runner can be today.
privd applies all of this before exec, so it does not depend on the unit:
- no capabilities: an empty bounding set, `NoNewPrivileges`;
- an allow-list syscall filter instead of today's deny list;
- Landlock limited to its state directory, read access to the configuration, and the
  executables it runs (`mkfs.ext4`, `debugfs`);
- address families `AF_UNIX`, `AF_INET`, `AF_INET6`.

privd stays under today's unit, but needs no network: an address-family allow list of
`AF_UNIX` and `AF_NETLINK`, applied to privd alone.

## 8. macOS, after Linux

The protocol, the verbs and the boundary are the same. The macOS-specific parts follow
separately, once the Linux split is qualified:
- the `_hullvmrunner` role account;
- the LaunchDaemon's `Sockets` key;
- a Seatbelt profile for the front: the network, its state directory, the configuration
  read-only, no process creation except `mkfs.ext4` and `debugfs`.

Each part has its own qualification round.

## 9. The boundary, and how qualification tests it

**What a compromised front can still do.** To be stated plainly in docs/security.md:
- **Data:** read and alter every caller's staged trees, runs and logs. It holds the trust
  decisions, so it can launch an unsigned package.
- **Grants:** open grants for any run. The broker's reach is the front account's own network
  reach.
- **Identities:** act through `STAGE` as a caller while that caller is connected (§2). It
  cannot act as anyone else.
- **VMs:** run VMs with drives it built, under the jailer as slot uids, within the slot and
  per-owner caps. It cannot choose the kernel, the root filesystem, the VMM or its arguments.

**What it cannot do:**
- become root, or any uid but the slot and helper uids;
- run any program but the fixed helpers;
- write outside its state, or touch the configuration;
- signal a process privd did not start;
- make root follow a link inside a jail.

Today, each of these follows from one memory error in the runner.

**New checks.** Each check below is a test against that boundary. The suite gets a test-only
"hostile front" client: a small program that connects to privd's socketpair in place of the
front, enabled only by a test build of privd, never in a release.
- **The front's identity:** it holds no capability; it cannot read privd's records or write
  the configuration; its syscall filter refuses `setuid` and `ptrace`.
- **Malformed records:** privd refuses each with `usage` and closes the descriptors. This
  covers every malformed record: wrong size, unknown verb, out-of-range slot, a port outside
  the enum, and a descriptor count or type that does not match.
- **Ownership and state:**
  - privd refuses verbs on a slot in the wrong state, and on another owner's slot where an
    owner applies;
  - privd refuses `STAGE` and `PLACE` with an unknown connection id, an id the front already
    closed, an id whose peer has hung up, a root caller, and a caller outside the socket group.
  - A connection the hostile front makes to itself, or a socket it passes to privd by any
    route, is never in privd's table. The front never holds the listener.
  - privd's accept caps hold under a flood of connections.
- **Hostile jails:** a symlink planted at `v.sock`, at a drive name, or at the out drive
  (simulated by the test hook) is never followed as root.
- **The service contract:** a check for each row of §6. Kill the front: every VMM is gone,
  and the unit restarts. Kill privd: every VMM is gone. Restart with stale records: nothing is
  revived.
- **Unchanged:** the whole existing suite, on both Linux hosts through `kvm-qual`.

## 10. What does not change

- The runner API and the CLI.
- The guest contract and the images.
- `runner.json`'s existing keys. New keys: `front_user`; `helper_user` changes its default.
  The installers create the accounts.
- Dev mode: one process, no privd, as today.
- The process backend: test-only, front only.

## 11. Steps

0. **Step 0 (PR #31):** signing a build no longer parses the guest-written `package.sig` as
   root, and docs/security.md and the unit's comment are corrected. Qualified through
   `kvm-qual` before it merges.
1. **This proposal.**
2. **An in-process `HvPriv` interface, with no behaviour change.** Every root operation in the
   core goes through the verbs of §3, implemented in-process: a refactor of `manager.c`,
   `confine.c`, `backend_*.c`, `stage.c`, `verify.c` and `disk_ext4.c`. In-jail connects and
   binds move to slot-uid children. The stage worker reads its path from stdin. Then
   `/axis-audit`, and `kvm-qual` on both hosts plus the macOS suite.
3. **The real split on Linux:**
   - privd forks the front;
   - the record codec, fuzzed;
   - socket activation;
   - the front and helper accounts, and the installer changes;
   - staged files and drive images move to the front;
   - the hostile-front client and §9's checks.
4. **The front's confinement (§7),** then `/c-audit`, `/axis-audit`, and full qualification.
   Release as 0.6.0: the installers create accounts and change ownership.
5. **docs/security.md and docs/architecture.md rewritten** for the two processes.
6. **macOS (§8),** qualified on its own.

Step 2 is safe on its own and turns step 3 into a move rather than a rewrite.

## Decisions (operator, 2026-12-19)

1. **Service layout:** one systemd unit, with privd supervising the front. Front failure,
   restart and stale-VMM recovery are explicit in the service contract (§6).
2. **Helper identity:** a dedicated `hull-vm-helper` account.
3. **Staged packages:** the front owns them. privd treats their contents as untrusted and
   consumes only descriptors validated for the specific operation (§3).
4. **Platform order:** Linux first. macOS uses the same protocol and authority boundaries, and
   its role account and Seatbelt profile are qualified separately (§8).

Tightened after review:
- A peer uid establishes connection identity, not authorization (§2).
- privd accepts API connections itself and registers them, so where a connection was accepted
  never rests on the front's word (§2).
- Each verb is specified by what it lets root do, with how privd validates the objects it acts
  on, including paths derived from its own records (§3, §4).
