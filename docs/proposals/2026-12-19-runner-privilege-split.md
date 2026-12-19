# Proposal: split the runner into an unprivileged front and a small root helper

Status: **draft for review** (2026-12-19). Nothing here is built. Roadmap item 3, after the
0.5.0 release and the automated KVM qualification.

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

**The front**, `hull-vm-runner front`, runs as a dedicated system account (§3). It does
everything that does not need root:
- **The API:** authorization (`SO_PEERCRED` works unprivileged), every handler, state files,
  log serving and garbage collection.
- **The core:** staging control, the review binding, trust and policy decisions, and the
  approval checks.
- **Networking:** the broker (SNI, DNS, outbound connects), ingress and the relays.
- **Bookkeeping:** slots and the readiness probes.
- **Images and drives:** building drive images (`mkfs.ext4`, which needs no root).
- **Stage output:** writing staged files from a stage worker's frames into its own state
  directory.

**privd**, `hull-vm-runner privd`, is the root parent. It starts the front, and then only
answers requests over one inherited socketpair. It:
- **reads no file from the front:** it takes only descriptors and fixed-size scalars;
- **derives every path itself:** paths come from its own config and its own records;
- **holds no network socket**;
- **serves the front only:** it accepts no connection other than the front's.

This is AGENTS.md's rule ("never parse untrusted input as root") extended from parsing to all
request handling. It is also hs-privd's pattern from docs/design.md §2: a closed verb set,
bounded requests, stable error names.

**The difference from the alternative docs/design.md set aside** (a Hull-app runner fronted by
a tiny C helper): there, the helper would have kept the socket, the peer credentials and the
splicing. Here, the front stays the same C code. It loses root, and the helper keeps only what
needs root.

## 2. privd's verbs

Requests are fixed-layout binary frames: a verb, a request id, scalars, up to 4 descriptors by
`SCM_RIGHTS`, and no strings except a run id matching `^[a-z0-9-]{1,32}$`. Replies carry an
`HvErr` name and code. A slot is an index privd checks against `vm.slots`. privd keeps its own
table of slot → (state, pid, starttime, jail path), with a copy in a root-only file for
recovery. It never takes a path or a pid from the front.

| Verb | privd does | Today in |
|---|---|---|
| `STAGE caller_fd, src_kind` | Takes the caller's own connection descriptor, reads its uid itself (`SO_PEERCRED`), and spawns the stage worker as that uid with its groups. The worker's frame pipe goes back to the front. | `stage.c` `spawn_worker` |
| `HELPER kind, in_fd, out_fd` | Spawns `parse-worker sig`, `parse-worker result` or `hull verify` (fixed argv from config) as the helper uid or as a busy slot's uid, with the given descriptors. Returns its exit status. | `verify.c` |
| `PLACE slot` / `REMOVE slot` | Builds or removes the slot's jail (or sandbox root), and its cgroup. | `confine.c`, `cgroup.c` |
| `GIVE slot, drive_fd, role` | Copies or links an image the front built into the jail under a fixed name for the role (root, package, data, input, src, out, kernel), owned by the slot uid, mode 0600. | `backend_fc.c` `fc_prepare` |
| `CONFIG slot, vcpus, mem_mib, ...` | Writes `vm.json` / `vz.json` itself, from scalars and its own paths. | `backend_*` |
| `START slot` | Starts the jailer or the sandbox wrapper. Returns the console pipe. Records pid and starttime. | `fc_start`, `vz_start` |
| `LISTEN slot, port` / `DIAL slot, port` | Binds `v.sock_<port>` in the jail, or connects to `v.sock` (with Firecracker's `CONNECT` exchange). Returns the descriptor. | `fc_stream_listen`, `dial.c` |
| `STOP slot` / `KILL slot` | Ctrl-Alt-Del through `api.sock` / SIGTERM for the vz helper; SIGKILL. Only the recorded pid, after a starttime check. | `fc_request_stop`, `fc_kill` |
| `EXTRACT slot` | Moves the out drive out of the jail. Runs `debugfs` as the slot uid with the size caps, then the stage worker as the slot uid. Returns the frame pipe. | `disk_ext4.c`, `build_extract_work` |
| `EXPOSE slot` | Makes the cgroup readable when the run is ready. | `hv_cgroup_expose` |
| `REAP` | Recovery at start, from privd's own records: kills stale VMMs, sweeps jails and cgroups. | `hv_manager_recover` (its root half) |

`SIGCHLD` for VMMs arrives in privd, which forwards an `EXITED slot, status` event.

**The front cannot ask privd to:**
- run anything but these programs;
- touch a path it chose;
- signal a process it did not start;
- act as a uid it does not hold a connection for, except the fixed helper and slot uids.

**What does not need root any more:**
- **`mkfs.ext4` and its `debugfs -w`:** they build an image from a tree the front owns, with
  `root_owner=` set by option.
- **Writing staged files.**
- **The `connect()` into `v.sock`:** privd makes it, from the jail's root-owned directory, and
  hands the descriptor over.
- **The broker's DNS and connects.**

## 3. Accounts and files

| | Linux | macOS |
|---|---|---|
| Front | system account `hull-vm-runner` (no shell, no home), primary group `hull-vm-runner` | hidden role account `_hullvmrunner` |
| Helper | dedicated `hull-vm-helper`, replacing `nobody` (a shared uid other services may use) | `_hullvmhelper` |
| Callers | group `hull-vm`, as today | as today |

The front's runtime state stays at `/var/lib/hull-vm`, owned by the front, 0700 (stages,
builds, runs, logs). Staged packages are group-readable by a group only the helper and the
front are in, so `hull verify` can read them. That replaces today's root-owned, helper-gid
seal.

privd keeps:
- jails at `/srv/hull-vm/jail` (or the sandbox base), as today;
- slot records in a root-only directory, `/var/lib/hull-vm-priv`;
- the configuration, trust and policy files, root-owned as today. The front reads them; it
  cannot write them.

The API socket comes from the service manager:
- Linux: a `hull-vm-runner.socket` unit, `root:hull-vm 0660`. Keel already accepts an
  activated descriptor.
- macOS: the LaunchDaemon's `Sockets` key.

Neither the front nor privd creates it.

## 4. The front's own confinement

With root gone, the front can be confined far more tightly than the runner can be today:
- **Linux:**
  - no capabilities and `NoNewPrivileges`;
  - an allow-list syscall filter instead of today's deny list;
  - Landlock limited to its state directory, its runtime directory and read access to the
    configuration;
  - `ProtectHome=yes`, `PrivateDevices`, `ProtectProc=invisible`.

  privd applies these to the front itself, before exec, so they don't depend on the unit.
- **macOS:** a Seatbelt profile for the front: the network, its state directory, the
  configuration read-only, no process creation.

privd stays under today's unit. It no longer needs the network: an allow list of address
families (`AF_UNIX`, `AF_NETLINK`) applied to privd alone.

## 5. Lifecycle and recovery

**When the front dies,** privd kills every VMM, removes every jail and exits. The service
manager then restarts both. This is today's semantics: a runner restart ends every run, and no
grant survives. Keeping VMs across a front restart would need grants and relays restored from
the front's state, so it is not attempted.

**When privd dies,** the front sees its socketpair close and exits. The service's
`KillMode=mixed` still stops every VMM, because they stay in privd's cgroup, as today.

**At start,** privd runs `REAP` from its own records before starting the front. The front
then marks runs that were live as aborted, from its own state, without killing anything. The
"no revival" checks of the CRASH and REAPER suites stay as they are.

## 6. What a compromised front can still do

To be stated plainly in docs/security.md:
- **Data:** read and alter every caller's staged trees, runs and logs. It holds the trust
  decisions, so it can launch an unsigned package.
- **Grants:** open grants for any run, within the host's network reach. That is no more than
  the front account's own reach.
- **Identities:** act through `STAGE` as any caller currently connected to it. It cannot act as
  any other user.
- **VMs:** start VMs with drives it built, under the jailer or sandbox as slot uids. It cannot
  choose the kernel, the root filesystem or the VMM.

**It cannot:**
- become root, or any uid but the slot and helper uids;
- write outside its state;
- touch the configuration;
- signal processes it did not start.

Today, each of these follows from one memory error.

## 7. What does not change

- The runner API and the CLI.
- The guest contract and the images.
- `runner.json`'s existing keys. New keys: `front_user`, and `helper_user`, whose default
  changes. The installers create the accounts.
- Dev mode: one process, no privd, as today.
- The process backend: test-only, front only.

## 8. Steps

0. **Fix independently, now, as a separate small PR:**
   - `sign_work` parses the build guest's `built/package.sig` as root. Move it to the parse
     worker, as slot uid.
   - Correct docs/security.md's list of what root parses, and the unit's comment, which says
     `debugfs` runs as the helper.
1. **This proposal (review).**
2. **An in-process privd interface,** with no behaviour change. Every root operation in the
   core goes through `HvPriv` (the verbs of §2), implemented in-process. This is a refactor of
   `manager.c`, `confine.c`, `backend_*.c`, `stage.c`, `verify.c` and `disk_ext4.c`. Then
   `/axis-audit`, and the KVM suites on both hosts plus macOS.
3. **The real split:**
   - privd forks the front;
   - the frame codec is fuzzed like `fuzz_frames`;
   - socket activation;
   - the new accounts and installers;
   - staged files and drive images move to the front.

   New suite checks:
   - the front holds no capability;
   - the front cannot open privd's records;
   - privd refuses out-of-range slots, unknown verbs, paths, and a caller descriptor that is
     not a connection;
   - killing the front ends every run;
   - killing privd stops every VMM.
4. **The front's confinement (§4),** then `/c-audit` and full qualification on all three
   platforms.
5. **docs/security.md and docs/architecture.md rewritten** for the two processes.

Step 2 is safe on its own and makes step 3 a move rather than a rewrite. The release after
step 4 is a minor version (0.6.0), because the installers create accounts and change
ownership.

## Decisions for the operator

1. **One unit with privd as the parent** (recommended) or two units with a socket between
   them. One unit keeps today's cgroup delegation, `KillMode`, and restart semantics. Two units
   would let the front restart alone, but needs the VM-survival work that §5 sets aside.
2. **Dedicated helper account** instead of `nobody` (recommended: yes; it is a separate
   change, but the new installers are the time to make it).
3. **The front owns staged packages:** accepted, because the trust decisions move with it
   (§6). The alternative, root-owned staging, would keep a file-writing verb in privd.
4. **macOS in the same milestone,** or Linux first. The split is the same code. macOS gains
   more, having no containment today, but adds a role account and a Seatbelt profile to
   qualify.
