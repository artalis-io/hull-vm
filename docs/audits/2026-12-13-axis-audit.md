# Machine architecture axis audit, 2026-12-13

Tree: branch `architecture` at `27c3e3e`. Its code (`runner/`, `guest/`, `cli/`, `packaging/`) is
identical to `0991910`, the qualified release. Reference: `docs/architecture.md`. Procedure:
`.claude/skills/axis-audit/SKILL.md`.

Scope limits of this run:
- **Report only.** No source, test, config or doc was changed except this file. `docs/architecture.md`
  §4 is not edited; a proposed replacement is at the end of this report.
- No build, no `make`, no sanitizer or fuzz run, no `e2e_process.sh` run (it was not needed to
  settle any question below). No KVM host. Everything marked **needs KVM verification** was
  read from code only.
- Every finding cites file:line at `27c3e3e`. "Confirmed" means the code path was read end to end.
  "Plausible" means the code allows it but a precondition (a kernel behaviour, an exploit, an
  operator setting) was not verified.

---

## 1. Architecture map

| File | Symbols | Layer / axis |
|---|---|---|
| `runner/src/hv.h:244-294` | `HvDrive`, `HvVmSpec`, `HvVm`, `HvBackend`, `hv_backend_select` | VM interface. `HvVm` mixes neutral and backend state (G5). |
| `runner/src/backend_fc.c` | `fc_*`, `BOOT_ARGS`, `proc_starttime`, `cleanup_paths`, `hv_backend_select` | VMM (Firecracker) **and** confinement (jailer argv, uid slot math, chroot layout, chown, cgroup args and removal) **and** transport (UDS vsock) **and** process identity. `hv_backend_select` (selection) also lives here. |
| `runner/src/backend_proc.c` | `p_*` | Test double: VMM + transport (TCP loopback) + disk format (directories). No confinement. |
| `runner/src/images.c` | `hv_copy_plain` (core), `hv_mkfs_ext4` (disk format, called only from `fc_drive_from_tree`) | Core + disk format in one TU. |
| `runner/src/manager.c` | lifecycle, slots (`alloc_slot` 232), launch, build, stop, recover, API routes | Core. Contains disk-format and confinement knowledge in `build_extract_work` (G1) and the drive-name lists (N15). |
| `runner/src/ingress.c` | `guest_dial`, `hv_probe_start`, `HvIngress` | Core. Parses the Firecracker `OK` reply (G3). |
| `runner/src/broker.c` | `hv_broker_listen` (AF_UNIX path), grants, SNI, splice | Core; listener is a filesystem path (G2). |
| `runner/src/relay.c`, `sni.c`, `logsink.c` | splice, ClientHello, capped console | Core / plumbing. Backend-neutral. |
| `runner/src/stage.c`, `verify.c`, `config.c` (policy, trust) | staging, `hv_verify_decide`, `hv_elf_arch`, review | Core. Backend-neutral. |
| `runner/src/config.c` | `HvConfig.vm` (`hv.h:126-134`), `hv_config_preflight` | Config: Firecracker, jailer, ext4 keys flat (G6). Hypervisor check `/dev/kvm` only for dev+firecracker (`config.c:394`). |
| `runner/src/cgroup.c` | `hv_cgroup_setup`, `hv_cgroup_jailer_args`, `hv_cgroup_remove`, `hv_cgroup_expose` | Confinement (jailer-specific argv builder), called from the driver and the core (`manager.c:1062`). |
| `runner/src/children.c` | `hv_children_watch` (SIGCHLD self-pipe, `waitpid(pid, WNOHANG)`) | Host plumbing. |
| `runner/src/util.c` | `hv_run`, `hv_move_file`, `hv_read_file`, ... | Host plumbing. |
| `runner/src/main.c` | startup, `hv_manager_recover` before serving, `hv_manager_shutdown` | Core / selection reporting. |
| `guest/init/hull-vm-init.c` | PID 1: `read_cmdline`, mounts `/dev/vd[b-d]`, vsock 80/1080, `on_stop`, `reboot(RB_AUTOBOOT)` | Guest. Depends on CAD→SIGINT (G10) and on reboot→VMM exit (N7). |
| `cli/` | `lib/runner.ts` etc. | Product. Clean (see trace grep). |
| `packaging/systemd/hull-vm-runner.service` | `KillMode=mixed`, `Delegate=yes`, `ConditionPathExists=/dev/kvm` | Host plumbing; also the only hypervisor presence check in system mode. |

Config keys and their axis (`hv.h:126-134`, `config.c:7-13`):
- VMM: `vm.backend`, `vm.firecracker`, `vm.kernel`, `vm.rootfs`, `vm.build_rootfs`, `vm.vcpus`,
  `vm.mem_mib`, `vm.build_*`, `vm.boot_timeout_s`, `vm.stop_grace_s`.
- Confinement: `vm.isolation`, `vm.jailer`, `vm.jail_base`, `vm.jail_uid_base`, `vm.jail_uid_count`,
  `vm.jailer_args`, `vm.cgroups`, `vm.mem_overhead_mib`, `vm.pids_max`.
- Disk format: `vm.mkfs`, `vm.debugfs`, `vm.data_mib`.
- Core: `vm.max_log_mib`, `vm.build_timeout_s`, `limits.*`, `broker.*`.
All are flat under `vm`.

The vtable in `docs/backends.md` matches `hv.h:267-290`. The `HvBackend` snippet in
`docs/design.md` §3 is stale (old signatures, "pidfd watched by Keel", no `connect_preamble`,
no `meta_json`); informational.

### Mechanical grep (skill step 3)

Pattern from the skill, run over `manager.c main.c stage.c verify.c policy.c broker.c ingress.c
relay.c` plus `images.c children.c util.c logsink.c cgroup.c sni.c`, and over `cli/` sources.

| Hit | Verdict |
|---|---|
| `main.c:118-119, 178-181`, `manager.c:2091-2092`, `manager.c:1282` (`be->name`, `vm.isolation` in check-config, startup log, `/v1/health`, run event) | Justified: display strings (contract 3.7). |
| `manager.c:1398-1449` (`be->name` x2, `vm.jailed`, `vm.uid/gid`, `vm.root/out.ext4`, `drive_paths[1]`, `debugfs`) | **G1.** |
| `manager.c:233-246, 2668` (`jail_uid_count`, slot allocator) | **G4** (confinement in core). |
| `manager.c:933-934, 1656, 2715-2716` (`pkg.ext4`, `data.ext4`, `input.ext4`, `src.ext4`, `out.ext4`) | **N15** (new): disk-format file names in the core. |
| `manager.c:1062` (`hv_cgroup_expose`) | Confinement call from the core (part of G4). |
| `manager.c:843-863, 1492, 2004-2245` (`j->uid`, `c->uid`) | Caller uid, not VM uid. Justified. |
| `broker.c:6-7`, `ingress.c:5` (comments name Firecracker / `v.sock`) | Comments only; the code coupling is G2/G3. |
| `images.c` (`mkfs`, `debugfs`, `ext4`) | Disk format code in a core TU; only `fc_drive_from_tree` calls `hv_mkfs_ext4`. Part of G6/G1 cleanup, no behaviour issue. |
| `cgroup.c` (`jailer`) | Confinement module; fine as a module, wrong that the core calls it directly (G4). |
| `util.c:584` (`setuid`) | Host plumbing (`hv_run` drop). Justified. |
| `stage.c`, `verify.c`, `policy.c`, `relay.c`, `sni.c`, `logsink.c` | Clean. |
| `cli/` (`app.ts`, `lib/`, `commands/`, `tests/`) | Clean. Only a comment in `cli/lib/runner.ts:4` says "(system runner, root, jailer)". |

---

## 2. Traces

`[B]` marks every point where the core touches backend-specific knowledge or a backend
behaviour the core silently depends on. `[L]` marks loop-thread work that can block.

### 2.1 Launch

1. `POST /v1/runs` → `h_run_create` (`manager.c:2258`): `authorize`, `find_stage`, approved
   `review_digest` must equal the stage's (2272), `quota_run` (2279), `run_new` (2284, no
   `state.json` yet), `LaunchJob`, `submit(launch_work, launch_done)` (2302).
2. Worker: `launch_work` (`manager.c:1095`):
   - `hv_copy_plain` staged pkg → `<run>/pkg-tree` (1105), `hv_rehash` (1106), artifact compare;
   - `hv_trust_load` + `hv_verify_decide` on the tree (1114); `verify.c:182` parses `package.sig`
     with `sh_json` **as root** (N9); `hull verify` runs as the helper uid;
   - input re-hash, `hv_policy_load`, `hv_review_build`, `review_digest_of` (1137): review binding;
   - `be->binary_supported` (1154) `[B]` (FC: `uname` in the driver, G9);
   - `signer.pub`, then `be->drive_from_tree` for pkg, data, input (1176, 1181, 1200). Sizes in
     MiB computed by the core (`*5/4 + 32`); FC → `hv_mkfs_ext4` + `debugfs rmdir /lost+found`.
3. Loop: `launch_done` (`manager.c:1209`):
   - `alloc_slot` (1229) `[B]` (uid slot is confinement, G4);
   - `HvVmSpec` filled (1234-1253): kernel/rootfs paths from `c->vm.*`, `hullvm.*` args (guest
     contract, correctly in the core), `test_exit_s` hook;
   - `be->prepare` (1254) `[B][L]`: FC sets `jailed/uid/gid/root` in `HvVm` (G5), `link_or_copy`
     kernel+rootfs, `hv_move_file` each drive into the jail, writes `vm.json`
     (`backend_fc.c:111-205`). With `jail_base` on another filesystem this is a full copy on the
     loop (N2);
   - `hv_broker_new` (1261); `be->host_listen_path` (1263) `[B]` returns `<root>/v.sock_1080`;
     `hv_broker_listen` binds that AF_UNIX path (`broker.c:640`) `[B]`; `be->prepare_listener`
     chowns it to the jail uid (G2);
   - `be->start` (1272): FC builds jailer argv incl. `hv_cgroup_jailer_args` and forks
     (`backend_fc.c:219-296`); `proc_starttime(pid)` recorded (294);
   - `hv_logsink_attach` console pipe (1279); `hv_children_watch(pid, on_vm_exit)` (1281);
   - `run_persist` (1283): **first** `state.json` with backend meta (N14);
   - probe timer (1285).
4. Readiness: `probe_again` (1071) → `hv_probe_start` (`ingress.c:195`) → `guest_dial` (104) →
   `be->connect` (107; FC: nonblocking AF_UNIX connect to `<root>/v.sock`), `be->connect_preamble`
   (118; FC: `CONNECT 80\n`) `[B]`, then `dial_ready` reads one line and requires `"OK "`
   (`ingress.c:96-98`) `[B]` (G3) → `probe_dialled` sends `GET /` → `probe_read` wants `HTTP/`.
5. `on_probe` (`manager.c:1035`): on success `hv_ingress_new`/`hv_ingress_listen` on
   `127.0.0.1:0` (1052-1054), status `ready`, `hv_cgroup_expose` (1062) `[B]`, `run_persist`,
   reply. On failure, retry every 500 ms until `boot_deadline`, then `readiness_timeout`.

### 2.2 Guest-initiated stream

1. Guest: app connects to `127.0.0.2:443` → init's egress forwarder (`hull-vm-init.c:244-258`,
   runs as nobody) → `vsock_connect_host(1080)` (`hull-vm-init.c:196-204`, CID 2).
2. Firecracker (VMM, jail uid) connects to `<jail root>/v.sock_1080` `[B]` (FC hybrid vsock
   convention: the core's listener path is FC's naming, produced by `fc_host_listen_path`,
   `backend_fc.c:207-211`).
3. Runner: `broker.c:589` `on_accept` on that run's listener fd. **Run attribution is the
   listener**: each `HvBroker` has one `lfd`, created per run in `launch_done` (1261-1265). The
   path is 0600, owned by the run's jail uid (`fc_prepare_listener`), inside that run's chroot.
   Holds by construction on FC. Not tested (no check that run B cannot reach run A's listener).
4. `max_conns` cap (`broker.c:600`), `on_guest_ready` reads the ClientHello (bounded, timed),
   `hv_parse_sni`, `after_hello` (496) requires an active grant on this run, `resolve_work` on the
   DNS pool, `allowed_addr`, `try_connect`, grant re-check, `hv_relay_start` replays the hello.
5. Process backend: no guest-initiated streams are produced (`backend_proc.c:13-14`), so this path
   is only exercised by `test_broker.c` and `e2e_kvm.sh`.

### 2.3 Build

1. `POST /v1/builds` → `h_build` (`manager.c:2164`): source stage, review digest, per-user build
   quota (not counted against `limits.max_runs`), `BuildJob`, `submit(build_prep_work,
   build_prep_done)` (2205).
2. Worker `build_prep_work` (1363): `hv_copy_plain` → `src-tree`, `hv_rehash`,
   `be->drive_from_tree` for `src` (ro) and `out` (rw, 1024 MiB, owner 1000) (1377, 1382).
3. Loop `build_prep_done` (1566): `alloc_slot` `[B]`, spec (`hullvm.mode=build`),
   `be->prepare` + `be->start` (1590) `[B][L]`, `hv_children_watch(build_vm_exit)` (1598),
   `build_timeout` timer. **No state is persisted for a build** (N1).
4. Guest: init mounts `/dev/vdb` → `/src`, `/dev/vdc` → `/out` (`hull-vm-init.c:414-416`), runs
   the build steps, then `reboot(RB_AUTOBOOT)` (506) `[B]` (N7: relies on `reboot=k`).
5. VMM exits → SIGCHLD → `children.c:on_ready` → `build_vm_exit` (1602) → `submit
   (build_extract_work)`.
6. Worker `build_extract_work` (1388) `[B]` throughout (G1):
   - `xuid = vm.jailed ? vm.uid : helper_uid` (1398-1399);
   - `be->name == "process"` → use `vm.drive_paths[1]` (1400-1401);
   - else `hv_move_file(vm.root/out.ext4 → <build>/out.ext4)` (1408-1413), O_NOFOLLOW, regular,
     nlink 1, `fchown` to xuid (1418-1425), then `debugfs rdump /pkg` and `dump /result.json` as
     xuid (1428-1443);
   - `be->name != "process"` → `pkg` must be a directory (1445-1453);
   - root reads `result.json` (64 KiB cap, O_NOFOLLOW) and **parses it with sh_json** (1458-1465)
     (N9);
   - `hv_copy_in(pkg → built, as xuid)` (1492): the stage worker reads guest output;
   - root reads and parses `built/package.sig` (1497-1504) (N9), binds `binary_hash` and
     source hashes.
7. Loop `build_extract_done` (1667): `build_remove_intermediates` (names include `src.ext4`,
   `out.ext4`) `[B]` (N15), `build_cleanup_vm` → `be->cleanup` + `free_slot` (1621-1627), `Build`
   record, reply with the unsigned signature document.
8. Re-sign: `POST /v1/builds/:id/sign` → `sign_work` (1763) → `evaluate_package` (1862) → new
   staged package, reviewed as `local-dev`. No backend touch.

### 2.4 Stop

1. `POST /v1/runs/:id/stop` → `h_stop` (`manager.c:2533`): status `stopping`, ingress and broker
   closed (2565-2566).
2. If `launching` → `stop_requested` (launch_done unwinds). If started but not ready →
   `fail_launch` (no graceful stop). Else `be->request_stop` (2576) `[B][L]`, then
   `on_stop_grace` timer (`stop_grace_s`, default 5 s).
3. FC: `fc_request_stop` (`backend_fc.c:325-350`): **blocking** AF_UNIX connect to
   `<root>/api.sock`, `PUT /actions SendCtrlAltDel`, `recv`, each bounded by 1 s
   `SO_SNDTIMEO`/`SO_RCVTIMEO` (Linux applies `SO_SNDTIMEO` to AF_UNIX `connect` too), so up to
   about 3 s on the loop (G8). Process: `kill(-pid, SIGTERM)` (`backend_proc.c:268`), no init grace.
4. Guest: `reboot(RB_DISABLE_CAD)` (`hull-vm-init.c:398`) makes CAD deliver SIGINT to PID 1 `[B]`
   (G10) → `on_stop` → `kill(-app, SIGTERM)`, 5 s, `SIGKILL` (468-476) → app exits →
   `reboot(RB_AUTOBOOT)` (506) `[B]` (N7) → with `reboot=k` Firecracker exits.
5. SIGCHLD → `on_vm_exit` (`manager.c:1011`): `vm_gone`, exit code, `teardown` (no kill since
   `vm_gone`) → `finalize` (926): cancel kill timer, `be->cleanup` (FC: `rmtree
   <jail_base>/firecracker/<id>`, `hv_cgroup_remove`), remove drive names `[B]` (N15),
   `free_slot`, status `stopped`, `run_persist`, answer waiters.
6. If the guest does not exit within `stop_grace_s`: `on_stop_grace` → `teardown` → `be->kill`
   (SIGKILL) + 10 s `on_kill_timeout` → `finalize` on exit or on timeout (N8).

Races, read from code:
- Stop racing guest exit: whichever comes first; `finalize` cancels the grace timer (929-931);
  `teardown`/`finalize` are guarded by `torn_down`/`finalized`. Holds.
- Kill racing exit: `fc_kill` checks `vm->exited` (`backend_fc.c:354`), set only by `on_vm_exit`
  after `waitpid` reaped the pid, so no signal to a reused pid. Holds.
- Failed start after partial prepare: `vm_started = vm_gone = 1` (1255-1256, 1268-1269,
  1273-1274) makes `finalize` call `be->cleanup`; `fc_prepare` sets `jailed` and `root` first, so
  cleanup finds the jail. Holds. A crash inside this window is N14.

### 2.5 Crash recovery

1. Runner killed with a run live. Shipped unit: `KillMode=mixed` (`hull-vm-runner.service:20`)
   makes systemd SIGKILL the rest of the service cgroup (the VMMs in `<unit>/vms/<id>`) before
   the restart. With `KillMode=process` (qualification drop-in `REAPER=1`) the VMM survives.
2. Restart: `main.c:166-167` → `hv_manager_new` (slot table zeroed, `manager.c:2668`) →
   `hv_manager_recover` (2683), before the server loop runs:
   - purge `state_dir/{stages,builds,work,vms}` (2686-2697). **`builds/` is deleted without
     reaping anything** (N1); nothing under `vm.jail_base` is swept;
   - for each `runs/<id>/state.json` with status `starting|ready|stopping`: `m->be->reap_stale
     (c, meta)` (2713) using the **currently configured** backend (N3);
   - FC `fc_reap_stale` (`backend_fc.c:376-389`): kill only if `/proc/<pid>/stat` start time
     equals the persisted one, then `usleep` up to 5 s for it to go `[L]` (startup only), then
     `cleanup_paths` with the **current** `jail_base` (N13) and `hv_cgroup_remove`;
   - process `p_reap_stale` (`backend_proc.c:282-290`): `kill(-pid, SIGKILL)` on pid alone (N4),
     `rmtree(root)`;
   - drive names removed from the run dir `[B]` (2715-2726), `state.json` rewritten `aborted /
     runner_restarted`, grants `[]`, log line appended.
3. Runs with no `state.json` (crash before `launch_done:1283`) are skipped here (2706) and by
   `gc_runs` (2636) forever (N14).
4. Qualified on KVM: both crash cases for **runs** (`e2e_kvm.sh:271-327`, 67/67 at `0991910`).
   Not tested: crash or restart during a **build**.

---

## 3. Findings

Severity scale: high/critical only for a correctness or security failure with a concrete
scenario. Couplings with no impact today are medium/low/informational.

### G1. Build-output extraction is in the core (medium, confirmed)

- Where: `manager.c:1388-1453` `build_extract_work`: `be->name` compared twice (1400, 1445),
  `vm.drive_paths[1]` (1401), `vm.root` + `/out.ext4` (1408), `vm.jailed/uid/gid` (1398-1399),
  `debugfs` run directly (1431).
- Contract: §2.5, §3.6.
- Why: a second VMM or disk format (VHDX, or VZ with a different jail layout) needs edits here.
  The unprivileged-extraction rule is implemented in the core, keyed on `vm.jailed`.
- Scenario: adding a VZ backend requires editing `manager.c:1398-1453`.
- Fix (migration step 1): add `int (*drive_extract)(const HvConfig *, HvVm *, const char *role,
  const char *dest_dir, uid_t *xuid, gid_t *xgid, HvErr *)` to `HvBackend`. Move lines 1398-1453
  into `fc_drive_extract` (move out of jail, checks, chown, two `debugfs` calls, `pkg` dir check)
  and a `p_drive_extract` that returns `drive_paths[i]` for the role. The core keeps reading
  `result.json` and calling `hv_copy_in` as the returned uid. Needs KVM verification
  (`e2e_kvm.sh` build section).

### G2. The guest listener is a filesystem path the core binds (medium, confirmed; wider than listed)

- Where: `hv.h:274-275`; `manager.c:1262-1265`; `broker.c:640-668` (`hv_broker_listen` takes a
  path and binds AF_UNIX); `backend_fc.c:207-217`; `backend_proc.c:111-121`.
- Contract: §2.4.
- Why: VZ hands over connections through a delegate; hvsock binds `AF_HYPERV`. Neither fits
  "core binds a Unix path the driver named". The broker itself is tied to AF_UNIX.
- Fix (step 3): `int (*stream_listen)(HvVm *, uint32_t port, HvErr *)` returns a listening,
  nonblocking fd (FC: bind + chown + chmod inside the driver). Change `hv_broker_listen` to
  `hv_broker_attach(HvBroker *, int lfd)`; keep path unlinking in `be->cleanup`.

### G3. The transport handshake is in the core (low, confirmed; more than the preamble)

- Where: `ingress.c:79-101` sends the driver's bytes and then parses a newline-terminated reply
  that must start with `"OK "` (98): that is Firecracker's reply format, not a neutral rule.
  `hv.h:280-281` `connect_preamble`.
- Contract: §2.4.
- Scenario: a VMM with no preamble works today (prelen 0). One with a different handshake needs
  `ingress.c` edits. Cloud Hypervisor uses the same `CONNECT`/`OK` protocol, so it would work.
- Fix (step 3): give the driver a `connect_step(HvVm *, int fd, int *done)` called on readiness
  by `guest_dial`, or let `connect` return a fd plus a small driver-owned state machine. Keep the
  timeout in the core.

### G4. Confinement lives in the FC driver and the core (medium, confirmed)

- Where: `backend_fc.c:113-123` (uid = `jail_uid_base + slot`, chroot path), 128/140/197/215
  (chown), 234-254 (jailer argv), 249 (`hv_cgroup_jailer_args`), 358-368 (jail and cgroup
  removal); `manager.c:232-246` (slot allocator), 1229/1574 (`alloc_slot`), 1062
  (`hv_cgroup_expose` from the core).
- Contract: §2.3.
- Scenario: Cloud Hypervisor with a non-jailer confinement would copy the slot math and chroot
  layout; the core would keep calling `hv_cgroup_expose`.
- Fix (step 5): `confine_jailer.c` / `confine_none.c` with `identity(slot)`, `root()`,
  `wrap_argv()`, `remove()`, `reap()`. Move `alloc_slot` with it. Not a fix to apply now.

### G5. `HvVm` holds backend state the core reads (low, confirmed)

- Where: `hv.h:255-263`: `root`, `uid/gid`, `jailed`, `starttime`, `proc_port`, `drive_paths`.
  The core reads `root/uid/gid/jailed/drive_paths` only in G1, and `pid` for
  `hv_children_watch` and an event. The core also writes `vm.exited` (`manager.c:1017`).
- Contract: §3.1.
- Fix (step 5): after G1, move these fields into an opaque `void *be_state` allocated by
  `prepare`; keep `pid`, `exited`, `console_fd` neutral.

### G6. Backend keys flat in config; the KVM check is an FC dev-mode special case (low, confirmed)

- Where: `hv.h:126-134`; `config.c:182-187, 219-253`; `config.c:394-397` checks `/dev/kvm` only
  when `backend == firecracker && !system`. In system mode the runner probes nothing; the only
  check is the unit's `ConditionPathExists=/dev/kvm`. A missing or inaccessible hypervisor then
  shows as `guest_exited_during_startup` (VMM exit code), not `no_hypervisor`. Health does not
  report the hypervisor.
- Contract: §2.1, §2.2, §3.7.
- Fix (steps 4 and 6): `hv_hypervisor_probe()` in host plumbing, run at startup for every
  combination, result in the startup log and `/v1/health`. Config nesting is a public config
  change: document it first.

### G7. Process identity is inside the FC driver (low, confirmed)

- Where: `backend_fc.c:38-57` `proc_starttime` (Linux `/proc` only). The process backend has no
  equivalent and reaps by pid alone (see N4).
- Contract: §2.6, §3.4.
- Fix (step 4): `hv_proc_ident(pid, uint64_t *start)` in `util.c` (Linux: `/proc/<pid>/stat`
  field 22; macOS: `proc_pidinfo(PROC_PIDTBSDINFO)` `pbi_start_tvsec/usec`). Use it in both
  backends.

### G8. `request_stop` blocks the event loop (medium, confirmed; bound corrected)

- Where: `manager.c:2576` → `backend_fc.c:325-350`. Blocking `connect`, `send`, `recv`, each
  bounded by 1 s. On Linux `SO_SNDTIMEO` also bounds AF_UNIX `connect`, so the worst case is about
  **3 s**, not 2 s.
- Contract: §3.2.
- Scenario: a VMM throttled by its `cpu.max` or slow to answer stalls every API call, relay and
  broker stream on the host for up to 3 s per stop. A user with several runs can stop them in a
  row.
- Fix (step 2): make `fc_request_stop` nonblocking: create the socket with `O_NONBLOCK`, connect,
  write the request when writable, and do not wait for the reply (the grace timer already bounds
  the outcome); register the fd with a watcher that closes it on readable/timeout. Needs a small
  `HvBackend` change (pass `KlEventCtx *`) or a fire-and-forget write. Needs KVM verification
  (stop path).

### G9. Guest-arch check uses `uname` inside the VMM driver (low, confirmed)

- Where: `backend_fc.c:59-77`. The `"arm64" → "aarch64"` mapping is a macOS `uname` string in a
  Linux-only driver. The process backend checks only `access(X_OK)` (`backend_proc.c:66-73`), so
  `binary_unsupported` differs by backend.
- Contract: §2.1.
- Fix (step 4): `hv_host_can_boot(arch)` in host plumbing; drivers declare their supported guest
  arches.

### G10. The stop trigger is Firecracker's CAD (low today; blocker for any second VMM; confirmed)

- Where: `hull-vm-init.c:398` (`RB_DISABLE_CAD`), `backend_fc.c:324-350`.
- Contract: §2.8.
- Scenario: Cloud Hypervisor and VZ have no Ctrl-Alt-Del; their power-button request does nothing
  in a guest with no ACPI daemon. The run then always takes the hard-kill path after
  `stop_grace_s`, and the app gets no SIGTERM.
- Fix (step 7): a vsock control port in the init (VMM-neutral), keeping CAD as the FC fallback.
  New image set and KVM run. Plan it together with N7.

### N1. Builds are not persisted, not stopped at shutdown, not reaped after restart (medium, confirmed)

- Where: `build_prep_done` (`manager.c:1566-1600`) persists nothing; `hv_manager_shutdown`
  (2765-2784) walks `m->runs` only; `hv_manager_recover` purges `state_dir/builds` (2686-2697)
  without calling `reap_stale`; nothing sweeps `vm.jail_base`.
- Contract: §3.1 (exactly one teardown, restart-reap included), §3.4; security.md "Retention:
  ... builds expire after an hour".
- Scenarios:
  1. Shipped unit, `systemctl restart hull-vm-runner` (or a crash) during a build: systemd kills
     the build VMM, but `/srv/hull-vm/jail/firecracker/b-<id>/` stays forever. It holds the
     user's source image (`src.ext4`) and the output image, and the per-VM cgroup directory
     `<unit>/vms/b-<id>` is never removed by the runner. Confirmed by code; the cgroup part may be
     trimmed by systemd on unit stop (plausible, needs KVM verification).
  2. With `KillMode=process` (the qualification drop-in) or in dev mode: the build VMM keeps
     running with no `build_timeout_s`. In system mode the new runner's slot table is empty, so
     the orphan's uid (64000+slot) can be given to a new VM while the orphan lives. That breaks
     "a uid that owns nothing else while the build holds its slot" (security.md), which the
     extraction relies on.
- Fix (small, backend-neutral, uses the existing interface):
  - in `build_prep_done` after `start` succeeds, write `<build dir>/state.json` = `{"backend":
    <be->meta_json>}` (same writer as `run_persist`);
  - in `hv_manager_recover`, before purging `builds`, read each `builds/*/state.json` and call
    the reaper (same selection as N3);
  - in `hv_manager_shutdown`, keep a list of in-flight `BuildJob`s in `HvManager` and
    `be->kill` + `be->cleanup` them.
  Add a `CRASH` build case to `e2e_kvm.sh` and a restart-during-build case to
  `e2e_process.sh`. Needs KVM verification.

### N2. `be->prepare` runs on the event loop and can copy whole images (medium, confirmed; impact conditional)

- Where: `launch_done` → `be->prepare` (`manager.c:1254`); `build_prep_done` (1590);
  `fc_prepare` → `link_or_copy` (`backend_fc.c:88-109`, 134-136) and `hv_move_file`
  (`util.c:397-430`, 139). Both fall back to a byte copy on `EXDEV`.
- Contract: §3.2.
- Scenario: `vm.jail_base` on a different filesystem from `state_dir` and the images (the
  defaults are `/srv/hull-vm/jail` and `/var/lib/hull-vm`; `docs/backends.md` §7 lists the
  `EXDEV` fallback as supported). Each launch then copies the kernel, the rootfs and every drive
  on the loop thread. `hv_move_file` does not keep sparseness, so a build writes the 1 GiB
  sparse `out.ext4` densely, and a run writes 256 MiB for `data.ext4`. Every API call, relay
  and broker stream on the host stalls for that time. On the default single-filesystem layout
  these are `link`/`rename` and fast.
- Fix: call `be->prepare` at the end of `launch_work` / `build_prep_work` (the worker already
  owns the run or build until its done callback). This needs the slot allocated before
  `submit` (in `h_run_create` / `h_build`, released on failure). Separately, make the `EXDEV`
  path sparse-aware (`SEEK_DATA`/`SEEK_HOLE`). Needs KVM verification.

### N3. Recovery uses the configured backend's reaper for every persisted run (low, confirmed)

- Where: `manager.c:2713` ignores `meta.backend` (written by `fc_meta_json:394`,
  `p_meta_json:295`).
- Contract: §3.4 ("handed back to the same backend"), goal 11.
- Scenario (dev mode only; system mode refuses `process`): switch `vm.backend` between runner
  starts with the same `state_dir`. A `process` record given to `fc_reap_stale` has no
  `starttime`, so the app is not killed and keeps serving on its loopback port. A
  `firecracker` record given to `p_reap_stale` is killed by `kill(-pid)` on pid alone.
- Fix (low risk): in `hv_manager_recover`, map `hv_json_str(meta, "backend")` to
  `hv_backend_firecracker()` or `hv_backend_process()`. Refuse to use the process reaper when
  `c->system`. For an unknown name, log and skip the kill but still mark the run aborted.

### N4. The process backend reaps by pid alone (low, confirmed; refutes a §4 "in line" claim)

- Where: `backend_proc.c:282-290`, `p_meta_json` (292-300) persists no start time.
- Contract: §3.4. `docs/architecture.md` §4 says "`reap_stale` identifies processes by pid plus
  start time", which is true for FC only.
- Scenario: dev host reboot, then the runner starts: if an unrelated process-group leader of the
  same user got the old pid, it is SIGKILLed with its group.
- Fix: with G7's `hv_proc_ident`, record and compare the start time. Dev-only, so low.

### N5. Selection is not fully validated or reported (low, confirmed)

- Where: `config.c:138` (default `isolation "jailer"`), `config.c:311-322`: `backend "process"`
  with `isolation "jailer"` is accepted in dev mode and reported as `"isolation":"jailer"` by
  `check-config` (`main.c:118-119`), the startup log (178-181) and `/v1/health`
  (`manager.c:2090-2092`). Dev mode + Firecracker + `isolation "jailer"` as non-root passes
  startup and then fails every launch with reason `jail` (`backend_fc.c:128-131`).
  `hull-vm-runner version` prints only the version (`main.c:90-93`), not the combination.
  `vm.cgroups "off"` in system mode is accepted and not reported.
- Contract: §3.7.
- Fix: refuse `process` + `jailer` and `jailer` when `geteuid() != 0`; report `cgroups` (and the
  hypervisor probe, G6) in health and the startup log. This changes which configs load, so
  document it first (skill rule); it is small.

### N6. Preflight does not check `debugfs` (low, confirmed)

- Where: `config.c:372-375` lists `mkfs` but not `debugfs`. `debugfs` runs for every drive made
  from a tree (`images.c:135-146`) and for build extraction (`manager.c:1431`).
- Scenario: a host without e2fsprogs' `debugfs` starts fine and then fails every launch with
  `mkfs_failed`.
- Fix (low risk, apply now): add `fc ? c->vm.debugfs : NULL` to `need[]` in
  `hv_config_preflight`.

### N7. Guest exit is a reboot that relies on Firecracker's `reboot=k` (low today; blocker for a second VMM; confirmed)

- Where: `hull-vm-init.c:97` and `506` call `reboot(RB_AUTOBOOT)`; `backend_fc.c:35` adds
  `reboot=k` so Firecracker exits on the guest's reset. `docs/architecture.md` §2.8 says "the
  init powers off".
- Contract: §2.8.
- Scenario: on a VMM that resets the guest on reboot (Cloud Hypervisor does by default), a run
  whose app exited would boot again and restart the app, and a build would run again. The
  runner would never see the exit.
- Fix: decide the exit primitive in the guest contract. Options: the driver passes
  `hullvm.exit=reboot|poweroff` and the init uses `RB_POWER_OFF` when asked; or keep reboot and
  require each driver to treat a guest reset as exit. Image change, KVM run; plan with G10.
  Until then, correct §2.8 to say what the code does.

### N8. `on_kill_timeout` finalizes a run whose VMM has not exited (low, plausible)

- Where: `manager.c:960-966` → `finalize` frees the slot (944-945), removes the jail and cgroup
  (932), while `hv_children_watch` still holds `ud = r` (`children.c:73-85`). `gc_runs`
  (2604-2621) can then `run_free(r)`; a later exit calls `on_vm_exit` on freed memory.
- Precondition: a VMM that survives SIGKILL for more than 10 s (D state), then `run_retention_hours`
  or 50 newer ended runs of the same owner before it exits. Not observed.
- Scenario if it happens: the slot uid is given to a new VM while the old VMM holds it; the
  cgroup `rmdir` fails (populated) and leaks; use-after-free on the late SIGCHLD.
- Fix (low risk, apply now for the UAF part): in `gc_runs` add `(!r->vm_started || r->vm_gone)`
  to the drop condition (`manager.c:2611`). Later: in `finalize`, free the slot only when
  `!r->vm_started || r->vm_gone`, and free it in `on_vm_exit` otherwise.

### N9. Root parses `package.sig` and the build guest's JSON (medium, confirmed; contract/docs mismatch)

- Where: `verify.c:176-182` (`hv_read_file` + `hv_json_parse` of the package's `package.sig`,
  up to 4 MiB, in the root runner's worker thread); `manager.c:1458-1465` (`result.json` from
  the build guest, 64 KiB) and `1497-1504` (the build's `package.sig`).
- Contract: §3.6; AGENTS.md "package.sig and guest output go to the helper uid or the stage
  worker, never to root code"; security.md "The runner itself parses only its own API's JSON ...
  and the TLS ClientHello prefix".
- Why it matters: the same on every backend. A package from anywhere is parsed by root at
  `check` time. The parser is `sh_json`, the one already exposed to hull-vm group members
  through 8 MiB API bodies, and the input is bounded. No bug is known; this is a boundary
  statement that the code does not keep.
- Fix: a decision, not a quick change. Either (a) state the exception in AGENTS.md and
  security.md (bounded `sh_json` parse of `package.sig` / `result.json` in root), or (b) parse in
  the helper or the stage worker and hand root only fixed fields (public key, signature, binary
  hash, re-encoded manifest), which root must still parse. Related plausible issue:
  `hv_read_file` (`util.c:345-370`) opens with `O_NOFOLLOW` but blocks on a FIFO; a FIFO at
  `out-tree/result.json` would pin a pool worker. Creating one needs code execution as the slot
  uid (e.g. a `debugfs` exploit from a crafted image); `debugfs rdump` itself does not create
  FIFOs. Fix: open with `O_NONBLOCK`, `fstat` and require `S_ISREG`, then clear `O_NONBLOCK`.

### N10. Errors are not normalized across backends (low, confirmed)

- Where: prepare failures are `jail` on FC (`backend_fc.c:125, 129, 198, 203`) and `workdir` on
  process (`backend_proc.c:94`); drive failures are `image`/`mkfs_failed` (`images.c:94-140`) vs
  `drive` (`backend_proc.c:86`). None of the §3.3 reasons (`no_hypervisor`, `vmm_start`,
  `vmm_exited`, `transport`, `disk_make`, `disk_extract`, `confine`) exist. An `execve` failure
  of the VMM (`_exit(127)`, `backend_fc.c:289`) is reported as `guest_exited_during_startup`.
- Contract: §3.3.
- Fix: introduce the §3.3 reasons with the native detail kept. Reasons are visible to the CLI,
  so it is an API change: document first.

### N11. Limits are honored only by jailer+cgroups, and builds are outside the global VM cap (low, confirmed)

- Where: `cgroup.c:105-121` (memory, cpu, pids only via jailer `--cgroup` args, only when
  `cgroup_vms` is set: system mode and `vm.cgroups "auto"`, `cgroup.c:58`). `vm.cgroups "off"`,
  dev mode and the process backend apply none of them and say nothing. `quota_run`
  (`manager.c:1294-1313`) counts runs only; builds (2048 MiB each by default) are bounded per
  user (`max_builds_per_user`), not by `limits.max_runs`.
- Contract: §3.5.
- Fix: report the effective limit mapping at startup and in health; count builds in the global
  cap or add `limits.max_builds`. Config/API change: document first.

### N12. `vm.jailer_args` accepts any jailer flag (informational, plausible; needs KVM verification)

- Where: `config.c:238-253`, `backend_fc.c:248`.
- Why: flags such as `--daemonize` or `--new-pid-ns` change which process the runner forked and
  watches; exit observation, `teardown` and the pid+start-time reaper would then track the wrong
  process. Host-controlled (root-owned config), so not a security issue.
- Fix: allowlist the flags the runner supports (`--cgroup-version`, `--resource-limit`, ...).

### N13. FC reap removes the jail under the current `jail_base`, not the recorded one (low, confirmed)

- Where: `backend_fc.c:358-368, 385-387`. `meta.root` is persisted but `cleanup_paths` rebuilds
  the path from `c->vm.jail_base`.
- Scenario: `vm.jail_base` changed between runner starts: stale jails under the old base stay.
- Fix: in `fc_reap_stale`, derive the top directory from `meta.root` (strip the trailing
  `/root`), require it to end in `/firecracker/<run_id>/root`, then remove it. `state.json` is
  root-written, 0600.

### N14. A run has no `state.json` until after `start` (low, confirmed)

- Where: `run_new` (`manager.c:1315-1343`) writes nothing; the first `run_persist` is at 1283.
  `hv_manager_recover` (2706) and `gc_runs` (2636) skip run directories without `state.json`.
- Scenario: a crash during `launch_work` (staging copy, mkfs) or during `fc_prepare` leaves
  `runs/<id>/` (pkg tree, drive images) forever, and a jail under `jail_base` with nothing to
  reap it.
- Fix: `run_persist` at the end of `run_new` (backend `null`), and once more right after
  `be->prepare` succeeds (with `vm_started` or a new `vm_prepared` flag so `meta_json` is
  written; `fc_reap_stale` already handles `pid 0`). In recover, treat a run directory without
  `state.json` as aborted and remove its drive files.

### N15. Disk-format file names are hard-coded in the core (low, confirmed; missed by G1)

- Where: `manager.c:933-934` (`finalize`), `2715-2716` (recover), `1656`
  (`build_remove_intermediates`): `pkg.ext4`, `data.ext4`, `input.ext4`, `src.ext4`, `out.ext4`,
  plus the process backend's directory names. They mirror `fc_drive_from_tree`'s `"%s.ext4"`
  (`backend_fc.c:84`).
- Contract: §2.5.
- Scenario: a VHDX backend leaves `*.vhdx` files behind in every run and build directory.
- Fix: create drives under a dedicated `<dir>/drives/` base and `hv_rmtree` that directory, or
  remove exactly the `path_out` values `drive_from_tree` returned (already in
  `HvVmSpec.drives[].host_path` / `LaunchJob.drives`).

### Informational

- I1. `hv_manager_shutdown` (`manager.c:2765-2784`) waits up to 5 s per live run, serially, with
  `usleep`; `fc_reap_stale` sleeps up to 5 s per stale VMM at startup. Both run before or after
  the server loop, so no request is stalled. With many slow-dying VMMs, `TimeoutStopSec=30` can
  cut shutdown short; recover then cleans up.
- I2. `finalize` and `run_free` call `hv_rmtree` on the loop (`manager.c:932-941, 2601`).
  Removing large image files is usually fast; not measured.
- I3. `hv_elf_arch` (`verify.c:42-73`) reads 64 bytes of the untrusted `app` as root with bounds.
  Negligible.
- I4. The FC driver adds `root=/dev/vda rootfstype=ext4 init=/sbin/hull-vm-init`
  (`backend_fc.c:35-36`). Those are guest-contract items; each new driver must repeat them.
  The guest mounts `/dev/vd[b-d]` (`hull-vm-init.c:414-437`): virtio-blk naming. VZ uses
  virtio-blk too; Hyper-V presents SCSI (`/dev/sdX`).
- I5. `docs/design.md` §3 shows a stale `HvBackend` (see §1).
- I6. Run attribution by listener holds by construction on FC (per-run path, 0600, jail uid,
  inside the run's chroot), but no test shows that run B cannot reach run A's listener.

### Status of G1-G10

| Gap | Result |
|---|---|
| G1 | Confirmed. Disk-format names in `finalize`/recover/intermediates were missed: split out as N15. |
| G2 | Confirmed, wider: `broker.c:640` binds AF_UNIX by path. |
| G3 | Confirmed, more precise: the core also parses the `OK ` reply (`ingress.c:96-98`). |
| G4 | Confirmed; add `manager.c:1062` (`hv_cgroup_expose` from the core). |
| G5 | Confirmed; add `starttime`. |
| G6 | Confirmed; system mode has no runner-side hypervisor probe at all. |
| G7 | Confirmed; and the process backend has no identity, so the §4 "already in line" claim about pid plus start time is refuted for it (N4). |
| G8 | Confirmed; bound is about 3 s (connect also blocks), not 2 s. |
| G9 | Confirmed. |
| G10 | Confirmed. Exit has the same problem (N7). |

"Already in line" claims: CLI has no VMM knowledge, **held**. Init knows no VMM beyond its args,
**partly** (CAD, reboot=k, virtio-blk names). Staging, verification and policy never touch the
backend, **held**; the broker, **partly** (G2). The process double runs the same core,
**partly** (G1 branches; no guest-initiated streams). One teardown path, **held for runs**, not
for builds (N1). `reap_stale` by pid plus start time, **FC only** (N4).

---

## 4. Combination matrix

| Combination | Status | Evidence |
|---|---|---|
| KVM x86-64 × Firecracker × jailer (system) | Implemented, tested, **qualified** at `0991910` (67/67). | `e2e_kvm.sh`, `docs/qualification.md`. Build crash/restart not covered (N1). |
| KVM × Firecracker × none (dev) | Implemented, **untested**. | No automated test runs it; `/dev/kvm` checked at preflight (`config.c:394`). |
| any host × process (dev) | Implemented, tested (`e2e_process.sh`, macOS and Linux). | Accepted with `isolation "jailer"` and misreported (N5). No guest-initiated streams. |
| KVM aarch64 × Firecracker | **Incomplete.** | Arch mapping exists (`backend_fc.c:71`); no aarch64 kernel/images, never run. `reboot=k` exit on aarch64 needs verification. |
| HVF × Virtualization.framework | **Unsupported** (not implemented). | Blockers: G1, G2 (delegate-delivered connections), G4/G5, G10, N7 (stop and exit), N15; `/proc` identity (G7); cgroups are Linux-only (guarded in `main.c:114`). |
| WHP × Hyper-V HCS | **Unsupported** (not implemented). | Blockers: AF_UNIX runner API and broker, `fork`/`setuid` in `hv_run` and the stage worker, uid/gid model, VHDX (G1, N15), SCSI device names (I4), G10, N7. |
| KVM × Cloud Hypervisor (no jailer) | **Unsupported** (not on the roadmap). | Transport matches FC (`CONNECT`/`OK`); blockers G4 (confinement), G10 (no CAD), N7 (resets on reboot). |

---

## 5. Contract check (docs/architecture.md §3, plus §2)

| Contract | Status | Why |
|---|---|---|
| 3.1 Ownership | Partly | Runs: one teardown, guarded. Builds: not covered by shutdown or restart-reap (N1). Kill timeout finalizes early (N8). |
| 3.2 Non-blocking | Not held | G8 (up to ~3 s), N2 (image copies on `EXDEV`). |
| 3.3 Errors | Not held | N10. |
| 3.4 Persistence | Partly | Opaque meta, but handed to the configured backend (N3); process pid-only (N4); builds not persisted (N1); runs persisted late (N14); FC reap ignores recorded root (N13). |
| 3.5 Limits | Partly | N11. |
| 3.6 Untrusted data | Partly | Console capped (`logsink.c`), output drive extracted unprivileged in system mode, streams through broker policy. Root parses `package.sig` and build JSON (N9). |
| 3.7 Selection | Partly | Process+FC refused in system mode, `isolation none` refused in system mode. `process`+`jailer` accepted and misreported, no hypervisor probe, `version` reports nothing (N5, G6). |
| 2.1 Hypervisor | Not held | G6, G9. |
| 2.3 Confinement | Not held | G4. |
| 2.4 Transport | Not held | G2, G3. |
| 2.5 Disk format | Not held | G1, N15. |
| 2.6 Host plumbing | Partly | G7. |
| 2.7 Runner core | Partly | G1, N15; trust re-checked on staged bytes at launch: held (`launch_work`). |
| 2.8 Guest contract | Partly | G10, N7, I4. |
| 2.9 Product | Held | CLI grep clean. |

---

## 6. Roadmap

**Correctness fixes now (small):**
1. N6: add `debugfs` to preflight.
2. N8 (UAF part): guard `gc_runs` on `vm_gone`.
3. N3: choose the reaper from `meta.backend`.
4. N14: persist `state.json` at `run_new` and after `prepare`.
5. N1: persist build meta, reap builds on recover, kill builds on shutdown. Needs KVM verification.

**Tests:**
- Backend conformance list. Process checks with a KVM twin: launch/answer, input, stop and
  workspace removal, signature matrix, re-signed change and input change refused, guest exit,
  failed startup, build keeps only `built/`, restart aborts and revives no grant. Process checks
  **without** a KVM twin: run quota, stop during startup, policy/trust changed after review,
  unapproved digest. KVM checks with no process twin: broker (all), cgroups/limits, socket
  authorization, cross-user isolation.
- Add: restart and crash during a build (both scripts); stop during startup on KVM; a second run
  cannot connect to the first run's `v.sock_1080`; combination refusal at startup
  (`process`+`jailer`); a malicious output image (symlinks, huge sparse file, device entries)
  through `fc` extraction; backend switch across a restart in dev mode.

**Small cleanups (docs/architecture.md §6, re-ordered):**
1. G1 + N15 (extraction and drive files behind the interface).
2. G8 (non-blocking stop) and N2 (prepare on the worker).
3. G2, G3 (listening fd, driver-owned handshake).
4. G7, G9, G6 probe (host plumbing: process identity, host arch, hypervisor probe), with N4.
5. G4, G5 (confinement split, opaque state), with N13.
6. N5, N10, N11 (selection, errors, limits): config/API changes, document first.
7. G6 config nesting: public config change.
8. G10 + N7 (stop and exit in the guest contract): one image set, one KVM run.

**Deferred:** N9 needs a decision (document the exception, or move parsing); N12 allowlist.

---

## 7. Changes made

- Created `docs/audits/2026-12-13-axis-audit.md` (this file).
- No other file was modified. `docs/architecture.md` §4 was not edited (the caller asked for a
  report only); the proposed replacement follows.
- Nothing was built or run. No test results to report.

---

## Appendix: proposed replacement for docs/architecture.md §4

```markdown
## 4. Where the code stands (at 0991910; audited 2026-12-13, docs/audits/2026-12-13-axis-audit.md)

| # | Coupling | Where | Contract |
|---|---|---|---|
| G1 | The core extracts the build output itself: `be->name == "process"`, `vm.drive_paths[1]`, `vm.root/out.ext4`, `vm.jailed`/`vm.uid`, and runs `debugfs` | `manager.c` `build_extract_work` | 2.5, 3.6 |
| G2 | Guest-initiated streams arrive on a filesystem path the core binds; the broker binds AF_UNIX by path | `hv.h` `host_listen_path`/`prepare_listener`, `manager.c` `launch_done`, `broker.c` `hv_broker_listen` | 2.4 |
| G3 | The core sends the driver's preamble and parses Firecracker's `OK` reply | `ingress.c` `guest_dial`/`dial_ready` | 2.4 |
| G4 | Confinement (jailer argv, uid = base + slot, chroot layout, chown, cgroup args and removal) is in the Firecracker driver; the slot allocator and `hv_cgroup_expose` are in the core | `backend_fc.c`, `manager.c` `alloc_slot`/`on_probe`, `cgroup.c` | 2.3 |
| G5 | `HvVm` holds backend state: `root`, `uid/gid`, `jailed`, `starttime`, `proc_port`, `drive_paths` | `hv.h` | 3.1 |
| G6 | Firecracker, jailer and ext4 keys are flat in the common config; the only hypervisor check is `/dev/kvm` for dev-mode Firecracker (system mode relies on the unit's `ConditionPathExists`); nothing is reported | `config.c` | 2.1, 2.2, 3.7 |
| G7 | Process identity (`proc_starttime`) is inside the Firecracker driver; the process backend has none | `backend_fc.c` | 2.6, 3.4 |
| G8 | `request_stop` makes a blocking Unix-socket HTTP call from the event loop: connect, send and receive, 1 s each (up to about 3 s) | `fc_request_stop`, `manager.c` `h_stop` | 3.2 |
| G9 | The guest arch check uses `uname` inside the VMM driver; the process backend checks only that the file is executable | `fc_binary_supported` | 2.1 |
| G10 | The stop trigger is Firecracker's `SendCtrlAltDel` (CAD → SIGINT to PID 1) | guest contract | 2.8 |
| G11 | Guest exit is `reboot(RB_AUTOBOOT)`, which ends the VM only because the driver adds `reboot=k` | `hull-vm-init.c`, `backend_fc.c` `BOOT_ARGS` | 2.8 |
| G12 | Builds persist no VM state: runner shutdown does not stop them and restart does not reap them, so build jails (and, without `KillMode=mixed`, build VMMs) are left behind | `manager.c` `build_prep_done`, `hv_manager_shutdown`, `hv_manager_recover` | 3.1, 3.4 |
| G13 | `be->prepare` runs on the event loop and copies the kernel, rootfs and drives when the jail is on another filesystem | `manager.c` `launch_done`/`build_prep_done`, `fc_prepare`, `hv_move_file` | 3.2 |
| G14 | Recovery hands every record to the configured backend, not the one that wrote it; the process backend reaps by pid alone; FC reap uses the current `jail_base` | `hv_manager_recover`, `p_reap_stale`, `fc_reap_stale` | 3.4 |
| G15 | Disk-format file names (`*.ext4`) are listed in the core for cleanup | `manager.c` `finalize`, `hv_manager_recover`, `build_remove_intermediates` | 2.5 |
| G16 | Selection is partly validated: `process` + `jailer` is accepted and reported as `jailer`; dev `jailer` without root fails per launch; `debugfs` is not preflighted; `version` reports no combination | `config.c`, `main.c` | 3.7 |
| G17 | Failure reasons differ by backend and the §3.3 reasons do not exist | both backends, `images.c` | 3.3 |
| G18 | Limits apply only through jailer cgroups; builds are outside `limits.max_runs` | `cgroup.c`, `manager.c` `quota_run` | 3.5 |
| G19 | Root parses `package.sig` and the build guest's `result.json`/`package.sig` with `sh_json` (bounded), contrary to AGENTS.md and security.md | `verify.c` `hv_verify_decide`, `manager.c` `build_extract_work` | 3.6 |

Already in line:
- the CLI has no VMM knowledge;
- staging, verification and policy never touch the backend;
- the init depends on its `hullvm.*` arguments, the drive order and the vsock ports, except for
  the stop trigger (G10), the exit (G11) and virtio-blk device names;
- the process double runs the same core for runs (builds branch on it, G1);
- runs have one teardown path (`teardown`/`finalize`), and the Firecracker reaper identifies a
  VMM by pid plus start time.
```

If this replacement is adopted, §6 should add G11 to step 7, G12-G15 to steps 1-2 and 5, and
G16-G18 to step 6.

---

## Follow-up (2026-12-13, same day)

Re-checked against the code, then fixed (tests as in the C audit's follow-up):

| Finding | Status |
|---|---|
| N3 | **Fixed.** Recovery reaps with the backend recorded in the run's state; the process reaper is never used in system mode; an unknown backend's run is ended and logged. |
| N6 | **Fixed.** Startup checks `debugfs` and the build rootfs. |
| N8 | **Fixed.** A VMM killed but not yet reaped keeps its uid slot and its run record (so the child watch never points at freed memory); `on_vm_exit` releases them. |
| N9 | **Open** as G19; `docs/security.md` corrected. |
| Others | **Open**, in docs/architecture.md §4 (G11–G18) and the migration in §6. |

`docs/architecture.md` §4 was replaced with the appendix above, updated for these fixes.

## Follow-up 2 (2026-12-13): the rest

Every gap G1-G19 was closed on branch `architecture` (docs/architecture.md §4 lists how). The
other findings:
- N1/G12: fixed.
- N2/G13: fixed.
- N4, N5/G16: fixed.
- N7/G11 (`hullvm.exit`): fixed.
- N10/G17: fixed.
- N11/G18: fixed.
- N12 (jailer flag allowlist): fixed.
- N13: fixed.
- N14 (record-less runs removed, plus the startup sweep): fixed.
- N15/G15: fixed.
- Informational:
  - I1: shutdown waits are bounded and stay outside the loop.
  - I2: tree removal moved to a worker.
  - I4: the guest finds drives by label; the core supplies `init=`.
  - I5: design.md now points at the real interface.
  - I3 and I6: unchanged. A bounded 64-byte ELF read, and listener attribution, which holds by
    construction (each listener is in its own run's root, owned by that run's uid).

The core files pass the skill's grep, apart from display strings (`be->name` in logs and
health) and `vm.jailer.uid_count` sizing the VM slots.

The development KVM suite passed 68/68, with these checks added:
- stop over the guest contract's control port;
- guest exit;
- both crash cases.
