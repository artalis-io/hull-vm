# Spike results: confining the macOS VMM helper (2026-12-15)

**What was tested:**
- **Spike code:** `b4df971` (this directory). The runner is `2507c44` (0.3.0), unchanged.
- **Host:** MacBook Pro, Apple M1 Max, macOS 26.6.2.
- **Binaries:** helper `hull-vm-vz` `75fd3237…`, the same binary as in the dev-mode acceptance runs.
- **Profile:** `hvsbx.sb` `e19f08ba…`.
- **Images:** the Milestone 2 arm64 set (`vmlinux` `b634dace…`, `rootfs.ext4` `49564d1a…`).

Each phase is one VM's life (`smoke.sh`), driven by a dev runner:
- boot, and the app answering through ingress (host-initiated vsock);
- the broker: denied, granted with HTTPS to a real origin, revoked (guest-initiated vsock);
- the live helper's uid and sandbox state;
- 14 probes run under the same confinement as a second per-run uid, against the live run;
- stop: the helper exits, and the run root and listener are removed.

## Results

| Phase | Helper runs as | Sandbox | Result |
|---|---|---|---|
| `dev-sbx` | the user | the profile | **11/11** |
| `root-uid` | accountless uid 7100 | none | **VM does not start** |
| `root-sbx` | accountless uid 7100 | the profile | **VM does not start** (same cause) |
| `acct-uid` | hidden role account `_hvspike0` (7100) | none | **12/12**. 4 of the 14 probes are not stopped by the uid alone (below) |
| `acct-sbx` | hidden role account `_hvspike0` (7100) | the profile | **12/12**, all 14 probes as expected |

### Question 1: can an accountless uid run a VM? No.

The wrapper worked. launchd created the `user/7100` domain on demand, and the disk-image service
attached all three drives. Then launchd refused to start Virtualization.framework's VM service:

```
launchd: [pid/…/com.apple.Virtualization.VirtualMachine…] Service could not initialize:
         getpwuid(7100), error 0x72 - The specified username does not exist
hull-vm-vz: cannot start the VM: Error Domain=VZErrorDomain Code=1 "The virtual machine failed to start."
```

The VM service needs a user record. A hidden role account works: no shell (`/usr/bin/false`),
home `/var/empty`, no password, no group record.

### Question 2: does VZ work under a deny-by-default profile? Yes. What it needs:

| Rule | Why |
|---|---|
| `(import "dyld-support.sb")`, `(allow syscall*)`, `(allow mach-bootstrap)` | process start (Apple's minimal bootstrap rules) |
| `process-exec`, read and map: the helper binary only | the wrapper's exec of the helper |
| read and map: `/System/Library`, `/usr/lib`; read `/usr/share/icu`; metadata of `/etc`, `/var`, `/tmp` and the ancestors of the helper and the run root | frameworks and libraries |
| `mach-lookup`: the XPC services `com.apple.Virtualization*` and **`com.apple.diskimagescontroller`** | the VM service, and the disk-image service behind `VZDiskImageStorageDeviceAttachment` |
| `sysctl-read` | e.g. `kern.hv_support` |
| read and write `/dev/null` | |
| read and write: the run root; bind `v.sock`; connect `v.sock_1080` | config, drives, and the vsock relay sockets |

**Denied, and not needed** (the VM works without them, the same with a role account as with the
user):
- logging: diagnosticd, logd, the syslog socket;
- directory lookups: opendirectoryd, `/etc/passwd`;
- notifications;
- `/dev/dtracehelper`;
- the task name of the VM service.

**Never needed:** any network, IOKit, fork, exec, or any other system daemon.

The proposal assumed only the Virtualization XPC service. **The disk-image service is the
addition.** Apple's `system.sb` also works as a base, but it grants every XPC service, about 20
daemons and graphics IOKit, so the spike does not use it.

### What each layer stops (probes, as a second role account against a live run)

| Probe | Role account alone | + profile |
|---|---|---|
| own root: read, write, bind `v.sock`, connect `v.sock_1080` | allowed | allowed |
| another run's root, and its `v.sock` | denied (permissions) | denied |
| the runner's API socket | denied (permissions) | denied |
| `/etc/master.passwd`, `setuid(0)` | denied | denied |
| fork | denied (`RLIMIT_NPROC` 1) | denied |
| **a world-readable host file** | **allowed** | denied |
| **a world-writable directory elsewhere** | **allowed** | denied |
| **the app's loopback TCP port** | **allowed** | denied |
| **outbound TCP** | **allowed** | denied |

The per-run account separates runs from each other. The profile is what keeps the helper off the
host's files and the network. Both are needed.

### Finding: a role account's launchd user domain outlives the helper

After a VM runs as a role account, launchd's per-user agents keep running as that account after
the helper exits: `distnoted`, `lsd` and `trustd` (`secd` and `PlugInLibraryService` were also
seen). A run that reused the account would share them and their state.
`launchctl bootout user/<uid>` after stop left **nothing** running as the uid (checked in both
account phases).

So on macOS, "the VMM is gone" (the slot-release rule that CBMC target 5 proves) must include
the account's user domain. Teardown boots it out, and confirms no process remains, before the
slot is released.

### Other observations

- **The wrapper failed closed** each time it was misused:
  - not root;
  - no free uid;
  - in the account builds, an account in the range that is not a pool account.
- **Root dev runner:** refuses a trust file not owned by root (`hv_check_host_file`), as designed.
- **Not tested:** two concurrent VMs (the probe as a second account against a live run was the
  cross-run check); the launchd install; system mode.
