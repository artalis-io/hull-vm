# VMM backends

The layering and the contracts every backend must keep are in `docs/architecture.md`. This
document lists the interface as it is today and the platform assumptions.

The backend vtable (`runner/src/hv.h`, `HvBackend`) holds only what the Firecracker integration
needs:

| Operation | Purpose |
|---|---|
| `binary_supported` | Can this backend run the package's app binary? |
| `drive_from_tree` | Turn a staged tree into a drive. |
| `prepare` | Workspace, images, config. |
| `host_listen_path` / `prepare_listener` | Where guest-initiated streams arrive. |
| `start` | Start the VMM. |
| `connect` / `connect_preamble` | Host-initiated stream to a guest port. |
| `request_stop` | Ask the guest to stop. |
| `kill` | End the VMM. |
| `cleanup` | Remove the workspace. |
| `reap_stale` | After a runner restart. |
| `meta_json` | What to persist. |

These stay above the interface, unchanged for every backend:
- staging;
- signature and trust;
- review binding;
- policy;
- the broker;
- ingress;
- logs and lifecycle.

Implemented:
- `firecracker` (Linux x86-64, qualified).
- `process`: test-only, no isolation, refused in system mode.

## Linux / Firecracker assumptions a new backend must revisit

1. **Transport.** vsock, reached from the host through Firecracker's UDS:
   - host-initiated streams send `CONNECT <port>\n` and get `OK <n>\n` back;
   - guest-initiated streams arrive on `<uds>_<port>`.

   Run identity is that endpoint. Other options: macOS Virtualization.framework
   `VZVirtioSocketDevice` (listener / connect APIs), and Hyper-V sockets (hvsock, `AF_HYPERV`
   with service GUIDs) on Windows.
2. **Guest image format.** ext4 images from `mkfs.ext4 -d`, attached as virtio-blk. The build
   output is read back with `debugfs`. Read-only attachment is enforced by the VMM.
3. **Guest kernel.** It must have virtio-vsock, virtio-blk, ext4, a serial console and
   **Landlock** (Hull fails closed without it). The kernel must also be new enough for Hull's
   build sandbox (H6: 7.2 works, 6.1 and 6.12 do not).
4. **Guest architecture.** The guest is Linux on the host CPU's architecture. A package's `app`
   is an ELF for that architecture. On macOS and Windows the guest is still Linux, so packages
   for them must be built for Linux, and the source path's build guest produces Linux binaries.
5. **Isolation around the VMM.** The jailer provides a chroot, a per-run uid and cgroup v2, on top
   of Firecracker's own seccomp filters. Each platform needs its equivalent, for example a
   sandboxed XPC service or helper on macOS, or an AppContainer / low-integrity job object on
   Windows.
6. **Lifecycle signals.**
   - Graceful stop is `SendCtrlAltDel`: the guest init receives SIGINT and powers off.
   - The kernel cmdline `reboot=k` makes Firecracker exit on guest reboot.
   - Exit is observed through SIGCHLD.
   - Stale VMMs are identified by pid plus `/proc/<pid>/stat` start time.
7. **Host plumbing.** The runner relies on:
   - peer credentials: SO_PEERCRED, or getpeereid on macOS;
   - group-permissioned Unix sockets;
   - systemd socket activation (optional);
   - `O_PATH` for walking traverse-only directories;
   - `rename`/`EXDEV` copy fallback between the state and jail filesystems.

   Windows needs named pipes or AF_UNIX plus `GetNamedPipeClientProcessId`, or its AF_UNIX
   equivalents.
8. **Images.** Built with docker from a digest-pinned Ubuntu base. Signing and distributing image
   sets for other platforms is open.

## Roadmap

1. **Linux x86-64 (done).**
2. **Linux ARM64:** Firecracker supports aarch64, so the same backend applies. It needs an aarch64
   kernel and images, and the `elf_arch` / host check.
3. **macOS ARM64:** a Virtualization.framework backend (a small native helper, since the
   framework is Objective-C/Swift). The vsock and block mapping are as above.
4. **Windows 11 x86-64:** Hyper-V / Windows Hypervisor Platform. Keel's IOCP backend for the
   runner, and hvsock for the transport.
