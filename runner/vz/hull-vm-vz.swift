// hull-vm-vz - the Virtualization.framework VMM process for hull-vm on macOS
// (runner/src/backend_vz.c execs it, one per VM; it is to that driver what
// Firecracker is to backend_fc.c).
//
//   hull-vm-vz CONFIG.json
//
// CONFIG: {"kernel": path (arm64 Image), "cmdline": str, "rootfs": path,
//          "drives": [{"path": str, "ro": bool}], "cpus": n, "mem_mib": n,
//          "uds": "<root>/v.sock", "listen": [ports]}
//
// Transport, the same contract as Firecracker's hybrid vsock, so the runner's
// side is unchanged:
//   host -> guest: the runner connects to `uds`, sends "CONNECT <port>\n",
//                  gets "OK <port>\n", then the stream is the guest's port.
//   guest -> host: a guest connection to vsock port P (in `listen`) is
//                  relayed to the runner's listener at "<uds>_P".
// Console: the guest's virtio console (hvc0) is written to stdout, which the
// runner reads into its capped log sink.
// Lifecycle: the process exits 0 when the guest stops (it powers off), and 1
// on an error. SIGTERM asks the guest to stop (requestStop); SIGKILL ends the
// process and the VM with it.
//
// Needs the com.apple.security.virtualization entitlement (runner/vz/Makefile
// signs it ad hoc).
//
// SPDX-License-Identifier: AGPL-3.0-or-later
import Foundation
import Virtualization

struct DriveConfig: Decodable { let path: String; let ro: Bool }
struct Config: Decodable {
    let kernel: String
    let cmdline: String
    let rootfs: String
    let drives: [DriveConfig]
    let cpus: Int
    let mem_mib: UInt64
    let uds: String
    let listen: [UInt32]
}

func die(_ msg: String) -> Never {
    FileHandle.standardError.write("hull-vm-vz: \(msg)\n".data(using: .utf8)!)
    exit(1)
}

func log(_ msg: String) {
    FileHandle.standardError.write("hull-vm-vz: \(msg)\n".data(using: .utf8)!)
}

guard CommandLine.arguments.count == 2 else { die("usage: hull-vm-vz CONFIG.json") }
let cfgData: Data
do { cfgData = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1])) } catch {
    die("cannot read \(CommandLine.arguments[1]): \(error)")
}
let cfg: Config
do { cfg = try JSONDecoder().decode(Config.self, from: cfgData) } catch { die("bad config: \(error)") }

// ── relaying bytes between two descriptors ────────────────────────────────

/// Copy a -> b until EOF or an error, then shut down b's write side.
func pump(_ a: Int32, _ b: Int32) {
    var buf = [UInt8](repeating: 0, count: 65536)
    while true {
        let n = buf.withUnsafeMutableBytes { read(a, $0.baseAddress, $0.count) }
        if n < 0 && errno == EINTR { continue }
        if n <= 0 { break }
        var off = 0
        while off < n {
            let w = buf.withUnsafeBytes { write(b, $0.baseAddress! + off, n - off) }
            if w < 0 && errno == EINTR { continue }
            if w <= 0 { shutdown(a, SHUT_RD); shutdown(b, SHUT_WR); return }
            off += w
        }
    }
    shutdown(b, SHUT_WR)
}

/// Relay both ways; `done` runs once both directions ended.
func relay(_ a: Int32, _ b: Int32, done: @escaping () -> Void) {
    let group = DispatchGroup()
    for (x, y) in [(a, b), (b, a)] {
        group.enter()
        Thread.detachNewThread { pump(x, y); group.leave() }
    }
    group.notify(queue: .global()) { done() }
}

// Connections must stay alive while relayed.
final class Live {
    private var items: [ObjectIdentifier: AnyObject] = [:]
    private let lock = NSLock()
    func keep(_ o: AnyObject) { lock.lock(); items[ObjectIdentifier(o)] = o; lock.unlock() }
    func drop(_ o: AnyObject) { lock.lock(); items.removeValue(forKey: ObjectIdentifier(o)); lock.unlock() }
}
let live = Live()

func unixListen(_ path: String) -> Int32 {
    unlink(path)
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    if fd < 0 { die("socket: \(String(cString: strerror(errno)))") }
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let bytes = Array(path.utf8)
    if bytes.count >= MemoryLayout.size(ofValue: addr.sun_path) { die("path too long: \(path)") }
    withUnsafeMutableBytes(of: &addr.sun_path) { p in
        for (i, c) in bytes.enumerated() { p[i] = c }
        p[bytes.count] = 0
    }
    let len = socklen_t(MemoryLayout<sockaddr_un>.size)
    let ok = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, len) } }
    if ok != 0 || listen(fd, 64) != 0 { die("listen \(path): \(String(cString: strerror(errno)))") }
    chmod(path, 0o600)
    return fd
}

func unixConnect(_ path: String) -> Int32 {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    if fd < 0 { return -1 }
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let bytes = Array(path.utf8)
    if bytes.count >= MemoryLayout.size(ofValue: addr.sun_path) { close(fd); errno = ENAMETOOLONG; return -1 }
    withUnsafeMutableBytes(of: &addr.sun_path) { p in
        for (i, c) in bytes.enumerated() { p[i] = c }
        p[bytes.count] = 0
    }
    let len = socklen_t(MemoryLayout<sockaddr_un>.size)
    let ok = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, len) } }
    if ok != 0 { let err = errno; close(fd); errno = err; return -1 }
    return fd
}

/// Read "CONNECT <port>\n" (at most 31 bytes); the port, or nil.
func readConnectLine(_ fd: Int32) -> UInt32? {
    var line = [UInt8]()
    var c: UInt8 = 0
    while line.count < 32 {
        let n = read(fd, &c, 1)
        if n <= 0 { return nil }
        if c == 10 { break }
        line.append(c)
    }
    guard let s = String(bytes: line, encoding: .ascii), s.hasPrefix("CONNECT ") else { return nil }
    return UInt32(s.dropFirst(8))
}

// ── the VM ────────────────────────────────────────────────────────────────

func diskAttachment(_ path: String, readOnly: Bool) -> VZStorageDeviceConfiguration {
    do {
        let a = try VZDiskImageStorageDeviceAttachment(url: URL(fileURLWithPath: path), readOnly: readOnly)
        return VZVirtioBlockDeviceConfiguration(attachment: a)
    } catch { die("drive \(path): \(error)") }
}

let vmc = VZVirtualMachineConfiguration()
let boot = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: cfg.kernel))
boot.commandLine = cfg.cmdline
vmc.bootLoader = boot
vmc.cpuCount = max(1, min(cfg.cpus, VZVirtualMachineConfiguration.maximumAllowedCPUCount))
vmc.memorySize = cfg.mem_mib * 1024 * 1024
// The root image first: the guest kernel's root=/dev/vda. Other drives are
// found by their ext4 label, so their order does not matter.
vmc.storageDevices = [diskAttachment(cfg.rootfs, readOnly: true)] +
    cfg.drives.map { diskAttachment($0.path, readOnly: $0.ro) }
let console = VZVirtioConsoleDeviceSerialPortConfiguration()
console.attachment = VZFileHandleSerialPortAttachment(
    fileHandleForReading: FileHandle(forReadingAtPath: "/dev/null"),
    fileHandleForWriting: FileHandle.standardOutput)
vmc.serialPorts = [console]
vmc.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
vmc.socketDevices = [VZVirtioSocketDeviceConfiguration()]
// No network device: vsock is the only way in or out, as with Firecracker.
do { try vmc.validate() } catch { die("invalid VM configuration: \(error)") }

let vm = VZVirtualMachine(configuration: vmc, queue: .main)

final class Delegate: NSObject, VZVirtualMachineDelegate, VZVirtioSocketListenerDelegate {
    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        log("the guest stopped")
        exit(0)
    }
    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        die("the VM stopped with an error: \(error)")
    }
    // guest -> host: relay to the runner's listener for that port.
    func listener(_ listener: VZVirtioSocketListener, shouldAcceptNewConnection connection: VZVirtioSocketConnection,
                  from socketDevice: VZVirtioSocketDevice) -> Bool {
        let port = connection.destinationPort
        let up = unixConnect("\(cfg.uds)_\(port)")
        if up < 0 {
            // Refusing closes the guest's connection: say why, once, on the console.
            let err = errno
            log("guest stream on port \(port) refused: the runner's listener: \(String(cString: strerror(err))) (errno \(err))")
            return false
        }
        live.keep(connection)
        relay(connection.fileDescriptor, up) { close(up); connection.close(); live.drop(connection) }
        return true
    }
}
let delegate = Delegate()
vm.delegate = delegate

// SIGTERM: ask the guest to stop (the runner kills the process after its grace).
signal(SIGTERM, SIG_IGN)
let term = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
term.setEventHandler {
    if vm.canRequestStop { try? vm.requestStop() }
}
term.resume()
signal(SIGPIPE, SIG_IGN)

// guest -> host listeners before the VM starts: the guest may connect as soon
// as it boots (a job's init connects its streams once, at once), before
// start's completion runs. A late listener refuses that connection.
guard let dev = vm.socketDevices.first as? VZVirtioSocketDevice else { die("no socket device") }
for p in cfg.listen {
    let l = VZVirtioSocketListener()
    l.delegate = delegate
    dev.setSocketListener(l, forPort: p)
}

// What start's completion does. A test build (HV_TEST_LATE_START, runner/Makefile
// "test-helper") runs it late, as a loaded host may: never in a release build,
// which packaging/release/bundle.sh checks by the marker below.
func started(_ result: Result<Void, Error>) {
    switch result {
    case .failure(let error): die("cannot start the VM: \(error)")
    case .success:
        // host -> guest: accept on uds, "CONNECT <port>" -> the guest's port.
        let lfd = unixListen(cfg.uds)
        Thread.detachNewThread {
            while true {
                let c = accept(lfd, nil, nil)
                if c < 0 { if errno == EINTR { continue }; die("accept: \(String(cString: strerror(errno)))") }
                Thread.detachNewThread {
                    guard let port = readConnectLine(c) else { close(c); return }
                    DispatchQueue.main.async {
                        dev.connect(toPort: port) { r in
                            switch r {
                            case .failure: close(c)
                            case .success(let conn):
                                let ok = "OK \(port)\n"
                                _ = ok.withCString { write(c, $0, strlen($0)) }
                                live.keep(conn)
                                relay(c, conn.fileDescriptor) { close(c); conn.close(); live.drop(conn) }
                            }
                        }
                    }
                }
            }
        }
        log("started")
    }
}
#if HV_TEST_LATE_START
let testFaultMarker = "hull-vm-vz-test-fault: start's completion runs 3 s late"
log(testFaultMarker)
vm.start { result in DispatchQueue.main.asyncAfter(deadline: .now() + 3.0) { started(result) } }
#else
vm.start { result in started(result) }
#endif
dispatchMain()
