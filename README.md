<p align="center">
  <a href="logo.png"><img src="logo-small.png" alt="Hull-VM" width="200"></a>
</p>

# Hull-VM

Run a signed Hull app in its own microVM, after you have seen who signed it and what it asks for.

Hull-VM puts a review step and a hardware boundary between an app you downloaded and your
machine. It verifies the package's signature against signers you trust and shows the permissions
the signed manifest requests. Only after you approve does it boot the app in a minimal Linux VM
with no network device and no host directories. Outbound HTTPS is available only through a
per-run broker, and only for the origins you grant. Grants expire, and you can revoke them while
the app runs.

It runs on Linux with KVM and Firecracker (x86-64 and ARM64) and on Apple silicon with
Virtualization.framework, as a root service that ordinary users reach through a group-protected
socket.

```
$ hull-vm check ./app-package
signature    trusted  acme-release (publisher)  key 0c50f4d4b78af0c3…
permissions requested by the signed manifest
  https_origin       api.example.com        on grant    https://api.example.com (port 443) via the host broker
  input_file         input/                 granted     the file chosen with --input, read-only at input/<name>
verdict      launchable
$ hull-vm run ./app-package --input data.csv
url          http://127.0.0.1:44779/
$ hull-vm allow r-9e61a0b01748 https://api.example.com --ttl 5m
```

## What you get

- **Signature and trust.** Hull's own verifier checks every package on a staged copy. The signer
  must be in a trust file that only root can change. Approval never overrides a failed check.
- **Approval binding.** An approval covers the exact artifact, signer, input and effective policy
  you reviewed. If any of them changes before launch, the launch is refused.
- **Isolation.** Each run gets its own VM: no NIC, no shared folders, just its package, its own
  data volume and, optionally, one file you choose. The VMM runs confined: under the Firecracker
  jailer and a per-VM cgroup on Linux, or as a per-VM role account under a deny-by-default
  sandbox profile on macOS.
- **HTTPS by grant.** Outbound HTTPS goes through a host-side broker, per run and per origin,
  with end-to-end TLS. When a grant expires or you run `revoke`, its open streams are cut.
- **Source trees.** `hull-vm run ./app-source` builds the app in a disposable build guest with no
  network. It is then signed with your local developer identity and reviewed like any package.
- **Untrusted bytes stay unprivileged.** Signatures, manifests and guest output are parsed by an
  unprivileged worker or as the VM's own account, never by the root runner.

## Qualification

Each platform is qualified by running the full end-to-end suite against a system install on
real hardware. The suite covers:
- signed launch, the broker and grant revocation;
- approval binding and the source build;
- restart and crash recovery;
- confinement probes from inside a helper;
- the negative checks.

| Platform | VMM · confinement | Status | Latest result |
|---|---|---|---|
| Linux x86-64 (KVM) | Firecracker · jailer + cgroup v2 | **qualified** | 85 passed, 0 failed |
| Linux ARM64 (KVM, DGX Spark GB10) | Firecracker · jailer + cgroup v2 | **qualified** | 85 passed, 0 failed |
| macOS ARM64 (Apple M1 Max, macOS 26.6.2) | Virtualization.framework · sandbox + role accounts | **qualified**, single-operator launchd install | 103 passed, 0 failed (fresh install and upgrade) |
| Windows 11 x86-64 | Hyper-V | planned | — |

All three were qualified on the same commit, `77349d1`, and again on release 0.4.0: its own
`install.sh` and bundles, installed on each platform and run through the full suite before the
release was published. The record names the exact tree, binary and image digests, kernel, and
every check that does not apply on a platform:
[docs/qualification.md](docs/qualification.md).

Qualification is per host and per configuration. On macOS, guest memory and vCPUs are hard
caps, but the helper process itself has no cgroup-style limit. The install serves one operator,
with the account pool as the cap on concurrent VMs.

## Quick start

Linux (x86-64 or ARM64, with KVM, cgroup v2 and systemd 254 or later) or macOS on Apple silicon:

```sh
curl -fsSL https://github.com/artalis-io/hull-vm/releases/latest/download/install.sh | sudo bash
```

The installer knows the SHA-256 of its release's bundles and refuses anything else. It installs
the runner as a system service and the CLI as `/usr/local/bin/hull-vm`, and adds you to group
`hull-vm`. Pass `--trust trust.json` to install the signers you trust (until then every package
is refused; through the pipe: `sudo bash -s -- --trust trust.json`), and `--uninstall` to remove
it all again. To read it first:

```sh
curl -fsSLO https://github.com/artalis-io/hull-vm/releases/latest/download/install.sh
less install.sh && sudo bash install.sh --trust trust.json
```

Then:

```sh
hull-vm check ./app-package [--input FILE]    # signer, trust, permissions, verdict
hull-vm run ./app-package [--input FILE]      # review, approve, launch
hull-vm run ./app-source                      # build in a guest, sign locally, review, launch
hull-vm status | logs RUN --follow | allow RUN ORIGIN --ttl 5m | revoke RUN ORIGIN | stop RUN
```

The [runbook](docs/runbook.md) covers trust and policy files, the runner configuration, dev
mode, upgrades, building from source and troubleshooting. Every download is pinned and
checksum-verified, and each release's bundles carry GitHub build provenance
(`gh attestation verify FILE --repo artalis-io/hull-vm`).

## How it works

```text
 hull-vm (CLI)          review and approval only; talks to the runner API
 hull-vm-runner (root)  staging · trust · review binding · policy · broker · ingress · lifecycle
   ── VM interface ──
 VMM                    Firecracker | Virtualization.framework (hull-vm-vz)
 Confinement            jailer + cgroups | sandbox profile + role accounts (hull-vm-sandbox)
   ── guest contract ──
 Guest                  hull-vm-init (PID 1) · the Hull app · build steps
```

The runner core does not depend on any backend. Adding Virtualization.framework took no change
above the VM interface. The [architecture](docs/architecture.md) document defines the contracts
between the layers, and [backends](docs/backends.md) records each platform's assumptions.

## Assurance

- **Audits:** repeatable [C and architecture audits](docs/audits/) (`/c-audit`,
  `/axis-audit`). Every finding is fixed and re-qualified, or recorded as open with a reason.
- **Bounded proofs:** CBMC proofs of the parse worker's validation, the guest init's argument and
  drive handling, and the runner's admission and slot accounting. Each check is paired with
  mutants that must make it fail ([formal/](formal/README.md)). They are evidence only, never a
  build or runtime dependency.
- **Tests:** unit and broker tests, a VM-less end-to-end suite, fuzzers for the SNI, frame and
  manifest parsers, and ASan + UBSan in CI on Linux.
- **Hardened system mode:** every binary, image and configuration file root uses must sit on a
  path that only root can change, or the runner refuses to start.

## Project structure

```text
hull-vm/
├── cli/          hull-vm, a Hull app in TypeScript
├── runner/       hull-vm-runner in C on Keel and libhull; the vz helper and sandbox wrapper
│   ├── tests/    unit, process and VM end-to-end suites
│   └── fuzz/     parser fuzzers
├── guest/        guest init, build steps and pinned image builders
├── packaging/    systemd and launchd system installs
├── formal/       bounded proofs (CBMC), pinned and reviewed against the sources
├── sample/       the TypeScript sample app
└── docs/         design, security, architecture, runbook, qualification, audits
```

## Documentation

- [Runbook](docs/runbook.md): build, install, use, qualify
- [Design](docs/design.md) · [Security](docs/security.md) · [Permissions](docs/permissions.md)
- [Architecture](docs/architecture.md) · [Backends](docs/backends.md)
- [Guest jobs (`hull-vm-jobs/1`)](docs/jobs.md): the Forge job protocol, in progress
- [Qualification record](docs/qualification.md) · [Audits](docs/audits/)
- [References](docs/references.md) · [Changelog](CHANGELOG.md) · [Contributor guide](AGENTS.md)

Version 0.4.0 is the latest release; see the [changelog](CHANGELOG.md).

## Contributing

Read the [contributor terms](CONTRIBUTING.md) before submitting changes. Each contribution requires a commit sign-off acknowledging copyright assignment to Artalis Ltd.

## License

Hull-VM is available under [AGPL-3.0-or-later](LICENSE) or a separate commercial agreement with Artalis. See [licensing options and component scope](LICENSING.md) or contact <licensing+site@artalis.io>.
