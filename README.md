<p align="center">
  <a href="logo.png"><img src="logo-small.png" alt="Hull-VM" width="200"></a>
</p>

# Hull-VM

Run a signed Hull app in its own microVM, after you have seen who signed it and what it asks for.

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

- **Signature and trust.** Every package is verified with Hull's own verifier on a staged copy.
  Its signer must appear in a host-controlled trust file. Approval cannot override a failed check.
- **Approval binding.** An approval is bound to the exact reviewed artifact, signer, input and
  effective policy. If anything changes before launch, the launch is refused.
- **Isolation.** The app runs in a Firecracker microVM, started through the jailer, with no network
  device and no host directory. It sees only its package, its own data volume and, optionally, one
  file you select.
- **HTTPS by grant.** Outbound HTTPS goes through a host-side broker, per run and per origin,
  for as long as you grant it. Expiry or `revoke` cuts open streams. TLS stays end to end.
- **Source trees.** `hull-vm run ./app-source` builds in a disposable build guest with no network,
  signs on the host with your local developer identity, and then reviews the result as a package.

Status: version 0.3.0, with KVM and Firecracker:
- Linux x86-64 is qualified.
- Linux ARM64 is qualified on DGX Spark GB10 with the vendor 7.0 kernel.

macOS ARM64 (Virtualization.framework) runs as a development runner only, without confinement,
and is not qualified. Windows 11 is on the roadmap (docs/backends.md). See
docs/qualification.md. Changes, upgrades and the current limitations are in
[CHANGELOG.md](CHANGELOG.md).

| | |
|---|---|
| `cli/` | `hull-vm`, a Hull app in TypeScript |
| `runner/` | `hull-vm-runner`, in C on Keel and libhull, run as root via systemd |
| `guest/` | Guest init, build steps (C) and pinned image builders |
| `sample/` | The TypeScript sample app |
| `docs/` | [runbook](docs/runbook.md), [design](docs/design.md), [security](docs/security.md), [permissions](docs/permissions.md), [backends](docs/backends.md), [references](docs/references.md), [qualification](docs/qualification.md) |

Licence: AGPL-3.0-or-later.
