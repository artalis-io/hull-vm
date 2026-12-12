# Permissions: what the manifest asks for, what a run gets

The app's signed Hull manifest (`app.manifest({...})`, recorded in `package.sig`) is the only
permission request. Local policy (`/etc/hull-vm/policy.json`) and the user's approval decide what
the app gets. No schema extension was needed for milestone 1. Hull keeps unknown top-level
manifest keys inside the signed manifest, so a future `vm` key would be a compatible extension.

| Manifest | Review shows | At launch | During the run |
|---|---|---|---|
| `modules` with `hull/http-server@1` | workload `http` | HTTP service published on 127.0.0.1 after readiness | |
| no `hull/http-server` | problem `workload_unsupported` (CLI workloads are planned) | refused | |
| `hosts: ["api.example.com"]` | `https_origin … on grant` | nothing granted | `hull-vm allow RUN https://api.example.com --ttl 5m`; `revoke` |
| `hosts` with `*.example.com` | on grant | | grant any concrete name below it |
| `hosts` with `$VAR`, IP or CIDR | denied (no host environment; names only) | | |
| `fs.read` admitting `input/` | `input_file … granted` (if `allow_input`) | `--input FILE` staged read-only at `input/<name>` | |
| `--input` without that request | problem `input_not_requested` | refused | |
| other `fs.read` / `fs.write`, `state` | guest only | the guest's own data volume / image; never a host directory | |
| `env`, `secrets` | denied | no host environment is passed | |
| `ssh`, `net.connect`, `databases.dynamic`, network database DSNs, `kv.dynamic` | denied | no route but brokered HTTPS | |
| `gpu` | denied | no device | |
| `exec`, `http.unix_sockets`, `net.unix_socket` | guest only | the guest's own programs and sockets | |

**Older manifests.** Every key is optional, so a manifest that predates any of these simply
requests less. A package with a legacy `hull.sig`, which signs neither the binary nor
`binary_hash`, is refused as `invalid`.

**Grants.** A grant is bound to one run and one host name, is valid on port 443 only, and lasts
no longer than `max_grant_ttl_s`. It is refused if the signed manifest's `hosts` does not request
the name, or if `deny_hosts` matches it. Grants live in the runner's memory only.

**Build permissions (source trees).** The build guest has no network device, no grants and no
host directories. Hull's build needs no network, so the review shows `build_network: none`. A
workflow that needs network would surface it there as a separate build permission, granted
through the same broker.
