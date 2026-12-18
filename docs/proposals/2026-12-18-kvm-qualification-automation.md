# Proposal: automated KVM qualification on the Linux hosts

Status: **proposed 2026-12-18**, for review. Nothing here is built yet.

## Why

Every qualification round today needs the operator at two terminals:
- a `sudo` install on each Linux host, from files staged by hand;
- then, on the Mac, a long `sudo` run of the suite.

Rounds are slow, and the method lives in chat messages rather than in the repository. The
0.4.0 and 0.5.0 rounds and the hardening round each repeated the same steps:
- stage the bundle;
- copy it into a root-owned directory and check it by full digest;
- install;
- compare the installed files with the bundle;
- run the suite with every hook;
- check the journal for syscall denials;
- run `e2e_process.sh`.

This proposal moves the two Linux KVM hosts (x86-64 and ARM64) onto GitHub Actions
self-hosted runners that do exactly that, gated so that the repository being public does not
make the hosts runnable by anyone. macOS stays manual for now (§6).

## 1. Threat model

The repository is **public**. That changes three things:
- **Fork pull requests run workflows.** A self-hosted runner that picks up a `pull_request`
  job runs code anyone can write. GitHub's own guidance is not to attach self-hosted runners
  to public repositories unless the triggers are restricted. Here they are restricted (§3).
- **Job logs and artifacts are world-readable.** The suite's full log names the host, the
  kernel, the operator's account and home paths. None of that may leave the host (§5). This
  matches the standing rule: no qualification logs, host names or home paths in the
  repository.
- **What the runner account can do as root is the real boundary.** A compromised job runs as
  that account. Today's operator accounts are in `docker`, which is root-equivalent, and have
  general `sudo`. The runner account gets neither (§4).

The qualification hosts run nothing but qualification. Their `/etc/hull-vm/trust.json` is the
suite's test signer, so whoever can run a job can make the host's runner trust a package.
Acceptable on these hosts. It is the reason they must not also run anything that matters.

## 2. What a run does

One workflow, `.github/workflows/kvm-qual.yml`. Its input is a **release run** (a tag's draft,
or a manual `workflow_dispatch` build of a branch), never a path or a URL. The matrix has one
job per host label (`kvm-x86_64`, `kvm-aarch64`):

1. **Fetch** that run's attested bundle, `install.sh` and `SHA256SUMS` into the job's
   workspace, plus a clean checkout of the run's commit for the suite.
2. **Prepare** the work directory unprivileged: `SETUP_ONLY=1 e2e_kvm.sh`, which writes the
   test trust file.
3. **Install as root** through the wrapper (§4), which:
   - copies the bundle, `install.sh` and the trust file into a root-owned stage;
   - checks the bundle's provenance there (attested by this repository's `release.yml`);
   - checks it against its `SHA256SUMS` and `install.sh`'s embedded digests;
   - runs `install.sh --from STAGE --trust STAGE/trust.json`.
4. **Check the install:** every installed file against the bundle, and the unit's properties
   (`NoNewPrivileges`, the syscall filter, the address families).
5. **Run the suite:** `RESTART=1 CRASH=1 REAPER=1 GUEST_EXIT=1 DUP_LABEL=1`, a development
   Hull, then `e2e_process.sh`.
6. **Check for denials:** no SIGSYS, seccomp or status=31 line in the unit's journal since
   the install, and no type-1326 record in the kernel log.
7. **Report** a fixed summary into the job log: commit, bundle digests, installed-binary
   digests, pass/fail/N/A counts, denial counts. The full log stays on the host (§5).

Optionally (input `rebuild: true`), a pinned rebuild of the runner and CLI on the host compares
bytes with the bundle, as the manual rounds did. This needs rootless Docker for the runner
account (§4).

The record in `docs/qualification.md` is still written by a pull request, which cites the run.
Publishing a release stays a human step.

## 3. Who can start a run

- **Triggers:** `workflow_dispatch`, and `workflow_run` after `release` completes on a `v*`
  tag. Never `pull_request` or `pull_request_target`, so no fork's code reaches the hosts. A
  candidate branch is qualified by building it with `release`'s `workflow_dispatch` (which
  attests it), then dispatching `kvm-qual` on that run.
- **Approval:** each job runs in a GitHub environment, `kvm-qualification`, with the operator
  as required reviewer. Every run waits for one click. (Decision 1: whether tag-triggered runs
  may skip it.)
- **Runner group:** the hosts' runners are in an organisation runner group restricted to this
  repository and to `kvm-qual.yml` on `main`. No other workflow, and no other branch's copy of
  this one, can land a job on them.
- **Fork workflows:** the repository's "require approval for all outside collaborators" stays
  on. That protects the hosted runners' minutes; the rules above protect the hosts.

## 4. The runner account and its one root door

Each host gets a dedicated account, `hvqual`:
- no password and no general `sudo`;
- not in `docker`, not in `adm`;
- a member of `hull-vm`, which the suite needs to reach the runner socket.

The Actions runner runs as `hvqual` (a systemd service, a fixed version, checked by digest).

Root is reachable only through **one root-owned wrapper**,
`/usr/local/lib/hull-vm-qual/qual-root`, which `hvqual` may run with `sudo -n` and nothing else.
It replaces today's separate rules (`install-system.sh`, `uninstall-system.sh`, `qual-dropin.sh`,
`systemctl`, `journalctl`). Every subcommand takes fixed arguments, and nothing it runs is
reachable for `hvqual` to replace:

| Subcommand | Does |
|---|---|
| `stage DIR` | Copy the bundle, `install.sh`, `SHA256SUMS` and the trust file from `DIR` into `/var/lib/hull-vm-qual/stage` (root's, 0700). Verify there: `gh attestation verify` with a root-owned, digest-pinned `gh`, requiring the signer workflow `artalis-io/hull-vm/.github/workflows/release.yml`; the bundle against `SHA256SUMS` and `install.sh`'s digests. Refuse anything else. |
| `install` | `install.sh --from STAGE --trust STAGE/trust.json` from the stage only. |
| `uninstall` | `install.sh --uninstall`. |
| `restart`, `crash` | `systemctl restart hull-vm-runner`; the SIGKILL `systemctl kill` of the CRASH checks. |
| `dropin NAME` | `qual-dropin.sh`'s existing fixed drop-ins (guest exit, duplicate label, reset). |
| `journal SINCE`, `kernel-denials SINCE` | The unit's journal; the count of type-1326 records in the kernel log. |
| `as UID GID -- status\|stop RUN` | Run the installed CLI as another uid with `setpriv`, for the caller-identity checks. This replaces the suite's Docker container, so `hvqual` needs no Docker. |

The wrapper and `qual-dropin.sh` are installed by the operator once, from a reviewed commit, and
checked by digest. A change to either is a new one-time `sudo` step, as today.

`e2e_kvm.sh` gets a `QUAL_ROOT=` mode that calls the wrapper instead of the individual `sudo -n`
commands and Docker. The current mode stays for manual runs.

## 5. Evidence and what leaves the host

- **Stays on the host:** the full suite log, the qualification log and the work directory, in
  `/var/lib/hull-vm-qual/runs/<run-id>/` (`hvqual`'s, 0700), kept for 30 days.
- **Leaves the host:** only the job's summary (§2, step 7). It is produced by a fixed
  formatter that prints the commit, the digests, the counts and nothing taken from the
  environment. A check in the workflow fails the job if the summary contains the hostname or
  `/home/`.
- **No artifacts are uploaded** from these jobs.

## 6. macOS stays manual

The only qualified Mac is the operator's own workstation. A self-hosted runner there would run
CI-delivered code on it, and the macOS suite runs as root (`sudo -H`). Until there is a
dedicated Mac, macOS rounds keep today's method: root-owned staging with full digests, and the
operator runs the suite. The Linux automation does not wait for it.

## 7. One-time setup (the operator, with `sudo`, per host)

1. Create `hvqual` and add it to `hull-vm`.
2. Install the Actions runner as `hvqual` (registration token from the repository settings),
   with labels `self-hosted, linux, kvm-<arch>`, in the runner group of §3.
3. Install `qual-root`, `qual-dropin.sh` and the pinned `gh` root-owned under
   `/usr/local/lib/hull-vm-qual/`, and the sudoers rule. A script in `packaging/qual/` does this
   from a reviewed commit and prints the digests.
4. Remove the old per-command NOPASSWD rules from the operator accounts.
5. Create the `kvm-qualification` environment and its reviewer in the repository settings.

## 8. Steps

1. This proposal (review).
2. `qual-root` and the suite's `QUAL_ROOT=` mode, tested on one host by hand as `hvqual`, with
   nothing triggered from GitHub. Then the operator's one-time setup on that host.
3. `kvm-qual.yml`, and the environment and runner group. The first runs re-qualify `main`
   (0.5.0, whose manual record exists), and the results must match it.
4. The second host. Then `docs/runbook.md` ("Qualify") describes the automated path first and
   the manual one for macOS.

## Decisions for the operator

1. **Approval:** a click for every run (recommended at first), or tag-triggered runs start
   without one?
2. **Runner lifetime:** a persistent runner that wipes its workspace per job (simpler,
   recommended), or ephemeral just-in-time runners (each job a fresh registration; needs a
   token-minting service on the host)?
3. **Host rebuild:** keep the optional pinned rebuild on the hosts (rootless Docker for
   `hvqual`), or rely on the hosted runners' reproducible builds and the attestation
   (recommended: keep it optional, off by default)?
4. **PR candidates:** qualify branches through `release`'s `workflow_dispatch` (attested, as
   above; recommended), or also attest same-repository `pull_request` builds?
