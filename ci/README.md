# CI

Seven workflows, three gates plus three agentic workflows plus the PR autoland gate:

| Workflow | Runner | Triggers | What it runs |
|---|---|---|---|
| `ci.yml` (fast gate) | `ubuntu-24.04` hosted | every push, every PR | syntax checks (`bash -n`, `py_compile`), `make audit` (static ratchet + surface map + ship gate), polymorphism + agentic dry-run, current-kernel `make release`, artifact presence |
| `matrix-armed-hosted.yml` (multi-kernel gate) | `ubuntu-24.04` hosted | push to `main` matching the path filter (suite `battery`, `.github/**` included), PR label `ci/armed-hosted`, manual dispatch | downloads cloud image, disposable cell, in-guest build, suite — one job per kernel in `ci/cells-hosted.txt` (3.10…6.12, max 4 parallel) |
| `lkrg-hosted.yml` (LKRG gate) | `ubuntu-24.04` hosted | push to `main` touching kernel/ci/LKRG test paths, manual dispatch | 6.1 cell builds LKRG 1.0.1 in-guest and runs `test/lkrg_bypass_test.sh`: red leg (enforce defaults + visible probe), armed leg (hidden probe + spoofed sysctl + trigger survival), then reboot and LKRG-after-arm ordering |
| `agentic-loop.yml` (autonomous R&D + detection gate) | `ubuntu-24.04` hosted | manual dispatch (`target/cell/suite`), weekly cron Mon 03:17 UTC | research job proposes probes (draft PR auto-merged), adversarial job runs an agentic Red/Oracle/Blue loop in armed VM, auto-lands validated `agentic/auto-*` patch PRs, files issues for unpatched leaks; **fails the workflow when any `confirmed_leak`/`probable` is detected** (`artifacts/agentic/gate.json`) until fixed and a later run is clean; OraAIOraUri primary with tokenportal 2-key provider fallback |
| `agentic-critic.lock.yml` (gh-aw critic) | `ubuntu-24.04` hosted | manual dispatch, weekly Friday (`agentic-critic.md`) | read-only six-axis critic via GitHub Agentic Workflows; opens one `[agentic-critic]` issue on findings; tokenportal endpoint via `AGENT_LLM_CRITIC_BASE_URL`/`AGENT_LLM_CRITIC_MODEL` + `AGENT_LLM_FALLBACK_API_KEY`, with ordered same-provider model fallback chain |
| `agentic-probe-run.yml` (debug tool) | `ubuntu-24.04` hosted | manual dispatch only | runs one base64 probe script inside an armed hosted VM |
| `auto-approve.yml` (PR autoland gate) | `ubuntu-24.04` hosted | `agentic/*` PRs opened/synchronized/labeled, manual dispatch | approves machine-authored `agentic/*` PRs with `AGENTIC_GH_TOKEN` (path-guarded to the agentic allowlist) and arms auto-merge; no-op without the PAT — the agentic loop's `gh pr merge --auto` is the primary land mechanism |

Status notes:
- **Self-hosted pool is currently offline**: the self-hosted `matrix-armed.yml` was removed; `matrix-armed-hosted.yml` is the only active multi-kernel gate.
- `.github/**` is included in `matrix-armed-hosted.yml`'s push path filter, so workflow/README pushes under `.github/` trigger the full matrix; pushes outside all path filters run `ci` alone.
- `main` has no branch protection, so merges never wait on a human review; if protection is ever enabled, `auto-approve.yml` covers the review requirement for `agentic/*` PRs.

## Free GitHub-hosted VM gate (start here)

`matrix-armed-hosted.yml` needs no self-hosted runner, no pre-created `/var/lib/vm-lab`, and no repository secret. Each matrix job runs on a disposable `ubuntu-24.04` runner:

1. Installs `qemu-system-x86`, `qemu-img`, `genisoimage`, `wget`.
2. Uses `/dev/kvm` when the hosted runner exposes it (chmod applied if root-only), otherwise falls back to TCG.
3. Downloads only the cloud image for that cell, creates the cell, prepares the baseline once in place (`CI_SNAPSHOT=none`), then runs `ci/run-cell.sh`.

Default targets in `ci/cells-hosted.txt` cover every supported kernel with a free auto-downloadable cloud image: `3.10:6` (CentOS 7), `4.4:10` (Ubuntu 16.04), `5.4:3` (Ubuntu 20.04), `5.10:4` (Debian 11), `5.15:5` (Ubuntu 22.04), `6.1:1` (Debian 12), `6.8:2` (Ubuntu 24.04), `6.12:9` (Debian 13). Matrix jobs run up to 4 at a time; TCG fallback on very old kernels can take most of the 6-hour job limit.

Invoke via Actions -> `armed-matrix-hosted` -> Run workflow, or add the `ci/armed-hosted` label to a PR. Optional `cells` override works as `target:cell` pairs (e.g. `6.8:2`).

Cell 7 (`4.4:7`, Photon 1.0) still needs a prebuilt `photon-1.qcow2`; override `cells` to `4.4:7` on a host that has it. Local wrapper for any hosted runner: `bash ci/run-hosted-cell.sh 2 all 6.8`.

## Self-hosted runner prerequisites

- Linux x86_64 runner with labels `self-hosted`, `linux`, `x64`, `singularity-lab`.
- `qemu-system-x86`, `qemu-img`, `genisoimage`, `openssh-client`; `/dev/kvm` readable/writable by the runner user (otherwise `run.sh` falls back to TCG).
- Runner user must read/write `LABROOT` (default `/var/lib/vm-lab`), including `id_ed25519`, `labN/disk.qcow2`, and `labN/port`.
- Optional repository secret `TRIGGER_SECRET` (exactly 32 safe ASCII chars). If absent, each job generates a random ephemeral secret for that build.

## Self-hosted one-time cell preparation

Cell numbers map to `lab/vm-setup.sh` cells in `ci/cells.txt`. Adjust the mapping to the cells that actually exist on the host, create each cell with `lab/vm-setup.sh cell N`, then snapshot its baseline once:

```bash
for c in 1 2 3 4 5 6 9 10; do
  bash lab/vm-setup.sh images "$c" && bash lab/vm-setup.sh cell "$c" && bash ci/prepare-cell.sh "$c"
done
# cells: 1=6.1, 2=6.8, 3=5.4, 4=5.10, 5=5.15, 6=3.10, 9=6.12, 10=4.4
# cell 7 (Photon 4.4) needs a prebuilt photon-1.qcow2 base image
```

`prepare-cell.sh` installs the matching kernel headers/toolchain and creates the `ci-clean` snapshot. Every `run-cell.sh` invocation stops the cell, reverts `ci-clean`, boots, builds, installs persistence, reboots where the suite needs it, and stops the cell on exit.

## Invocation

- Automatic: fast gate on every push/PR; hosted multi-kernel battery on every push to `main` that touches kernel/ci/lab code; agentic loop weekly (Mon 03:17 UTC) plus its own pushes.
- Hosted armed matrix (manual): Actions -> `armed-matrix-hosted` -> Run workflow (`suite`: `all|battery|e2e|update|c2|regression`, optional `cells` override like `6.8:2 5.4:3`), or add the `ci/armed-hosted` label to a PR.
- Hosted LKRG gate (manual): Actions -> `lkrg-hosted` -> Run workflow, or push touching `modules/**`, `ci/**`, or `test/lkrg_bypass_test.sh`. Local equivalent: `CI_SNAPSHOT=none bash ci/run-cell.sh 1 lkrg 6.1`.
- Self-hosted armed matrix: retired (`matrix-armed.yml` removed, pool offline). Use `armed-matrix-hosted` above; `ci/cells.txt` still lists the eight kernel:cell pairs for reference.
- Agentic loop (manual): Actions -> `agentic-loop` -> Run workflow (`target` kernel minor, `cell`, `suite`, `skip_research`/`skip_adversarial` toggles), or `gh workflow run agentic-loop.yml -f target=6.8 -f cell=2 -f suite=battery`.
- Single probe debug: Actions -> `agentic-probe-run` -> Run workflow with `probe_b64` (`base64 -w0 probe.sh`), plus `target`/`cell`.
- Local single cell: `QEMU_ACCEL=kvm bash ci/run-cell.sh 2 all 6.8`.
- Local baseline snapshot: `bash ci/prepare-cell.sh 2`.
