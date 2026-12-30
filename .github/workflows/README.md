# CI pipeline map

Seven workflows, one pipeline. Read top to bottom: what runs when, and what
each gate means before a commit counts as "green".

```
push to main
  ├─ ci (build-static)          ~2 min   every push — compile + static checks
  └─ armed-matrix-hosted        ~30-46 min
       fires only when kernel-adjacent code changed:
         modules/ ftrace/ include/ main.c Makefile
         persist/ loader/ dropper/ deployer/ server/
         ci/*.sh ci/cells*.txt ci/agentic/** lab/** test/**
       8 cells × battery: 3.10 4.4 5.4 5.10 5.15 6.1 6.8 6.12
       (max-parallel 4; suite=all on dispatch, battery on push)

  Docs/TODO-only pushes (no path-filter match) run `ci` alone: one
  build-static job, ~1-2 min. Note `.github/**` IS in the matrix path
  filter, so workflow/README changes under `.github/` still trigger the
  full armed matrix. Latest full-matrix example: 9 jobs (prepare + 8 cells).

pull_request
  ├─ ci                         every PR
  └─ armed-matrix-hosted        only with label ci/armed-hosted

manual (workflow_dispatch)
  ├─ armed-matrix-hosted        suite/cells/ref inputs — the rerun knob
  ├─ agentic-loop               one R&D iteration; red if Oracle detects any leak (research → adversarial → autoland)
  ├─ agentic-critic             gh-aw six-axis read-only critic (opens one issue)
  ├─ agentic-probe-run          run a single base64 probe in an armed VM (debug)
  └─ auto-approve               approve + merge one PR by number

schedule
  ├─ agentic-loop               Monday 03:17 UTC (weekly R&D iteration)
  └─ agentic-critic             Friday (gh-aw six-axis critic, fuzzy schedule)

pull_request_target
  └─ auto-approve               every agentic/* PR: ready → approve → auto-merge
```

## Workflow inventory

| Workflow | File | Purpose |
|---|---|---|
| `ci` | `ci.yml` | Fast gate: `make audit` (static ratchet + surface map + ship gate) + build current-kernel release on every push/PR. |
| `armed-matrix-hosted` | `matrix-armed-hosted.yml` | Multi-kernel gate: per-cell armed VM suite on GitHub-hosted runners. The kernel-compatibility verdict. |
| `agentic-loop` | `agentic-loop.yml` | Autonomous R&D + detection gate: research job proposes probes (PR), adversarial job runs an agentic Red/Oracle/Blue loop in an armed VM via the custom harness (`ci/agentic/harness.py`), validated patches autoland. Any `confirmed_leak`/`probable` finding fails the workflow (`gate.json`) so CI/CD stays red until fixed and re-verified clean. Open `agentic:*` tracker issues are re-tested first and auto-closed after a clean pass; target-kernel source files are fetched from GitHub (internet) into `artifacts/agentic/kernel-refs` and embedded in Research/Red/Blue prompts. Uses OraAIOraUri primary with ordered model chain, tokenportal fallback provider with two API keys. |
| `agentic-critic` | `agentic-critic.md` + `.lock.yml` | GitHub Agentic Workflows (gh-aw) read-only six-axis critic: static checks only (no QEMU/armed VM, hence no custom harness), opens one `[agentic-critic]` issue when findings exist. Uses OraAIOraUri via Codex engine with primary key + ordered same-provider model fallback chain. |
| `agentic-probe-run` | `agentic-probe-run.yml` | Debug tool: run one probe script in an armed hosted VM. |
| `auto-approve` | `auto-approve.yml` | Merges machine-authored `agentic/*` PRs (path-guarded). |

Removed: `matrix-armed.yml` (self-hosted lab variant) — no self-hosted
runners are online; hosted matrix is the only active path.

## Concurrency rules

- `ci`: per-ref group, cancel-in-progress — a new push kills the stale build.
- `armed-matrix-hosted`: per-SHA group, NO cancel — rapid pushes each keep
  their own full matrix (runs overlap instead of queueing).
 - `agentic-loop` / `agentic-probe-run`: per-ref, cancel-in-progress.
- `agentic-loop` has outbound HTTPS on the hosted runner: `ci/agentic/fetch_kernel_refs.py` fetches the target kernel's relevant source files (raw.githubusercontent.com with `gh api` fallback) so Red/Blue/Research are grounded in real symbol/hook implementations; missing refs are non-fatal.
- `agentic-critic`: gh-aw manages concurrency in the compiled lock file.

## LLM endpoint setup (agentic workflows)

Repo variables (set once):
```bash
gh variable set AGENT_LLM_BASE_URL --body "https://orai.aptiq85.top/v1"
gh variable set AGENT_LLM_MODEL --body "deepseek-v4.1-flash-1214-ultrafast-router-long"
gh variable set AGENT_LLM_FALLBACK_MODELS --body "deepseek-v4.1-flash-1214-standard-long,glm-5.3-flash-ultrafast-long,qwen4-max-long,kimi-k3.1-pro-ultrafast-long,auto-long"
gh variable set AGENT_LLM_FALLBACK_BASE_URL --body "https://tokenportal.id/v1"
gh variable set AGENT_LLM_FALLBACK_PROVIDER_MODELS --body "deepseek-v4.1-flash-unli,grok-47-unli,qwen3.8-27b-unli,glm-53-flash-unli,deepseek-v4-flash-unli,mimo-v26-flash-unli,nemotron-3-super-unli,auto-unli"
```
`AGENT_LLM_FALLBACK_BASE_URL` and `AGENT_LLM_FALLBACK_PROVIDER_MODELS` are read by `agentic-loop` only; `agentic-critic` uses only the primary OraAIOraUri endpoint/model/key.

Repo secrets:
- `AGENT_LLM_API_KEY` — OraAIOraUri key (used by both workflows).
- `AGENT_LLM_FALLBACK_API_KEY` / `AGENT_LLM_FALLBACK_API_KEY_2` — the two tokenportal fallback keys, rotated by `ci/agentic/harness.py` on auth/rate-limit/5xx/timeout failures in `agentic-loop` only.

`agentic-loop` also tries `AGENT_LLM_FALLBACK_MODELS` in order (same provider) when a model fails with a model-specific error; its harness exits 1 whenever Oracle records any `confirmed_leak`/`probable` finding, writing `artifacts/agentic/gate.json`, so a successful rootkit detection keeps CI/CD red until the tree is fixed/enhanced and a later run is clean. AWF/gh-aw Codex supports one credential per provider, so `agentic-critic` uses the primary key plus its ordered `engine.fallback-models` chain; it does not rotate API keys. `agentic-critic.md` compiles with `gh aw compile agentic-critic --approve`; commit both files (plus `.github/aw/actions-lock.json` and `.gitattributes`). `network.allowed` must stay a literal hostname (`orai.aptiq85.top`). The endpoint must speak the OpenAI Responses API (`/responses`) used by Codex; `model-catalog: false` passes the configured model ID through verbatim.

## Artifacts

- `ci`: `release-<sha>` (module + dist/), 3 days.
- `armed-matrix-hosted`: `serial-cell-<n>-<target>` (full guest serial log),
  `if: always()` — the evidence for any red cell.

## Notes

- Hosted runner logs are unavailable (BlobNotFound) while a run is
  in-progress; they flush on completion.
- Auto-merge must stay enabled in repo settings (`allow_auto_merge=true`) or
  agentic PRs stall "awaiting review" — auto-approve arms `--auto` and the
  merge never fires. Enabled 2026-12-20. No branch protection / required
  reviews exist, so `--auto` merges immediately: PR #26 (research, run
  50478106696) merged by github-actions[bot] with zero reviews.
- Research PRs from older agentic-loop runs close as "Superseded by
  research PR from run X" (agentic-loop.yml supersede step). A CLOSED
  unmerged research PR is the intended lifecycle, not an approval
  bottleneck.
- Branch hygiene: `delete_branch_on_merge=true` enabled 2026-12-21; all
  25 stale agentic/* / debug branches deleted then (content verified
  merged). New agentic branches self-delete on merge.
