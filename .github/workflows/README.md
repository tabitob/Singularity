# CI pipeline map

Six workflows, one pipeline. Read top to bottom: what runs when, and what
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
  ├─ agentic-loop               one R&D iteration (research → adversarial → autoland)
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
| `ci` | `ci.yml` | Fast gate: build current-kernel release + static checks on every push/PR. |
| `armed-matrix-hosted` | `matrix-armed-hosted.yml` | Multi-kernel gate: per-cell armed VM suite on GitHub-hosted runners. The kernel-compatibility verdict. |
| `agentic-loop` | `agentic-loop.yml` | Autonomous R&D: research job proposes probes (PR), adversarial job runs Red/Oracle/Blue in an armed VM, validated patches autoland. |
| `agentic-critic` | `agentic-critic.md` + `.lock.yml` | GitHub Agentic Workflows (gh-aw) read-only six-axis critic: runs static checks, opens one `[agentic-critic]` issue when findings exist. Uses custom `AGENT_LLM_BASE_URL` / `AGENT_LLM_MODEL` vars and `AGENT_LLM_API_KEY` secret via Codex engine. |
| `agentic-probe-run` | `agentic-probe-run.yml` | Debug tool: run one probe script in an armed hosted VM. |
| `auto-approve` | `auto-approve.yml` | Merges machine-authored `agentic/*` PRs (path-guarded). |

Removed: `matrix-armed.yml` (self-hosted lab variant) — no self-hosted
runners are online; hosted matrix is the only active path.

## Concurrency rules

- `ci`: per-ref group, cancel-in-progress — a new push kills the stale build.
- `armed-matrix-hosted`: per-SHA group, NO cancel — rapid pushes each keep
  their own full matrix (runs overlap instead of queueing).
- `agentic-loop` / `agentic-probe-run`: per-ref, cancel-in-progress.
- `agentic-critic`: gh-aw manages concurrency in the compiled lock file.

## gh-aw custom endpoint setup (`agentic-critic`)

`agentic-critic.md` is compiled to `agentic-critic.lock.yml` with `gh aw compile agentic-critic --approve`; commit both files (plus `.github/aw/actions-lock.json` and `.gitattributes`).

1. Set the required custom OpenAI-compatible endpoint, optional model, and key (no OpenAI fallback):
   ```bash
   gh variable set AGENT_LLM_BASE_URL --body "https://<host>/v1"
   gh variable set AGENT_LLM_MODEL --body "<model>"
   gh aw secrets set AGENT_LLM_API_KEY --value "<key>"
   ```
2. Replace `llm.example.com` in the workflow's `network.allowed` list with the endpoint hostname (gh-aw requires literal domains; Actions expressions are rejected there).
3. Recompile: `gh aw compile agentic-critic --approve`.
4. Run via Actions → `agentic-critic`, or `gh aw run agentic-critic`.

The endpoint must speak the OpenAI Responses API (`/responses`) used by Codex; `model-catalog: false` passes the configured model ID through verbatim.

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
