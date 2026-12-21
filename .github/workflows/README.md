# CI pipeline map

Five workflows, one pipeline. Read top to bottom: what runs when, and what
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

  Docs/TODO-only pushes (no kernel-adjacent paths) run `ci` alone:
  one build-static job, ~1-2 min. That is expected — a matrix run is
  only meaningful for code the cells exercise. Latest full-matrix
  example: 9 jobs (prepare + 8 armed cells).

pull_request
  ├─ ci                         every PR
  └─ armed-matrix-hosted        only with label ci/armed-hosted

manual (workflow_dispatch)
  ├─ armed-matrix-hosted        suite/cells/ref inputs — the rerun knob
  ├─ agentic-loop               one R&D iteration (research → adversarial → autoland)
  ├─ agentic-probe-run          run a single base64 probe in an armed VM (debug)
  └─ auto-approve               approve + merge one PR by number

schedule
  └─ agentic-loop               Monday 03:17 UTC (weekly R&D iteration)

pull_request_target
  └─ auto-approve               every agentic/* PR: ready → approve → auto-merge
```

## Workflow inventory

| Workflow | File | Purpose |
|---|---|---|
| `ci` | `ci.yml` | Fast gate: build current-kernel release + static checks on every push/PR. |
| `armed-matrix-hosted` | `matrix-armed-hosted.yml` | Multi-kernel gate: per-cell armed VM suite on GitHub-hosted runners. The kernel-compatibility verdict. |
| `agentic-loop` | `agentic-loop.yml` | Autonomous R&D: research job proposes probes (PR), adversarial job runs Red/Oracle/Blue in an armed VM, validated patches autoland. |
| `agentic-probe-run` | `agentic-probe-run.yml` | Debug tool: run one probe script in an armed hosted VM. |
| `auto-approve` | `auto-approve.yml` | Merges machine-authored `agentic/*` PRs (path-guarded). |

Removed: `matrix-armed.yml` (self-hosted lab variant) — no self-hosted
runners are online; hosted matrix is the only active path.

## Concurrency rules

- `ci`: per-ref group, cancel-in-progress — a new push kills the stale build.
- `armed-matrix-hosted`: per-SHA group, NO cancel — rapid pushes each keep
  their own full matrix (runs overlap instead of queueing).
- `agentic-loop` / `agentic-probe-run`: per-ref, cancel-in-progress.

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
