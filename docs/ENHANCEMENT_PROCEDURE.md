# Enhancement procedure

Every improvement in every area — stealth surfaces first — must arrive with
its CI/CD test first. The point is not process for its own sake: it keeps the
change tied to a goal, keeps it from silently degrading existing behavior,
and keeps the tree improving instead of accreting untested code ("AI slop").

## 1. Test before code (red vs blue)

1. Name the observable behavior the change adds or improves.
2. Write the executable test that proves it:
   - in `test/matrix/battery.sh` for an armed-VM behavior (a `=== C<n>:` case),
   - in `test/regression/<name>_regression.sh` for a bug class that must never
     come back (the agentic loop's Blue patches land here),
   - in `test/sysprobe.c` for a raw-ABI (ia32 `int 0x80`) path,
   - in `ci/probes/<id>.sh` + `ci/probes/catalog.json` for an adversarial
     stealth surface the Red/Oracle/Blue loop should drive,
   - in a dedicated suite under `test/` wired through `ci/guest-run.sh` and a
     workflow when the sensor cannot be loaded in the 8-cell matrix (e.g.
     `test/lkrg_bypass_test.sh` + `.github/workflows/lkrg-hosted.yml` for LKRG).
3. Every test must contain a real **red-vs-blue pair**, not only a blue
   assertion:
   - **Red leg**: unarmed/clean state, or a visible control artifact that
     proves the surface is otherwise observable (e.g. control listener,
     control file, control PID). The red leg must demonstrate the leak or
     positive baseline exists when not hidden.
   - **Blue leg**: armed/hidden state must make the same observation disappear
     or return the exact hidden errno. A test that never checks the red leg is
     vacuous and cannot pass review.
   - A pure parity/refactor guard still runs both legs and asserts the same
     invariant on each; it may pass on both sides only because the invariant
     is meant to hold on both.
4. If the behavior touches a `modules/*.c` file that no test names, the new
   test must reference the module file (`<module>.c`) in its body, or you add
   an entry to `MODULE_TEST_EXEMPT` in `scripts/static_ratchet.py` that points
   at the exact battery case IDs proving it. The ratchet counts a literal
   `<stem>.c` mention as an anchor; comment-only mentions do not count.
5. Run the test against the unpatched tree first:
   - bug-class regression: it must fail before the fix and pass after;
   - new feature: it must fail while the feature is absent (e.g. the armed-only
     block) and pass once implemented;
   - pure parity/refactor guard: it may pass on both sides — it exists to keep
     the invariant from regressing.
6. Coverage is all-areas, not feature-only. Every stealth surface in
   `research/attack_surface.md` (kernel visibility, filesystem metadata,
   process/fd visibility, network procfs, audit/logs, persistence, timing)
   should map to at least one battery case or `ci/probes` probe. A missing
   mapping is a gap to close with a test, not an accepted pass.

## 2. Implement

- Smallest change that makes the failing test pass; no unrelated refactors.
- Preserve the invariants the ratchet already pins (version gates use
  `KERNEL_VERSION`, ia32/x64 hook parity, hidden-only accounting, ...).

## 3. Verify

Run, in this order, and attach the output to the commit:

```bash
make audit KDIR=/lib/modules/$(uname -r)/build   # static ratchet + syscall surface
make release RELEASE_ALLOW_DEFAULT=1 TARGET_KVER=$(uname -r)
bash test/polymorphism_test.sh
# armed: the battery/e2e/regression suite on the target cell (hosted or local)
```

`make audit` must pass. The new test must pass on the patched tree and the
pre-existing cases must not regress.

Reading testcase output: a case passes or fails by its machine verdict
(`PASS:`/`FAIL:` lines and the `=== RESULTS: N pass, M fail ===` summary),
never by eyeballing raw output. Environment noise such as
`sudo: unable to resolve host labN` or a glibc assertion in the shell after
the suite finished is not a test failure. To make that distinction obvious
when reviewing logs, run the battery with `NCH_QUIET=1`: PASS lines are
suppressed (still counted), only FAIL lines and the summary print. A noisy
debug log and a failing testcase must not be confused.

## 4. No downgrade

- Deleting a test to make the gate green is a downgrade. The ratchet fails if
  a required file, battery case, or exemption case ID disappears.
- Weakening an assertion (loosening an errno check, removing a control probe,
  turning a failure into a skip) needs the reason in the commit message and
  the acceptance recorded in `TODO.md` under "Residual leaks accepted".
- `TODO.md` "Test-anchor gaps" lists modules with no executable anchor. The
  list must shrink by adding tests; the ratchet cross-checks it against
  `MODULE_TEST_GAP` so a gap cannot be quietly dropped or added.
- `MODULE_TEST_EXEMPT` entries are reviewed by the six-axis critic; an
  exemption must cite real battery case IDs (the ratchet verifies they exist),
  name the red-vs-blue controls in those cases, and give a reason that names
  the observable behavior, not just "tested".
- Record the feature's evidence in `FEATURES.md` (B/P/C/H legend) when the
  change adds or alters a user-visible capability.

## 5. Keep improving

Each change is one step in the RSI loop (`TODO.md` "Loop"):
measure -> critique -> triage -> fix -> stress -> score + evidence.
The six-axis scoreboard ships a change only when every axis is >= 9/10 and no
P0/P1/P2 finding is open. A feature that cannot raise or hold a score does not
ship.

## Enforcement map

| Rule | Enforced by |
|---|---|
| Every module has a red-vs-blue test anchor or a case-ID-backed exemption | `static_ratchet.py` "module test anchor coverage" |
| Exemption case IDs exist in battery.sh | same check (`bad-case-refs`) |
| Gap list matches TODO.md | same check (`gap-untracked`, `gap-stale`) |
| Required tests/files cannot be deleted | `static_ratchet.py` "required files present" |
| Battery cases cannot be dropped | "battery required cases present" |
| A skipped check is a failure | "battery harness integrity" (`skip()` counts as fail) |
| Kernel build graph complete | "Makefile build graph complete" |
| Path-taking syscalls all hooked or exempt | `syscall_surface.py` |
| Every attack surface mapped to an executable red-vs-blue anchor (or explicit lab-limited/structural reason) | `surface_map.py` via `make audit` |
| Every battery case, catalog probe, regression test and module is mapped | `surface_map.py` via `make audit` |
| Red-vs-blue pair exists for every proven surface | `surface_map.py` (`red_leg`/`blue_leg` anchors) + agentic Oracle clean/armed diff |
| Six-axis scoreboard >=9 and zero open P0/P1/P2 before ship | `ship_gate.py` via `make audit` (hard blocker in `ci.yml`) |
| Push matrix runs the full suite, LKRG runs on PR paths | `ship_gate.py` + `static_ratchet.py` workflow checks |
| Offensive probes actually catch things | `agentic-loop` Red/Oracle/Blue gate |
| Independent read-only review | `agentic-critic` six-axis workflow |
| Procedure doc cannot be deleted | `static_ratchet.py` "required files present" |
