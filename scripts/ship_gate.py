#!/usr/bin/env python3
"""ship_gate.py — executable ship gate.

Enforces the procedure rules that used to be advisory:
  * all-surface map + red-vs-blue anchors (delegates to surface_map.py),
  * six-axis scoreboard >= 9/10 with zero open P0/P1/P2 findings,
  * evidence references that actually exist in TODO/RESULTS,
  * CI wiring: push matrix defaults to suite=all, LKRG has a PR trigger,
    and make audit (run by ci.yml/hosted-build.sh) is a hard blocker.

Usage: scripts/ship_gate.py
Exit: 0 = ship gate passes; 1 = blocked.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import surface_map  # noqa: E402

GATE_PATH = ROOT / "docs/SHIP_GATE.json"
AXES = ("kernel", "c2", "persistence", "tests", "hygiene", "stealth")
BLOCKING_SEVERITIES = {"P0", "P1", "P2", "critical", "high", "medium"}


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8", errors="replace")


def main() -> int:
    errors: list[str] = []

    # 1. Canonical surface map and red-vs-blue anchors.
    sm_errors, sm_summary = surface_map.validate()
    errors.extend(f"surface_map: {e}" for e in sm_errors)

    # 2. Six-axis scoreboard + open findings.
    if not GATE_PATH.is_file():
        errors.append("missing docs/SHIP_GATE.json")
        gate = {}
    else:
        try:
            gate = json.loads(read("docs/SHIP_GATE.json"))
        except json.JSONDecodeError as exc:
            errors.append(f"docs/SHIP_GATE.json invalid: {exc}")
            gate = {}

    axes = gate.get("axes", {})
    for axis in AXES:
        obj = axes.get(axis)
        if not isinstance(obj, dict):
            errors.append(f"ship gate missing axis {axis!r}")
            continue
        score = obj.get("score")
        if not isinstance(score, (int, float)) or score < 9:
            errors.append(f"axis {axis!r} score {score!r} is below 9/10")
        if not str(obj.get("note", "")).strip():
            errors.append(f"axis {axis!r} has no evidence note")
    extra_axes = sorted(set(axes) - set(AXES))
    if extra_axes:
        errors.append(f"unknown scoreboard axes: {extra_axes}")

    for finding in gate.get("open_findings", []):
        if isinstance(finding, dict):
            sev = str(finding.get("severity", "")).strip()
            if sev in BLOCKING_SEVERITIES or not sev:
                errors.append(f"open blocking finding: {finding}")
        else:
            errors.append(f"open finding without structured severity: {finding!r}")

    evidence = gate.get("evidence", {})
    if not isinstance(evidence, dict) or not evidence:
        errors.append("ship gate has no evidence references")
    docs = ""
    for rel in ("TODO.md", "test/matrix/RESULTS.md"):
        p = ROOT / rel
        if p.is_file():
            docs += "\n" + p.read_text(encoding="utf-8", errors="replace")
    for key, ref in sorted(evidence.items()):
        ref = str(ref).strip()
        if not ref:
            errors.append(f"evidence[{key}] is empty")
        elif ref not in docs:
            errors.append(f"evidence[{key}]={ref!r} not recorded in TODO.md/RESULTS.md")

    # 3. Enforcement wiring is not advisory.
    makefile = read("Makefile")
    audit_block = re.search(r"\naudit:\n(.*?)(?=\n#|\n\S)", makefile, re.S)
    audit_cmd = audit_block.group(1) if audit_block else ""
    if "scripts/surface_map.py" not in audit_cmd:
        errors.append("Makefile audit target does not run scripts/surface_map.py")
    if "scripts/ship_gate.py" not in audit_cmd:
        errors.append("Makefile audit target does not run scripts/ship_gate.py")

    hb = read("ci/hosted-build.sh")
    if "make audit" not in hb:
        errors.append("ci/hosted-build.sh does not run make audit (ship gate not a CI blocker)")

    mw = read(".github/workflows/matrix-armed-hosted.yml")
    if re.search(r"suite=battery", mw):
        errors.append("matrix workflow still defaults a trigger to battery-only")
    if not re.search(r'suite\s*=\s*(?:all|"\$\{INPUT_SUITE:-all\}")', mw):
        errors.append("matrix workflow does not default to suite=all")

    lw = read(".github/workflows/lkrg-hosted.yml")
    if "pull_request:" not in lw:
        errors.append("LKRG workflow has no pull_request trigger")

    ci = read(".github/workflows/ci.yml")
    if "continue-on-error" in ci or "if: false" in ci:
        errors.append("ci.yml fast gate can be disabled/soft-failed")

    enf = gate.get("enforcement", {})
    if str(enf.get("matrix_push_suite", "")) != "all":
        errors.append("SHIP_GATE enforcement.matrix_push_suite must be 'all'")
    if enf.get("lkrg_pr_trigger") is not True:
        errors.append("SHIP_GATE enforcement.lkrg_pr_trigger must be true")

    if errors:
        for e in errors:
            print(f"[ship_gate] FAIL {e}", file=sys.stderr)
        print(f"[ship_gate] BLOCKED ({len(errors)} finding(s))", file=sys.stderr)
        return 1
    print(
        "[ship_gate] PASS: six axes >=9, 0 open P0-P2, %d surfaces mapped "
        "(%d proven), evidence recorded, CI enforcement wired"
        % (sm_summary.get("surfaces", 0), sm_summary.get("proven", 0))
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
