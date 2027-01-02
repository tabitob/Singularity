#!/usr/bin/env python3
"""Normalize CI test output into one ordered result.json.

Inputs (all optional except --logs-dir):
  <logs-dir>/phases.jsonl   one JSON object per guest phase
  <logs-dir>/checks.jsonl   optional JSONL emitted by battery ok/bad helpers
  <logs-dir>/*.log          human-readable phase logs

The parser is deliberately defensive: a phase that aborts before printing
RESULTS is reported as a failure, never as a pass.  It understands the
existing battery/e2e/c2/update/regression formats and prefers the structured
JSONL stream when present (cross-checking it against the human log).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Any, Dict, Iterable, List, Optional

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
SECTION_RE = re.compile(r"^===\s*(C[0-9A-Za-z_-]+):\s*(.*?)\s*===$")
E2E_HEADING_RE = re.compile(r"^(\d+)\.\s+(.+?):\s*$")
PASS_RE = re.compile(r"^PASS:\s*(.+)$")
FAIL_RE = re.compile(r"^FAIL:\s*(.+)$")
E2E_PASS_RE = re.compile(r"^[✓✔]\s*(.+)$")
E2E_FAIL_RE = re.compile(r"^[✗✘]\s*(.+)$")
RESULTS_RE = re.compile(r"RESULTS:\s*(\d+)\s+pass,\s*(\d+)\s+fail")
PHASE_RESULT_RE = re.compile(r"^===\s*(PASS|FAIL)\s+(.+?)(?:\s+rc=(\d+))?\s*===$")

# The full suite phase order used by ci/run-cell.sh.  Unknown logs are appended
# in lexical order so a new phase is never silently dropped.
PHASE_ORDER = [
    "build",
    "build-prebuilt",
    "seed",
    "battery-before",
    "c2-before",
    "install",
    "e2e-armed",
    "update-armed",
    "regression-armed",
    "battery-armed",
    "post-uninstall",
    "lkrg-red",
    "lkrg-armed",
    "lkrg-after",
    "lkrg",
]


def clean(text: str) -> str:
    return ANSI_RE.sub("", text).replace("\r", "").strip()


def read_jsonl(path: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    out.append(obj)
    except OSError:
        pass
    return out


def parse_log(text: str, phase: str) -> Dict[str, Any]:
    """Return checks, section metadata, and RESULTS count for one log."""
    checks: List[Dict[str, Any]] = []
    section_id: Optional[str] = None
    section_name: Optional[str] = None
    section_ord: Dict[str, int] = {}
    phase_ord = 0
    results: Optional[Dict[str, int]] = None
    saw_fail_marker = False
    last_line = ""

    for raw in text.splitlines():
        line = clean(raw)
        if not line:
            continue
        last_line = line

        m = SECTION_RE.match(line)
        if m:
            section_id, section_name = m.group(1), m.group(2)
            continue

        m = E2E_HEADING_RE.match(line)
        if m:
            section_id = f"E2E.{m.group(1)}"
            section_name = m.group(2)
            continue

        m = RESULTS_RE.search(line)
        if m:
            results = {"pass": int(m.group(1)), "fail": int(m.group(2))}
            continue

        m = PHASE_RESULT_RE.match(line)
        if m:
            if m.group(1) == "FAIL":
                saw_fail_marker = True
            continue

        status = None
        name = None
        if PASS_RE.match(line):
            status, name = "pass", PASS_RE.match(line).group(1)
        elif FAIL_RE.match(line):
            status, name = "fail", FAIL_RE.match(line).group(1)
        elif E2E_PASS_RE.match(line):
            status, name = "pass", E2E_PASS_RE.match(line).group(1)
        elif E2E_FAIL_RE.match(line):
            status, name = "fail", E2E_FAIL_RE.match(line).group(1)
        if status is None:
            continue

        if section_id:
            section_ord[section_id] = section_ord.get(section_id, 0) + 1
            cid = f"{section_id}.{section_ord[section_id]}"
        else:
            phase_ord += 1
            cid = f"{phase}.{phase_ord}"
        checks.append({
            "phase": phase,
            "id": cid,
            "section": section_id or phase,
            "section_name": section_name or phase,
            "name": name,
            "status": status,
            "detail": name if status == "fail" else "",
        })

    return {
        "checks": checks,
        "results": results,
        "saw_fail_marker": saw_fail_marker,
        "last_line": last_line,
    }


def phase_log_order(logs_dir: str) -> List[str]:
    names = []
    try:
        names = [f[:-4] for f in os.listdir(logs_dir) if f.endswith(".log")]
    except OSError:
        return []
    rank = {n: i for i, n in enumerate(PHASE_ORDER)}
    return sorted(names, key=lambda n: (rank.get(n, 10_000), n))


def build_report(
    logs_dir: str,
    *,
    kernel: str = "",
    job_id: str = "",
    module_sha256: str = "",
    suite: str = "all",
    source_ref: str = "",
) -> Dict[str, Any]:
    phases_meta: Dict[str, Dict[str, Any]] = {}
    for fname in ("phases.jsonl", "host-phases.jsonl"):
        for p in read_jsonl(os.path.join(logs_dir, fname)):
            if p.get("phase"):
                phases_meta[p["phase"]] = p
    logs = [n for n in phase_log_order(logs_dir)
            if n in PHASE_ORDER or n.startswith("regression-") or n in phases_meta]
    # Keep phases.jsonl order where available, then append any logs it missed.
    ordered: List[str] = []
    for name in phases_meta:
        if name not in ordered:
            ordered.append(name)
    for name in logs:
        if name not in ordered:
            ordered.append(name)

    jsonl_checks = read_jsonl(os.path.join(logs_dir, "checks.jsonl"))
    jsonl_by_phase: Dict[str, List[Dict[str, Any]]] = {}
    for item in jsonl_checks:
        p = str(item.get("phase") or "battery")
        jsonl_by_phase.setdefault(p, []).append(item)

    all_checks: List[Dict[str, Any]] = []
    phases_out: List[Dict[str, Any]] = []
    infra_errors: List[str] = []
    index = 0

    for phase in ordered:
        log_path = os.path.join(logs_dir, f"{phase}.log")
        try:
            with open(log_path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            text = ""
        parsed = parse_log(text, phase)
        log_checks = parsed["checks"]
        jchecks = jsonl_by_phase.get(phase, [])

        # Prefer structured JSONL.  NCH_QUIET=1 suppresses PASS lines, so a
        # JSONL-only phase is valid; when both exist they must agree.
        use = log_checks
        if jchecks:
            if not log_checks:
                use = []
                for i, jc in enumerate(jchecks, start=1):
                    status = str(jc.get("status") or "fail")
                    use.append({
                        "phase": phase,
                        "id": str(jc.get("id") or f"{phase}.{i}"),
                        "section": str(jc.get("section") or phase),
                        "section_name": str(jc.get("section_name") or phase),
                        "name": str(jc.get("name") or f"check {i}"),
                        "status": status,
                        "detail": str(jc.get("detail") or ""),
                    })
            elif len(jchecks) != len(log_checks):
                infra_errors.append(
                    f"{phase}: checks.jsonl has {len(jchecks)} entries, log has {len(log_checks)}")
            else:
                merged = []
                for i, (jc, lc) in enumerate(zip(jchecks, log_checks), start=1):
                    if jc.get("status") != lc["status"]:
                        infra_errors.append(
                            f"{phase}: check {i} status mismatch jsonl={jc.get('status')} log={lc['status']}")
                    merged.append({
                        "phase": phase,
                        "id": lc["id"],
                        "section": lc["section"],
                        "section_name": lc["section_name"],
                        "name": str(jc.get("name") or lc["name"]),
                        "status": lc["status"],
                        "detail": str(jc.get("detail") or (lc["name"] if lc["status"] == "fail" else "")),
                    })
                use = merged

        for c in use:
            index += 1
            item = dict(c)
            item["index"] = index
            all_checks.append(item)

        meta = phases_meta.get(phase, {})
        status = meta.get("status")
        rc = meta.get("rc")
        if status is None:
            if parsed["saw_fail_marker"] or any(c["status"] == "fail" for c in use):
                status = "fail"
            elif use:
                status = "pass"
            else:
                status = "fail"
                rc = rc if rc is not None else 1
        if status == "pass" and any(c["status"] == "fail" for c in use):
            infra_errors.append(f"{phase}: phase marked pass but has failing checks")
            status = "fail"
        if status != "pass":
            # A phase can fail before emitting a check (VM/boot/install error).
            # Record that failure explicitly so it is never invisible.
            if not any(c["status"] == "fail" for c in use):
                index += 1
                detail = parsed["last_line"] or f"phase exited rc={rc}"
                all_checks.append({
                    "index": index, "phase": phase, "id": phase,
                    "section": phase, "section_name": phase,
                    "name": f"{phase} aborted", "status": "fail",
                    "detail": detail[:1000],
                })
            # Also catch a script that printed FAIL lines but no RESULTS line.
        if parsed["results"]:
            if (parsed["results"]["pass"] + parsed["results"]["fail"]) != len(use):
                infra_errors.append(
                    f"{phase}: RESULTS says {parsed['results']['pass']}+{parsed['results']['fail']} "
                    f"but parsed {len(use)} checks")
                status = "fail"
            if parsed["results"]["fail"] > 0 and not any(c["status"] == "fail" for c in use):
                infra_errors.append(
                    f"{phase}: RESULTS reports {parsed['results']['fail']} fail but no FAIL line")
                status = "fail"

        phases_out.append({
            "name": phase,
            "status": status,
            "rc": rc,
            "pass": sum(1 for c in use if c["status"] == "pass"),
            "fail": sum(1 for c in use if c["status"] == "fail"),
        })

    first_failure = next((c for c in all_checks if c["status"] == "fail"), None)
    total_pass = sum(1 for c in all_checks if c["status"] == "pass")
    total_fail = sum(1 for c in all_checks if c["status"] == "fail")
    status = "pass" if (phases_out and total_fail == 0 and not infra_errors
                        and all(p["status"] == "pass" for p in phases_out)) else "fail"
    if infra_errors and not total_fail and not phases_out:
        status = "infra_error"

    return {
        "schema": 1,
        "kernel": kernel,
        "source_ref": source_ref,
        "job_id": job_id,
        "module_sha256": module_sha256,
        "suite": suite,
        "status": status,
        "phases": phases_out,
        "checks": all_checks,
        "first_failure": first_failure,
        "totals": {"pass": total_pass, "fail": total_fail, "total": len(all_checks)},
        "infra_errors": infra_errors,
    }


def main(argv: Optional[Iterable[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--logs-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--kernel", default="")
    ap.add_argument("--job-id", default="")
    ap.add_argument("--module-sha256", default="")
    ap.add_argument("--suite", default="all")
    ap.add_argument("--source-ref", default="")
    args = ap.parse_args(list(argv) if argv is not None else None)

    report = build_report(
        args.logs_dir, kernel=args.kernel, job_id=args.job_id,
        module_sha256=args.module_sha256, suite=args.suite,
        source_ref=args.source_ref,
    )
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(json.dumps({
        "status": report["status"],
        "pass": report["totals"]["pass"],
        "fail": report["totals"]["fail"],
        "first_failure": report["first_failure"],
    }))
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
