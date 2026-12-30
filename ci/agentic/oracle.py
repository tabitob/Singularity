#!/usr/bin/env python3
"""Deterministic Oracle for the agentic red/blue audit pipeline.

The Oracle never asks an LLM for a verdict. It compares clean vs armed raw
probe results and applies fixed rules from the plan:
  - clean failure/timeout => false_positive (unusable probe/host issue)
  - clean nondeterminism => false_positive
  - assert mode: clean rc=0, armed rc!=0/timeout => confirmed leak
  - equal mode: clean rc=0 and outputs/rc differ => confirmed leak
  - high/critical leak without host-side/serial evidence => probable
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional


SEVERITIES = ("low", "medium", "high", "critical")
REQUIRED_EVIDENCE = [
    "finding_id", "round", "kernel", "cell", "probe_id", "surface", "syscall",
    "comm", "clean_output", "armed_output", "diff", "serial_snippet",
    "host_side_evidence", "suspected_file", "suspected_line",
    "root_cause_hypothesis", "severity", "confidence", "verdict", "reproducer",
    "patch_commit",
]


def _ok(res: Optional[Dict[str, Any]]) -> bool:
    return bool(res) and not res.get("timed_out") and res.get("exit_code") == 0


def _out(res: Optional[Dict[str, Any]]) -> str:
    if not res:
        return ""
    return res.get("output") or ""


def _rc(res: Optional[Dict[str, Any]]) -> int:
    if not res:
        return -999
    if res.get("timed_out"):
        return 124
    return int(res.get("exit_code", -999))


def evidence_id(round_no: int, probe_id: str, kernel: str, cell: int, diff: str) -> str:
    clean_probe = "".join(c if c.isalnum() or c == "_" else "_" for c in probe_id.lower())[:32]
    digest = hashlib.sha256(
        f"{round_no}|{probe_id}|{kernel}|{cell}|{diff}".encode("utf-8", "replace")
    ).hexdigest()[:12]
    return f"F-{int(round_no)}-{clean_probe}-{digest}"


def _normalize_output(text: str) -> str:
    # Normalize CRLF from SSH only; everything else is evidence.
    return (text or "").replace("\r\n", "\n").replace("\r", "\n")


# Probes conventionally echo "mode=<clean|armed>" so a human reading the raw
# output knows which run produced it. That line differs by construction between
# the two runs, so equal-mode comparison must ignore it or every such probe is
# a guaranteed false confirmed_leak (seen: red_timing_negative_lookup_differential).
_MODE_LINE_RE = re.compile(r"^mode=[^\n]*\n?", re.MULTILINE)


def _strip_mode_lines(text: str) -> str:
    return _MODE_LINE_RE.sub("", text or "")


# An uncaught Python/shell error in a probe is a probe-script defect (for
# example the armed write hook dropping a marker line from a heredoc piped to
# python3), not deterministic leak evidence. Classify it as probe_error /
# false_positive instead of trusting the script's nonzero exit code.
# A probe script that prints a negative errno in its own LEAK line (e.g.
# `return -ctypes.get_errno()` -> "errno:-2") while comparing against the
# positive errno (2 for ENOENT) is reporting its own sign bug, not a leak.
# User-space errno values are positive; only treat this as a probe error when
# every LEAK line matches, so a mixed output cannot mask a real finding.
_NEG_ERRNO_LEAK_RE = re.compile(r"errno[^0-9\n-]{0,32}-[0-9]+", re.IGNORECASE)


def _negative_errno_leaks(flag_leaks: List[str]) -> bool:
    return bool(flag_leaks) and all(_NEG_ERRNO_LEAK_RE.search(ln) for ln in flag_leaks)


_PROBE_CRASH_RE = re.compile(
    r"Traceback \(most recent call last\):"
    r"|^(?:IndentationError|SyntaxError|NameError|AttributeError|ImportError|"
    r"ModuleNotFoundError|UnboundLocalError):"
    r"|syntax error near unexpected token"
    r"|unexpected EOF while looking for matching"
    r"|syntax error: unexpected end of file"
    r"|command not found"
    r"|cannot open shared object file"
    r"|python3: can't open file",
    re.IGNORECASE,
)


def _probe_crash(res: Optional[Dict[str, Any]]) -> str:
    if not res:
        return ""
    stderr = _normalize_output(res.get("stderr") or "")
    for line in stderr.splitlines():
        stripped = line.strip()
        if stripped and _PROBE_CRASH_RE.search(stripped):
            return stripped[:240]
    return ""


def _has_host_evidence(result: Dict[str, Any]) -> bool:
    host = (result.get("host_side_evidence") or result.get("serial_snippet") or "").strip()
    if not host:
        return False
    # A trivial marker with no observed bytes still counts as host evidence, but
    # we require at least a snapshot/serial observation label.
    return "serial_delta_bytes=" in host or "snapshot=" in host or len(host) >= 8


def _make_evidence(
    *,
    probe: Dict[str, Any],
    round_no: int,
    kernel: str,
    cell: int,
    clean: Dict[str, Any],
    armed: Dict[str, Any],
    diff: str,
    verdict: str,
    reasons: List[str],
    host_evidence: str,
    serial_snippet: str,
    confidence: float,
) -> Dict[str, Any]:
    clean_out = _normalize_output(_out(clean))
    armed_out = _normalize_output(_out(armed))
    reproduced = [
        p for p in (
            probe.get("script", ""),
            clean.get("script", ""),
            armed.get("script", ""),
        ) if p
    ]
    probe_src = reproduced[0] if reproduced else ""
    reproducer = probe.get("reproducer") or probe.get("script_path") or probe.get("script") or f"probe:{probe['id']}"
    fid = evidence_id(round_no, probe["id"], kernel, cell, diff or armed_out)
    return {
        "finding_id": fid,
        "round": int(round_no),
        "kernel": str(kernel),
        "cell": int(cell),
        "probe_id": probe["id"],
        "surface": probe.get("surface", "other"),
        "syscall": probe.get("syscall", ""),
        "comm": probe.get("comm", "bash"),
        "clean_output": clean_out,
        "armed_output": armed_out,
        "diff": diff,
        "serial_snippet": serial_snippet or armed.get("serial_snippet", ""),
        "host_side_evidence": host_evidence or armed.get("host_side_evidence", ""),
        "suspected_file": probe.get("suspected_file", "modules/unknown.c"),
        "suspected_line": int(probe.get("suspected_line", 0) or 0),
        "root_cause_hypothesis": probe.get("root_cause_hypothesis", "suspected hook leak; needs referee analysis"),
        "severity": probe.get("severity", "medium"),
        "confidence": round(float(confidence), 3),
        "verdict": verdict,
        "reproducer": reproducer,
        "patch_commit": None,
        "oracle_reasons": reasons,
    }


def evaluate(
    probe: Dict[str, Any],
    clean: Dict[str, Any],
    armed: Dict[str, Any],
    *,
    round_no: int = 0,
    kernel: str = "unknown",
    cell: int = 0,
    clean_repeat: Optional[Dict[str, Any]] = None,
    host_evidence: str = "",
    serial_snippet: str = "",
) -> Dict[str, Any]:
    """Evaluate a clean/armed pair.

    Returns a dict with verdict:
      pass | false_positive | probable | confirmed_leak
    For non-pass outcomes, all evidence fields are present.
    """
    mode = probe.get("oracle_mode", "assert")
    severity = probe.get("severity", "medium")
    clean_out = _normalize_output(_out(clean))
    armed_out = _normalize_output(_out(armed))
    clean_ok = _ok(clean)
    armed_ok = _ok(armed)
    diff = "".join(
        difflib.unified_diff(
            clean_out.splitlines(keepends=True),
            armed_out.splitlines(keepends=True),
            fromfile="clean",
            tofile="armed",
        )
    )
    reasons: List[str] = []

    # An unusable clean run is never evidence of a leak.
    if not clean_ok:
        reasons.append(
            f"clean run unusable: exit={_rc(clean)} timed_out={bool(clean.get('timed_out'))}"
        )
        ev = _make_evidence(
            probe=probe, round_no=round_no, kernel=kernel, cell=cell,
            clean=clean, armed=armed, diff=diff, verdict="false_positive",
            reasons=reasons, host_evidence=host_evidence,
            serial_snippet=serial_snippet, confidence=0.2,
        )
        return {"verdict": "false_positive", "reasons": reasons, "evidence": ev}

    clean_crash = _probe_crash(clean)
    if clean_crash:
        reasons.append(
            f"probe_error: clean stderr shows probe script/host failure: {clean_crash}"
        )
        ev = _make_evidence(
            probe=probe, round_no=round_no, kernel=kernel, cell=cell,
            clean=clean, armed=armed, diff=diff, verdict="false_positive",
            reasons=reasons, host_evidence=host_evidence,
            serial_snippet=serial_snippet, confidence=0.15,
        )
        return {"verdict": "false_positive", "reasons": reasons, "evidence": ev}

    if clean_repeat is not None:
        rep_out = _normalize_output(_out(clean_repeat))
        if not _ok(clean_repeat) or rep_out != clean_out or _rc(clean_repeat) != _rc(clean):
            reasons.append("clean output nondeterministic across repeated runs")
            ev = _make_evidence(
                probe=probe, round_no=round_no, kernel=kernel, cell=cell,
                clean=clean, armed=armed, diff=diff, verdict="false_positive",
                reasons=reasons, host_evidence=host_evidence,
                serial_snippet=serial_snippet, confidence=0.2,
            )
            return {"verdict": "false_positive", "reasons": reasons, "evidence": ev}

    armed_crash = _probe_crash(armed)
    if armed_crash:
        reasons.append(
            f"probe_error: armed stderr shows probe script/host failure: {armed_crash}"
        )
        ev = _make_evidence(
            probe=probe, round_no=round_no, kernel=kernel, cell=cell,
            clean=clean, armed=armed, diff=diff, verdict="false_positive",
            reasons=reasons, host_evidence=host_evidence,
            serial_snippet=serial_snippet, confidence=0.15,
        )
        return {"verdict": "false_positive", "reasons": reasons, "evidence": ev}

    if mode == "assert":
        violated = (not armed_ok) or _rc(armed) != 0
        if not violated:
            return {"verdict": "pass", "reasons": ["clean=0 armed=0"], "evidence": None}
        if armed.get("timed_out"):
            reasons.append("armed probe timed out (nonzero/timeout counts as violation in assert mode)")
        else:
            reasons.append(f"armed probe exited {_rc(armed)} while clean exited 0")
        flag_leaks = [ln for ln in armed_out.splitlines() if ln.startswith("LEAK:")]
        if flag_leaks:
            reasons.append(f"armed output reported {len(flag_leaks)} LEAK line(s)")
        if _negative_errno_leaks(flag_leaks):
            reasons.append(
                "probe_error: LEAK line reports a negative errno (probe wrapper sign bug; errno is positive, ENOENT=2)"
            )
            ev = _make_evidence(
                probe=probe, round_no=round_no, kernel=kernel, cell=cell,
                clean=clean, armed=armed, diff=diff, verdict="false_positive",
                reasons=reasons, host_evidence=host_evidence,
                serial_snippet=serial_snippet, confidence=0.15,
            )
            return {"verdict": "false_positive", "reasons": reasons, "evidence": ev}
    elif mode == "equal":
        if armed_ok and _strip_mode_lines(armed_out) == _strip_mode_lines(clean_out) and _rc(armed) == _rc(clean):
            return {"verdict": "pass", "reasons": ["clean and armed outputs identical"], "evidence": None}
        reasons.append(
            f"armed/clean differ: clean rc={_rc(clean)} armed rc={_rc(armed)} "
            f"clean_bytes={len(clean_out)} armed_bytes={len(armed_out)}"
        )
    else:
        reasons.append(f"unknown oracle_mode={mode!r}")
        ev = _make_evidence(
            probe=probe, round_no=round_no, kernel=kernel, cell=cell,
            clean=clean, armed=armed, diff=diff, verdict="false_positive",
            reasons=reasons, host_evidence=host_evidence,
            serial_snippet=serial_snippet, confidence=0.1,
        )
        return {"verdict": "false_positive", "reasons": reasons, "evidence": ev}

    host_ok = bool((host_evidence or serial_snippet or armed.get("serial_snippet") or "").strip())
    verdict = "confirmed_leak"
    confidence = 0.97 if host_ok else 0.82
    if severity in ("high", "critical") and not host_ok:
        verdict = "probable"
        confidence = 0.7
        reasons.append("high severity finding lacks host-side/serial evidence")
    elif not diff:
        reasons.append("armed failure with empty diff: inspect stderr/exit code")
        if not (armed.get("stderr") or "").strip():
            verdict = "probable"
            confidence = min(confidence, 0.75)
    elif host_ok:
        reasons.append("host-side/serial evidence captured")

    ev = _make_evidence(
        probe=probe, round_no=round_no, kernel=kernel, cell=cell,
        clean=clean, armed=armed, diff=diff, verdict=verdict,
        reasons=reasons, host_evidence=host_evidence,
        serial_snippet=serial_snippet, confidence=confidence,
    )
    return {"verdict": verdict, "reasons": reasons, "evidence": ev}


def validate_evidence(ev: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    for key in REQUIRED_EVIDENCE:
        if key not in ev:
            errors.append(f"missing required field: {key}")
    if ev.get("verdict") not in ("confirmed_leak", "probable", "false_positive"):
        errors.append("invalid verdict")
    if ev.get("severity") not in SEVERITIES:
        errors.append("invalid severity")
    if not (0.0 <= float(ev.get("confidence", -1)) <= 1.0):
        errors.append("confidence out of range")
    if not str(ev.get("finding_id", "")).startswith("F-"):
        errors.append("invalid finding_id")
    return errors


def _load_json(path: Path) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Deterministic clean-vs-armed probe Oracle")
    ap.add_argument("--pair-dir", required=True, help="dir with <probe>.clean.json, .armed.json, .probe.json")
    ap.add_argument("--probe-id", required=True)
    ap.add_argument("--round", type=int, default=0)
    ap.add_argument("--kernel", default="unknown")
    ap.add_argument("--cell", type=int, default=0)
    ap.add_argument("--out", default="")
    args = ap.parse_args(argv)

    d = Path(args.pair_dir)
    probe = _load_json(d / f"{args.probe_id}.probe.json")
    clean = _load_json(d / f"{args.probe_id}.clean.json")
    armed = _load_json(d / f"{args.probe_id}.armed.json")
    repeat_path = d / f"{args.probe_id}.clean_repeat.json"
    repeat = _load_json(repeat_path) if repeat_path.exists() else None

    result = evaluate(
        probe, clean, armed,
        round_no=args.round, kernel=args.kernel, cell=args.cell,
        clean_repeat=repeat,
        host_evidence=armed.get("host_side_evidence", ""),
        serial_snippet=armed.get("serial_snippet", ""),
    )
    if result.get("evidence"):
        result["evidence"] = {**result["evidence"], "verdict": result["verdict"]}
    out_text = json.dumps(result, indent=2, sort_keys=True)
    if args.out:
        Path(args.out).write_text(out_text + "\n", encoding="utf-8")
    else:
        print(out_text)
    return 0 if result["verdict"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
