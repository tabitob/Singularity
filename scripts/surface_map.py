#!/usr/bin/env python3
"""surface_map.py — executable all-surface coverage gate.

The canonical map is research/surface_map.json. This gate refuses a tree
where:
  * a mapped surface has no red-vs-blue anchor,
  * an anchor names a battery case / probe / regression test / test file
    that does not exist,
  * a battery case, catalog probe, regression script or kernel module is
    not mapped anywhere,
  * a structural/lab-limited entry is silently presented as proven, or
  * research/attack_surface.md drifts from the canonical ids.

Usage: scripts/surface_map.py [--json]
Exit: 0 = complete and consistent; 1 = gaps.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAP_PATH = ROOT / "research/surface_map.json"
BATTERY = ROOT / "test/matrix/battery.sh"
CATALOG = ROOT / "ci/probes/catalog.json"
ATTACK_SURFACE = ROOT / "research/attack_surface.md"

REQUIRED_CATEGORIES = {
    "kernel_visibility", "filesystem_metadata", "process_visibility",
    "network_procfs", "audit_logs", "persistence", "timing",
}
VALID_STATUS = {"proven", "lab_limited", "structural"}
VALID_MODES = {"clean", "armed", "control", "before", "after"}

TEST_FILES = {
    "test:e2e_test.sh": ROOT / "test/e2e_test.sh",
    "test:update_e2e.sh": ROOT / "test/update_e2e.sh",
    "test:c2_negative_vm.sh": ROOT / "test/c2_negative_vm.sh",
    "test:lkrg_bypass_test.sh": ROOT / "test/lkrg_bypass_test.sh",
    "test:polymorphism_test.sh": ROOT / "test/polymorphism_test.sh",
    "test:seed_chainload_test.sh": ROOT / "test/seed_chainload_test.sh",
}


def _read(rel: Path) -> str:
    return rel.read_text(encoding="utf-8", errors="replace")


def load_battery_cases() -> dict[str, str]:
    """Return case_id -> case body text."""
    src = _read(BATTERY)
    matches = list(re.finditer(r'^\s*echo "=== (C[^":]+):', src, re.M))
    cases: dict[str, str] = {}
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(src)
        cases[m.group(1)] = src[m.start():end]
    return cases


def load_probe_ids() -> set[str]:
    data = json.loads(_read(CATALOG))
    return {p["id"] for p in data.get("probes", [])}


def load_regression_files() -> set[str]:
    d = ROOT / "test/regression"
    if not d.is_dir():
        return set()
    return {p.name for p in d.glob("*.sh")}


def load_modules() -> set[str]:
    return {p.name for p in (ROOT / "modules").glob("*.c")}


def known_anchors() -> dict[str, set[str]]:
    return {
        "battery": set(load_battery_cases()),
        "probe": load_probe_ids(),
        "regression": load_regression_files(),
        "test": {k.split(":", 1)[1] for k in TEST_FILES},
    }


def parse_anchor(anchor: str, known: dict[str, set[str]]) -> tuple[bool, str]:
    if ":" not in anchor:
        return False, f"anchor {anchor!r} missing type:"
    typ, ident = anchor.split(":", 1)
    if typ not in known:
        return False, f"anchor {anchor!r} has unknown type {typ!r}"
    if ident not in known[typ]:
        return False, f"anchor {anchor!r} references missing {typ} id {ident!r}"
    return True, ""


def validate() -> tuple[list[str], dict]:
    errors: list[str] = []
    if not MAP_PATH.is_file():
        return [f"missing canonical map {MAP_PATH.relative_to(ROOT)}"], {}
    try:
        data = json.loads(_read(MAP_PATH))
    except json.JSONDecodeError as exc:
        return [f"surface map JSON invalid: {exc}"], {}

    known = known_anchors()
    cases = known["battery"]
    probes = known["probe"]
    regressions = known["regression"]
    modules = load_modules()
    infra = data.get("infrastructure_cases", {})
    surfaces = data.get("surfaces", [])
    categories = set(data.get("categories", []))

    missing_categories = REQUIRED_CATEGORIES - categories
    if missing_categories:
        errors.append(f"missing required categories: {sorted(missing_categories)}")
    for cat in categories:
        if not any(s.get("category") == cat for s in surfaces):
            errors.append(f"category {cat!r} has no surfaces")

    ids: set[str] = set()
    mapped_battery: set[str] = set()
    mapped_probes: set[str] = set()
    mapped_regressions: set[str] = set()
    mapped_modules: set[str] = set()
    referenced_ids: set[str] = set()

    for idx, s in enumerate(surfaces):
        sid = s.get("id", f"<entry {idx}>")
        if not isinstance(sid, str) or not re.fullmatch(r"[a-z0-9_.-]+", sid):
            errors.append(f"surface {sid!r}: id must be lowercase [a-z0-9_.-]")
            continue
        if sid in ids:
            errors.append(f"duplicate surface id {sid!r}")
        ids.add(sid)
        referenced_ids.add(sid)

        status = s.get("status")
        if status not in VALID_STATUS:
            errors.append(f"{sid}: invalid status {status!r}")
        cat = s.get("category")
        if cat not in categories:
            errors.append(f"{sid}: category {cat!r} not in categories list")

        mods = s.get("modules", [])
        if not isinstance(mods, list):
            errors.append(f"{sid}: modules must be a list")
            mods = []
        for m in mods:
            if m not in modules:
                errors.append(f"{sid}: unknown module {m!r}")
            else:
                mapped_modules.add(m)

        anchors = s.get("anchors", [])
        if not isinstance(anchors, list):
            errors.append(f"{sid}: anchors must be a list")
            anchors = []
        if len(set(anchors)) != len(anchors):
            errors.append(f"{sid}: duplicate anchor entries")
        for a in anchors:
            ok, msg = parse_anchor(a, known)
            if not ok:
                errors.append(f"{sid}: {msg}")
                continue
            typ, ident = a.split(":", 1)
            if typ == "battery":
                mapped_battery.add(ident)
            elif typ == "probe":
                mapped_probes.add(ident)
            elif typ == "regression":
                mapped_regressions.add(ident)

        if status == "proven":
            if not anchors:
                errors.append(f"{sid}: proven surface has no executable anchor")
            for leg in ("red_leg", "blue_leg"):
                obj = s.get(leg)
                if not isinstance(obj, dict):
                    errors.append(f"{sid}: proven surface missing {leg}")
                    continue
                anchor = obj.get("anchor", "")
                if anchor not in anchors:
                    errors.append(f"{sid}: {leg} anchor {anchor!r} is not in anchors")
                else:
                    ok, msg = parse_anchor(anchor, known)
                    if not ok:
                        errors.append(f"{sid}: {leg}: {msg}")
                if obj.get("mode") not in VALID_MODES:
                    errors.append(f"{sid}: {leg} mode {obj.get('mode')!r} invalid")
                if not str(obj.get("observable", "")).strip():
                    errors.append(f"{sid}: {leg} observable is empty")
            if s.get("structural_reason") or s.get("limitation_reason"):
                errors.append(f"{sid}: proven surface must not carry a residual reason")
        elif status == "lab_limited":
            if not anchors:
                errors.append(f"{sid}: lab_limited surface needs at least one anchor")
            if not str(s.get("limitation_reason", "")).strip():
                errors.append(f"{sid}: lab_limited surface needs limitation_reason")
        elif status == "structural":
            if not str(s.get("structural_reason", "")).strip():
                errors.append(f"{sid}: structural surface needs structural_reason")
            if anchors:
                errors.append(f"{sid}: structural surface must not claim executable anchors")

    # Every executable test/module must be accounted for somewhere.
    for cid in sorted(set(cases) - mapped_battery - set(infra)):
        errors.append(f"battery case {cid} is not mapped to a surface or infrastructure_cases")
    for cid in sorted(infra):
        if cid not in cases:
            errors.append(f"infrastructure_cases references missing battery case {cid}")
        if not str(infra[cid]).strip():
            errors.append(f"infrastructure_cases[{cid}] has no reason")
        if cid in mapped_battery:
            errors.append(f"battery case {cid} is both mapped and infrastructure-only")
    for pid in sorted(probes - mapped_probes):
        errors.append(f"catalog probe {pid!r} is not mapped to a surface")
    for reg in sorted(regressions - mapped_regressions):
        errors.append(f"regression script {reg!r} is not mapped to a surface")
    for m in sorted(modules - mapped_modules):
        errors.append(f"module {m} is not mapped to any surface")

    # Narrative doc must reference every canonical id (prevents stale lists).
    if not ATTACK_SURFACE.is_file():
        errors.append("missing research/attack_surface.md")
    else:
        doc = _read(ATTACK_SURFACE)
        for sid in sorted(ids):
            if sid not in doc:
                errors.append(f"research/attack_surface.md does not mention surface id {sid!r}")
        # Also fail if the doc has an obviously orphaned surface id row.
        for m in re.finditer(r"^\|\s*`?([a-z0-9_.-]+)`?\s*\|", doc, re.M):
            cand = m.group(1)
            if "." in cand and cand not in ids:
                errors.append(f"research/attack_surface.md references unknown surface id {cand!r}")

    summary = {
        "surfaces": len(surfaces),
        "proven": sum(1 for s in surfaces if s.get("status") == "proven"),
        "lab_limited": sum(1 for s in surfaces if s.get("status") == "lab_limited"),
        "structural": sum(1 for s in surfaces if s.get("status") == "structural"),
        "battery_cases": len(cases),
        "mapped_battery": len(mapped_battery),
        "infrastructure_cases": len(infra),
        "probes": len(probes),
        "mapped_probes": len(mapped_probes),
        "regressions": len(regressions),
        "mapped_regressions": len(mapped_regressions),
        "modules": len(modules),
        "mapped_modules": len(mapped_modules),
    }
    return errors, summary


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    errors, summary = validate()
    if args.json:
        print(json.dumps({"errors": errors, "summary": summary}, indent=2))
    else:
        if errors:
            for e in errors:
                print(f"[surface_map] FAIL {e}", file=sys.stderr)
        print(
            "[surface_map] %d surfaces (%d proven, %d lab-limited, %d structural); "
            "%d battery cases (%d mapped + %d infra); %d/%d probes; %d/%d regressions; %d/%d modules"
            % (
                summary.get("surfaces", 0), summary.get("proven", 0),
                summary.get("lab_limited", 0), summary.get("structural", 0),
                summary.get("battery_cases", 0), summary.get("mapped_battery", 0),
                summary.get("infrastructure_cases", 0),
                summary.get("mapped_probes", 0), summary.get("probes", 0),
                summary.get("mapped_regressions", 0), summary.get("regressions", 0),
                summary.get("mapped_modules", 0), summary.get("modules", 0),
            )
        )
        if errors:
            print(f"[surface_map] {len(errors)} gap(s)", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
