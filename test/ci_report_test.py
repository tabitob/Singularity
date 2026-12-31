#!/usr/bin/env python3
"""Focused tests for ci/report.py (no pytest dependency)."""
import importlib.util
import json
import os
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("ci_report", os.path.join(ROOT, "ci", "report.py"))
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)


def write(path, text):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


class ReportTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = self.td.name

    def tearDown(self):
        self.td.cleanup()

    def test_battery_order_and_first_failure(self):
        write(os.path.join(self.dir, "phases.jsonl"),
              '{"phase":"battery-before","status":"fail","rc":1}\n')
        write(os.path.join(self.dir, "battery-before.log"), "\n".join([
            "=== C1: decode ===",
            "PASS: artifacts exist",
            "=== C6: readdir hide ===",
            "PASS: hidden fixture invisible",
            "FAIL: hidden fixture visible",
            "=== RESULTS: 2 pass, 1 fail ===",
        ]))
        r = report.build_report(self.dir, kernel="6.8.0-x", job_id="abc",
                                module_sha256="deadbeef", suite="all")
        self.assertEqual(r["status"], "fail")
        self.assertEqual(r["totals"], {"pass": 2, "fail": 1, "total": 3})
        self.assertEqual(r["first_failure"]["index"], 3)
        self.assertEqual(r["first_failure"]["id"], "C6.2")
        self.assertIn("hidden fixture visible", r["first_failure"]["detail"])

    def test_e2e_symbols(self):
        write(os.path.join(self.dir, "phases.jsonl"),
              '{"phase":"e2e-armed","status":"pass","rc":0}\n')
        write(os.path.join(self.dir, "e2e-armed.log"), "\n".join([
            "=== E2E TEST SUITE ===",
            "1. Module armed:",
            "  \x1b[32m✓\x1b[0m jira pattern hidden",
            "2. Kernel oops:",
            "  \x1b[32m✓\x1b[0m no kernel oops",
            "=== RESULTS: 2 pass, 0 fail ===",
        ]))
        r = report.build_report(self.dir, kernel="k", job_id="j", module_sha256="s")
        self.assertEqual(r["status"], "pass")
        self.assertEqual(r["totals"]["total"], 2)
        self.assertEqual(r["checks"][0]["id"], "E2E.1.1")

    def test_aborted_phase_is_failure(self):
        write(os.path.join(self.dir, "phases.jsonl"),
              '{"phase":"battery-before","status":"fail","rc":1}\n')
        write(os.path.join(self.dir, "battery-before.log"),
              "=== C1: decode ===\nPASS: artifacts exist\nkernel panic\n")
        r = report.build_report(self.dir, kernel="k", job_id="j", module_sha256="s")
        self.assertEqual(r["status"], "fail")
        self.assertEqual(r["first_failure"]["id"], "battery-before")
        self.assertIn("kernel panic", r["first_failure"]["detail"])

    def test_jsonl_quiet_mode(self):
        write(os.path.join(self.dir, "phases.jsonl"),
              '{"phase":"battery-before","status":"pass","rc":0}\n')
        write(os.path.join(self.dir, "battery-before.log"),
              "=== C1: decode ===\n=== RESULTS: 1 pass, 0 fail ===\n")
        write(os.path.join(self.dir, "checks.jsonl"),
              json.dumps({"phase": "battery-before", "name": "artifacts exist",
                          "status": "pass", "detail": ""}) + "\n")
        r = report.build_report(self.dir, kernel="k", job_id="j", module_sha256="s")
        self.assertEqual(r["status"], "pass")
        self.assertEqual(r["checks"][0]["name"], "artifacts exist")

    def test_host_phase_failure_is_not_lost(self):
        write(os.path.join(self.dir, "phases.jsonl"),
              '{"phase":"sysprobe","status":"pass","rc":0}\n')
        write(os.path.join(self.dir, "host-phases.jsonl"),
              '{"phase":"build-prebuilt","status":"fail","rc":1}\n')
        write(os.path.join(self.dir, "sysprobe.log"), "PASS: sysprobe built\n")
        r = report.build_report(self.dir, kernel="k", job_id="j", module_sha256="s")
        self.assertEqual(r["status"], "fail")
        self.assertEqual(r["first_failure"]["phase"], "build-prebuilt")

    def test_auxiliary_observer_log_is_not_a_phase(self):
        write(os.path.join(self.dir, "phases.jsonl"),
              '{"phase":"build-prebuilt","status":"pass","rc":0}\n')
        write(os.path.join(self.dir, "build-prebuilt.log"), "PASS: build ok\n")
        write(os.path.join(self.dir, "observer.log"), "compiler warning\n")
        r = report.build_report(self.dir, kernel="k", job_id="j", module_sha256="s")
        self.assertEqual([p["name"] for p in r["phases"]], ["build-prebuilt"])

    def test_results_count_mismatch_fails_closed(self):
        write(os.path.join(self.dir, "phases.jsonl"),
              '{"phase":"battery-before","status":"pass","rc":0}\n')
        write(os.path.join(self.dir, "battery-before.log"), "\n".join([
            "=== C1: decode ===",
            "PASS: artifacts exist",
            "=== RESULTS: 2 pass, 0 fail ===",
        ]))
        r = report.build_report(self.dir, kernel="k", job_id="j", module_sha256="s")
        self.assertEqual(r["status"], "fail")
        self.assertTrue(r["infra_errors"])


if __name__ == "__main__":
    unittest.main()
