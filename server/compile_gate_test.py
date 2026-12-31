#!/usr/bin/env python3
"""Focused unit tests for compile_service CI-gate logic."""
import importlib.util
import json
import os
import tarfile
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("CS_TOKEN", "test-token")
os.environ.setdefault("CS_CI_TOKEN", "test-token")
os.environ.setdefault("CS_CI_REQUIRED", "0")
spec = importlib.util.spec_from_file_location(
    "compile_service", os.path.join(ROOT, "server", "compile_service.py"))
cs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cs)


class CompileGateTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        cs.WORK = self.td.name
        cs.HIST_ROOT = os.path.join(self.td.name, "history")
        cs.BUNDLE_ROOT = os.path.join(self.td.name, "bundles")
        cs.KERNEL_ROOT = os.path.join(self.td.name, "kernels")
        cs.KO_ROOT = os.path.join(self.td.name, "ko")
        cs.TOKEN = "test-token"
        cs.CS_CI_TOKEN = "ci-token"
        for d in (cs.HIST_ROOT, cs.BUNDLE_ROOT, cs.KERNEL_ROOT, cs.KO_ROOT):
            os.makedirs(d, exist_ok=True)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), cs.Handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.td.cleanup()

    def http(self, method, path, data=None, token=None, ci_token=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", method=method,
            data=data if isinstance(data, bytes) or data is None else json.dumps(data).encode())
        if token:
            req.add_header("X-Token", token)
        if ci_token:
            req.add_header("X-CS-Token", ci_token)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def job(self, kver="6.8.0-147-generic"):
        j = cs.Job("abcdef1234567890", kver, {"MODULE_NAME": "net_core_helper"})
        j.sha = "a" * 64
        j.size = 123
        j.state = "testing"
        j.stage = "testing"
        return j

    def test_infer_descriptor(self):
        d = cs.infer_descriptor("6.8.0-147-generic", "x86_64", "Ubuntu 24.04.1 LTS")
        self.assertEqual(d["kind"], "distro-package")
        self.assertEqual(d["base_image"], "ubuntu-24.04.qcow2")
        self.assertEqual(d["kernel_pkg"], "linux-image-6.8.0-147-generic")
        self.assertIsNone(cs.infer_descriptor("6.9.0-custom", "x86_64", "unknown"))

    def test_pass_requires_exact_identity_and_checks(self):
        j = self.job()
        res = {"kernel": j.kver, "module_sha256": j.sha, "status": "pass",
               "phases": [{"name": "battery-before", "status": "pass"}],
               "checks": [{"index": 1, "id": "C1.1", "name": "ok",
                           "status": "pass"}],
               "totals": {"pass": 1, "fail": 0, "total": 1}}
        cs.apply_ci_result(j, res)
        self.assertEqual(j.state, "done")
        self.assertIsNone(j.error)

        for bad in (
            {"module_sha256": j.sha, "status": "pass", "phases": res["phases"],
             "checks": res["checks"]},
            {"kernel": j.kver, "status": "pass", "phases": res["phases"],
             "checks": res["checks"]},
            {"kernel": j.kver, "module_sha256": j.sha, "status": "pass",
             "phases": res["phases"], "checks": []},
        ):
            j2 = self.job()
            cs.apply_ci_result(j2, bad)
            self.assertEqual(j2.state, "failed")
            self.assertEqual(j2.error["code"], "TEST_INFRA_ERROR")

    def test_failure_reports_first_check(self):
        j = self.job()
        res = {
            "kernel": j.kver, "module_sha256": j.sha, "status": "fail",
            "phases": [{"name": "battery-before", "status": "fail"}],
            "checks": [
                {"index": 1, "phase": "battery-before", "id": "C1.1",
                 "name": "artifacts exist", "status": "pass"},
                {"index": 2, "phase": "battery-before", "id": "C6.2",
                 "name": "readdir hide", "status": "fail",
                 "detail": "hidden fixture visible"},
            ],
            "first_failure": {"index": 2, "phase": "battery-before",
                              "id": "C6.2", "name": "readdir hide",
                              "status": "fail", "detail": "hidden fixture visible"},
            "totals": {"pass": 1, "fail": 1, "total": 2},
        }
        cs.apply_ci_result(j, res)
        self.assertEqual(j.state, "failed")
        self.assertEqual(j.error["code"], "FEATURE_CHECK_FAILED")
        self.assertEqual(j.error["check"]["index"], 2)
        self.assertEqual(j.checks[1]["status"], "fail")

    def test_run_ci_gate_dispatch_failure_fails_closed(self):
        j = self.job()
        orig = cs.dispatch_ci
        cs.dispatch_ci = lambda job: (_ for _ in ()).throw(RuntimeError("no network"))
        try:
            cs.run_ci_gate(j)
        finally:
            cs.dispatch_ci = orig
        self.assertEqual(j.state, "failed")
        self.assertEqual(j.error["code"], "CI_UNAVAILABLE")

    def test_run_ci_gate_timeout_fails_closed(self):
        j = self.job()
        orig = (cs.dispatch_ci, cs.find_ci_run, cs.CI_TIMEOUT, cs.CI_POLL)
        cs.dispatch_ci = lambda job: None
        cs.find_ci_run = lambda job: None
        cs.CI_TIMEOUT = 0.2
        cs.CI_POLL = 0.05
        try:
            cs.run_ci_gate(j)
        finally:
            cs.dispatch_ci, cs.find_ci_run, cs.CI_TIMEOUT, cs.CI_POLL = orig
        self.assertEqual(j.state, "failed")
        self.assertEqual(j.error["code"], "CI_TIMEOUT")

    def test_run_ci_gate_callback_releases(self):
        j = self.job()
        cs._jobs[j.id] = j
        result = {
            "kernel": j.kver, "module_sha256": j.sha, "status": "pass",
            "phases": [{"name": "battery-before", "status": "pass"}],
            "checks": [{"index": 1, "id": "C1.1", "name": "ok", "status": "pass"}],
            "totals": {"pass": 1, "fail": 0, "total": 1},
        }
        orig = cs.dispatch_ci
        cs.dispatch_ci = lambda job: self.http(
            "POST", f"/ci/callback/{job.id}", data=result, ci_token="ci-token")
        try:
            cs.run_ci_gate(j)
        finally:
            cs.dispatch_ci = orig
        self.assertEqual(j.state, "done")

    def test_run_build_ci_branch_cleans_bundle(self):
        import types
        j = cs.Job("1234567890abcdef", "6.8.0-147-generic", {"MODULE_NAME": "net_core_helper"})
        orig = (cs.CI_REQUIRED, cs.resolve_descriptor, cs.shutil.copytree,
                cs.subprocess.run, cs.run_ci_gate, cs.create_bundle)
        seen = {}

        def fake_copytree(src, dst, ignore=None):
            os.makedirs(os.path.join(dst, "dist"), exist_ok=True)
            with open(os.path.join(dst, "config.mk"), "w") as fh:
                fh.write("TRIGGER_SECRET ?= x\n")
            with open(os.path.join(dst, "dist", "blob.bin"), "wb") as fh:
                fh.write(b"blob")

        def fake_run(cmd, **kw):
            with open(os.path.join(cmd[2], "net_core_helper.ko"), "wb") as fh:
                fh.write(b"module")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        def fake_gate(job):
            seen["bundle"] = job.bundle
            seen["exists"] = bool(job.bundle and os.path.exists(job.bundle))
            cs.apply_ci_result(job, {
                "kernel": job.kver, "module_sha256": job.sha, "status": "pass",
                "phases": [{"name": "battery-before", "status": "pass"}],
                "checks": [{"index": 1, "id": "C1.1", "name": "ok", "status": "pass"}],
                "totals": {"pass": 1, "fail": 0, "total": 1},
            })

        cs.CI_REQUIRED = True
        cs.resolve_descriptor = lambda job, req=None: {"kernel": job.kver}
        cs.shutil.copytree = fake_copytree
        cs.subprocess.run = fake_run
        cs.run_ci_gate = fake_gate
        try:
            cs.run_build(j)
        finally:
            (cs.CI_REQUIRED, cs.resolve_descriptor, cs.shutil.copytree,
             cs.subprocess.run, cs.run_ci_gate, cs.create_bundle) = orig
        self.assertEqual(j.state, "done")
        self.assertTrue(seen.get("exists"))
        self.assertFalse(os.path.exists(seen["bundle"]))

    def test_run_build_without_descriptor_fails_closed(self):
        j = cs.Job("1234567890abcdef", "6.9.0-custom", {"MODULE_NAME": "net_core_helper"})
        j.distro = "unknown"
        orig_req = cs.CI_REQUIRED
        orig_resolve = cs.resolve_descriptor
        cs.CI_REQUIRED = True
        cs.resolve_descriptor = lambda job, req=None: None
        try:
            cs.run_build(j)
        finally:
            cs.CI_REQUIRED = orig_req
            cs.resolve_descriptor = orig_resolve
        self.assertEqual(j.state, "failed")
        self.assertEqual(j.error["code"], "TEST_ENV_UNAVAILABLE")

    def test_http_ko_gated_and_bundle_callback(self):
        cs._jobs.clear()
        j = self.job()
        cs._jobs[j.id] = j
        os.makedirs(os.path.join(cs.KO_ROOT, j.id), exist_ok=True)
        with open(os.path.join(cs.KO_ROOT, j.id, "module.ko"), "wb") as fh:
            fh.write(b"ko")
        # testing job must not expose /ko
        st, _ = self.http("GET", f"/ko/{j.id}", token="test-token")
        self.assertEqual(st, 409)
        # callback stores result and releases only after valid pass
        j.bundle = os.path.join(self.td.name, "bundle.tar.gz")
        with open(j.bundle, "wb") as fh:
            fh.write(b"bundle")
        st, body = self.http("GET", f"/ci/bundle/{j.id}", ci_token="ci-token")
        self.assertEqual(st, 200)
        result = {
            "kernel": j.kver, "module_sha256": j.sha, "status": "pass",
            "phases": [{"name": "battery-before", "status": "pass"}],
            "checks": [{"index": 1, "id": "C1.1", "name": "ok", "status": "pass"}],
            "totals": {"pass": 1, "fail": 0, "total": 1},
        }
        st, _ = self.http("POST", f"/ci/callback/{j.id}", data=result, ci_token="ci-token")
        self.assertEqual(st, 200)
        cs.apply_ci_result(j, j.ci_result)
        self.assertEqual(j.state, "done")
        st, _ = self.http("GET", f"/ko/{j.id}", token="test-token")
        self.assertEqual(st, 200)

    def test_http_kernels_auth_and_registry(self):
        cs.register_descriptor({"kernel": "6.9.0-custom", "kind": "uploaded-bundle"})
        st, _ = self.http("GET", "/kernels")
        self.assertEqual(st, 403)
        st, body = self.http("GET", "/kernels", ci_token="ci-token")
        self.assertEqual(st, 200)
        data = json.loads(body)
        self.assertTrue(any(k["kernel"] == "6.9.0-custom" for k in data["kernels"]))

    def test_bundle_contains_exact_module_and_config(self):
        src = os.path.join(self.td.name, "src")
        os.makedirs(os.path.join(src, "dist"))
        with open(os.path.join(src, "config.mk"), "w") as fh:
            fh.write("TRIGGER_SECRET ?= x\n")
        with open(os.path.join(src, "dist", "blob.bin"), "wb") as fh:
            fh.write(b"blob")
        built = os.path.join(src, "net_core_helper.ko")
        with open(built, "wb") as fh:
            fh.write(b"module-bytes")
        j = self.job()
        j.sha = "b" * 64
        j.size = 12
        bundle = cs.create_bundle(j, src, built)
        self.assertTrue(os.path.isfile(bundle))
        with tarfile.open(bundle, "r:gz") as tf:
            names = set(tf.getnames())
            self.assertIn("module.ko", names)
            self.assertIn("dist/blob.bin", names)
            self.assertIn("config.mk", names)
            meta = json.load(tf.extractfile("meta.json"))
        self.assertEqual(meta["module_sha256"], "b" * 64)
        self.assertEqual(meta["kernel"], j.kver)
        self.assertNotIn("TRIGGER_SECRET", json.dumps(meta))

    def test_dispatch_ci_passes_public_url(self):
        j = self.job()
        seen = {}
        orig = (cs._github_request, cs.CS_PUBLIC_URL)
        cs._github_request = lambda method, path, payload=None: (
            seen.update(method=method, path=path, payload=payload) or (204, {}))
        cs.CS_PUBLIC_URL = "https://cs.example:8099"
        try:
            cs.dispatch_ci(j)
        finally:
            cs._github_request, cs.CS_PUBLIC_URL = orig
        self.assertEqual(seen["method"], "POST")
        self.assertIn("/actions/workflows/", seen["path"])
        self.assertEqual(seen["payload"]["inputs"]["cs_url"],
                         "https://cs.example:8099")
        self.assertEqual(seen["payload"]["inputs"]["kernel"], j.kver)


if __name__ == "__main__":
    unittest.main()
