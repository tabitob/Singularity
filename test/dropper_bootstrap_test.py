#!/usr/bin/env python3
"""Focused tests for the dropper one-line bootstrap (no external network)."""
import json
import os
import shlex
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


class DropperBootstrapTest(unittest.TestCase):
    def setUp(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.token = "testtoken"
        env = os.environ.copy()
        env.update({
            "TOKEN": self.token,
            "CS_URL": "http://cs.example:8099",
            "CS_TOKEN": "cs-token",
            "PUBLIC_URL": "https://drop.example:8443",
            "PORT": str(self.port),
            "BIND": "127.0.0.1",
        })
        self.proc = subprocess.Popen(
            [sys.executable, str(REPO / "server" / "dropper_server.py")],
            cwd=str(REPO), env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        self.base = f"http://127.0.0.1:{self.port}"
        self.addCleanup(self._stop)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                self.fail(f"dropper_server exited early: {self.proc.stdout.read()}")
            try:
                st, _ = self._request("GET", "/drop.sh")
                if st == 403:
                    return
            except (urllib.error.URLError, TimeoutError):
                time.sleep(0.05)
        self.fail("dropper_server did not become ready")

    def _stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
        try:
            self.proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.communicate(timeout=5)

    def _request(self, method, path, headers=None, data=None):
        req = urllib.request.Request(
            self.base + path, data=data, headers=headers or {}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=3) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            body = e.read().decode()
            e.close()
            return e.code, body

    def test_bootstrap_injects_config_and_keeps_auth(self):
        st, _ = self._request("GET", "/drop.sh")
        self.assertEqual(st, 403)
        st, _ = self._request("GET", "/drop.sh/wrong")
        self.assertEqual(st, 403)

        st, body = self._request("GET", f"/drop.sh/{self.token}")
        self.assertEqual(st, 200)
        lines = body.splitlines()
        self.assertEqual(lines[0], "#!/bin/bash")
        head = lines[:6]
        self.assertIn("C2=https://drop.example:8443", head)
        self.assertIn(f"TOKEN={self.token}", head)
        self.assertIn("CS_TOKEN=cs-token", head)
        self.assertIn("CS_URL=http://cs.example:8099", head)
        subprocess.run(["bash", "-n"], input=body, text=True, check=True, timeout=5)

        st, plain = self._request("GET", "/drop.sh", {"X-Token": self.token})
        self.assertEqual(st, 200)
        self.assertNotIn(f"TOKEN={self.token}", plain)

        hello = b'{"kernel":"6.8.0-test"}'
        st, _ = self._request("POST", "/hello",
                              {"Content-Type": "application/json"}, hello)
        self.assertEqual(st, 403)
        st, body = self._request(
            "POST", "/hello",
            {"Content-Type": "application/json", "X-Token": self.token}, hello)
        self.assertEqual(st, 200)
        out = json.loads(body)
        self.assertEqual(out["strategy"], "compile-service")
        self.assertEqual(out["compile_service"], "http://cs.example:8099")

    def test_header_upload_merges_and_dereferences(self):
        src = (REPO / "dropper" / "drop.sh").read_text()
        start = src.index("cs_upload_headers() {")
        end = src.index("\n}\n", start) + 3
        func = src[start:end]
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            cs_port = s.getsockname()[1]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            build = root / "build"
            (build / "include" / "generated").mkdir(parents=True)
            (build / "Makefile").write_text("all:\n")
            (build / "include" / "generated" / "utsrelease.h").write_text(
                '"6.8.0-test-generic"\n')
            (build / "padding.bin").write_bytes(os.urandom(4096))
            external = root / "external-scripts"
            external.mkdir()
            (external / "helper.mk").write_text("ok\n")
            (build / "scripts").symlink_to(external, target_is_directory=True)
            base = root / "base"
            (base / "include").mkdir(parents=True)
            (base / "Makefile").write_text("base:\n")
            (base / "base-only.txt").write_text("from-base\n")
            work = root / "work"
            work.mkdir()
            env = os.environ.copy()
            env.update({
                "CS_CI_REQUIRED": "0",
                "CS_WORK": str(work),
                "CS_TOKEN": self.token,
                "CS_PORT": str(cs_port),
                "CS_BIND": "127.0.0.1",
            })
            proc = subprocess.Popen(
                [sys.executable, str(REPO / "server" / "compile_service.py")],
                cwd=str(REPO), env=env,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            def call(path, method="GET", data=None):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{cs_port}{path}", method=method,
                    data=(json.dumps(data).encode() if data is not None else None),
                    headers={"Content-Type": "application/json",
                             "X-Token": self.token})
                try:
                    with urllib.request.urlopen(req, timeout=5) as r:
                        return r.status, json.loads(r.read() or b"{}")
                except urllib.error.HTTPError as e:
                    return e.code, json.loads(e.read() or b"{}")

            try:
                ready = False
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        self.fail(f"compile_service exited: {proc.stdout.read()}")
                    try:
                        st, _ = call("/info")
                        if st == 200:
                            ready = True
                            break
                    except (OSError, urllib.error.URLError):
                        pass
                    time.sleep(0.05)
                self.assertTrue(ready, "compile_service did not become ready")
                st, body = call("/build", "POST", {
                    "kernel": "6.8.0-test-generic", "arch": "x86_64",
                    "distro": "test", "config": {}})
                self.assertEqual(st, 409)
                self.assertIn("headers missing", body.get("err", ""))
                script = (
                    "KVER=6.8.0-test-generic\n"
                    f"CS_URL=http://127.0.0.1:{cs_port}\n"
                    f"CS_TOKEN={self.token}\n"
                    f"WORK={shlex.quote(str(work))}\n"
                    f"CS_HEADERS_BUILD_DIR={shlex.quote(str(build))}\n"
                    f"CS_HEADERS_BASE_DIR={shlex.quote(str(base))}\n"
                    + func + "\n"
                    + "cs_upload_headers\n"
                )
                p = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", script],
                    capture_output=True, text=True, timeout=20)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertTrue(json.loads(
                    (work / "headers.resp").read_text()).get("ok"))
                st, body = call("/info")
                self.assertEqual(st, 200)
                self.assertTrue(any(
                    k.get("kernel") == "6.8.0-test-generic" and
                    k.get("headers_ready") for k in body.get("kernels", [])))
                hdr = work / "headers" / "6.8.0-test-generic" / "build"
                self.assertTrue((hdr / "include" / "generated" / "utsrelease.h").is_file())
                self.assertTrue((hdr / "scripts" / "helper.mk").is_file())
                self.assertTrue((hdr / "base-only.txt").is_file())
                self.assertFalse((hdr / "scripts").is_symlink())
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                proc.stdout.close()

    def test_run_loader_executes_without_python(self):
        src = (REPO / "dropper" / "drop.sh").read_text()
        self.assertNotIn("python", src.lower())
        start = src.index("run_loader() {")
        end = src.index("\n}\n", start) + 3
        func = src[start:end]
        self.assertNotIn("python", func.lower())
        with tempfile.NamedTemporaryFile("wb", delete=False) as fh:
            fh.write(b"hello\n")
            blob = fh.name
        with tempfile.NamedTemporaryFile("wb", delete=False) as fh:
            raw = Path("/bin/cat").read_bytes()
            fh.write(raw + b"\0" * max(0, 700752 - len(raw)))
            loader_path = fh.name
        work = tempfile.mkdtemp(prefix="drop-loader-test.")
        try:
            script = (
                "WORK=" + shlex.quote(work) + "\n"
                "LOADER_BIN=$(base64 " + shlex.quote(loader_path) + " | tr -d '\\r\\n')\n"
                + func + "\n"
                + "run_loader " + shlex.quote(blob) + "\n"
            )
            p = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", script],
                capture_output=True, text=True, timeout=10)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(p.stdout, "hello\n")
            self.assertEqual(os.listdir(work), [])
        finally:
            os.unlink(blob)
            os.unlink(loader_path)
            for name in os.listdir(work):
                os.unlink(os.path.join(work, name))
            os.rmdir(work)


if __name__ == "__main__":
    unittest.main()
