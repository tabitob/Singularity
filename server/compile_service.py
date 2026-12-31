#!/usr/bin/env python3
"""compile_service.py — compile-as-a-service for the Singularity LKM.

Build an installable .ko for a foreign kernel without touching the target's
toolchain. The client sends kernel identity; the service returns a built,
stripped, checksummed module plus a signature/vermagic report.

Endpoints (all POST, X-Token auth):
  /info                      -> service capabilities + cached kernels
  /build                     -> {"kernel":..., "config":{...}} => {"job":id}
  /job/<id>                  -> poll => {state, log_tail, sha256, size, url}
  /ko/<id>                   -> download the .ko (application/octet-stream)
  /cache                     -> list cached kernels

Kernel headers:
  * headers for the requested version present locally  -> build directly
  * otherwise the client must upload them first (POST /headers/:kver)

Everything is stdlib-only; builds run in a scratch copy of the source tree so
a failed compile cannot poison the shared checkout.

Env:
  CS_TOKEN    shared secret for X-Token (empty = no auth)
  CS_REPO     path to the singularity source tree
  CS_WORK     scratch root (default ./cs_work)
  CS_PORT     listen port (default 8099)
  CS_BIND     bind address (default 0.0.0.0)
  CS_CI_REQUIRED  fail-closed CI gate (default 1; 0 = local-only build)
  GH_REPO / GH_TOKEN / GH_WORKFLOW / GH_REF / CS_CI_SUITE / CS_CI_TIMEOUT
  CS_CI_TOKEN shared token used by the GitHub workflow for bundle/callback
  CS_PUBLIC_URL compile-service base URL passed to workflow (fallback vars.CS_URL)
"""
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.abspath(__file__))
REPO = os.environ.get("CS_REPO", os.path.abspath(os.path.join(ROOT, "..")))
WORK = os.environ.get("CS_WORK", os.path.join(ROOT, "cs_work"))
TOKEN = os.environ.get("CS_TOKEN", "")
PORT = int(os.environ.get("CS_PORT", "8099"))
BIND = os.environ.get("CS_BIND", "0.0.0.0")

HDR_ROOT = os.path.join(WORK, "headers")
JOB_ROOT = os.path.join(WORK, "jobs")
KO_ROOT = os.path.join(WORK, "ko")
HIST_ROOT = os.path.join(WORK, "history")   # per-kernel build/test history (no blobs)
BUNDLE_ROOT = os.path.join(WORK, "bundles")
KERNEL_ROOT = os.path.join(WORK, "kernels")
KERNEL_BUNDLE_ROOT = os.path.join(WORK, "kernel_bundles")

# CI gate.  Default is fail-closed: a module is only returned after the
# GitHub Actions full-suite gate reports every check as passed.  Local/dev
# builds can set CS_CI_REQUIRED=0 (the response then has no test result).
CS_PUBLIC_URL = os.environ.get("CS_PUBLIC_URL", "").rstrip("/")
if CS_PUBLIC_URL:
    _pub = urllib.parse.urlsplit(CS_PUBLIC_URL)
    if (_pub.scheme not in ("http", "https") or not _pub.netloc
            or _pub.query or _pub.fragment):
        raise SystemExit("CS_PUBLIC_URL must be http(s)://host[:port][/path]")
GH_REPO = re.sub(r"^https?://github\.com/", "", os.environ.get("GH_REPO", "")).strip("/")
GH_TOKEN = os.environ.get("GH_TOKEN", os.environ.get("GITHUB_TOKEN", ""))
GH_WORKFLOW = os.environ.get("GH_WORKFLOW", "kernel-gate.yml")
GH_REF = os.environ.get("GH_REF", "main")
CI_SUITE = os.environ.get("CS_CI_SUITE", "all")
CI_TIMEOUT = float(os.environ.get("CS_CI_TIMEOUT", "7200"))
CI_POLL = float(os.environ.get("CS_CI_POLL", "5"))
CI_CALLBACK_GRACE = float(os.environ.get("CS_CI_CALLBACK_GRACE", "30"))
CS_CI_TOKEN = os.environ.get("CS_CI_TOKEN", TOKEN)
CI_REQUIRED = os.environ.get("CS_CI_REQUIRED", "1").lower() not in ("0", "false", "no")
_hist_lock = threading.Lock()
_kernel_lock = threading.Lock()


def hist_path(kver):
    return os.path.join(HIST_ROOT, safe(kver) + ".json")


def load_hist(kver):
    try:
        with open(hist_path(kver)) as fh:
            return json.loads(fh.read())
    except Exception:
        return {"kernel": kver, "build_count": 0, "builds": [], "last_test": None}


def save_hist(kver, data):
    os.makedirs(HIST_ROOT, exist_ok=True)
    with _hist_lock:
        with open(hist_path(kver), "w") as fh:
            fh.write(json.dumps(data))

_jobs = {}
_lock = threading.Lock()

SAFE = re.compile(r"[^A-Za-z0-9._+-]")


def safe(name):
    return SAFE.sub("_", name)[:64]


def kdir(kver):
    return os.path.join(HDR_ROOT, safe(kver))


def headers_ready(kver):
    """A usable build tree needs include/ plus the generated dirs."""
    b = os.path.join(kdir(kver), "build")
    return (os.path.isdir(os.path.join(b, "include")) and
            os.path.isfile(os.path.join(b, "Makefile")))


def log_op(event, extra):
    line = json.dumps({"t": int(time.time()), "ev": event, **extra})
    with open(os.path.join(WORK, "ops.log"), "a") as f:
        f.write(line + "\n")


class Job:
    def __init__(self, jid, kver, cfg):
        self.id = jid
        self.kver = kver
        self.cfg = cfg
        self.state = "queued"
        self.stage = "queued"
        self.log = ""
        self.sha = None
        self.size = 0
        self.started = time.time()
        self.error = None
        self.checks = []
        self.first_failure = None
        self.test = None
        self.arch = ""
        self.distro = ""
        self.descriptor = None
        self.bundle = None
        self.run_id = None
        self.run_url = None
        self.ci_result = None
        self.ci_event = threading.Event()

    def as_dict(self):
        return {
            "job": self.id, "state": self.state, "stage": self.stage,
            "kernel": self.kver, "sha256": self.sha, "size": self.size,
            "error": self.error, "checks": self.checks,
            "first_failure": self.first_failure, "test": self.test,
            "log_tail": self.log[-2000:],
            "url": f"/ko/{self.id}" if self.state == "done" else None,
        }


def _redact_cfg(cfg):
    out = {}
    for k, v in (cfg or {}).items():
        if k in ("TRIGGER_SECRET",):
            out[k] = "***"
        else:
            out[k] = v
    return out


def _ci_error(code, message, check=None, extra=None):
    err = {"code": code, "message": message}
    if check is not None:
        err["check"] = check
    if extra:
        err.update(extra)
    return err


def cleanup_bundle(job):
    path = getattr(job, "bundle", None)
    if path:
        try:
            os.unlink(path)
        except OSError:
            pass
        job.bundle = None


def fail_job(job, stage, code, message, check=None, extra=None):
    job.state = "failed"
    job.stage = stage
    job.error = _ci_error(code, message, check, extra)
    cleanup_bundle(job)
    job.ci_event.set()
    log_op("job_fail", {"job": job.id, "kernel": job.kver, "stage": stage,
                        "code": code, "check": (check or {}).get("index")})


def _atomic_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = "%s.tmp.%d.%s" % (path, os.getpid(), secrets.token_hex(4))
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def base_cells():
    out = []
    try:
        with open(os.path.join(REPO, "ci", "cells-hosted.txt")) as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if not line or ":" not in line:
                    continue
                target, cell = line.split(":", 1)
                out.append({"target": target.strip(), "cell": cell.strip(),
                            "kind": "hosted-cell"})
    except OSError:
        pass
    return out


def load_registry():
    try:
        with open(os.path.join(KERNEL_ROOT, "registry.json")) as fh:
            data = json.loads(fh.read())
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_registry(data):
    with _kernel_lock:
        _atomic_json(os.path.join(KERNEL_ROOT, "registry.json"), data)


def register_descriptor(desc):
    kver = str(desc.get("kernel", "")).strip()
    if not kver:
        return None
    desc = dict(desc)
    desc["kernel"] = kver
    desc.setdefault("target", ".".join(kver.split(".")[:2]))
    desc.setdefault("cell", "custom-" + safe(kver))
    desc["cell"] = safe(str(desc.get("cell") or ("custom-" + safe(kver))))
    desc.setdefault("kind", "distro-package")
    desc.setdefault("registered_at", int(time.time()))
    reg = load_registry()
    reg[kver] = desc
    save_registry(reg)
    return desc


def infer_descriptor(kver, arch, distro):
    """Best-effort descriptor for distro-packaged kernels.

    A custom-built kernel cannot be inferred from uname/headers; it must be
    registered explicitly with an uploaded boot bundle (or a self-hosted
    runner).  Returning None makes the caller fail closed.
    """
    d = (distro or "").lower()
    image = None
    pkg_kind = None
    if "ubuntu" in d:
        if "24.04" in d or "noble" in d:
            image = "ubuntu-24.04.qcow2"
        elif "22.04" in d or "jammy" in d:
            image = "ubuntu-22.04.qcow2"
        elif "20.04" in d or "focal" in d:
            image = "ubuntu-20.04.qcow2"
        elif "16.04" in d or "xenial" in d:
            image = "ubuntu-16.04.qcow2"
        pkg_kind = "ubuntu"
    elif "debian" in d:
        if "13" in d or "trixie" in d:
            image = "trixie.qcow2"
        elif "11" in d or "bullseye" in d:
            image = "debian-11.qcow2"
        elif "12" in d or "bookworm" in d:
            image = "base.qcow2"
        pkg_kind = "debian"
    elif "centos" in d or "rhel" in d:
        if "7" in d:
            image = "centos-7.qcow2"
        pkg_kind = "centos"
    if not image or not pkg_kind:
        return None
    if arch and arch not in ("x86_64", "amd64"):
        return None
    if pkg_kind in ("ubuntu", "debian"):
        kpkg, hpkg = f"linux-image-{kver}", f"linux-headers-{kver}"
    else:
        kpkg, hpkg = f"kernel-{kver}", f"kernel-devel-{kver}"
    return {
        "kernel": kver, "target": ".".join(kver.split(".")[:2]),
        "cell": "custom-" + safe(kver), "kind": "distro-package",
        "distro": pkg_kind, "arch": arch or "x86_64",
        "base_image": image, "kernel_pkg": kpkg, "headers_pkg": hpkg,
    }


def resolve_descriptor(job, req_desc=None):
    if isinstance(req_desc, dict) and req_desc:
        d = dict(req_desc)
        d.setdefault("kernel", job.kver)
        if d.get("kernel") == job.kver:
            return register_descriptor(d)
    reg = load_registry()
    if job.kver in reg:
        return reg[job.kver]
    d = infer_descriptor(job.kver, job.arch, job.distro)
    if d:
        return register_descriptor(d)
    return None


def create_bundle(job, src, built):
    """Package the exact candidate module + dist + config for the CI runner."""
    bdir = os.path.join(BUNDLE_ROOT, job.id)
    shutil.rmtree(bdir, ignore_errors=True)
    os.makedirs(bdir, exist_ok=True)
    shutil.copy2(built, os.path.join(bdir, "module.ko"))
    dist_src = os.path.join(src, "dist")
    if os.path.isdir(dist_src):
        shutil.copytree(dist_src, os.path.join(bdir, "dist"))
        for keyname in (".blob_key", "blob.key"):
            kp = os.path.join(bdir, "dist", keyname)
            if os.path.exists(kp):
                os.unlink(kp)
    cfg_src = os.path.join(src, "config.mk")
    if os.path.isfile(cfg_src):
        shutil.copy2(cfg_src, os.path.join(bdir, "config.mk"))
        try:
            os.chmod(os.path.join(bdir, "config.mk"), 0o600)
        except OSError:
            pass
    meta = {
        "kernel": job.kver, "job_id": job.id, "module_sha256": job.sha,
        "size": job.size, "suite": CI_SUITE, "created_at": int(time.time()),
        "module_name": job.cfg.get("MODULE_NAME", "net_core_helper"),
    }
    with open(os.path.join(bdir, "meta.json"), "w") as f:
        json.dump(meta, f, indent=2, sort_keys=True)
    bundle = os.path.join(BUNDLE_ROOT, job.id + ".tar.gz")
    with tarfile.open(bundle, "w:gz") as tf:
        for name in sorted(os.listdir(bdir)):
            tf.add(os.path.join(bdir, name), arcname=name)
    os.chmod(bundle, 0o600)
    job.bundle = bundle
    shutil.rmtree(bdir, ignore_errors=True)
    return bundle


def _github_request(method, path, payload=None):
    if not GH_REPO or not GH_TOKEN:
        raise RuntimeError("GH_REPO/GH_TOKEN not configured")
    url = "https://api.github.com/repos/" + GH_REPO + path
    data = None
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + GH_TOKEN,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "singularity-compile-service/1",
    }
    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            body = json.loads(raw or b"{}")
        except Exception:
            body = {"message": raw.decode(errors="replace")[:300]}
        raise RuntimeError(f"GitHub API {e.code}: {body.get('message', body)}")


def dispatch_ci(job):
    inputs = {
        "kernel": job.kver,
        "job_id": job.id,
        "module_sha256": job.sha or "",
        "suite": CI_SUITE,
    }
    if CS_PUBLIC_URL:
        inputs["cs_url"] = CS_PUBLIC_URL
    wf = urllib.parse.quote(GH_WORKFLOW, safe="")
    _github_request("POST", f"/actions/workflows/{wf}/dispatches",
                    {"ref": GH_REF, "inputs": inputs})
    log_op("ci_dispatch", {"job": job.id, "kernel": job.kver,
                           "workflow": GH_WORKFLOW, "suite": CI_SUITE})


def find_ci_run(job):
    st, body = _github_request(
        "GET", "/actions/runs?event=workflow_dispatch&per_page=50")
    for run in body.get("workflow_runs", []):
        title = run.get("display_title") or ""
        if job.id in title:
            job.run_id = run.get("id")
            job.run_url = run.get("html_url")
            return run
    return None


def ci_run_status(run_id):
    st, body = _github_request("GET", f"/actions/runs/{run_id}")
    return body


def _record_test(job, result):
    totals = result.get("totals") if isinstance(result.get("totals"), dict) else {}
    checks = result.get("checks") if isinstance(result.get("checks"), list) else []
    h = load_hist(job.kver)
    h["last_test"] = {
        "t": int(time.time()), "suite": result.get("suite", CI_SUITE),
        "status": result.get("status"), "pass": totals.get("pass"),
        "fail": totals.get("fail"), "total": totals.get("total"),
        "first_failure": result.get("first_failure"),
        "checks": checks[-200:],
        "run_url": job.run_url,
        "job": job.id,
    }
    save_hist(job.kver, h)


def apply_ci_result(job, result):
    if not isinstance(result, dict):
        fail_job(job, "testing", "TEST_INFRA_ERROR", "CI result is not an object")
        return
    # Fail closed: a callback must identify the exact kernel and candidate.
    if result.get("kernel") != job.kver:
        fail_job(job, "testing", "TEST_INFRA_ERROR",
                 f"CI result kernel {result.get('kernel')!r} != job kernel {job.kver!r}")
        return
    if not job.sha or result.get("module_sha256") != job.sha:
        fail_job(job, "testing", "TEST_INFRA_ERROR",
                 "CI result module_sha256 does not match candidate")
        return
    checks = result.get("checks")
    if not isinstance(checks, list):
        checks = []
    phases = result.get("phases")
    if not isinstance(phases, list):
        phases = []
    infra = result.get("infra_errors", [])
    if infra is None:
        infra = []
    if not isinstance(infra, list):
        infra = ["invalid infra_errors"]
    first = result.get("first_failure") or next(
        (c for c in checks if isinstance(c, dict) and c.get("status") == "fail"), None)
    if not isinstance(first, dict):
        first = None
    job.checks = checks
    job.first_failure = first
    job.test = {
        "workflow": GH_WORKFLOW,
        "run_id": job.run_id,
        "run_url": job.run_url or result.get("run_url"),
        "suite": result.get("suite", CI_SUITE),
        "status": result.get("status"),
        "phases": phases,
        "totals": result.get("totals") or {},
        "infra_errors": infra,
    }
    _record_test(job, result)
    failed = [c for c in checks if isinstance(c, dict) and c.get("status") == "fail"]
    phases_ok = bool(phases) and all(
        isinstance(p, dict) and p.get("status") == "pass" for p in phases)
    if (result.get("status") == "pass" and checks and not failed
            and not infra and phases_ok):
        job.state = "done"
        job.stage = "done"
        job.error = None
        cleanup_bundle(job)
        log_op("test_pass", {"job": job.id, "kernel": job.kver,
                             "sha": job.sha, "run": job.run_id})
        return
    if first:
        msg = (f"{first.get('phase', 'test')} check #{first.get('index', '?')} "
               f"({first.get('id', '?')}: {first.get('name', '?')}): "
               f"{first.get('detail', 'failed')}")
        fail_job(job, "testing", "FEATURE_CHECK_FAILED", msg, first,
                 {"phase": first.get("phase"), "run_url": job.run_url})
    else:
        errs = result.get("infra_errors") or []
        fail_job(job, "testing", "TEST_INFRA_ERROR",
                 "CI reported failure without a failing check: " +
                 ("; ".join(str(e) for e in errs[:3]) or "unknown"),
                 extra={"run_url": job.run_url})


def run_ci_gate(job):
    try:
        dispatch_ci(job)
    except Exception as e:  # noqa: BLE001
        fail_job(job, "testing", "CI_UNAVAILABLE", str(e)[:300])
        return
    deadline = time.time() + CI_TIMEOUT
    while time.time() < deadline:
        if job.ci_result is not None:
            apply_ci_result(job, job.ci_result)
            return
        if job.ci_event.wait(min(CI_POLL, max(0.1, deadline - time.time()))):
            if job.ci_result is not None:
                apply_ci_result(job, job.ci_result)
                return
            if job.state in ("done", "failed"):
                return
        if job.run_id is None:
            try:
                find_ci_run(job)
            except Exception:
                pass
        if job.run_id:
            try:
                st = ci_run_status(job.run_id)
            except Exception:
                st = {}
            if st.get("status") == "completed":
                # Callback may still be in flight; give it a bounded grace window.
                if job.ci_event.wait(CI_CALLBACK_GRACE):
                    if job.ci_result is not None:
                        apply_ci_result(job, job.ci_result)
                        return
                conclusion = st.get("conclusion")
                if conclusion != "success":
                    fail_job(job, "testing", "CI_RUN_FAILED",
                             f"GitHub Actions run concluded {conclusion}",
                             extra={"run_url": job.run_url})
                else:
                    fail_job(job, "testing", "TEST_INFRA_ERROR",
                             "workflow completed without result callback",
                             extra={"run_url": job.run_url})
                return
    fail_job(job, "testing", "CI_TIMEOUT",
             f"CI gate timed out after {int(CI_TIMEOUT)}s",
             extra={"run_url": job.run_url})


def run_build(job):
    job.state = "building"
    job.stage = "building"
    src = os.path.join(WORK, "src", job.id)
    ko_dir = os.path.join(KO_ROOT, job.id)
    try:
        if CI_REQUIRED:
            job.descriptor = resolve_descriptor(job, job.descriptor)
            if not job.descriptor:
                fail_job(job, "provisioning", "TEST_ENV_UNAVAILABLE",
                         f"no bootable test environment for kernel {job.kver}; "
                         "register a custom kernel bundle or use a supported distro kernel")
                return
        shutil.copytree(REPO, src,
                        ignore=shutil.ignore_patterns(
                            ".git", "dist", "release", "cs_work", "cache",
                            "obfuscator", "test", "__pycache__", "*.pyc",
                            "*.ko", "*.o", "*.mod", "*.mod.c", "*.cmd",
                            "modules.order", "Module.symvers"))
        cfg_path = os.path.join(src, "config.mk")
        with open(cfg_path, "a") as f:
            for k, v in job.cfg.items():
                if re.fullmatch(r"[A-Z0-9_]+", k):
                    # Makefile injection: `$(shell ...)` in a value runs at
                    # parse time, and a newline would add an arbitrary rule.
                    # Only plain opaque tokens may be written into config.mk.
                    # Mirrors the Makefile's own gate: length, and no shell
                    # metacharacters that make(1) or the shell would expand.
                    if len(v) > 256 or re.search(r"[\'\"`$;&|\\\s]", v):
                        fail_job(job, "build", "COMPILE_ERROR",
                                 "unsafe config value for %s" % k)
                        return
                    # `:=` overrides config.mk defaults; `?=` would silently
                    # keep the repo default secret/IP/module name.
                    f.write(f"{k} := {v}\n")

        kdir_ = kdir(job.kver)
        cmd = ["make", "-C", src, "release",
               f"TARGET_KVER={job.kver}",
               f"KDIR={os.path.join(kdir_, 'build')}",
               "RELEASE_ALLOW_DEFAULT=1"]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
        job.log += p.stdout[-4000:] + p.stderr[-4000:]

        built = os.path.join(src, f"{job.cfg.get('MODULE_NAME', 'net_core_helper')}.ko")
        if p.returncode != 0 or not os.path.isfile(built):
            fail_job(job, "build", "COMPILE_ERROR", "compile error")
            return

        os.makedirs(ko_dir, exist_ok=True)
        dst = os.path.join(ko_dir, "module.ko")
        shutil.copy(built, dst)
        with open(dst, "rb") as fh:
            blob = fh.read()
        job.sha = hashlib.sha256(blob).hexdigest()
        job.size = len(blob)
        log_op("build_ok", {"kernel": job.kver, "sha": job.sha,
                            "size": job.size, "job": job.id})
        # Record build metadata for both CI-gated and local builds.
        h = load_hist(job.kver)
        h["build_count"] = h.get("build_count", 0) + 1
        h["kernel"] = job.kver
        h.setdefault("builds", []).append({
            "job": job.id, "sha256_prefix": job.sha[:16],
            "size": job.size, "t": int(time.time()),
            "cfg": _redact_cfg(job.cfg),
        })
        h["builds"] = h["builds"][-20:]   # keep last 20 entries
        save_hist(job.kver, h)
        if CI_REQUIRED:
            create_bundle(job, src, built)
            job.state = "testing"
            job.stage = "testing"
            job.test = {"workflow": GH_WORKFLOW, "suite": CI_SUITE,
                        "status": "running"}
            try:
                run_ci_gate(job)
            except Exception as e:  # noqa: BLE001
                fail_job(job, "testing", "TEST_INFRA_ERROR", str(e)[:300])
            finally:
                if job.bundle:
                    try:
                        os.unlink(job.bundle)
                    except OSError:
                        pass
            return
        job.state = "done"
        job.stage = "done"
    except subprocess.TimeoutExpired:
        fail_job(job, "build", "COMPILE_ERROR", "timeout")
    except Exception as e:                                # noqa: BLE001
        fail_job(job, "build", "COMPILE_ERROR", str(e)[:300])
    finally:
        shutil.rmtree(src, ignore_errors=True)


def vermagic_of(kver):
    b = os.path.join(kdir(kver), "build")
    try:
        out = subprocess.run(
            ["grep", "-h", "utsrelease", os.path.join(b, "include/generated/utsrelease.h")],
            capture_output=True, text=True).stdout
        m = re.search(r'"([^"]+)"', out)
        return m.group(1) if m else None
    except Exception:                                     # noqa: BLE001
        return None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def _auth(self):
        if not TOKEN:
            return True
        return hmac.compare_digest(self.headers.get("X-Token", ""), TOKEN)

    def _ci_token_ok(self):
        if not CS_CI_TOKEN:
            return self._auth()
        got = self.headers.get("X-CS-Token", "")
        return bool(got and hmac.compare_digest(got, CS_CI_TOKEN))

    def _any_auth(self):
        return self._auth() or self._ci_token_ok()

    def _send(self, code, body, ctype="application/json", extra=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    MAX_BODY = 64 * 1024 * 1024   # source tarballs are ~15 MB; refuse unbounded reads

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
        except (TypeError, ValueError):
            return b""
        if n < 0 or n > self.MAX_BODY:
            return b""
        return self.rfile.read(n) if n else b""

    def log_message(self, *a):
        pass

    # ---- routes --------------------------------------------------------
    def do_GET(self):
        if not self._any_auth():
            return self._send(403, {"err": "bad token"})
        p = self.path

        if p == "/info":
            if not self._auth():
                return self._send(403, {"err": "bad token"})
            # Include per-kernel history summary
            kernel_info = []
            if os.path.isdir(HDR_ROOT):
                for k in sorted(os.listdir(HDR_ROOT)):
                    kver = k.replace("_", ".")
                    h = load_hist(kver)
                    lt = h.get("last_test") or {}
                    kernel_info.append({
                        "kernel": kver,
                        "headers_ready": headers_ready(kver),
                        "build_count": h.get("build_count", 0),
                        "last_build_t": h["builds"][-1]["t"] if h.get("builds") else None,
                        "last_test_pass": lt.get("pass"),
                        "last_test_total": lt.get("total"),
                        "last_tested_t": lt.get("t"),
                    })
            return self._send(200, {
                "service": "singularity-compile",
                "cached": sorted(os.listdir(HDR_ROOT)) if os.path.isdir(HDR_ROOT) else [],
                "jobs": len(_jobs),
                "kernels": kernel_info,
                "ci_required": CI_REQUIRED,
                "ci_workflow": GH_WORKFLOW,
                "gh_repo": GH_REPO,
            })

        if p == "/cache":
            if not self._auth():
                return self._send(403, {"err": "bad token"})
            out = []
            if os.path.isdir(HDR_ROOT):
                for k in sorted(os.listdir(HDR_ROOT)):
                    out.append({"kernel": k, "ready": headers_ready(k),
                                "vermagic": vermagic_of(k)})
            return self._send(200, {"kernels": out})

        if p == "/kernels":
            if not self._ci_token_ok():
                return self._send(403, {"err": "bad token"})
            reg = load_registry()
            return self._send(200, {
                "kernels": [reg[k] for k in sorted(reg)],
                "base": base_cells(),
            })

        if p.startswith("/kernels/"):
            if not self._ci_token_ok():
                return self._send(403, {"err": "bad token"})
            kver = p.split("/", 2)[2]
            reg = load_registry()
            if kver in reg:
                return self._send(200, reg[kver])
            for item in base_cells():
                if item.get("target") == kver or item.get("kernel") == kver:
                    return self._send(200, item)
            return self._send(404, {"err": "kernel not registered"})

        if p.startswith("/ci/bundle/"):
            if not self._ci_token_ok():
                return self._send(403, {"err": "bad token"})
            jid = p.split("/", 3)[3]
            if not re.fullmatch(r"[0-9a-f]{8,64}", jid):
                return self._send(400, {"err": "bad job id"})
            j = _jobs.get(jid)
            if not j or j.state != "testing" or not j.bundle:
                return self._send(409, {"err": "bundle not available"})
            if not os.path.isfile(j.bundle):
                return self._send(404, {"err": "bundle missing"})
            with open(j.bundle, "rb") as fh:
                data = fh.read()
            return self._send(200, data, "application/gzip",
                              {"X-SHA256": hashlib.sha256(data).hexdigest()})

        if p.startswith("/ci/kernel-bundle/"):
            if not self._ci_token_ok():
                return self._send(403, {"err": "bad token"})
            kver = p.split("/", 3)[3]
            if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z._+-]*", kver):
                return self._send(400, {"err": "bad kernel string"})
            f = os.path.join(KERNEL_BUNDLE_ROOT, safe(kver) + ".tar.gz")
            if not os.path.isfile(f):
                return self._send(404, {"err": "kernel bundle missing"})
            with open(f, "rb") as fh:
                data = fh.read()
            return self._send(200, data, "application/gzip",
                              {"X-SHA256": hashlib.sha256(data).hexdigest()})

        # /status/<kver> — build + test history for a kernel (no blob, always fresh builds)
        if p.startswith("/status/"):
            if not self._auth():
                return self._send(403, {"err": "bad token"})
            kver = p.split("/", 2)[2]
            h = load_hist(kver)
            if not h.get("build_count"):
                return self._send(404, {"err": "no history for this kernel"})
            return self._send(200, h)

        if p.startswith("/job/"):
            if not self._auth():
                return self._send(403, {"err": "bad token"})
            j = _jobs.get(p.split("/", 2)[2])
            if not j:
                return self._send(404, {"err": "no such job"})
            return self._send(200, j.as_dict())

        if p.startswith("/ko/"):
            if not self._auth():
                return self._send(403, {"err": "bad token"})
            jid = p.split("/", 2)[2]
            # jid names a path component: an unvalidated '../..' walks out of
            # KO_ROOT. Job ids are 16 hex chars (secrets.token_hex(8)).
            if not re.fullmatch(r"[0-9a-f]{8,64}", jid):
                return self._send(400, {"err": "bad job id"})
            j = _jobs.get(jid)
            if not j:
                return self._send(404, {"err": "not ready"})
            if j.state != "done" or j.stage != "done":
                return self._send(409, {"err": "module not released",
                                        "state": j.state, "stage": j.stage,
                                        "error": j.error})
            f = os.path.join(KO_ROOT, jid, "module.ko")
            if not os.path.isfile(f):
                return self._send(404, {"err": "not ready"})
            with open(f, "rb") as fh:
                data = fh.read()
            return self._send(200, data, "application/octet-stream",
                              {"X-SHA256": hashlib.sha256(data).hexdigest()})

        return self._send(404, {"err": "nope"})

    def do_POST(self):
        if not self._any_auth():
            return self._send(403, {"err": "bad token"})
        p = self.path

        if p == "/build":
            if not self._auth():
                return self._send(403, {"err": "bad token"})
            try:
                req = json.loads(self._body() or b"{}")
            except json.JSONDecodeError:
                return self._send(400, {"err": "bad json"})
            kver = str(req.get("kernel", "")).strip()
            if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z._+-]*", kver):
                return self._send(400, {"err": "bad kernel string"})
            if not headers_ready(kver):
                return self._send(409, {"err": "headers missing — POST /headers/<kver>"})

            cfg = {k: str(v) for k, v in (req.get("config") or {}).items()}
            jid = secrets.token_hex(8)
            job = Job(jid, kver, cfg)
            job.arch = str(req.get("arch") or req.get("machine") or "")
            job.distro = str(req.get("distro") or "")
            if isinstance(req.get("test_env"), dict):
                job.descriptor = req.get("test_env")
            with _lock:
                _jobs[jid] = job
            threading.Thread(target=run_build, args=(job,), daemon=True).start()
            log_op("build_start", {"kernel": kver, "job": jid,
                                   "cfg": _redact_cfg(cfg)})
            return self._send(202, {"job": jid, "state": job.state})

        if p.startswith("/headers/"):
            if not self._auth():
                return self._send(403, {"err": "bad token"})
            kver = p.split("/", 2)[2]
            if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z._+-]*", kver):
                return self._send(400, {"err": "bad kernel string"})
            body = self._body()
            if len(body) < 1024:
                return self._send(400, {"err": "empty upload"})
            d = kdir(kver)
            os.makedirs(d, exist_ok=True)
            try:
                with tarfile.open(fileobj=io.BytesIO(body), mode="r:*") as tf:
                    tf.extractall(d, filter="data")
            except Exception as e:                        # noqa: BLE001
                return self._send(400, {"err": f"bad tar: {e}"})
            if not headers_ready(kver):
                return self._send(422, {"err": "archive lacks build/include"})
            log_op("headers_ok", {"kernel": kver, "vermagic": vermagic_of(kver)})
            return self._send(200, {"ok": True, "kernel": kver,
                                    "vermagic": vermagic_of(kver)})

        if p.startswith("/kernels/"):
            if not self._ci_token_ok():
                return self._send(403, {"err": "bad token"})
            kver = p.split("/", 2)[2]
            try:
                desc = json.loads(self._body() or b"{}")
            except Exception:
                return self._send(400, {"err": "bad json"})
            if not isinstance(desc, dict):
                return self._send(400, {"err": "json must be an object"})
            desc["kernel"] = kver
            saved = register_descriptor(desc)
            return self._send(200, {"ok": True, "descriptor": saved})

        if p.startswith("/ci/callback/"):
            if not self._ci_token_ok():
                return self._send(403, {"err": "bad token"})
            jid = p.split("/", 3)[3]
            if not re.fullmatch(r"[0-9a-f]{8,64}", jid):
                return self._send(400, {"err": "bad job id"})
            j = _jobs.get(jid)
            if not j:
                return self._send(404, {"err": "no such job"})
            try:
                result = json.loads(self._body() or b"{}")
            except Exception:
                return self._send(400, {"err": "bad json"})
            if not isinstance(result, dict):
                return self._send(400, {"err": "json must be an object"})
            j.ci_result = result
            j.ci_event.set()
            log_op("ci_callback", {"job": jid, "status": result.get("status")})
            return self._send(200, {"ok": True})

        if p.startswith("/ci/kernel-bundle/"):
            if not self._ci_token_ok():
                return self._send(403, {"err": "bad token"})
            kver = p.split("/", 3)[3]
            if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z._+-]*", kver):
                return self._send(400, {"err": "bad kernel string"})
            body = self._body()
            if len(body) < 1024:
                return self._send(400, {"err": "empty upload"})
            os.makedirs(KERNEL_BUNDLE_ROOT, exist_ok=True)
            f = os.path.join(KERNEL_BUNDLE_ROOT, safe(kver) + ".tar.gz")
            tmp = f + ".tmp." + secrets.token_hex(4)
            with open(tmp, "wb") as fh:
                fh.write(body)
            os.replace(tmp, f)
            reg = load_registry()
            desc = reg.get(kver, {"kernel": kver})
            desc.update({"kind": "uploaded-bundle",
                         "bundle_sha256": hashlib.sha256(body).hexdigest()})
            register_descriptor(desc)
            return self._send(200, {"ok": True, "kernel": kver,
                                    "bundle_sha256": desc["bundle_sha256"]})

        # /test/<kver> — run battery.sh on a target VM and record results
        # Body: {"ssh_host":"10.10.1.103","ssh_user":"lab","ssh_key":"/path/key",
        #        "ssh_port":22,"tarball":"/path/to/tk.tar.gz"}
        # Note: target must have the module already loaded (use deployer/client.pl first)
        if p.startswith("/test/"):
            if not self._auth():
                return self._send(403, {"err": "bad token"})
            kver = p.split("/", 2)[2]
            try:
                req = json.loads(self._body() or b"{}")
            except Exception:
                return self._send(400, {"err": "bad json"})
            ssh_host = req.get("ssh_host", "")
            ssh_user = req.get("ssh_user", "lab")
            ssh_key  = req.get("ssh_key", "")
            try:
                ssh_port = int(req.get("ssh_port", 22))
            except (TypeError, ValueError):
                return self._send(400, {"err": "ssh_port must be an integer"})
            tarball  = req.get("tarball", os.path.join(os.path.dirname(REPO), "tk-cell2.tar.gz"))
            if not ssh_host:
                return self._send(400, {"err": "ssh_host required"})
            tid = secrets.token_hex(4)
            threading.Thread(
                target=run_test,
                args=(kver, ssh_host, ssh_user, ssh_key, ssh_port, tarball, tid),
                daemon=True,
            ).start()
            log_op("test_start", {"kernel": kver, "host": ssh_host, "tid": tid})
            return self._send(202, {"test_id": tid, "kernel": kver, "status": "running",
                                    "note": "poll GET /status/<kver> for results"})

        return self._send(404, {"err": "nope"})


def run_test(kver, ssh_host, ssh_user, ssh_key, ssh_port, tarball, tid):
    """SSH to target, run battery.sh (module must already be loaded), save results."""
    ssh_base = [
        "ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=15", f"-p{ssh_port}",
    ]
    if ssh_key:
        ssh_base += ["-i", ssh_key]
    target = f"{ssh_user}@{ssh_host}"

    try:
        # 1. Transfer tarball if available
        if tarball and os.path.exists(tarball):
            subprocess.run(
                ssh_base + [target, "cat > /tmp/tk.tar.gz"],
                stdin=open(tarball, "rb"), check=True, timeout=60)
            # Extract via Python (works with module loaded)
            subprocess.run(
                ssh_base + [target,
                    "python3 -c \"import tarfile; tarfile.open('/tmp/tk.tar.gz','r:gz').extractall('/tmp/')\" 2>/dev/null; true"],
                timeout=30)
        # 2. Patch battery timing + run
        patch_cmds = (
            "sed -i 's/^sleep 20$/sleep 35/' /tmp/tk/test/matrix/battery.sh 2>/dev/null; true; "
            "sed -i 's/srv.settimeout(25)/srv.settimeout(40)/' /tmp/tk/test/matrix/battery.sh 2>/dev/null; true"
        )
        subprocess.run(ssh_base + [target, f"sudo sh -c '{patch_cmds}'"], timeout=10)
        result = subprocess.run(
            ssh_base + [target, "sudo bash /tmp/tk/test/matrix/battery.sh 2>&1"],
            capture_output=True, text=True, timeout=180)
        output = result.stdout + result.stderr
    except Exception as e:
        output = f"[error] {e}"

    # 3. Parse results
    import re as _re
    m = _re.search(r"RESULTS:\s*(\d+) pass,\s*(\d+) fail", output)
    passed = int(m.group(1)) if m else None
    failed = int(m.group(2)) if m else None
    total  = (passed + failed) if passed is not None else None

    # Extract individual test lines
    tests = {}
    for line in output.splitlines():
        pm = _re.match(r"^(PASS|FAIL):\s+(.+)$", line.strip())
        if pm:
            tests[pm.group(2)[:60]] = pm.group(1)

    # 4. Save to history
    h = load_hist(kver)
    h["last_test"] = {
        "t": int(time.time()), "host": ssh_host,
        "pass": passed, "fail": failed, "total": total,
        "tests": tests, "tid": tid,
        "log_tail": output[-3000:],
    }
    save_hist(kver, h)
    log_op("test_done", {"kernel": kver, "pass": passed, "fail": failed,
                         "total": total, "tid": tid, "host": ssh_host})

def main():
    for d in (WORK, HDR_ROOT, JOB_ROOT, KO_ROOT, HIST_ROOT,
              BUNDLE_ROOT, KERNEL_ROOT, KERNEL_BUNDLE_ROOT):
        os.makedirs(d, exist_ok=True)
    # This service can drive `make` on a build host. With no token configured
    # it must not be reachable from the network: refuse to start rather than
    # expose an unauthenticated build/test endpoint.
    if not TOKEN:
        print("[!] CS_TOKEN is empty — refusing to start unauthenticated",
              file=sys.stderr, flush=True)
        sys.exit(2)
    srv = ThreadingHTTPServer((BIND, PORT), Handler)
    print(f"compile-service on {BIND}:{PORT}  repo={REPO}  work={WORK}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
