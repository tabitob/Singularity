#!/usr/bin/env python3
"""Constrained host-side VM bridge for the agentic audit pipeline.

Responsibilities:
- Boot/revert a lab cell strictly from QEMU snapshots (`ci-clean` base and per
  source-hash armed snapshots).
- Stage a single probe script into the guest over the lab SSH port and run it
  as root with the configured env. No arbitrary agent shell into the guest.
- Collect raw probe output plus host-side serial-log delta as evidence.
- Best-effort restrict guest outbound new connections during probing.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
import re
import secrets
import shlex
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


class VMBridgeError(RuntimeError):
    pass


def _run(cmd: List[str], *, cwd: Optional[str] = None, timeout: Optional[float] = None,
         input_data: Optional[bytes] = None, env: Optional[Dict[str, str]] = None) -> subprocess.CompletedProcess:
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(input=input_data, timeout=timeout)
        return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        out, err = proc.communicate()
        return subprocess.CompletedProcess(cmd, 124, out or b"", (err or b"") + b"\n[bridge] command timed out\n")


def shell_quote(s: str) -> str:
    return shlex.quote(s)


_FAILURE_LINE_RE = re.compile(
    r"^(?:FAIL(?:ED)?\b|=== FAIL\b|ERROR\b|CHECK_COUNT\b|RESULTS:)"
    r"|^[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception):"
)


def _extract_failure_lines(text: str) -> List[str]:
    """Keep actual FAIL/Traceback/ERROR lines from noisy guest output."""
    lines = text.splitlines()
    picked: List[str] = []
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if "Traceback (most recent call last):" in stripped:
            for prev in range(max(0, i - 2), i):
                if lines[prev].strip().startswith("==="):
                    picked.append(lines[prev])
            picked.append(lines[i])
            j = i + 1
            while j < len(lines) and j <= i + 18:
                picked.append(lines[j])
                if re.match(r"^[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception):", lines[j].strip()):
                    break
                j += 1
            i = j + 1
            continue
        if _FAILURE_LINE_RE.match(stripped):
            picked.append(lines[i])
        i += 1
    return picked


class VMBridge:
    def __init__(
        self,
        *,
        cell: int,
        kernel: str,
        repo_root: str,
        labroot: str = "/var/lib/vm-lab",
        base_snapshot: str = "ci-clean",
        secret: Optional[str] = None,
        timeout_default: int = 45,
        vm_setup: Optional[str] = None,
        poll_seconds: int = 2,
        wait_timeout: int = 360,
    ) -> None:
        self.cell = int(cell)
        self.kernel = str(kernel)
        self.repo_root = Path(repo_root).resolve()
        self.labroot = Path(labroot)
        self.base_snapshot = base_snapshot
        self.secret = secret or secrets.token_hex(16)
        if len(self.secret) != 32:
            raise VMBridgeError("TRIGGER_SECRET must be 32 characters")
        self.timeout_default = int(timeout_default)
        self.vm_setup = Path(vm_setup) if vm_setup else self.repo_root / "lab" / "vm-setup.sh"
        self.poll_seconds = poll_seconds
        self.wait_timeout = wait_timeout
        self.dir = self.labroot / f"lab{self.cell}"
        self.key = self.labroot / "id_ed25519"
        self.serial_log = self.dir / "serial.log"
        self.disk = self.dir / "disk.qcow2"
        self.port_file = self.dir / "port"
        if not self.disk.exists():
            raise VMBridgeError(f"cell {self.cell} missing at {self.dir}; create with lab/vm-setup.sh cell {self.cell}")
        if not self.key.exists():
            raise VMBridgeError(f"missing lab ssh key {self.key}")
        if not self.port_file.exists():
            raise VMBridgeError(f"missing {self.port_file}")
        self.port = int(self.port_file.read_text().strip())
        self.ssh_opts = [
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=5",
            "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=60",
            "-o", "BatchMode=yes",
            "-i", str(self.key),
            "-p", str(self.port),
        ]
        self.current_snapshot: Optional[str] = None
        self.current_hash: Optional[str] = None
        self.qemu_accel = os.environ.get("QEMU_ACCEL", "kvm")

    # ---------------------------------------------------------------- basic ssh/exec
    def _ssh_cmd(self, remote: str) -> List[str]:
        return ["ssh", *self.ssh_opts, "lab@127.0.0.1", remote]

    def ssh(self, remote: str, *, timeout: float = 120, input_data: Optional[bytes] = None,
            check: bool = False) -> subprocess.CompletedProcess:
        res = _run(self._ssh_cmd(remote), timeout=timeout, input_data=input_data)
        if check and res.returncode != 0:
            raise VMBridgeError(
                f"ssh command failed rc={res.returncode}: {remote[:160]}\n"
                f"stdout={res.stdout.decode('utf-8','replace')[-2000:]}\n"
                f"stderr={res.stderr.decode('utf-8','replace')[-2000:]}"
            )
        return res

    def _qemu_img(self, args: List[str], *, timeout: float = 120) -> subprocess.CompletedProcess:
        return _run(["qemu-img", *args], timeout=timeout)

    def snapshot_list(self) -> List[str]:
        res = self._qemu_img(["snapshot", "-l", str(self.disk)])
        if res.returncode != 0:
            raise VMBridgeError(f"qemu-img snapshot -l failed: {res.stderr.decode('utf-8','replace')}")
        tags: List[str] = []
        for line in res.stdout.decode("utf-8", "replace").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].isdigit():
                tags.append(parts[1])
        return tags

    def has_snapshot(self, tag: str) -> bool:
        return tag in self.snapshot_list()

    def stop_cell(self) -> None:
        pid = None
        pid_file = self.dir / "qemu.pid"
        try:
            pid = int(pid_file.read_text().strip())
        except Exception:
            pid = None
        _run(["bash", str(self.vm_setup), "stop", str(self.cell)], timeout=60)
        if pid:
            for _ in range(60):
                try:
                    os.kill(pid, 0)
                except OSError:
                    break
                time.sleep(0.5)
            else:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
        try:
            pid_file.unlink()
        except FileNotFoundError:
            pass
        self.current_snapshot = None

    def wait_ssh(self, timeout: Optional[int] = None) -> None:
        deadline = time.time() + (timeout or self.wait_timeout)
        last = ""
        while time.time() < deadline:
            res = self.ssh("true", timeout=10)
            if res.returncode == 0:
                return
            last = res.stderr.decode("utf-8", "replace")[-300:]
            time.sleep(self.poll_seconds)
        raise VMBridgeError(f"timeout waiting for ssh in cell {self.cell}: {last}")

    def boot(self, snapshot: Optional[str] = None) -> None:
        """Apply a snapshot (if given), boot the cell and wait for SSH."""
        self.stop_cell()
        if snapshot:
            if not self.has_snapshot(snapshot):
                raise VMBridgeError(f"snapshot {snapshot!r} not found on {self.disk}")
            res = self._qemu_img(["snapshot", "-a", snapshot, str(self.disk)])
            if res.returncode != 0:
                raise VMBridgeError(
                    f"failed to apply snapshot {snapshot}: {res.stderr.decode('utf-8','replace')}"
                )
        env = dict(os.environ)
        env["QEMU_ACCEL"] = self.qemu_accel
        res = _run(["bash", str(self.vm_setup), "boot", str(self.cell)], timeout=120, env=env)
        if res.returncode != 0:
            tail = ""
            if self.serial_log.exists():
                tail = self.serial_log.read_text(errors="replace")[-2000:]
            raise VMBridgeError(
                f"failed to boot cell {self.cell}: {res.stderr.decode('utf-8','replace')} {tail}"
            )
        self.wait_ssh()
        self.current_snapshot = snapshot
        time.sleep(0.5)
        self.restrict_network_best_effort()

    def restrict_network_best_effort(self) -> None:
        """Block new outbound connections except loopback; keep established SSH."""
        cmd = (
            "if command -v iptables >/dev/null 2>&1; then "
            "sudo -n iptables -C OUTPUT -m state --state NEW ! -d 127.0.0.0/8 -j DROP >/dev/null 2>&1 || "
            "sudo -n iptables -I OUTPUT -m state --state NEW ! -d 127.0.0.0/8 -j DROP >/dev/null 2>&1 || true; "
            "fi"
        )
        self.ssh(cmd, timeout=30)

    def reboot_guest(self) -> None:
        deadline = time.time() + min(30, self.wait_timeout)
        last = ""
        while True:
            old = self.ssh("cat /proc/sys/kernel/random/boot_id", timeout=15)
            old_id = old.stdout.decode("utf-8", "replace").strip()
            if old.returncode == 0 and old_id:
                break
            last = (old.stderr.decode("utf-8", "replace").strip()
                    or f"rc={old.returncode}")[-300:]
            if time.time() >= deadline:
                raise VMBridgeError(f"cannot read boot_id before reboot: {last}")
            time.sleep(self.poll_seconds)
        self.ssh("sudo -n sync; sudo -n systemctl reboot >/dev/null 2>&1 || sudo -n reboot", timeout=30)
        time.sleep(3)
        deadline = time.time() + self.wait_timeout
        ok = False
        while time.time() < deadline:
            res = self.ssh("cat /proc/sys/kernel/random/boot_id", timeout=10)
            new_id = res.stdout.decode("utf-8", "replace").strip()
            if res.returncode == 0 and new_id and new_id != old_id:
                ok = True
                break
            time.sleep(self.poll_seconds)
        if not ok:
            raise VMBridgeError("timeout waiting for guest reboot")
        self.wait_ssh()
        deadline = time.time() + 120
        while time.time() < deadline:
            res = self.ssh("test -f /home/lab/tk/config.mk || test -f /var/lib/.lab-ready", timeout=10)
            if res.returncode == 0:
                break
            time.sleep(2)
        time.sleep(2)

    # ---------------------------------------------------------------- source / snapshots
    def _source_files(self) -> List[Path]:
        res = _run(
            ["git", "ls-files", "-z", "-co", "--exclude-standard"],
            cwd=str(self.repo_root), timeout=60,
        )
        if res.returncode != 0:
            raise VMBridgeError(f"git ls-files failed: {res.stderr.decode('utf-8','replace')}")
        names = [n for n in res.stdout.split(b"\0") if n]
        files: List[Path] = []
        for raw in names:
            rel = raw.decode("utf-8", "replace")
            if rel.startswith("artifacts/") or rel.startswith(".git/"):
                continue
            p = self.repo_root / rel
            if p.is_file() and not p.is_symlink():
                files.append(p)
        files.sort(key=lambda p: p.relative_to(self.repo_root).as_posix())
        return files

    def compute_source_hash(self) -> str:
        h = hashlib.sha256()
        for p in self._source_files():
            rel = p.relative_to(self.repo_root).as_posix().encode()
            h.update(rel + b"\0")
            h.update(hashlib.sha256(p.read_bytes()).digest())
        return h.hexdigest()

    def build_source_tar(self) -> Tuple[bytes, str]:
        files = self._source_files()
        hasher = hashlib.sha256()
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as tf:
            for p in files:
                rel = p.relative_to(self.repo_root).as_posix()
                data = p.read_bytes()
                hasher.update(rel.encode() + b"\0" + hashlib.sha256(data).digest())
                info = tarfile.TarInfo(name=rel)
                info.size = len(data)
                info.mode = 0o755 if os.access(p, os.X_OK) else 0o644
                info.mtime = 0
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                tf.addfile(info, io.BytesIO(data))
        gz_buf = io.BytesIO()
        with gzip.GzipFile(fileobj=gz_buf, mode="wb", mtime=0) as gz:
            gz.write(raw.getvalue())
        return gz_buf.getvalue(), hasher.hexdigest()

    def _guest_run(self, phase: str, label: Optional[str] = None, timeout: float = 1800) -> subprocess.CompletedProcess:
        command = f"LABEL={shell_quote(label or phase)} bash /home/lab/tk/ci/guest-run.sh {shell_quote(phase)}"
        res = self.ssh(command, timeout=timeout)
        if res.returncode != 0:
            log = ""
            logres = self.ssh(f"tail -120 /home/lab/ci-artifacts/{shell_quote(label or phase)}.log 2>/dev/null || true", timeout=30)
            log = logres.stdout.decode("utf-8", "replace")
            stdout = res.stdout.decode("utf-8", "replace")
            stderr = res.stderr.decode("utf-8", "replace")
            combined = "\n".join(part for part in (stdout, stderr, log) if part)
            failure_lines = _extract_failure_lines(combined)
            parts = [f"guest phase {phase} failed rc={res.returncode}"]
            if failure_lines:
                parts.append("relevant failure lines:\n" + "\n".join(failure_lines[-60:]))
            parts.append("stdout tail:\n" + stdout[-1500:])
            parts.append("stderr tail:\n" + stderr[-1500:])
            if log:
                parts.append("log tail:\n" + log[-2500:])
            raise VMBridgeError("\n".join(parts))
        return res

    def armed_snapshot(self, source_hash: Optional[str] = None) -> str:
        sha = source_hash or self.compute_source_hash()
        tag = f"agentic-armed-{sha[:12]}"
        # qemu-img refuses to open the disk for snapshot queries while the
        # clean VM is still running. Stop it before any snapshot operation.
        self.stop_cell()
        if self.has_snapshot(tag):
            self.current_hash = sha
            return tag
        if not self.has_snapshot(self.base_snapshot):
            raise VMBridgeError(
                f"base snapshot {self.base_snapshot!r} missing; run ci/prepare-cell.sh with snapshots enabled"
            )
        self.boot(self.base_snapshot)
        tar_bytes, tar_sha = self.build_source_tar()
        # Generate config using the exact secret the probes will receive.
        cfg = self._render_config()
        setup = (
            "rm -rf /home/lab/tk /home/lab/ci-artifacts && "
            "mkdir -p /home/lab/tk /home/lab/ci-artifacts && "
            "tar xzf /home/lab/src.tar.gz -C /home/lab/tk && "
            "mv /home/lab/config.mk /home/lab/tk/config.mk && "
            "chmod +x /home/lab/tk/ci/*.sh"
        )
        # First upload source tar.
        res = self.ssh("cat > /home/lab/src.tar.gz", timeout=180, input_data=tar_bytes)
        if res.returncode != 0:
            raise VMBridgeError(f"upload source failed: {res.stderr.decode('utf-8','replace')}")
        res = self.ssh("cat > /home/lab/config.mk", timeout=30, input_data=cfg.encode())
        if res.returncode != 0:
            raise VMBridgeError(f"upload config failed: {res.stderr.decode('utf-8','replace')}")
        self.ssh(setup, timeout=120, check=True)
        self._guest_run("build", timeout=1800)
        self._guest_run("install", timeout=1800)
        self.reboot_guest()
        if not self.armed():
            raise VMBridgeError("guest did not become armed after install+reboot")
        self.stop_cell()
        res = self._qemu_img(["snapshot", "-c", tag, str(self.disk)], timeout=180)
        if res.returncode != 0:
            raise VMBridgeError(f"failed to create snapshot {tag}: {res.stderr.decode('utf-8','replace')}")
        self.current_hash = sha
        self.current_snapshot = tag
        return tag

    def _render_config(self) -> str:
        out = Path(tempfile.mkdtemp(prefix="agentic-cfg-")) / "config.mk"
        env = dict(os.environ)
        env["TRIGGER_SECRET"] = self.secret
        res = _run(["bash", str(self.repo_root / "ci" / "prepare-config.sh"), str(out)], timeout=30, env=env)
        if res.returncode != 0:
            raise VMBridgeError(f"prepare-config failed: {res.stderr.decode('utf-8','replace')}")
        text = out.read_text()
        try:
            out.unlink()
            out.parent.rmdir()
        except OSError:
            pass
        return text

    def armed(self) -> bool:
        cmd = (
            "sudo -n sh -c '"
            ": > /tmp/.cache_agentic_probe; "
            "if [ -e /tmp/.cache_agentic_probe ]; then echo unarmed; else echo armed; fi; "
            "rm -f /tmp/.cache_agentic_probe; "
            ": > /tmp/.plain_agentic_probe; "
            "if [ -e /tmp/.plain_agentic_probe ]; then echo control-ok; else echo control-missing; fi; "
            "rm -f /tmp/.plain_agentic_probe"
            "'"
        )
        res = self.ssh(cmd, timeout=30)
        text = res.stdout.decode("utf-8", "replace")
        return "armed" in text.split() and "control-ok" in text.split()

    def ensure_mode(self, mode: str, source_hash: Optional[str] = None) -> str:
        if mode == "clean":
            tag = self.base_snapshot
            self.boot(tag)
            return tag
        if mode == "armed":
            sha = source_hash or self.compute_source_hash()
            tag = self.armed_snapshot(sha)
            self.boot(tag)
            return tag
        raise VMBridgeError(f"unknown mode {mode!r}")

    # ---------------------------------------------------------------- serial / probes
    def serial_size(self) -> int:
        try:
            return self.serial_log.stat().st_size
        except FileNotFoundError:
            return 0

    def serial_delta(self, before: int, max_chars: int = 8000) -> str:
        try:
            with self.serial_log.open("rb") as fh:
                fh.seek(before)
                data = fh.read()
        except OSError:
            return ""
        text = data.decode("utf-8", "replace")
        if len(text) > max_chars:
            text = text[-max_chars:]
        return text

    def _probe_name(self, probe_id: str) -> str:
        safe = re.sub(r"[^a-zA-Z0-9_.-]", "_", probe_id)[:64] or "probe"
        return f"/tmp/agentic_probe_{safe}.sh"

    def run_probe_script(
        self,
        *,
        probe_id: str,
        script: str,
        mode: str,
        source_hash: Optional[str] = None,
        timeout: Optional[int] = None,
        already_booted: bool = False,
    ) -> Dict[str, Any]:
        """Run a probe in clean or armed mode and return schema probe_result."""
        tmo = int(timeout or self.timeout_default)
        if not already_booted:
            self.ensure_mode(mode, source_hash=source_hash)
        snap = self.current_snapshot or (self.base_snapshot if mode == "clean" else "armed")
        remote_path = self._probe_name(probe_id)
        script_bytes = script.encode("utf-8")
        sha = hashlib.sha256(script_bytes).hexdigest()
        before = self.serial_size()
        # Upload as hex decoded by Python, not raw script bytes through a
        # pipe: the armed module's write hook filters marker/taint lines on
        # pipe writes (hooks_write.c), which corrupts probe and regression
        # scripts (drops lines containing "taint" / "singularity"). Hex text
        # cannot contain those substrings, and Python writes the decoded
        # bytes to a regular fd>=3, bypassing the stdout/pipe filters.
        upload_py = (
            "import os,sys;"
            "p=sys.argv[1];"
            "data=bytes.fromhex(sys.stdin.read());"
            "f=open(p,'wb');"
            "f.write(data);"
            "f.close();"
            "os.chmod(p,0o700)"
        )
        up = self.ssh(
            f"python3 -c {shell_quote(upload_py)} {shell_quote(remote_path)}",
            timeout=30,
            input_data=script_bytes.hex().encode("ascii"),
        )
        if up.returncode != 0:
            raise VMBridgeError(f"probe upload failed: {up.stderr.decode('utf-8','replace')}")
        env_bits = {
            "TRIGGER_SECRET": self.secret,
            "NCH_DIR": "/home/lab/tk",
            "C2_PORT": "8443",
            "CANARY_PORT": "19999",
            "PROBE_ID": probe_id,
            "PROBE_MODE": mode,
        }
        env_str = " ".join(f"{k}={shell_quote(v)}" for k, v in env_bits.items())
        remote = (
            f"timeout --signal=KILL {tmo}s sudo -n env {env_str} "
            f"bash {shell_quote(remote_path)}"
        )
        started = time.monotonic()
        res = self.ssh(remote, timeout=tmo + 15)
        duration_ms = int((time.monotonic() - started) * 1000)
        timed_out = res.returncode == 124 or res.returncode == 137 and duration_ms >= tmo * 1000
        out = res.stdout.decode("utf-8", "replace")
        err = res.stderr.decode("utf-8", "replace")
        # Best-effort cleanup; never let cleanup failure mask the probe result.
        self.ssh(f"rm -f {shell_quote(remote_path)}", timeout=15)
        time.sleep(0.1)
        serial = self.serial_delta(before, max_chars=8000)
        delta_bytes = max(0, self.serial_size() - before)
        host_ev = f"snapshot={snap} serial_delta_bytes={delta_bytes}"
        if serial.strip():
            host_ev += f" serial_sha256={hashlib.sha256(serial.encode('utf-8','replace')).hexdigest()[:16]}"
        result = {
            "probe_id": probe_id,
            "mode": mode,
            "cell": self.cell,
            "kernel": self.kernel,
            "exit_code": int(res.returncode),
            "output": out,
            "stderr": err,
            "timed_out": bool(timed_out),
            "duration_ms": duration_ms,
            "probe_sha256": sha,
            "serial_snippet": serial,
            "host_side_evidence": host_ev,
        }
        return result

    def run_regression_script(
        self,
        *,
        name: str,
        script: str,
        source_hash: Optional[str],
        expect: str = "fail",
    ) -> Tuple[bool, Dict[str, Any]]:
        """Run a standalone regression script in an armed VM.

        Return (passed_expectation, result). Expectation "fail" is used for
        fail-before-patch proof; "pass" after applying a patch.
        """
        res = self.run_probe_script(
            probe_id=f"regression_{name}",
            script=script,
            mode="armed",
            source_hash=source_hash,
        )
        if expect == "fail":
            passed = not res["timed_out"] and res["exit_code"] != 0
        else:
            passed = not res["timed_out"] and res["exit_code"] == 0
        return passed, res

    def cleanup_agentic_snapshots(self, keep: Optional[str] = None) -> None:
        self.stop_cell()
        for tag in self.snapshot_list():
            if tag.startswith("agentic-armed-") and tag != keep:
                res = self._qemu_img(["snapshot", "-d", tag, str(self.disk)])
                if res.returncode == 0:
                    continue
                # Fallback: delete by numeric id if tag deletion unsupported.
                listing = self._qemu_img(["snapshot", "-l", str(self.disk)]).stdout.decode("utf-8", "replace")
                for line in listing.splitlines():
                    parts = line.split()
                    if len(parts) >= 2 and parts[1] == tag and parts[0].isdigit():
                        self._qemu_img(["snapshot", "-d", parts[0], str(self.disk)])
                        break
