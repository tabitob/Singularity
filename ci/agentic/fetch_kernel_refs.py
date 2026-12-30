#!/usr/bin/env python3
"""Fetch a small, relevant Linux kernel source reference set for an agent run.

The agent runs on a hosted runner with outbound HTTPS. It has no interactive
web tool, so this script pulls the target kernel's source files from
raw.githubusercontent.com into artifacts/agentic/kernel-refs; the harness
embeds a bounded digest in the Research/Red/Blue prompts. Missing files or a
network failure are non-fatal: the loop still runs with local source only.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

# Files chosen around the surfaces the Red/Blue loop probes. Older kernels
# simply return 404 for paths that did not exist yet; those are skipped.
FILES = (
    "fs/proc_namespace.c",
    "fs/proc/base.c",
    "fs/proc/task_mmu.c",
    "fs/proc/proc_net.c",
    "fs/proc/array.c",
    "fs/proc/inode.c",
    "fs/proc/generic.c",
    "fs/proc/root.c",
    "kernel/audit.c",
    "kernel/auditfilter.c",
    "kernel/auditsc.c",
    "kernel/fork.c",
    "kernel/exit.c",
    "kernel/sys.c",
    "kernel/printk/printk.c",
    "kernel/trace/ftrace.c",
    "kernel/bpf/btf.c",
    "kernel/bpf/syscall.c",
    "fs/read_write.c",
    "fs/open.c",
    "fs/namei.c",
    "fs/stat.c",
    "fs/dcache.c",
    "fs/locks.c",
    "fs/eventpoll.c",
    "net/ipv4/tcp_diag.c",
    "net/ipv4/udp_diag.c",
    "net/unix/diag.c",
    "net/netlink/diag.c",
    "net/core/sock_diag.c",
    "net/netfilter/nf_conntrack_core.c",
    "net/netfilter/nf_conntrack_standalone.c",
    "include/linux/fs.h",
    "include/linux/proc_fs.h",
    "include/linux/sched.h",
    "include/linux/cred.h",
    "include/linux/security.h",
)

TAG_OVERRIDES = {
    "3.10": "v3.10",
    "4.4": "v4.4",
    "5.4": "v5.4",
    "5.10": "v5.10",
    "5.15": "v5.15",
    "6.1": "v6.1",
    "6.8": "v6.8",
    "6.12": "v6.12",
}


def kernel_tag(kernel: str) -> str:
    k = (kernel or "6.8").strip()
    if k in TAG_OVERRIDES:
        return TAG_OVERRIDES[k]
    # Accept a full version like 6.8.12; use its major.minor tag.
    parts = k.split(".")
    if len(parts) >= 2:
        short = ".".join(parts[:2])
        if short in TAG_OVERRIDES:
            return TAG_OVERRIDES[short]
    return "v" + k


def fetch(url: str, timeout: int) -> bytes:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "singularity-agentic-kernel-refs/1.0",
            "Accept": "text/plain",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read(2 * 1024 * 1024)


def fetch_via_gh(rel: str, tag: str, timeout: int) -> bytes:
    """Fallback for raw.githubusercontent.com 429/blocked runner egress."""
    if not shutil.which("gh"):
        raise RuntimeError("gh CLI unavailable")
    endpoint = "repos/torvalds/linux/contents/%s?ref=%s" % (rel, tag)
    proc = subprocess.run(
        ["gh", "api", endpoint, "--jq", ".content"],
        capture_output=True, text=True, timeout=timeout,
        env={**os.environ, "GH_TOKEN": os.environ.get("GH_TOKEN", "")},
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip()[-200:] or "gh api failed")
    raw = "".join(proc.stdout.split())
    if not raw:
        raise RuntimeError("gh api returned empty content")
    return base64.b64decode(raw)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--kernel", default=os.environ.get("AGENTIC_KERNEL", "6.8"))
    ap.add_argument("--out", default="artifacts/agentic/kernel-refs")
    ap.add_argument("--timeout", type=int, default=25)
    ap.add_argument("--max-files", type=int, default=len(FILES))
    args = ap.parse_args(argv)

    tag = kernel_tag(args.kernel)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    manifest = {"kernel": args.kernel, "tag": tag, "fetched": [], "skipped": []}
    base = "https://raw.githubusercontent.com/torvalds/linux/%s/" % tag

    for rel in list(dict.fromkeys(FILES))[: max(1, args.max_files)]:
        dest = out / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        url = base + rel
        try:
            data = fetch(url, args.timeout)
        except Exception as first_exc:
            try:
                data = fetch_via_gh(rel, tag, args.timeout)
            except Exception as second_exc:
                status = getattr(first_exc, "code", None)
                err = str(second_exc)[:160] or str(first_exc)[:160]
                manifest["skipped"].append(
                    {"path": rel, "status": status, "error": err}
                )
                continue
        if not data or b"\x00" in data[:4096]:
            manifest["skipped"].append({"path": rel, "error": "empty or binary"})
            continue
        dest.write_bytes(data)
        manifest["fetched"].append(rel)

    (out / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        "kernel refs: tag=%s fetched=%d skipped=%d out=%s"
        % (tag, len(manifest["fetched"]), len(manifest["skipped"]), out)
    )
    return 0 if manifest["fetched"] else 1


if __name__ == "__main__":
    sys.exit(main())
