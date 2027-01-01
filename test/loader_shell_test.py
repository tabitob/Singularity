#!/usr/bin/env python3
"""Regression test: the loader's PTY shell is bash (not /bin/sh fallback).

Runs only when config.mk targets loopback (the hosted CI config does) and
uses an EMPTY stdin so the loader never calls finit_module: it only connects
to a local c2_session and exercises the PTY shell path.
"""
import os
import re
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOADER = os.path.join(ROOT, "dist", "loader")
C2_SESSION = os.path.join(ROOT, "server", "c2_session.py")
CONFIG = os.path.join(ROOT, "config.mk")


def config_value(key):
    try:
        text = open(CONFIG, encoding="utf-8").read()
    except OSError:
        return None
    m = re.search(r"^%s\s*(?:\?=|:=|=)\s*(\S+)" % re.escape(key),
                  text, re.M)
    return m.group(1) if m else None


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def main():
    if not os.path.exists(LOADER) or not os.path.exists(C2_SESSION):
        print("SKIP: dist/loader or server/c2_session.py missing")
        return 0
    if config_value("C2_IP") not in ("127.0.0.1", "::1", "localhost"):
        print("SKIP: config C2_IP is not loopback; refusing to run loader")
        return 0
    secret = config_value("TRIGGER_SECRET")
    if secret is None:
        print("SKIP: config.mk missing")
        return 0

    port = free_port()
    env = dict(os.environ, TRIGGER_SECRET=secret)
    cmd = ("printf 'SHELL0=%s\\n' \"$0\"; "
           "printf 'BASHVER=%s\\n' \"$BASH_VERSION\"; exit")
    srv = subprocess.Popen(
        [sys.executable, "-u", C2_SESSION, "--listen", str(port),
         "--bind", "127.0.0.1", "--auto-cmd", cmd, "--timeout", "10"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, text=True)
    try:
        # Wait for the listener; a probe connection only logs a failed
        # handshake and is harmless.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                p = socket.create_connection(("127.0.0.1", port), 0.2)
                p.close()
                break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError("c2_session did not listen")

        ld_env = dict(os.environ, NCh_C2_Port=str(port))
        ld = subprocess.run([LOADER], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=ld_env, timeout=10)
        out, err = srv.communicate(timeout=10)
        text = out.replace("\r", "")
        lines = text.splitlines()
        if "SHELL0=bash" not in lines:
            raise AssertionError(
                "loader shell is not bash (loader rc=%d): %r / %r"
                % (ld.returncode, text[-400:], err[-200:]))
        if not any(l.startswith("BASHVER=") and l[8:].strip()
                   for l in lines):
            raise AssertionError("BASH_VERSION empty: %r" % text[-400:])
        print("PASS: loader PTY shell is bash (%s)" %
              next(l for l in lines if l.startswith("BASHVER=")))
        return 0
    finally:
        if srv.poll() is None:
            srv.kill()
            srv.wait()


if __name__ == "__main__":
    sys.exit(main())
