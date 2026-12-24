#!/bin/bash
# Probe: a bound unix socket whose path matches a hidden pattern (.cache_*)
# must not appear in /proc/net/unix while armed. Mirrors the file-side
# .cache_ basename rule that hiding_stat applies to regular files — the
# socket table must be consistent with it (hiding_tcp.c unix_sock_is_hidden).
set -u
python3 - <<'PYEOF'
import os, socket, sys

mode = os.environ.get("PROBE_MODE", "clean")
hidden_path = "/tmp/.cache_uxprobe.sock"
control_path = "/tmp/uxprobe_control.sock"

def bind(path):
    try:
        os.unlink(path)
    except OSError:
        pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    return s

hidden = bind(hidden_path)
control = bind(control_path)

with open("/proc/net/unix", "r") as f:
    table = f.read()

if "uxprobe_control.sock" not in table:
    # Control must always be visible; if not, the probe itself is broken.
    print("PROBE-BROKEN: control socket missing from /proc/net/unix")
    sys.exit(1)

hidden_visible = ".cache_uxprobe.sock" in table

if mode == "clean":
    # On clean the hidden name must be visible too; absence there is a
    # probe-environment problem, not evidence of hiding.
    if not hidden_visible:
        print("PROBE-BROKEN: hidden path absent on clean run")
        sys.exit(1)
    print("ok: hidden socket visible on clean as expected")
else:
    if hidden_visible:
        print("LEAK: hidden unix socket path visible in /proc/net/unix")
        sys.exit(1)
    print("ok: hidden socket path absent from /proc/net/unix (armed)")

hidden.close()
control.close()
sys.exit(0)
PYEOF
