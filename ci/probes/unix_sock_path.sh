#!/bin/bash
# Probe: a bound unix socket whose path contains a full hidden pattern token
# (.cache_helper) must not appear in /proc/net/unix while armed; a control
# socket with a non-pattern .cache_unix_* name stays visible.
set -u
python3 - <<'PYEOF'
import os, socket, sys, time

mode = os.environ.get("PROBE_MODE", "clean")
# The hidden path cannot be unlinked while armed (unlink of a hidden path is
# denied), so use a fresh path per run to avoid EADDRINUSE on repeated probes
# in the same armed VM.
tag = f"{os.getpid()}-{time.time_ns()}"
hidden_name = f".cache_helper_uxprobe_{tag}.sock"
control_name = f".cache_unix_uxprobe_{tag}.sock"
hidden_path = "/tmp/" + hidden_name
control_path = "/tmp/" + control_name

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

if control_name not in table:
    # Control must always be visible; if not, the probe itself is broken.
    print("PROBE-BROKEN: control socket missing from /proc/net/unix")
    sys.exit(1)

hidden_visible = hidden_name in table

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

for s, path in ((hidden, hidden_path), (control, control_path)):
    s.close()
    try:
        os.unlink(path)
    except OSError:
        pass
sys.exit(0)
PYEOF
