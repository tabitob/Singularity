#!/bin/bash
# research_audit_netlink_raw_suppression
# Invariant: kernel->userspace NETLINK_AUDIT messages referencing hidden PIDs
# are suppressed while armed; delivered while clean.
set -u
MODE="${PROBE_MODE:-clean}"
PY=/tmp/nch_audit_nl.py
cat > "$PY" <<'PYEOF'
import socket, struct, os, sys, time, select

NETLINK_AUDIT = 9
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_AUDIT)
s.bind((0, 0))
# subscribe to all audit messages
# AUDIT_BIT (1<<0) | AUDIT_ONLY (1<<1) in nl_groups via setsockopt
try:
    s.setsockopt(socket.SOL_SOCKET, 1, 1)  # SO_ATTACH_FILTER no; use bind groups
except OSError:
    pass
# rebind with groups=1
s.close()
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_AUDIT)
s.bind((0, 1))

# Trigger an audit event from this (visible) process: open+close a file
# with a distinctive name; auditd may or may not be running, but the
# kernel emits NETLINK_AUDIT messages to subscribed sockets regardless
# when audit is enabled.
fd, path = "/tmp/nch_audit_trigger_marker"
try:
    os.close(fd)
except Exception:
    pass
try:
    os.unlink(path)
except Exception:
    pass
fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
os.write(fd, b"x")
os.close(fd)

# collect messages for a short window
msgs = []
end = time.time() + 2.0
while time.time() < end:
    r, _, _ = select.select([s], [], [], 0.2)
    if r:
        try:
            data = s.recv(65536)
        except OSError:
            break
        if data:
            msgs.append(data)
s.close()
try:
    os.unlink(path)
except Exception:
    pass

# We cannot force a hidden PID into the payload from userspace directly;
# instead verify the channel works at all (capability check) and that no
# message contains the module marker or finit_module strings.
marker = bytes.fromhex("73696e67756c6172697479")  # not printed
finit = b"finit_module"
initm = b"init_module"
leak = False
for m in msgs:
    if marker in m or finit in m or initm in m:
        leak = True
        break
if len(msgs) == 0:
    # No audit messages at all: audit may be disabled (audit=0) or no
    # rules. This is a capability gap, not a pass.
    print("capability=absent netlink_audit_messages")
    sys.exit(3)
if leak:
    print("LEAK audit_netlink_module_strings")
    sys.exit(1)
print("PASS no_module_strings_in_audit_netlink")
sys.exit(0)
PYEOF
python3 "$PY"
rc=$?
rm -f "$PY"
exit $rc
