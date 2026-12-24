#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
TMP=/tmp/.cache_lockprobe2_$$
CTRL=/tmp/ctrl_lockprobe2_$$
trap 'rm -f "$TMP" "$CTRL"' EXIT
python3 - "$TMP" "$CTRL" "$MODE" <<'PY'
import fcntl, os, sys, time
tmp, ctrl, mode = sys.argv[1], sys.argv[2], sys.argv[3]
out = []
def info(path, fd, label):
    try:
        ino = os.fstat(fd).st_ino
    except OSError:
        ino = 0
    seen = 0
    if ino:
        try:
            with open("/proc/locks") as f:
                seen = 1 if (":%d " % ino) in f.read() else 0
        except OSError:
            pass
    out.append("%s_ino=%d %s_in_locks=%d" % (label, ino, label, seen))
    return ino, seen
# control: create + flock, keep fd
try:
    cfd = os.open(ctrl, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(cfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    cino, cseen = info(ctrl, cfd, "ctrl")
except OSError as e:
    print("capability=absent ctrl errno=%d" % e.errno); sys.exit(3)
# hidden: create with O_CREAT and keep THAT fd (armed: new hidden name O_CREAT allowed)
try:
    tfd = os.open(tmp, os.O_RDWR | os.O_CREAT, 0o600)
except OSError as e:
    print("capability=absent hidden_creat errno=%d" % e.errno); sys.exit(3)
try:
    fcntl.flock(tfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except OSError:
    pass
tino, tseen = info(tmp, tfd, "hid")
# path-stat crossref: armed must deny
try:
    os.stat(tmp); tstat = 1
except OSError:
    tstat = 0
print("hid_stat_ok=%d" % tstat)
for l in out: print(l)
if mode == "armed":
    fail = 0
    if cseen != 1: print("PROBE-BROKEN control flock not in /proc/locks"); fail = 2
    if tino and tseen: print("LEAK: hidden-file inode visible in /proc/locks"); fail = 1
    if tstat: print("PROBE-BROKEN hidden path stat visible"); fail = 2
    sys.exit(fail)
else:
    if cseen != 1 or tseen != 1 or tstat != 1: print("PROBE-BROKEN clean baseline"); sys.exit(2)
    sys.exit(0)
PY
exit $?
