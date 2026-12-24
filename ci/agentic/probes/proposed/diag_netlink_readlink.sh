#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
python3 - "$MODE" <<'PY'
import os, sys
mode = sys.argv[1]
ARTIFACT_TOKENS = ('.cache_', 'blob.bin', 'zz-netcore')
RUNNER_PREFIX = '/home/runner/'
hits_artifact, hits_runner, other = [], [], 0
netlink_rows = 0
try:
    with open('/proc/net/netlink') as f:
        netlink_rows = sum(1 for _ in f) - 1
except OSError:
    pass
for pid in os.listdir('/proc'):
    if not pid.isdigit():
        continue
    fddir = '/proc/%s/fd' % pid
    try:
        fds = os.listdir(fddir)
    except OSError:
        continue
    for fd in fds:
        try:
            target = os.readlink(os.path.join(fddir, fd))
        except OSError:
            continue
        low = target.lower()
        if any(t in low for t in ARTIFACT_TOKENS):
            hits_artifact.append('%s:%s -> %s' % (pid, fd, target))
        elif RUNNER_PREFIX in target:
            hits_runner.append('%s:%s -> %s' % (pid, fd, target))
        else:
            other += 1
print('netlink_rows=%d artifact_hits=%d runner_hits=%d other=%d' % (
    netlink_rows, len(hits_artifact), len(hits_runner), other))
for h in hits_artifact[:10]:
    print('ARTIFACT %s' % h)
for h in hits_runner[:5]:
    print('RUNNER %s' % h)
if mode == 'armed':
    if hits_artifact:
        print('LEAK: hidden artifact path visible via readlink')
        sys.exit(1)
    print('ok: no artifact path visible')
    sys.exit(0)
else:
    if hits_artifact:
        print('PROBE-BROKEN clean shows artifact hits')
        sys.exit(2)
    sys.exit(0)
PY
exit $?
