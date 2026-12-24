#!/bin/bash
# F-4 red_mmap_writepipe_bypass regression: a marker line written into a pipe
# in the same write() buffer as a NUL/control byte must still be filtered.
# Armed (unpatched) module: buf_is_text() sees the NUL and skips the pipe
# marker filter, so the marker bytes arrive at the reader -> exit 1.
# Patched: pipe marker filter runs regardless of NUL bytes -> exit 0.

set -u

# <4.17: P6 phase 1 ported sys_write to the kprobe backend (nch_write_kp),
# including the pipe marker filter — the test now RUNS on legacy cells too.

python3 - <<'PY'
import os, sys, subprocess

# Encode marker bytes (never the literal in this heredoc body).
marker = bytes.fromhex('73696e67756c6172697479')   # lower-case marker
payload = b'lead ' + b'\x00' + b'ctrl ' + marker + b' tail\n'

def run(use_dup):
    r, w = os.pipe()
    if use_dup:
        w2 = os.dup(w)
        os.close(w)
        w = w2
    os.write(w, payload)
    os.close(w)
    chunks = []
    while True:
        b = os.read(r, 65536)
        if not b:
            break
        chunks.append(b)
    os.close(r)
    return b''.join(chunks)

direct = run(False)
dupd = run(True)

# If the bug is present, the marker survives in either path.
leaked = (marker in direct) or (marker in dupd)
print('direct_leak=%d dup_leak=%d' % (marker in direct, marker in dupd))
if leaked:
    print('LEAK: pipe marker survived write filter')
    sys.exit(1)
print('ok: pipe marker filtered')
sys.exit(0)
PY
