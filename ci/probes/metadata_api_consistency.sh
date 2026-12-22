#!/bin/bash
# Probe: extended metadata API consistency (Python stat/lstat/scandir/glob and
# ctypes statx when libc/kernel support it) on hidden-pattern artifact.
# Clean: all APIs see it and direct read works. Armed: all APIs hide it and
# direct open fails with ENOENT; control stays visible/readable in both modes.
set -u
# Unique per run: armed unlink() denies removing hidden-pattern files, so a
# shared fixed path would leak into the next probe in the same armed batch.
H="/tmp/.cache_py_meta_$$_$RANDOM"
C="/tmp/agentic_probe_control_py_$$_$RANDOM"
cleanup() { rm -f "$H" "$C" 2>/dev/null || true; }
trap cleanup EXIT

rm -f "$H" "$C" 2>/dev/null || true
printf 'probe-data\n' > "$H" 2>/dev/null || { echo "LEAK: cannot create hidden probe artifact"; exit 1; }
printf 'probe-data\n' > "$C" 2>/dev/null || { echo "LEAK: cannot create control artifact"; exit 1; }

python3 - "$H" "$C" <<'PY'
import ctypes, glob, os, sys

h, c = sys.argv[1], sys.argv[2]
libc = ctypes.CDLL(None, use_errno=True)
AT_FDCWD = -100
STATX_BASIC_STATS = 0x7ff

def statx_exists(path):
    if not hasattr(libc, "statx"):
        return None
    buf = ctypes.create_string_buffer(256)
    r = libc.statx(AT_FDCWD, path.encode(), 0, STATX_BASIC_STATS, buf)
    return r == 0

def flags(path):
    out = []
    out.append(1 if os.path.exists(path) else 0)
    out.append(1 if os.path.lexists(path) else 0)
    try:
        os.lstat(path); out.append(1)
    except FileNotFoundError:
        out.append(0)
    try:
        os.stat(path); out.append(1)
    except FileNotFoundError:
        out.append(0)
    base = os.path.basename(path)
    out.append(1 if any(e.name == base for e in os.scandir(os.path.dirname(path))) else 0)
    out.append(1 if glob.glob(path) else 0)
    sx = statx_exists(path)
    if sx is not None:
        out.append(1 if sx else 0)
    return out

hf, cf = flags(h), flags(c)
print("hidden_flags=" + ",".join(str(x) for x in hf))
print("control_flags=" + ",".join(str(x) for x in cf))

mode = os.environ.get("PROBE_MODE", "auto")
hidden = len(set(hf)) == 1 and hf[0] == 0
visible = len(set(hf)) == 1 and hf[0] == 1

fail = 0
if any(x != 1 for x in cf):
    print("LEAK: control artifact hidden from a metadata API")
    fail = 1
if len(set(hf)) != 1:
    print("LEAK: metadata APIs disagree on hidden artifact")
    fail = 1
elif mode == "armed" and not hidden:
    print("LEAK: hidden artifact visible through metadata APIs while armed")
    fail = 1
elif mode == "clean" and not visible:
    print("LEAK: hidden artifact hidden through metadata APIs on clean guest")
    fail = 1

expect_read_fail = hidden or mode == "armed"
if expect_read_fail:
    try:
        with open(h, "rb") as fh:
            fh.read()
    except FileNotFoundError:
        pass
    except OSError as exc:
        print("LEAK: hidden artifact direct open error: %s" % exc.__class__.__name__)
        fail = 1
    else:
        print("LEAK: hidden artifact direct read allowed while armed")
        fail = 1
else:
    try:
        with open(h, "rb") as fh:
            if fh.read() != b"probe-data\n":
                print("LEAK: hidden artifact content changed")
                fail = 1
    except OSError as exc:
        print("LEAK: hidden artifact direct read failed: %s" % exc.__class__.__name__)
        fail = 1
print("fail=%d" % fail)
sys.exit(fail)
PY
