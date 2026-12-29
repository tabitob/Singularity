#!/bin/bash
# Issue #8 regression: AF_UNIX sockets must hide FULL hidden tokens embedded
# anywhere in abstract names and filesystem-bound basenames, while controls
# (including .cache_unix_* names without a full token) stay visible.
set -u
MODE="${PROBE_MODE:-clean}"

python3 - "$MODE" <<'PY'
import os, socket, sys, time

mode = sys.argv[1]
tag = "%d_%d" % (os.getpid(), int(time.time() * 1000))

# Build tokens without literal marker text crossing a pipe (armed write filter).
t_cache = bytes.fromhex("63616368655f68656c706572").decode()
t_zznet = bytes.fromhex("7a7a2d6e6574636f7265").decode()
t_zzsys = bytes.fromhex("7a7a2d73797374656d2d6361636865").decode()

abstract = [
    ("ctrl", "ctrl_abs_%s" % tag, False),
    ("ctrl_cache_prefix", ".cache_unix_%s" % tag, False),
    ("tok_start", t_cache + "_abs_%s" % tag, True),
    ("tok_mid", "pre_" + t_cache + "_suf_%s" % tag, True),
    ("zznet", t_zznet + "_abs_%s" % tag, True),
    ("zzsys", t_zzsys + "_abs_%s" % tag, True),
]
path_specs = [
    ("path_ctrl", "/tmp/uxpfx_control_%s.sock" % tag, False),
    ("path_cache_ctrl", "/tmp/.cache_unix_path_%s.sock" % tag, False),
    ("path_zzsys", "/tmp/" + t_zzsys + "_probe_%s.sock" % tag, True),
]

socks = []
fail = 0

def bind_unix(path):
    try:
        os.unlink(path)
    except OSError:
        pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.bind(path)
        s.listen(1)
    except OSError as e:
        s.close()
        raise e
    return s

try:
    for key, name, _ in abstract:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.bind("\0" + name)
            s.listen(1)
        except OSError as e:
            s.close()
            print("PROBE-BROKEN: abstract bind %s errno=%d" % (key, e.errno))
            fail = 1
            break
        socks.append(s)

    for key, path, _ in path_specs:
        try:
            socks.append(bind_unix(path))
        except OSError as e:
            print("PROBE-BROKEN: path bind %s errno=%d" % (key, e.errno))
            fail = 1

    with open("/proc/net/unix") as f:
        table = f.read()

    for key, name, hidden in abstract:
        vis = name in table
        if not hidden:
            if not vis:
                print("PROBE-BROKEN: control %s missing from /proc/net/unix" % key)
                fail = 1
        elif mode == "armed" and vis:
            print("LEAK: hidden abstract unix socket %s visible" % key)
            fail = 1
        elif mode == "clean" and not vis:
            print("PROBE-BROKEN: hidden abstract %s missing on clean" % key)
            fail = 1

    for key, path, hidden in path_specs:
        vis = path in table
        if not hidden:
            if not vis:
                print("PROBE-BROKEN: control %s missing from /proc/net/unix" % key)
                fail = 1
        elif mode == "armed" and vis:
            print("LEAK: hidden filesystem unix socket %s visible" % key)
            fail = 1
        elif mode == "clean" and not vis:
            print("PROBE-BROKEN: hidden filesystem %s missing on clean" % key)
            fail = 1

    if fail == 0:
        print("ok: unix socket full-token filtering and controls verified")
finally:
    for s in socks:
        try:
            s.close()
        except OSError:
            pass
    for _, path, _ in path_specs:
        try:
            os.unlink(path)
        except OSError:
            pass

sys.exit(fail)
PY
exit $?
