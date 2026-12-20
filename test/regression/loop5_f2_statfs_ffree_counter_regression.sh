#!/bin/bash
# Loop5 F-2 red_fs_statfs_hidden_mount_statfs regression: the statfs f_ffree
# adjust must compensate exactly the hidden inodes on the superblock.
# Unpatched armed module: the counter increments on EVERY successful O_CREAT
# open (plain names too) and decrements on every unlink, so re-opening an
# existing plain file with O_CREAT inflates f_ffree without consuming an
# inode -> statfs on the parent dir diverges from the pre-open baseline
# (existence oracle: creating a hidden artifact changes statfs output).
# Patched: counter moves only for hidden-name creates/unlinks; the flow
# below leaves it unchanged, so statfs matches the baseline in both modes.

set -u

python3 - <<'PY'
import ctypes, os, sys, time

class Statfs(ctypes.Structure):
    _fields_ = [("f_type", ctypes.c_long), ("f_bsize", ctypes.c_long),
                ("f_blocks", ctypes.c_ulong), ("f_bfree", ctypes.c_ulong),
                ("f_bavail", ctypes.c_ulong), ("f_files", ctypes.c_ulong),
                ("f_ffree", ctypes.c_ulong), ("f_fsid", ctypes.c_int * 2),
                ("f_namelen", ctypes.c_long), ("f_frsize", ctypes.c_long),
                ("f_flags", ctypes.c_long), ("f_spare", ctypes.c_long * 4)]

libc = ctypes.CDLL(None, use_errno=True)

def statfs(p):
    buf = Statfs()
    rc = libc.statfs(p.encode(), ctypes.byref(buf))
    if rc != 0:
        return None
    return (buf.f_blocks, buf.f_bfree, buf.f_bavail, buf.f_files, buf.f_ffree)

d = "/tmp"
# Round 26: the unlink/rename deny makes a locked plain-caller cleanup of a
# hidden-name file fail with ENOENT, so a pid-derived name would collide
# with the stale file (and its LRU slot) from a previous boot/run — pids
# recycle. Timestamp suffix keeps every run's namespace fresh.
_tag = "%d_%d" % (os.getpid(), int(time.time() * 1000))
plain = os.path.join(d, "nch_statfs_regress_plain_%s" % _tag)
hidden = os.path.join(d, ".cache_statfs_regress_%s" % _tag)

fail = 0

def cleanup():
    for p in (plain, hidden):
        try:
            os.unlink(p)
        except OSError:
            pass

cleanup()
try:
    fd = os.open(plain, os.O_CREAT | os.O_WRONLY, 0o600)
    os.write(fd, b"x")
    os.close(fd)
    fd = os.open(hidden, os.O_CREAT | os.O_WRONLY, 0o600)
    os.write(fd, b"x")
    os.close(fd)

    # Baseline AFTER both creations: identical workloads must give identical
    # statfs armed and clean, so the reference point is post-creation.
    base = statfs(d)
    if base is None:
        print("LEAK: baseline statfs failed")
        sys.exit(1)

    # Unbalanced flow: re-open the EXISTING plain file with O_CREAT three
    # times (touch/>>/editor pattern). No inode is consumed; the unpatched
    # counter still climbs by three and the statfs adjust inflates f_ffree.
    for _ in range(3):
        fd = os.open(plain, os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(fd)

    after = statfs(d)
    if after is None:
        print("LEAK: post statfs failed")
        fail = 1
    elif after != base:
        print("LEAK: statfs diverges after O_CREAT re-opens: %s vs %s"
              % (after, base))
        fail = 1
    else:
        print("ok: statfs invariant holds across O_CREAT re-opens")
finally:
    cleanup()

sys.exit(fail)
PY
exit $?
