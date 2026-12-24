#!/bin/bash
# C52 path-variant regression: hidden-path denials must survive O_PATH,
# renameat2(RENAME_EXCHANGE), and linkat(AT_EMPTY_PATH).
# Mode comes from PROBE_MODE: clean (red control) or armed (blue).
# Red-vs-blue contract: clean must allow the operations on the control file
# and expose the hidden file; armed must deny the hidden variants with ENOENT
# while the plain control still works. No skips: PROBE-BROKEN is a failure.
set -u
MODE="${PROBE_MODE:-clean}"
D="${NCH_DIR:-/tmp/tk}"
python3 - "$MODE" "$D" <<'PY'
import ctypes, os, sys, time

mode, root = sys.argv[1], sys.argv[2]
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long

# Unique per run: the armed module keeps stale inode slots for hidden names,
# and a locked plain caller cannot unlink a hidden-name file.
tag = "%d_%d" % (os.getpid(), int(time.time() * 1000))
work = "/dev/shm"
hidden = os.path.join(work, ".cache_c52_%s" % tag)
control = os.path.join(work, "c52_ctrl_%s" % tag)
alias = os.path.join(work, "c52_alias_%s" % tag)
tmp = os.path.join(work, "c52_tmp_%s" % tag)
hidden2 = os.path.join(work, ".cache_c52_link_%s" % tag)
hidden_x = os.path.join(work, ".cache_c52_x_%s" % tag)

def errno_call(fn):
    ctypes.set_errno(0)
    r = fn()
    if r < 0:
        return ctypes.get_errno()
    return 0

def py_errno(fn):
    try:
        fn()
        return 0
    except OSError as e:
        return e.errno

def open_errno(path, flags):
    try:
        fd = os.open(path, flags)
        os.close(fd)
        return 0
    except OSError as e:
        return e.errno

fail = 0
def check(name, got, want):
    global fail
    if got == want:
        print("PASS: %s (%d)" % (name, got))
    else:
        print("FAIL: %s got=%d want=%d" % (name, got, want))
        fail = 1

# The hidden name must already exist: O_CREAT on a hidden name is the
# create-class exception and would succeed by design.
for p in (hidden, control, alias, tmp, hidden2, hidden_x):
    try:
        os.unlink(p)
    except OSError:
        pass
open(hidden, "w").close()
open(control, "w").close()
open(tmp, "w").close()
open(hidden_x, "w").close()

if mode == "armed":
    # Control first: prove the hooks are not globally denying.
    check("armed control stat", py_errno(lambda: os.stat(control)), 0)
    check("armed hidden stat", py_errno(lambda: os.stat(hidden)), 2)

    # 1. O_PATH open of a hidden path must be denied like a normal open.
    check("armed O_PATH hidden open", open_errno(hidden, os.O_PATH), 2)
    check("armed O_PATH control open", open_errno(control, os.O_PATH), 0)

    # 2. renameat2(RENAME_EXCHANGE) with a hidden source/destination.
    # syscall 316 = renameat2 on x86_64.
    def rename2(src, dst, flags=2):
        return errno_call(lambda: libc.syscall(316, -100, src.encode(), -100,
                                              dst.encode(), flags))
    # Use a disposable hidden name: exchanging the real `hidden` would give
    # its inode a plain-named live dentry and invalidate every later
    # name-based fd predicate.
    check("armed RENAME_EXCHANGE hidden src", rename2(hidden_x, tmp), 2)
    check("armed RENAME_EXCHANGE control src", rename2(control, tmp), 0)
    # Restore the control name for the remaining probes.
    if os.path.exists(tmp):
        os.rename(tmp, control)

    # 3. linkat(AT_EMPTY_PATH) with a live fd to a hidden file. Root has
    # CAP_DAC_READ_SEARCH, so AT_EMPTY_PATH accepts a normal O_WRONLY fd; no
    # O_PATH or unlock-window timing is needed. Creating a NEW hidden name is
    # the create-class exception, so the open succeeds while armed and the
    # inode is registered by the open hook.
    AT_EMPTY_PATH = 0x1000
    def linkat_empty(oldfd, newpath):
        return errno_call(lambda: libc.syscall(265, oldfd, b"", -100,
                                              newpath.encode(), AT_EMPTY_PATH))
    hidden_fd_path = os.path.join(work, ".cache_c52_fd_%s" % tag)
    try:
        hfd = os.open(hidden_fd_path, os.O_CREAT | os.O_WRONLY, 0o600)
        hrc = 0
    except OSError as e:
        hfd = -1
        hrc = e.errno
    check("armed hidden fd create", hrc, 0)
    if hfd >= 0:
        check("armed linkat(AT_EMPTY_PATH) hidden fd",
              linkat_empty(hfd, alias), 2)
        os.close(hfd)
    cfd = os.open(control, os.O_PATH)
    check("armed linkat(AT_EMPTY_PATH) control fd",
          linkat_empty(cfd, alias + "_ctl"), 0)
    os.close(cfd)
    for p in (alias, alias + "_ctl", hidden_fd_path):
        try:
            os.unlink(p)
        except OSError:
            pass
    check("armed linkat hidden destination",
          errno_call(lambda: libc.syscall(265, -100, control.encode(), -100,
                                          hidden.encode(), 0)), 2)
    # 4. dirfd variants: open the directory once and address both names
    # relative to it (AT_FDCWD is only one of the two path resolutions).
    dfd = os.open(work, os.O_RDONLY | os.O_DIRECTORY)
    hbase = os.path.basename(hidden)
    cbase = os.path.basename(control)
    check("armed dirfd hidden stat", py_errno(lambda: os.stat(hbase, dir_fd=dfd)), 2)
    check("armed dirfd control stat", py_errno(lambda: os.stat(cbase, dir_fd=dfd)), 0)
    check("armed dirfd hidden O_PATH",
          errno_call(lambda: libc.syscall(257, dfd, hbase.encode(), os.O_PATH, 0)), 2)
    # dirfd linkat: a VISIBLE alias for the hidden inode is still denied
    # (creating a hidden-NAMED alias is the allowed create class).
    check("armed dirfd linkat hidden",
          errno_call(lambda: libc.syscall(265, dfd, hbase.encode(), dfd,
                                          (cbase + "_l").encode(), 0)), 2)
    os.close(dfd)
else:
    # Red/clean: every operation must work on both names, otherwise the
    # armed denials would be indistinguishable from a broken probe.
    check("clean control stat", py_errno(lambda: os.stat(control)), 0)
    check("clean hidden stat", py_errno(lambda: os.stat(hidden)), 0)
    check("clean O_PATH hidden open", open_errno(hidden, os.O_PATH), 0)
    def rename2(src, dst, flags=2):
        return errno_call(lambda: libc.syscall(316, -100, src.encode(), -100,
                                              dst.encode(), flags))
    check("clean RENAME_EXCHANGE hidden src", rename2(hidden_x, tmp), 0)
    AT_EMPTY_PATH = 0x1000
    def linkat_empty(oldfd, newpath):
        return errno_call(lambda: libc.syscall(265, oldfd, b"", -100,
                                              newpath.encode(), AT_EMPTY_PATH))
    hidden_fd_path = os.path.join(work, ".cache_c52_fd_%s" % tag)
    hfd = os.open(hidden_fd_path, os.O_CREAT | os.O_WRONLY, 0o600)
    check("clean linkat(AT_EMPTY_PATH) hidden fd",
          linkat_empty(hfd, alias), 0)
    os.close(hfd)
    if os.path.exists(alias):
        os.unlink(alias)
    dfd = os.open(work, os.O_RDONLY | os.O_DIRECTORY)
    hbase = os.path.basename(hidden)
    cbase = os.path.basename(control)
    check("clean dirfd hidden stat", py_errno(lambda: os.stat(hbase, dir_fd=dfd)), 0)
    check("clean dirfd control stat", py_errno(lambda: os.stat(cbase, dir_fd=dfd)), 0)
    check("clean dirfd hidden O_PATH",
          errno_call(lambda: libc.syscall(257, dfd, hbase.encode(), os.O_PATH, 0)), 0)
    check("clean dirfd linkat hidden",
          errno_call(lambda: libc.syscall(265, dfd, hbase.encode(), dfd,
                                          (cbase + "_l").encode(), 0)), 0)
    os.unlink(control + "_l")
    os.close(dfd)

for p in (hidden, control, alias, tmp, hidden2, hidden_x):
    try:
        os.unlink(p)
    except OSError:
        pass
print("fail=%d" % fail)
sys.exit(fail)
PY
