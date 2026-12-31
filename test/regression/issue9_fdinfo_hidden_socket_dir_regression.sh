#!/bin/bash
# Issue #9 regression:
#  1) a plain-named child inside a hidden-pattern directory must not expose a
#     /proc/locks row while armed (its control row must survive);
#  2) a hidden-port UDP socket must be denied in /proc/<pid>/fdinfo while its
#     non-hidden control socket fdinfo stays readable.
set -u
MODE="${PROBE_MODE:-clean}"

python3 - "$MODE" <<'PY'
import errno, fcntl, os, shutil, socket, struct, subprocess, sys, time

mode = sys.argv[1]
tag = "%d_%d" % (os.getpid(), int(time.time() * 1000))
fail = 0

# ---- Part 1: plain child inside a hidden-pattern directory ----
hidden_tok = bytes.fromhex("63616368655f68656c706572").decode()
hidden_dir = "/tmp/" + "." + hidden_tok + "_dir_" + tag
control_dir = "/tmp/reg_ctrl_dir_" + tag
control_child = os.path.join(control_dir, "plain_child.txt")
hidden_child = os.path.join(hidden_dir, "plain_child.txt")

def unlock_cmd(cmd):
    nch_dir = os.environ.get("NCH_DIR", "")
    script = os.path.join(nch_dir, "scripts", "unlock.py") if nch_dir else ""
    if not script or not os.path.exists(script):
        return False
    r = subprocess.run(
        [sys.executable, script, cmd],
        env=dict(os.environ),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return r.returncode == 0

fc = fh = None
used_unlock = False
try:
    try:
        os.mkdir(control_dir, 0o700)
    except OSError as e:
        if e.errno != errno.EEXIST:
            raise
    try:
        os.mkdir(hidden_dir, 0o700)
    except OSError as e:
        if e.errno == errno.EEXIST:
            pass
        elif mode == "armed" and e.errno in (errno.ENOENT, errno.EACCES, errno.EPERM):
            # Legacy (<4.17) stat/mkdir hooks refuse creating a hidden
            # directory outright. Use the unlock window to materialize the
            # pre-existing-hidden-dir state, then relock before probing.
            if not unlock_cmd("--write"):
                raise
            used_unlock = True
            for _ in range(40):
                try:
                    os.mkdir(hidden_dir, 0o700)
                    break
                except OSError as e2:
                    if e2.errno == errno.EEXIST:
                        break
                    if e2.errno not in (errno.ENOENT, errno.EACCES, errno.EPERM):
                        raise
                    time.sleep(0.1)
            else:
                raise OSError(errno.ENOENT, "unlock timeout creating hidden dir", hidden_dir)
            unlock_cmd("--remove")
            time.sleep(2.0)  # <4.17 cached unlock state refreshes at 1 Hz
        else:
            raise
    fc = os.open(control_child, os.O_CREAT | os.O_RDWR, 0o600)
    os.write(fc, b"x")
    fh = os.open(hidden_child, os.O_CREAT | os.O_RDWR, 0o600)
    os.write(fh, b"x")
    fcntl.flock(fc, fcntl.LOCK_EX)
    fcntl.flock(fh, fcntl.LOCK_EX)

    dir_visible = os.path.isdir(hidden_dir)
    if mode == "armed" and dir_visible:
        print("LEAK: hidden directory visible to isdir armed")
        fail = 1
    elif mode == "clean" and not dir_visible:
        print("PROBE-BROKEN: hidden directory not visible clean")
        fail = 1

    with open("/proc/locks", errors="replace") as f:
        locks = f.read()
    cino = os.fstat(fc).st_ino
    hino = os.fstat(fh).st_ino
    crow = (":%d " % cino) in locks
    hrow = (":%d " % hino) in locks
    if not crow:
        print("PROBE-BROKEN: control flock row missing from /proc/locks")
        fail = 1
    if mode == "armed":
        if hrow:
            print("LEAK: flock on child of hidden dir visible in /proc/locks")
            fail = 1
    elif not hrow:
        print("PROBE-BROKEN: hidden-dir child flock row missing on clean")
        fail = 1

    def fdinfo_readable(fd):
        try:
            with open("/proc/self/fdinfo/%d" % fd) as f:
                f.read()
            return True
        except OSError:
            return False

    c_fdinfo = fdinfo_readable(fc)
    h_fdinfo = fdinfo_readable(fh)
    if not c_fdinfo:
        print("PROBE-BROKEN: control child fdinfo denied")
        fail = 1
    if mode == "armed":
        if h_fdinfo:
            print("LEAK: fdinfo of child inside hidden dir readable armed")
            fail = 1
    elif not h_fdinfo:
        print("PROBE-BROKEN: hidden-dir child fdinfo missing on clean")
        fail = 1
finally:
    for fd in (fh, fc):
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    if used_unlock:
        unlock_cmd("--write")
        time.sleep(0.2)
    for d in (hidden_dir, control_dir):
        shutil.rmtree(d, ignore_errors=True)
    if used_unlock:
        unlock_cmd("--remove")

# ---- Part 2: hidden-port UDP fdinfo, cross-process ----
def nonloopback_ip():
    hidden = os.environ.get("C2_IP", "")
    if not hidden:
        try:
            cfg = os.path.join(os.environ.get("NCH_DIR", ""), "config.mk")
            for line in open(cfg, errors="replace"):
                parts = line.split()
                if len(parts) >= 3 and parts[0] == "C2_IP":
                    hidden = parts[2]
                    break
        except OSError:
            pass
    try:
        out = subprocess.check_output(
            ["ip", "-4", "-o", "addr", "show", "scope", "global"],
            stderr=subprocess.DEVNULL,
        ).decode(errors="replace")
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4 and "/" in parts[3]:
                if parts[1] == "lo":
                    continue
                addr = parts[3].split("/")[0]
                if addr == hidden:
                    continue
                if not addr.startswith("127.") and addr != "0.0.0.0":
                    return addr
    except Exception:
        pass
    # Minimal guests (3.10/4.4 images) may not ship iproute2.
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for _idx, name in socket.if_nameindex():
                if name == "lo":
                    continue
                try:
                    req = struct.pack("256s", name.encode()[:15])
                    res = fcntl.ioctl(s.fileno(), 0x8915, req)  # SIOCGIFADDR
                    addr = socket.inet_ntoa(res[20:24])
                except OSError:
                    continue
                if addr == hidden:
                    continue
                if not addr.startswith("127.") and addr != "0.0.0.0":
                    return addr
        finally:
            s.close()
    except Exception:
        pass
    return None

ip = nonloopback_ip()

if not ip:
    print("PROBE-BROKEN: no nonloopback IPv4 address")
    fail = 1
else:
    c = h = None
    try:
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c.bind((ip, 0))
        h = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            h.bind(("0.0.0.0", 8443))
        except OSError as e:
            h = None
            print("PROBE-BROKEN: hidden udp bind errno=%d" % e.errno)
            fail = 1
        if h is not None:
            with open("/proc/net/udp") as f:
                udp = f.read()
            cport = c.getsockname()[1]
            hport = h.getsockname()[1]
            cvis = (":%04X" % cport) in udp
            hvis = (":%04X" % hport) in udp
            if not cvis:
                print("PROBE-BROKEN: control udp row missing")
                fail = 1
            if mode == "armed" and hvis:
                print("LEAK: hidden udp row visible in /proc/net/udp armed")
                fail = 1
            elif mode == "clean" and not hvis:
                print("PROBE-BROKEN: hidden udp row missing on clean")
                fail = 1

            ppid = os.getpid()
            hfd = h.fileno()
            cfd = c.fileno()
            r, w = os.pipe()
            pid = os.fork()
            if pid == 0:
                os.close(r)
                def readable(fd):
                    try:
                        with open("/proc/%d/fdinfo/%d" % (ppid, fd)) as f:
                            f.read()
                        return 1
                    except OSError:
                        return 0
                res = "%d %d" % (readable(hfd), readable(cfd))
                os.write(w, res.encode())
                os.close(w)
                os._exit(0)
            os.close(w)
            chunks = []
            while True:
                chunk = os.read(r, 64)
                if not chunk:
                    break
                chunks.append(chunk)
            data = b"".join(chunks).decode()
            os.close(r)
            os.waitpid(pid, 0)
            parts = data.split()
            hp = int(parts[0]) if len(parts) == 2 else -1
            cp = int(parts[1]) if len(parts) == 2 else -1
            if cp != 1:
                print("PROBE-BROKEN: control socket fdinfo denied")
                fail = 1
            if mode == "armed":
                if hp != 0:
                    print("LEAK: hidden udp socket fdinfo readable armed")
                    fail = 1
            elif hp != 1:
                print("PROBE-BROKEN: hidden udp socket fdinfo missing on clean")
                fail = 1
    finally:
        for s in (h, c):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass

if fail == 0:
    print("ok: hidden-dir child locks and hidden-socket fdinfo filtered")
sys.exit(fail)
PY
exit $?
