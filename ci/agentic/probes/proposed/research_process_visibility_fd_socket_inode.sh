#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
TMP=$(mktemp -d /tmp/research_fd_sock.XXXXXX) || exit 2
trap 'rm -rf "$TMP"' EXIT

# Build a small python3 helper that creates a unix socket, forks a visible
# child, passes the fd via SCM_RIGHTS, and reports readlink + /proc/net/unix.
cat > "$TMP/helper.py" <<'PY'
import os, socket, sys, json

def readlink_fd(pid, fd):
    try:
        return os.readlink(f"/proc/{pid}/fd/{fd}")
    except OSError as e:
        return f"ERR:{e.errno}"

def proc_net_unix_has(ino):
    try:
        with open("/proc/net/unix", "r") as f:
            for line in f:
                if f" {ino} " in line or line.rstrip().endswith(f" {ino}"):
                    return True
    except OSError:
        return None
    return False

# Create a unix socket pair; one end stays in parent, other passed to child.
a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
ino = os.fstat(a.fileno()).st_ino

# Fork a visible child that receives b via SCM_RIGHTS over a pipe.
r, w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(w)
    # receive fd
    import array
    fds = array.array("i")
    msg, ancdata, flags, addr = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).recvmsg(1, socket.CMSG_LEN(fds.itemsize))
    # simpler: use os.read to get fd number sent as text
    data = os.read(r, 64).decode().strip()
    fd = int(data)
    link = readlink_fd(os.getpid(), fd)
    present = proc_net_unix_has(ino)
    print(json.dumps({"child_fd_link": link, "proc_net_unix_present": present, "ino": ino}))
    os._exit(0)
else:
    os.close(r)
    # send fd number as text (child inherits b already via fork)
    os.write(w, str(b.fileno()).encode())
    os.close(w)
    os.waitpid(pid, 0)
    # parent also checks its own fd link
    link = readlink_fd(os.getpid(), a.fileno())
    present = proc_net_unix_has(ino)
    print(json.dumps({"parent_fd_link": link, "proc_net_unix_present": present, "ino": ino}))
PY

OUT=$(python3 "$TMP/helper.py" 2>/dev/null) || { echo "capability=absent python3_helper_failed"; exit 3; }

# Parse deterministically: extract whether any fd link contains socket:[ino]
# and whether /proc/net/unix contains the inode.
LEAK=0
while IFS= read -r line; do
  case "$line" in
    *'"child_fd_link": "socket:['*|*'"parent_fd_link": "socket:['*)
      # extract inode from link
      ino=$(printf '%s' "$line" | sed -n 's/.*socket:\[\([0-9]*\)\].*/\1/p')
      present=$(printf '%s' "$line" | sed -n 's/.*"proc_net_unix_present": \(true\|false\).*/\1/p')
      if [ -n "$ino" ] && [ "$present" = "false" ]; then
        LEAK=1
      fi
      ;;
  esac
done <<< "$OUT"

if [ "$MODE" = "armed" ]; then
  if [ "$LEAK" -eq 1 ]; then
    echo "LEAK: socket inode visible in /proc/<pid>/fd but absent from /proc/net/unix"
    exit 1
  fi
  echo "ok: armed fd/net consistency"
  exit 0
else
  # clean: expect socket link present and /proc/net/unix present
  if ! printf '%s' "$OUT" | grep -q 'socket:\['; then
    echo "capability=absent no_socket_link_in_clean"
    exit 3
  fi
  echo "ok: clean fd/net consistency"
  exit 0
fi
