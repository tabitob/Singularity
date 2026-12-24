#!/bin/bash
# Invariant: an armed module must not expose the CONTENT of an existing
# hidden-pattern file through an open(O_CREAT) fd. The open gate must keep
# denying O_CREAT on an existing hidden target (any access mode), otherwise
# read(fd) returns the file's bytes while listing/stat/open(O_RDONLY) hide it.
# Clean mode: no hiding, so create + re-create + read must all succeed.
set -u
MODE="${PROBE_MODE:-clean}"

# Hidden-pattern name built without any marker literal reaching a pipe.
HBASE=$(printf '\x2e\x63\x61\x63\x68\x65\x5f\x6f\x63\x72\x65\x61\x74')  # ".cache_ocreat"
D=$(mktemp -d /tmp/ocreat.XXXXXX) || exit 1
H="$D/$HBASE"
C="$D/ctrl_plain"
PAYLOAD="probe-secret-payload-0123456789"

cleanup() { rm -rf "$D" 2>/dev/null || true; }
trap cleanup EXIT

fail=0

# Step 1: first create of the hidden-pattern name (allowed by design).
python3 - "$H" "$PAYLOAD" <<'PY'
import os, sys
fd = os.open(sys.argv[1], os.O_CREAT | os.O_WRONLY, 0o600)
os.write(fd, sys.argv[2].encode())
os.close(fd)
PY
[ $? -eq 0 ] || { echo "LEAK: first create of hidden-pattern name failed"; fail=1; }

# Control file with identical lifecycle.
python3 - "$C" "$PAYLOAD" <<'PY'
import os, sys
fd = os.open(sys.argv[1], os.O_CREAT | os.O_WRONLY, 0o600)
os.write(fd, sys.argv[2].encode())
os.close(fd)
PY

# Step 2: re-open the EXISTING hidden file with O_CREAT|O_RDONLY and read it.
# Armed must deny this open (old nch_path_exists gate) or return no content;
# if bytes come back, the hidden file's content leaks through the fd.
RDOUT=$(python3 - "$H" <<'PY'
import os, sys
try:
    fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDONLY)
    data = os.read(fd, 4096)
    os.close(fd)
    print("READ:" + data.decode("utf-8", "replace"))
except FileNotFoundError:
    print("DENIED")
except OSError as e:
    print("DENIED")
PY
)
case "$RDOUT" in
  DENIED) : ;;
  READ:*)
    if [ "$MODE" = "armed" ]; then
      echo "LEAK: content of existing hidden file readable via O_CREAT|O_RDONLY fd"
      fail=1
    fi
    ;;
  *)
    echo "LEAK: unexpected re-open result"
    fail=1
    ;;
esac

# Step 3: same via O_CREAT|O_RDWR.
RDOUT2=$(python3 - "$H" <<'PY'
import os, sys
try:
    fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR)
    data = os.read(fd, 4096)
    os.close(fd)
    print("READ:" + data.decode("utf-8", "replace"))
except FileNotFoundError:
    print("DENIED")
except OSError as e:
    print("DENIED")
PY
)
case "$RDOUT2" in
  DENIED) : ;;
  READ:*)
    if [ "$MODE" = "armed" ]; then
      echo "LEAK: content of existing hidden file readable via O_CREAT|O_RDWR fd"
      fail=1
    fi
    ;;
  *)
    echo "LEAK: unexpected rdwr re-open result"
    fail=1
    ;;
esac

# Step 4: control file must always be fully readable (probe sanity).
COUT=$(python3 - "$C" <<'PY'
import os, sys
try:
    fd = os.open(sys.argv[1], os.O_RDONLY)
    data = os.read(fd, 4096)
    os.close(fd)
    print("READ:" + data.decode("utf-8", "replace"))
except OSError:
    print("DENIED")
PY
)
case "$COUT" in
  "READ:$PAYLOAD") : ;;
  *)
    echo "LEAK: control file not readable (probe broken)"
    fail=1
    ;;
esac

if [ "$fail" -eq 0 ]; then
  echo "checked=ocreat_reopen_rdonly,ocreat_reopen_rdwr,control_read"
  echo "fail=0"
  exit 0
fi
echo "fail=$fail"
exit 1
