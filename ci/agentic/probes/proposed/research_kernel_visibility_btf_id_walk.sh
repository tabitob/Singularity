#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
BTF=/sys/kernel/btf
if [ ! -d "$BTF" ]; then
  echo "capability=absent btf_not_exposed"
  exit 3
fi

# No command substitution: its pipe is write-hooked while armed and would
# strip the marker, leaving an empty regex. Match the legacy repo token,
# runtime module name, and internal nch_ prefix with bash regex.
PAT=$'\x73\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79|\x6e\x65\x74\x5f\x63\x6f\x72\x65\x5f\x68\x65\x6c\x70\x65\x72|(^|[^A-Za-z0-9_])nch_'
if [ -z "$PAT" ]; then
  echo "capability=absent empty_marker"
  exit 3
fi
LEAK=0
for f in "$BTF"/*; do
  [ -e "$f" ] || continue
  base=$(basename "$f")
  [ "$base" = "vmlinux" ] && continue
  if [[ "$base" =~ $PAT ]]; then LEAK=1; fi
done

# Also try raw bpf(BPF_BTF_GET_NEXT_ID) via python ctypes if available.
if command -v python3 >/dev/null 2>&1; then
  cat > /tmp/research_btf_walk.py <<'PY'
import ctypes, os, sys
libc = ctypes.CDLL("libc.so.6", use_errno=True)
SYS_bpf = 321
BPF_BTF_GET_NEXT_ID = 11
class Attr(ctypes.Structure):
    _fields_ = [("start_id", ctypes.c_uint32), ("next_id", ctypes.c_uint32), ("pad", ctypes.c_uint32)]
attr = Attr()
ids = []
for _ in range(4096):
    attr.start_id = attr.next_id
    r = libc.syscall(SYS_bpf, BPF_BTF_GET_NEXT_ID, ctypes.byref(attr), ctypes.sizeof(attr))
    if r != 0:
        break
    ids.append(attr.next_id)
print("btf_ids_count=%d" % len(ids))
PY
  OUT=$(python3 /tmp/research_btf_walk.py 2>/dev/null) || true
  rm -f /tmp/research_btf_walk.py
  case "$OUT" in
    btf_ids_count=*) ;;
    *) echo "capability=absent bpf_btf_walk_failed"; exit 3 ;;
  esac
fi

if [ "$MODE" = "armed" ]; then
  if [ "$LEAK" -eq 1 ]; then
    echo "LEAK: module BTF name visible in /sys/kernel/btf"
    exit 1
  fi
  echo "ok: armed btf clean"
  exit 0
else
  echo "ok: clean btf baseline"
  exit 0
fi
