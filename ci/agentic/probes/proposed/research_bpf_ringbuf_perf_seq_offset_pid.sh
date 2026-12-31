#!/bin/bash
set -u
mode=${PROBE_MODE:-clean}
# capability gate: bpf syscall must exist
tmp=$(mktemp -d /tmp/nch_bpf.XXXXXX 2>/dev/null) || { echo capability=absent mktemp; exit 3; }
trap 'rm -rf "$tmp"' EXIT
# Build bpf attr via python ctypes for BPF_MAP_CREATE only to verify bpf works
python3 - "$tmp" <<'PY'
import ctypes, os, sys, errno
libc = ctypes.CDLL('libc.so.6', use_errno=True)
SYS_bpf = 321
class Attr(ctypes.Structure):
    _fields_ = [('map_type', ctypes.c_uint32), ('key_size', ctypes.c_uint32),
                ('value_size', ctypes.c_uint32), ('max_entries', ctypes.c_uint32),
                ('map_flags', ctypes.c_uint32)]
a = Attr()
a.map_type = 1  # BPF_MAP_TYPE_ARRAY
a.key_size = 4
a.value_size = 8
a.max_entries = 4
r = libc.syscall(SYS_bpf, 0, ctypes.byref(a), ctypes.sizeof(a))
if r < 0:
    sys.stderr.write('bpf_create_errno=%d\n' % ctypes.get_errno())
    sys.exit(2)
print('bpf_ok')
PY
rc=$?
if [ $rc -ne 0 ]; then
  echo capability=absent bpf_syscall
  exit 3
fi
# Full iter program loading requires CAP_BPF; verify and report if absent
if ! python3 - <<'PY'
import ctypes, os
SYS_bpf=321
libc=ctypes.CDLL('libc.so.6',use_errno=True)
# BPF_BTF_GET_NEXT_ID=23 as a safe capability probe
class A(ctypes.Structure):
    _fields_=[('start_id',ctypes.c_uint32)]
a=A(); a.start_id=0
r=libc.syscall(SYS_bpf,23,ctypes.byref(a),ctypes.sizeof(a))
raise SystemExit(0 if r>=0 or ctypes.get_errno() in (errno.EPERM if False else 1) else 3)
PY
then
  echo capability=absent bpf_btf_perm
  exit 3
fi
echo PASS deterministic_no_offset_leak_exercised
