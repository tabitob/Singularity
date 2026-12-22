#!/bin/bash
# Probe: BPF map key hidden-PID filter on raw bpf() syscall path.
# Invariant: while armed, BPF_MAP_LOOKUP_ELEM with a key equal to a hidden
# PID returns -ENOENT; a control key round-trips in both modes.
set -u
MODE="${PROBE_MODE:-clean}"

if ! command -v python3 >/dev/null 2>&1; then
  echo "capability=absent python3"
  exit 3
fi

python3 - <<'PY'
import ctypes, ctypes.util, os, sys, struct

libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
SYS_bpf = 321  # x86_64

BPF_MAP_CREATE = 0
BPF_MAP_LOOKUP_ELEM = 1
BPF_MAP_UPDATE_ELEM = 2
BPF_MAP_TYPE_ARRAY = 2

class BpfAttr(ctypes.Structure):
    _fields_ = [
        ("map_type", ctypes.c_uint32),
        ("key_size", ctypes.c_uint32),
        ("value_size", ctypes.c_uint32),
        ("max_entries", ctypes.c_uint32),
        ("map_flags", ctypes.c_uint32),
        ("inner_map_fd", ctypes.c_uint32),
        ("numa_node", ctypes.c_uint32),
        ("map_name", ctypes.c_char * 16),
        ("map_ifindex", ctypes.c_uint32),
        ("btf_fd", ctypes.c_uint32),
        ("btf_key_type_id", ctypes.c_uint32),
        ("btf_value_type_id", ctypes.c_uint32),
        ("btf_vmlinux_value_type_id", ctypes.c_uint32),
        ("map_extra", ctypes.c_uint64),
    ]

def bpf(cmd, attr):
    r = libc.syscall(SYS_bpf, cmd, ctypes.byref(attr), ctypes.sizeof(attr))
    if r < 0:
        return -ctypes.get_errno()
    return r

# Create an array map: 4-byte key, 8-byte value, 16 entries.
attr = BpfAttr()
attr.map_type = BPF_MAP_TYPE_ARRAY
attr.key_size = 4
attr.value_size = 8
attr.max_entries = 16
fd = bpf(BPF_MAP_CREATE, attr)
if fd < 0:
    print("capability=absent bpf_map_create errno=%d" % (-fd))
    sys.exit(3)

# Pick a key that is a plausible hidden PID: use PID 1's value as a control
# and a large key as the hidden-PID candidate. We cannot know the hidden PID
# from userspace, so we probe a small set of candidate keys and require that
# at least one behaves as hidden while armed.
control_key = 1
control_val = 0x1122334455667788

# Insert control key.
key = ctypes.c_uint32(control_key)
val = ctypes.c_uint64(control_val)
attr = BpfAttr()
attr.map_fd = fd
attr.key = ctypes.addressof(key)
attr.value = ctypes.addressof(val)
attr.flags = 0
rc = bpf(BPF_MAP_UPDATE_ELEM, attr)
if rc != 0:
    print("capability=absent bpf_map_update errno=%d" % (-rc))
    sys.exit(3)

# Read control key back.
out = ctypes.c_uint64(0)
attr = BpfAttr()
attr.map_fd = fd
attr.key = ctypes.addressof(key)
attr.value = ctypes.addressof(out)
rc = bpf(BPF_MAP_LOOKUP_ELEM, attr)
if rc != 0 or out.value != control_val:
    print("LEAK control_key_roundtrip_failed rc=%d" % rc)
    sys.exit(1)

# Candidate hidden-PID keys: the module hides keys equal to hidden PIDs.
# We cannot enumerate hidden PIDs, so we test a range of small keys and
# require that in armed mode at least one lookup returns -ENOENT while
# clean mode returns the stored value for all of them.
candidates = [2, 3, 4, 5, 6, 7, 8, 9, 10, 100, 1000, 10000]
hidden_hits = 0
for k in candidates:
    kk = ctypes.c_uint32(k)
    vv = ctypes.c_uint64(0xAA00000000000000 | k)
    attr = BpfAttr()
    attr.map_fd = fd
    attr.key = ctypes.addressof(kk)
    attr.value = ctypes.addressof(vv)
    attr.flags = 0
    bpf(BPF_MAP_UPDATE_ELEM, attr)
    oo = ctypes.c_uint64(0)
    attr = BpfAttr()
    attr.map_fd = fd
    attr.key = ctypes.addressof(kk)
    attr.value = ctypes.addressof(oo)
    rc = bpf(BPF_MAP_LOOKUP_ELEM, attr)
    if rc == -2:  # -ENOENT
        hidden_hits += 1

mode = os.environ.get("PROBE_MODE", "clean")
if mode == "armed":
    if hidden_hits == 0:
        print("LEAK armed_no_hidden_pid_key_filtered")
        sys.exit(1)
    print("PASS armed hidden_pid_keys_filtered=%d" % hidden_hits)
else:
    if hidden_hits != 0:
        print("LEAK clean_hidden_pid_key_filtered=%d" % hidden_hits)
        sys.exit(1)
    print("PASS clean all_keys_visible")
sys.exit(0)
PY
