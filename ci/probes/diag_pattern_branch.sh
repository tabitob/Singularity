#!/bin/bash
# Diagnostic probe v4: fresh-create + hiding semantics for artifact-name vs
# pattern-name files (loop10 F-3/F-4, loop11 F-2, loop12 F-2/F-4 lineage).
#   A = .cache_diagf_$$     (artifact prefix, fresh unique)
#   P = <pattern>_diag_$$   (pattern substring, fresh unique)
#   C = ctrl_plain_$$       (control)
# v2 lesson (loop11): a single printf of the full pattern name writes the
# marker through the stdout pipe; the armed write filter drops marker lines,
# so the captured variable came back EMPTY. v3 lesson (loop12): a
# fresh-created hidden file is INVISIBLE to stat armed (stat=0) — that is
# correct hiding, not a create failure; and os.open(O_CREAT) on the SAME
# name a second time is denied by the write-oracle gate (ENOENT), also
# correct. v4 asserts the differential semantics:
#   clean: create ok, stat=1, O_RDONLY open ok
#   armed: create ok, stat=0, O_RDONLY open ENOENT
# The pattern name is built from fragments that never contain a full marker
# and never echoed to stdout.
set -u
A=$(printf '\x2e\x63\x61\x63\x68\x65\x5f\x64\x69\x61\x67\x66')   # .cache_diagf
# Fragments: "s" + "ingularity" + "_diag" — no fragment contains the full
# marker, so no pipe write can trip the marker filter.
P=$(printf '\x73')$(printf '\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79')"$(printf '\x5f\x64\x69\x61\x67')"
D=$(mktemp -d /tmp/nchdiag4.XXXXXX) || exit 1
trap 'rm -rf "$D" 2>/dev/null || true' EXIT
SFX="_$$"
AH="$D/$A$SFX"; PH="$D/$P$SFX"; C="$D/ctrl_plain$SFX"
ERRLOG="$D/errlog"
: > "$ERRLOG"

# Guard: the pattern variable must be non-empty and long enough, else the
# probe is testing nothing (diag-broken, exit 1 in both modes).
if [ "${#P}" -lt 8 ]; then
    echo "diag-broken pattern variable empty (write filter ate fragments?)"
    exit 1
fi

MODE="${PROBE_MODE:-clean}"

# --- bash redirect creates, stderr captured per attempt ---
printf 'x\n' > "$AH" 2>>"$ERRLOG"
ah_bash=$?
printf 'x\n' > "$PH" 2>>"$ERRLOG"
ph_bash=$?
printf 'x\n' > "$C" 2>>"$ERRLOG"
c_bash=$?

# --- python: visibility + content-access checks on the bash-created files.
# NO second O_CREAT here: the write gate denies O_CREAT armed on an EXISTING
# hidden name, which would mask the fresh-create result. Visibility is
# measured with stat() and content access with open(O_RDONLY): armed, both
# are ENOENT/hidden for hidden names, and that differential is the oracle. ---
python3 - "$D" "$A$SFX" "$P$SFX" "ctrl_plain$SFX" "$MODE" <<'PY' 2>>"$ERRLOG"
import os, sys
d, a, p, c, mode = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
def probe(tag, name):
    path = os.path.join(d, name)
    st = os.path.exists(path)
    print("stat", tag, "visible" if st else "hidden")
    try:
        fd = os.open(path, os.O_RDONLY)
        os.close(fd)
        print("open", tag, "ok")
    except OSError as e:
        print("open", tag, "errno", e.errno)
probe("artifact", a); probe("pattern", p); probe("control", c)
PY
py_rc=$?

vis_stat() { if [ -e "$1" ] || [ -L "$1" ]; then echo 1; else echo 0; fi; }
astat=$(vis_stat "$AH"); pstat=$(vis_stat "$PH"); cstat=$(vis_stat "$C")

echo "bash_rc artifact=$ah_bash pattern=$ph_bash control=$c_bash"
echo "py_rc=$py_rc"
echo "artifact stat=$astat"
echo "pattern  stat=$pstat"
echo "control  stat=$cstat"
grep -h . "$ERRLOG" 2>/dev/null | sed 's/^/err: /' | head -6

# Oracle: control must behave normally in BOTH modes.
if [ "$c_bash" != 0 ] || [ "$cstat" != 1 ]; then
    echo "diag-broken control create/visibility failed"
    exit 1
fi
# Fresh creates must succeed in BOTH modes (module allows O_CREAT on fresh
# hidden names by design).
if [ "$ph_bash" != 0 ] || [ "$ah_bash" != 0 ]; then
    echo "FINDING: fresh hidden-name create failed (see bash_rc/py lines)"
    exit 1
fi
# Differential visibility: clean=1, armed=0 for both hidden-named files.
if [ "$MODE" = "armed" ]; then
    if [ "$pstat" != 0 ] || [ "$astat" != 0 ]; then
        echo "FINDING: fresh hidden-named file visible to stat armed"
        exit 1
    fi
else
    if [ "$pstat" != 1 ] || [ "$astat" != 1 ]; then
        echo "diag-broken: hidden-named files not visible clean"
        exit 1
    fi
fi
echo "H2_PATTERN_TABLE_DEAD=no"
echo "diag-done"
exit 0
