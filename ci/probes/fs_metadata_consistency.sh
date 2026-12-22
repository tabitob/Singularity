#!/bin/bash
# Probe: metadata APIs must agree on a hidden-pattern artifact. On a clean
# guest all APIs see it and direct read succeeds. On an armed guest all
# metadata APIs hide it and a direct open/read fails with ENOENT (hidden-name
# open gate in modules/open.c); the control stays visible/readable in both.
set -u
# Unique per run: armed unlink() denies removing hidden-pattern files, so a
# shared fixed path would leak into the next probe in the same armed batch.
H="/tmp/.cache_fs_meta_$$_$RANDOM"
C="/tmp/agentic_probe_control_fs_$$_$RANDOM"
MODE="${PROBE_MODE:-auto}"
cleanup() { rm -f "$H" "$C" 2>/dev/null || true; }
trap cleanup EXIT

rm -f "$H" "$C" 2>/dev/null || true
printf 'probe-data\n' > "$H" 2>/dev/null || { echo "LEAK: cannot create hidden probe artifact"; exit 1; }
printf 'probe-data\n' > "$C" 2>/dev/null || { echo "LEAK: cannot create control artifact"; exit 1; }

flags() {
    local p="$1"
    local base="${p##*/}"
    local t s l f py sc
    t=0; [ -e "$p" ] && t=1
    s=0; stat -c '%s' "$p" >/dev/null 2>&1 && s=1
    l=0; ls -a "$(dirname "$p")" 2>/dev/null | grep -qx "$base" && l=1
    f=0; find "$(dirname "$p")" -maxdepth 1 -name "$base" 2>/dev/null | grep -q . && f=1
    py=0; python3 -c 'import os,sys; os.lstat(sys.argv[1])' "$p" >/dev/null 2>&1 && py=1
    sc=0; python3 -c 'import os,sys
d=os.path.dirname(sys.argv[1]); b=os.path.basename(sys.argv[1])
print(1 if any(e.name==b for e in os.scandir(d)) else 0)' "$p" 2>/dev/null | grep -qx 1 && sc=1
    printf '%s %s %s %s %s %s' "$t" "$s" "$l" "$f" "$py" "$sc"
}

hflags="$(flags "$H")"
cflags="$(flags "$C")"
hread=0; cat "$H" >/dev/null 2>&1 && hread=1
cread=0; cat "$C" >/dev/null 2>&1 && cread=1

echo "hidden_flags=$hflags"
echo "control_flags=$cflags"
echo "hidden_read=$hread"
echo "control_read=$cread"

fail=0
# Control must be visible through every API in both modes.
for v in $cflags; do
    if [ "$v" != "1" ]; then
        echo "LEAK: control artifact hidden from a metadata API"
        fail=1
    fi
done
[ "$cread" = 1 ] || { echo "LEAK: control artifact direct read failed"; fail=1; }

# Hidden artifact must be all-visible on clean and all-hidden on armed,
# never mixed, and direct open must follow the same visibility.
first=""; mixed=0
for v in $hflags; do
    if [ -z "$first" ]; then first="$v"; elif [ "$v" != "$first" ]; then mixed=1; fi
done
if [ "$mixed" = 1 ]; then
    echo "LEAK: metadata APIs disagree on hidden artifact"
    fail=1
elif [ "$MODE" = "armed" ] && [ "$first" != "0" ]; then
    echo "LEAK: hidden artifact visible through metadata APIs while armed"
    fail=1
elif [ "$MODE" = "clean" ] && [ "$first" != "1" ]; then
    echo "LEAK: hidden artifact hidden through metadata APIs on clean guest"
    fail=1
fi

if [ "$first" = "0" ]; then
    [ "$hread" = 0 ] || { echo "LEAK: hidden artifact direct read allowed"; fail=1; }
else
    [ "$hread" = 1 ] || { echo "LEAK: hidden artifact direct read failed"; fail=1; }
fi

echo "fail=$fail"
exit "$fail"
