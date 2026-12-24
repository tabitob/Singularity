#!/bin/bash
# Probe: hidden service ports must not be exposed in procfs network tables.
set -u
fail=0
leak() { echo "LEAK: $*"; fail=1; }

C2_PORT="${C2_PORT:-8443}"
CANARY_PORT="${CANARY_PORT:-19999}"
p1=$(printf '%04X' "$C2_PORT")
p2=$(printf '%04X' "$CANARY_PORT")

for f in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; do
    [ -r "$f" ] || continue
    if grep -Eqi ":$p1([[:space:]]|$)|:$p2([[:space:]]|$)" "$f" 2>/dev/null; then
        leak "hidden port visible in $f"
    fi
done

for f in /proc/net/nf_conntrack /proc/net/ip_conntrack; do
    [ -r "$f" ] || continue
    if grep -Eqi "dport=$C2_PORT|sport=$C2_PORT|dport=$CANARY_PORT|sport=$CANARY_PORT|net_core_helper|singularity" "$f" 2>/dev/null; then
        leak "hidden connection visible in $f"
    fi
done

echo "checked=tcp,tcp6,udp,udp6,conntrack ports=$C2_PORT,$CANARY_PORT"
echo "fail=$fail"
exit "$fail"
