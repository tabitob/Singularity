#!/bin/bash
# Runtime proof for the stage-1 seed -> anonymous-shmem stage-2 chainload.
# Runs as root on a clean guest.  It verifies:
#   * the seed LKM loads, its kthread loads stage-2 via init_module_from_file
#     (or the load_module fallback) without any init_module/finit_module
#     syscall after the seed load,
#   * __traceiter_module_load is suppressed for stage-2 (module_load trace
#     event absent while the seed's own event is allowed before the hook),
#   * stage-2 becomes armed, and stage-2 adopts/hides the seed from
#     /proc/modules, /sys/module, kallsyms and BTF.
set -u

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "PASS: $1"; }
bad() { FAIL=$((FAIL+1)); echo "FAIL: $1"; }

KVER=$(uname -r | cut -d. -f1-2)
if [ "$(printf '%s\n4.17\n' "$KVER" | sort -V | head -1)" != "4.17" ]; then
    ok "seed chainload n/a on <4.17 (no ftrace module_load hook)"
    echo "=== RESULTS: $PASS pass, $FAIL fail ==="
    exit 0
fi

ROOT=$(cd "$(dirname "$0")/.." && pwd)
NCH_DIR="${NCH_DIR:-$ROOT}"
SEED_KO="$NCH_DIR/dist/net_seed_helper.ko"
[ -s "$SEED_KO" ] || { bad "seed module missing: $SEED_KO"; echo "=== RESULTS: $PASS pass, $FAIL fail ==="; exit 1; }

TR=""
for d in /sys/kernel/tracing /sys/kernel/debug/tracing; do
    if [ -d "$d/events/module/module_load" ]; then TR="$d"; break; fi
done
[ -n "$TR" ] || { bad "tracefs module_load event unavailable"; echo "=== RESULTS: $PASS pass, $FAIL fail ==="; exit 1; }

NS=$(date +%s%N)
PROBE="/tmp/.cache_seed_probe_$NS"
CTRL="/tmp/seed_control_$NS"
CLEANED=0
cleanup() {
    [ "$CLEANED" = "1" ] && return
    CLEANED=1
    echo 0 > "$TR/events/module/module_load/enable" 2>/dev/null || true
    [ -e "$TR/events/syscalls/sys_enter_init_module/enable" ] && echo 0 > "$TR/events/syscalls/sys_enter_init_module/enable" 2>/dev/null || true
    [ -e "$TR/events/syscalls/sys_enter_finit_module/enable" ] && echo 0 > "$TR/events/syscalls/sys_enter_finit_module/enable" 2>/dev/null || true
    rm -f "$PROBE" "$CTRL" 2>/dev/null || true
}
trap cleanup EXIT

# Clean baseline: no module loaded/hidden, no taint.
if grep -qE '^(net_core_helper|net_seed_helper)[[:space:]]' /proc/modules 2>/dev/null; then
    bad "pre-flight: module already visible in /proc/modules"
fi
: > "$CTRL" 2>/dev/null || bad "pre-flight: cannot create control in /tmp"
: > "$PROBE" 2>/dev/null || true
if [ ! -e "$PROBE" ]; then
    bad "pre-flight: hidden probe already invisible (module armed before seed test)"
fi
rm -f "$PROBE" 2>/dev/null || true
if [ "$(cat /proc/sys/kernel/tainted 2>/dev/null)" != "0" ]; then
    bad "pre-flight: kernel already tainted ($(cat /proc/sys/kernel/tainted 2>/dev/null))"
fi

# Enable tracepoints before loading the seed.  Positive control: load the
# observer module first and prove its module_load event reaches the buffer;
# then clear and load the seed.  Stage-2 is loaded synchronously inside
# seed_init, so the trace after insmod contains only the seed's own module
# load/syscall plus anything stage-2 leaked.
echo 0 > "$TR/tracing_on" 2>/dev/null || true
echo > "$TR/trace" 2>/dev/null || true
echo 1 > "$TR/events/module/module_load/enable" 2>/dev/null || bad "cannot enable module_load tracepoint"
HAVE_SYS=0
if [ -e "$TR/events/syscalls/sys_enter_init_module/enable" ] && \
   [ -e "$TR/events/syscalls/sys_enter_finit_module/enable" ]; then
    if echo 1 > "$TR/events/syscalls/sys_enter_init_module/enable" 2>/dev/null && \
       echo 1 > "$TR/events/syscalls/sys_enter_finit_module/enable" 2>/dev/null; then
        HAVE_SYS=1
    fi
fi
echo 1 > "$TR/tracing_on" 2>/dev/null || true
OBS="$NCH_DIR/test/matrix/6.8/observer.ko"
if [ -f "$OBS" ]; then
    _obs_rc=0
    insmod "$OBS" >/dev/null 2>&1 || _obs_rc=$?
    sleep 0.2
    if [ "$_obs_rc" = "0" ] && grep -q 'observer' "$TR/trace" 2>/dev/null; then
        ok "tracepoint control: observer module_load visible"
    else
        bad "tracepoint control failed (insmod rc=$_obs_rc)"
    fi
    rmmod observer 2>/dev/null || true
    echo > "$TR/trace" 2>/dev/null || true
else
    bad "tracepoint control unavailable: observer.ko missing"
fi

IN=$(command -v insmod 2>/dev/null || echo /sbin/insmod)
if ! "$IN" "$SEED_KO" >/tmp/seed_insmod.log 2>&1; then
    bad "seed insmod failed: $(head -1 /tmp/seed_insmod.log 2>/dev/null)"
    dmesg 2>/dev/null | tail -20 | while IFS= read -r _l; do echo "  dmesg: $_l"; done
    dmesg 2>/dev/null | grep -iE 'net_seed|unknown symbol|disagrees|no symbol' | tail -8 | while IFS= read -r _l; do echo "  $_l"; done
    if command -v nm >/dev/null 2>&1; then
        for _s in $(nm -u "$SEED_KO" 2>/dev/null | awk '{print $NF}'); do
            grep -qE "[[:space:]]${_s}\$" /proc/kallsyms 2>/dev/null || echo "  missing-symbol $_s"
        done
        nm -u "$SEED_KO" 2>&1 | sed 's/^/  seed-undef /' | head -40
        if [ -f "$NCH_DIR/net_core_helper.ko" ]; then
            comm -23 <(nm -u "$SEED_KO" 2>/dev/null | awk '{print $NF}' | sort -u) \
                     <(nm -u "$NCH_DIR/net_core_helper.ko" 2>/dev/null | awk '{print $NF}' | sort -u) \
                | sed 's/^/  seed-only-undef /'
        fi
        modinfo "$SEED_KO" 2>&1 | grep -E 'vermagic|license|depends' | sed 's/^/  seed-modinfo /'
        modinfo "$NCH_DIR/net_core_helper.ko" 2>&1 | grep -E 'vermagic|license|depends' | sed 's/^/  root-modinfo /'
    fi
else
    ok "seed LKM loaded (module_load hook installed)"
fi

ARMED=0
i=0
while [ $i -lt 200 ]; do
    : 2>/dev/null > "$PROBE" || true
    if [ -e "$CTRL" ] && [ ! -e "$PROBE" ] && \
       [ ! -e /sys/module/net_core_helper ] && \
       [ ! -e /sys/module/net_seed_helper ] && \
       ! grep -qE '^(net_core_helper|net_seed_helper)[[:space:]]' /proc/modules 2>/dev/null; then
        ARMED=1
        break
    fi
    rm -f "$PROBE" 2>/dev/null || true
    sleep 0.1
    i=$((i + 1))
done
rm -f "$PROBE" 2>/dev/null || true

if [ "$ARMED" = "1" ]; then
    ok "stage-2 armed and both modules hidden from sysfs/probe"
else
    bad "stage-2 did not arm/hide within 20s (sysfs seed=$( [ -e /sys/module/net_seed_helper ] && echo present || echo absent ), core=$( [ -e /sys/module/net_core_helper ] && echo present || echo absent ))"
    dmesg 2>/dev/null | grep 'seed:' | tail -12 | while IFS= read -r _l; do echo "  $_l"; done
fi

# Probe hidden/control once more as the primary armed proof.
: 2>/dev/null > "$PROBE" || true
: 2>/dev/null > "$CTRL" || true
if [ -e "$CTRL" ] && [ ! -e "$PROBE" ]; then
    ok "hidden-pattern probe invisible while control visible"
else
    bad "hidden-pattern probe/control failed (probe=$( [ -e "$PROBE" ] && echo visible || echo hidden ), control=$( [ -e "$CTRL" ] && echo visible || echo missing ))"
fi
rm -f "$PROBE" "$CTRL" 2>/dev/null || true

# Stage-1 seed must be adopted/hidden too.
if ! grep -qE '^(net_core_helper|net_seed_helper)[[:space:]]' /proc/modules 2>/dev/null; then
    ok "stage-2 and seed absent from /proc/modules"
else
    bad "module row visible in /proc/modules"
    grep -E '^(net_core_helper|net_seed_helper)[[:space:]]' /proc/modules 2>/dev/null | head -4 | sed 's/^/  module-row /'
fi
if [ ! -e /sys/module/net_core_helper ] && [ ! -e /sys/module/net_seed_helper ]; then
    ok "stage-2 and seed absent from /sys/module"
else
    bad "sysfs module entry visible"
fi
if ! grep -qE 'nch_seed_module_self|net_seed_helper|net_core_helper' /proc/kallsyms 2>/dev/null; then
    ok "seed and stage-2 symbols absent from kallsyms"
else
    bad "kallsyms leaks seed/stage-2 symbols"
fi
if [ ! -e /sys/kernel/btf/net_core_helper ] && [ ! -e /sys/kernel/btf/net_seed_helper ]; then
    ok "stage-2 and seed BTF entries absent"
else
    bad "BTF entry visible"
fi
if [ "$(cat /proc/sys/kernel/tainted 2>/dev/null)" = "0" ]; then
    ok "taint reset to 0 after chainload"
else
    bad "taint=$(cat /proc/sys/kernel/tainted 2>/dev/null) after chainload"
fi
if ! dmesg 2>/dev/null | grep -q 'net_seed_helper'; then
    ok "seed name filtered from dmesg while armed"
else
    bad "dmesg leaks net_seed_helper: $(dmesg 2>/dev/null | grep 'net_seed_helper' | head -1)"
fi

# module_load tracepoint must not contain the stage-2 module name.
TRACE=$(cat "$TR/trace" 2>/dev/null || true)
if ! printf '%s\n' "$TRACE" | grep -q 'net_core_helper'; then
    ok "module_load tracepoint suppressed for stage-2"
else
    bad "module_load tracepoint leaked stage-2: $(printf '%s\n' "$TRACE" | grep 'net_core_helper' | head -1)"
fi
if [ "$HAVE_SYS" = "1" ]; then
    _msys=$(printf '%s\n' "$TRACE" | grep -cE 'sys_(enter_)?(init_module|finit_module)(\(|:)' || true)
    if [ "${_msys:-0}" -eq 1 ]; then
        ok "only seed insmod module syscall; stage-2 chainload adds none"
    else
        bad "module syscall count=${_msys:-0} (want 1: seed insmod only; trace_bytes=${#TRACE})"
        printf '%s\n' "$TRACE" | grep -v '^#' | head -8 | while IFS= read -r _l; do echo "  trace-line: $_l"; done
    fi
else
    bad "syscall tracepoints unavailable — no-syscall claim not exercised"
fi

rm -f /tmp/seed_insmod.log 2>/dev/null || true
cleanup
echo "=== RESULTS: $PASS pass, $FAIL fail ==="
[ "$FAIL" -eq 0 ] && echo "ALL_PASS ($PASS checks)" || echo "FAILED"
exit "$FAIL"
