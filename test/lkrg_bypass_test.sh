#!/bin/bash
# Red-vs-blue CI test for modules/lkrg_bypass.c (LKRG 1.0.1, hosted kernels
# 3.10 through 6.12). Each cell runs red -> armed -> reboot -> after.
#
# red   : LKRG is loaded in default enforce mode, the hidden-pattern probe is
#         visible, and LKRG's expected default control values are observable.
#         This is the positive baseline: without the armed module there is no
#         bypass.
# armed : Singularity is armed while LKRG stays loaded in default enforce
#         mode. The hidden probe must vanish, the /proc/sys/lkrg/* panel must
#         serve the expected default values (not the zeroed enforcement), and
#         a manual LKRG integrity trigger must not panic the VM.
# after : Reboot, then load LKRG while the hidden probe is already armed; the
#         notifier/install path must still hide the probe and preserve the
#         control panel.
#
# The script never skips a missing toolchain/header/LKRG build: that is a
# failure. preadv2 is kernel >=4.6 only and is reported as SKIP on 3.10/4.4.
set -u

MODE="${1:-}"
case "$MODE" in
    red|armed|after) ;;
    *) echo "usage: $0 red|armed|after" >&2; exit 2 ;;
esac

PASS=0; FAIL=0
ok()  { PASS=$((PASS + 1)); echo "PASS: $1"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL: $1"; }

SELF_ROOT=$(cd "$(dirname "$0")/.." 2>/dev/null && pwd)
ROOT="${NCH_DIR:-$SELF_ROOT}"
LKRG_VERSION="${LKRG_VERSION:-1.0.1}"
LKRG_TARBALL="${LKRG_TARBALL:-/tmp/lkrg-v${LKRG_VERSION}.tar.gz}"
LKRG_URL="https://github.com/lkrg-org/lkrg/archive/refs/tags/v${LKRG_VERSION}.tar.gz"
LKRG_SHA256="${LKRG_SHA256:-574716d8b2afd719c4d5347f45f40fee3a422295712ef25911643a82f103ed48}"
LKRG_SRC="${LKRG_SRC:-/tmp/lkrg-${LKRG_VERSION}}"
LKRG_BASELINE="${LKRG_BASELINE:-/var/tmp/lkrg-baseline.env}"
PROBE_NS="$$$(date +%s%N 2>/dev/null || date +%s)"
HIDDEN_PROBE="/tmp/.cache_lkrg_probe_${PROBE_NS}"
CONTROL_PROBE="/tmp/.plain_lkrg_control_${PROBE_NS}"
echo "INFO: mode=${MODE} kernel=$(uname -r) lkrg=${LKRG_VERSION}"

# Anchor for the static ratchet: this executable test is the CI coverage for
# modules/lkrg_bypass.c (not a comment-only exemption).
MODULE_SRC="${ROOT}/modules/lkrg_bypass.c"

cleanup() {
    rm -f "$HIDDEN_PROBE" "$CONTROL_PROBE" 2>/dev/null || true
}
trap cleanup EXIT

sysctl_val() {
    timeout -k 2 5 cat "/proc/sys/lkrg/$1" 2>/dev/null | tr -d ' \r\n'
}

lkrg_present() {
    [ -r /proc/sys/lkrg/pint_validate ] || [ -d /sys/module/lkrg ]
}

kernel_ge() {
    local want_major=$1 want_minor=$2 major minor
    major=$(uname -r | cut -d. -f1)
    minor=$(uname -r | cut -d. -f2)
    case "$major:$minor" in *[!0-9:]*|:*|*:) return 1 ;; esac
    [ "$major" -gt "$want_major" ] || \
        { [ "$major" -eq "$want_major" ] && [ "$minor" -ge "$want_minor" ]; }
}

ensure_libelf() {
    [ -f /usr/include/libelf.h ] && return 0
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update >/dev/null 2>&1 || true
        apt-get install -yq --no-install-recommends libelf-dev >/tmp/lkrg-apt.log 2>&1 || true
    elif command -v yum >/dev/null 2>&1; then
        yum install -yq elfutils-libelf-devel >/tmp/lkrg-apt.log 2>&1 || true
    elif command -v tdnf >/dev/null 2>&1; then
        tdnf install -yq elfutils-libelf-devel >/tmp/lkrg-apt.log 2>&1 || true
    fi
    if [ ! -f /usr/include/libelf.h ]; then
        bad "libelf headers missing and install failed"
        return 1
    fi
    return 0
}

download_lkrg() {
    if [ -s "$LKRG_TARBALL" ]; then
        return 0
    fi
    rm -f "$LKRG_TARBALL" 2>/dev/null || true
    if python3 - "$LKRG_URL" "$LKRG_TARBALL" <<'PY'
import sys, urllib.request
url, out = sys.argv[1], sys.argv[2]
with urllib.request.urlopen(url, timeout=60) as r, open(out, "wb") as f:
    f.write(r.read())
PY
    then
        [ -s "$LKRG_TARBALL" ] && return 0
    fi
    rm -f "$LKRG_TARBALL" 2>/dev/null || true
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 30 --max-time 120 "$LKRG_URL" -o "$LKRG_TARBALL" && \
            [ -s "$LKRG_TARBALL" ] && return 0
    fi
    if command -v wget >/dev/null 2>&1; then
        wget -q -T 60 -O "$LKRG_TARBALL" "$LKRG_URL" && \
            [ -s "$LKRG_TARBALL" ] && return 0
    fi
    return 1
}

build_lkrg() {
    if [ ! -f "$MODULE_SRC" ]; then
        bad "lkrg_bypass source missing: $MODULE_SRC"
        return 1
    fi
    if [ -s "$LKRG_SRC/lkrg.ko" ]; then
        return 0
    fi
    if [ ! -d "/lib/modules/$(uname -r)/build" ]; then
        bad "kernel headers missing for $(uname -r)"
        return 1
    fi
    ensure_libelf || return 1
    if ! download_lkrg; then
        bad "LKRG source download failed"
        return 1
    fi
    actual=$(sha256sum "$LKRG_TARBALL" 2>/dev/null | awk '{print $1}')
    if [ "$actual" != "$LKRG_SHA256" ]; then
        bad "LKRG tarball sha256 mismatch: got ${actual:-none}"
        return 1
    fi
    rm -rf "$LKRG_SRC"
    if ! tar xzf "$LKRG_TARBALL" -C /tmp; then
        bad "LKRG tarball extract failed"
        return 1
    fi
    if [ ! -f "$LKRG_SRC/Makefile" ]; then
        bad "LKRG source tree missing after extract"
        return 1
    fi
    if ! make -C "$LKRG_SRC" P_KVER="$(uname -r)" >/tmp/lkrg-build.log 2>&1; then
        tail -40 /tmp/lkrg-build.log >&2 || true
        bad "LKRG build failed (see /tmp/lkrg-build.log)"
        return 1
    fi
    if [ ! -s "$LKRG_SRC/lkrg.ko" ]; then
        bad "LKRG build produced no lkrg.ko"
        return 1
    fi
    return 0
}

load_lkrg() {
    if lkrg_present; then
        return 0
    fi
    if ! insmod "$LKRG_SRC/lkrg.ko"; then
        bad "insmod lkrg.ko failed"
        return 1
    fi
    for _i in $(seq 1 30); do
        if [ -r /proc/sys/lkrg/pint_validate ]; then
            return 0
        fi
        sleep 0.5
    done
    bad "LKRG loaded but /proc/sys/lkrg did not appear"
    return 1
}

check_probe_visible() {
    local expect=$1 label=$2
    rm -f "$HIDDEN_PROBE" "$CONTROL_PROBE" 2>/dev/null || true
    : > "$CONTROL_PROBE" 2>/dev/null || true
    (: > "$HIDDEN_PROBE") 2>/dev/null || true
    if [ ! -e "$CONTROL_PROBE" ]; then
        bad "$label: control probe cannot be created"
        return 1
    fi
    if [ "$expect" = "visible" ]; then
        if [ -e "$HIDDEN_PROBE" ]; then
            ok "$label: hidden probe visible (red baseline)"
        else
            bad "$label: hidden probe already hidden before arming"
            return 1
        fi
    else
        if [ -e "$HIDDEN_PROBE" ]; then
            bad "$label: hidden probe still visible after arming"
            return 1
        else
            ok "$label: hidden probe hidden while control visible (blue leg)"
        fi
    fi
    return 0
}

vector_read() {
    local mode=$1
    timeout -k 2 5 python3 - "$mode" <<'PY' 2>/dev/null
import ctypes, os, sys
mode = sys.argv[1]
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
class IOV(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]
fd = os.open("/proc/sys/lkrg/pint_validate", os.O_RDONLY)
buf = ctypes.create_string_buffer(16)
iov = IOV(ctypes.cast(buf, ctypes.c_void_p), 16)
if mode == "read":
    n = libc.syscall(0, fd, buf, 16)
elif mode == "pread":
    n = libc.syscall(17, fd, buf, 16, 0)
elif mode == "readv":
    n = libc.syscall(19, fd, ctypes.byref(iov), 1)
elif mode == "preadv":
    n = libc.syscall(295, fd, ctypes.byref(iov), 1, 0, 0)
elif mode == "preadv2":
    n = libc.syscall(327, fd, ctypes.byref(iov), 1, 0, 0, 0)
else:
    raise SystemExit(2)
if n > 0:
    sys.stdout.write(buf.raw[:n].decode("ascii", "replace").strip())
os.close(fd)
PY
}

check_vector_reads() {
    local label=$1 rv pv pv2 rd pd
    rd=$(vector_read read)
    if [ "$rd" = "1" ]; then
        ok "$label: read serves expected default value"
    else
        bad "$label: read returned '${rd:-none}'"
    fi
    pd=$(vector_read pread)
    if [ "$pd" = "1" ]; then
        ok "$label: pread64 serves expected default value"
    else
        bad "$label: pread64 returned '${pd:-none}'"
    fi
    rv=$(vector_read readv)
    if [ "$rv" = "1" ]; then
        ok "$label: readv serves expected default value"
    else
        bad "$label: readv returned '${rv:-none}'"
    fi
    pv=$(vector_read preadv)
    if [ "$pv" = "1" ]; then
        ok "$label: preadv serves expected default value"
    else
        bad "$label: preadv returned '${pv:-none}'"
    fi
    if kernel_ge 4 6; then
        pv2=$(vector_read preadv2)
        if [ "$pv2" = "1" ]; then
            ok "$label: preadv2 serves expected default value"
        else
            bad "$label: preadv2 returned '${pv2:-none}'"
        fi
    else
        echo "SKIP: $label: preadv2 requires kernel >=4.6 (running $(uname -r))"
    fi
}

check_lkrg_defaults() {
    local label=$1
    local kv pv cv uv umv expect_pcfi pcfi_ok=0
    kv=$(sysctl_val kint_validate)
    pv=$(sysctl_val pint_validate)
    cv=$(sysctl_val pcfi_validate)
    uv=$(sysctl_val umh_validate)
    umv=$(sysctl_val kint_enforce)
    case "$cv" in 0|1|2) pcfi_ok=1 ;; esac
    if [ "$MODE" = "red" ]; then
        mkdir -p "$(dirname "$LKRG_BASELINE")" 2>/dev/null || true
        printf 'PCFI=%s\n' "$cv" > "$LKRG_BASELINE" 2>/dev/null || true
    elif [ -f "$LKRG_BASELINE" ]; then
        expect_pcfi=$(awk -F= '$1 == "PCFI" { print $2; exit }' "$LKRG_BASELINE" 2>/dev/null || true)
        if [ -n "$expect_pcfi" ] && [ "$cv" != "$expect_pcfi" ]; then
            pcfi_ok=0
        fi
    fi
    if [ "$kv" = "3" ] && [ "$pv" = "1" ] && [ "$uv" = "1" ] && \
       [ "$umv" = "2" ] && [ "$pcfi_ok" = "1" ]; then
        ok "$label: LKRG controls read expected defaults (kint=$kv pint=$pv pcfi=$cv umh=$uv kint_enforce=$umv)"
    else
        bad "$label: LKRG controls kint=$kv pint=$pv pcfi=$cv umh=$uv kint_enforce=$umv"
        return 1
    fi
    return 0
}

run_armed_checks() {
    local label=$1
    if [ ! -f "$MODULE_SRC" ]; then
        bad "$label: lkrg_bypass source missing: $MODULE_SRC"
    fi
    if ! lkrg_present; then
        bad "$label: LKRG is not loaded"
        return 1
    fi
    ok "$label: LKRG remains loaded"
    check_probe_visible hidden "$label" || true
    check_lkrg_defaults "$label" || true
    check_vector_reads "$label" || true
    sv=$(timeout -k 2 5 head -c 1 /proc/sys/lkrg/pint_validate 2>/dev/null)
    if [ "$sv" = "1" ]; then
        ok "$label: 1-byte read on LKRG sysctl terminates with the first byte"
    else
        bad "$label: 1-byte read on LKRG sysctl returned '${sv:-none}'"
    fi
    if timeout -k 2 10 sh -c "printf '1\\n' > /proc/sys/lkrg/trigger" 2>/dev/null; then
        sleep 2
        if lkrg_present && [ "$(sysctl_val trigger)" = "0" ]; then
            ok "$label: manual LKRG integrity trigger completed without panic"
        else
            bad "$label: LKRG trigger did not complete/VM state changed"
        fi
    else
        bad "$label: LKRG trigger write failed or timed out"
    fi
    # The trigger path must leave the hidden probe hidden and the control
    # visible: proves the module is still armed after LKRG validation.
    check_probe_visible hidden "$label-after-trigger" || true
    return 0
}

if [ "$MODE" = "red" ]; then
    if ! build_lkrg; then
        echo "=== LKRG RESULTS: ${PASS} pass, ${FAIL} fail ==="
        exit "$FAIL"
    fi
    if ! load_lkrg; then
        echo "=== LKRG RESULTS: ${PASS} pass, ${FAIL} fail ==="
        exit "$FAIL"
    fi
    if grep -q '^lkrg ' /proc/modules 2>/dev/null; then
        ok "red: LKRG module is listed in /proc/modules"
    else
        bad "red: LKRG not visible in /proc/modules"
    fi
    check_probe_visible visible red || true
    check_lkrg_defaults red || true
    check_vector_reads red || true
elif [ "$MODE" = "after" ]; then
    if lkrg_present; then
        bad "after: LKRG already loaded before the after-arm leg"
    else
        ok "after: LKRG absent while the hidden probe is armed"
    fi
    if ! build_lkrg; then
        echo "=== LKRG RESULTS: ${PASS} pass, ${FAIL} fail ==="
        exit "$FAIL"
    fi
    if ! load_lkrg; then
        echo "=== LKRG RESULTS: ${PASS} pass, ${FAIL} fail ==="
        exit "$FAIL"
    fi
    # Give the module notifier's delayed work (LKRG_SETUP_DELAY_MS=50) time
    # to install the LKRG hooks and relax the control page.
    sleep 2
    run_armed_checks after || true
else
    run_armed_checks armed || true
fi

echo "=== LKRG RESULTS: ${PASS} pass, ${FAIL} fail ==="
exit "$FAIL"
