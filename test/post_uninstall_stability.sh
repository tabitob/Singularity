#!/bin/bash
# Post-uninstall stability after reboot.
#
# C19 in battery.sh proves uninstall strips persistence while the live module
# is still loaded, then C53 exercises forensic commands before reboot.  This
# phase runs after the reboot: the module must be gone (hidden-pattern probe
# visible), persistence artifacts must stay removed, and the same forensic
# commands must keep the VM healthy.
set -u
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); [ "${NCH_QUIET:-0}" = 1 ] || echo "PASS: $1"; }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); }

_ns=$(date +%s%N 2>/dev/null || date +%s)
_probe="/tmp/.cache_postuninstall_probe_$$$_ns"
_ctl="/tmp/plain_postuninstall_control_$$$_ns"
: > "$_ctl" 2>/dev/null || true
if [ -e "$_ctl" ]; then
    ok "post-uninstall control probe visible"
else
    bad "post-uninstall control probe missing (unexpected hiding)"
fi
rm -f "$_ctl" 2>/dev/null || true

: > "$_probe" 2>/dev/null || true
if [ -e "$_probe" ]; then
    ok "module absent after reboot (hidden-pattern probe visible)"
else
    bad "module still hiding after reboot (hidden-pattern probe invisible)"
fi
rm -f "$_probe" 2>/dev/null || true

for _p in /var/lib/.cache_sys /var/lib/.cache_hash /var/lib/.cache_helper \
          /var/lib/.cache_sysdata \
          /etc/initramfs/post-update.d/zz-netcore \
          /etc/kernel/install.d/99-nch-persist.install \
          /usr/lib/dracut/modules.d/99nch-persist \
          /etc/dracut.conf.d/99-nch-persist.conf \
          /etc/systemd/system/kmod-net-mgr.service; do
    if [ -e "$_p" ]; then
        bad "persistence artifact remains after uninstall: $_p"
    fi
done
ok "persistence paths absent after reboot"

_dmesg_before=$(sudo -n dmesg 2>/dev/null | grep -cE 'Oops: |kernel BUG at|WARNING: CPU:|possible circular|held lock|possible recursive|soft lockup|RCU stall|general protection|invalid opcode' || true)
_taint_before=$(python3 -c "import os;fd=os.open('/proc/sys/kernel/tainted',os.O_RDONLY);print(os.pread(fd,32,0).decode().strip());os.close(fd)" 2>/dev/null || true)

_run() {
    local _name="$1"; shift
    local _out _rc=0
    _out=$(timeout 20 "$@" 2>&1) || _rc=$?
    if [ "$_rc" -eq 0 ] && \
       ! printf '%s' "$_out" | grep -qE '!!!|Remnant|malformed|DONE truncated'; then
        ok "post-reboot $_name rc=0"
    else
        bad "post-reboot $_name rc=$_rc ($(printf '%s' "$_out" | head -c 160 | tr '\n' '|'))"
    fi
}

if command -v ss >/dev/null 2>&1; then
    _run "ss" ss
    _run "ss -antp" ss -antp
    _run "ss -tan" ss -tan
    _run "ss -tulpn" ss -tulpn
    _run "ss -xal" ss -xal
else
    bad "post-reboot ss missing — forensic test not exercised"
fi
_run "ps aux" ps aux
_run "proc-net" sh -c 'cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 /proc/net/unix /proc/net/sockstat /proc/net/sockstat6 >/dev/null 2>&1 || true'
for _tool in lsof netstat conntrack; do
    command -v "$_tool" >/dev/null 2>&1 || continue
    case "$_tool" in
        lsof) _run "lsof -i" lsof -i ;;
        netstat) _run "netstat -antp" netstat -antp ;;
        conntrack) _run "conntrack -L" conntrack -L ;;
    esac
done

_dmesg_after=$(sudo -n dmesg 2>/dev/null | grep -cE 'Oops: |kernel BUG at|WARNING: CPU:|possible circular|held lock|possible recursive|soft lockup|RCU stall|general protection|invalid opcode' || true)
_taint_after=$(python3 -c "import os;fd=os.open('/proc/sys/kernel/tainted',os.O_RDONLY);print(os.pread(fd,32,0).decode().strip());os.close(fd)" 2>/dev/null || true)
if [ "${_dmesg_after:-1}" = "${_dmesg_before:-0}" ] && [ "$_taint_after" = "$_taint_before" ]; then
    ok "post-reboot dmesg/taint unchanged ($_taint_after)"
else
    bad "post-reboot instability dmesg=${_dmesg_before:-?}->${_dmesg_after:-?} taint=${_taint_before:-?}->${_taint_after:-?}"
fi

echo "=== RESULTS: $PASS pass, $FAIL fail ==="
[ "$FAIL" -eq 0 ] && echo "ALL_PASS ($PASS checks)" || echo "FAILED"
exit "$FAIL"
