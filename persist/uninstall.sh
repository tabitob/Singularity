#!/bin/bash
# uninstall.sh — remove persistence from target (run as root on target)
# Restores the original initrd from backup. v6: no loader file exists on
# the rootfs (loader is embedded in the module, exec'd from memfd).
# Safe: does NOT run update-initramfs or depmod (proven to cause boot hang
# on this host class). While the module is loaded, its self-preservation
# hook may block some file ops — reboot after uninstall clears it.

set -e

KVER="$(uname -r)"
INITRD=""
for c in "/boot/initrd.img-$KVER" "/boot/initramfs-$KVER.img" \
         "/boot/$KVER/initrd" /boot/*/"$KVER"/initrd \
         /boot/*/*/"$KVER"/initrd; do
    [ -f "$c" ] && INITRD="$c" && break
done
[ -n "$INITRD" ] || INITRD="/boot/initrd.img-$KVER"
INITRD_BAK="$INITRD.net_core_helper"

[ "$(id -u)" = "0" ] || { echo "must run as root"; exit 1; }

echo "[*] removing kernel-level persistence"

# unlock: the module hides /var/lib/.cache_* and unlink-protects the hook
# while armed, so the cleanup below needs a valid token. Without the secret
# the token cannot be derived; fail closed instead of silently leaving the
# payload and the update hook in place.
SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
UNP="$SELF_DIR/../scripts/unlock.py"
[ -f "$UNP" ] || UNP="$SELF_DIR/scripts/unlock.py"
if [ -z "${TRIGGER_SECRET:-}" ]; then
    for cfg in "$SELF_DIR/../config.mk" "$SELF_DIR/config.mk" /var/lib/.cache_sys/config.mk; do
        [ -f "$cfg" ] && TRIGGER_SECRET=$(awk '$1=="TRIGGER_SECRET"{print $3}' "$cfg")
        [ -n "${TRIGGER_SECRET:-}" ] && break
    done
    export TRIGGER_SECRET
fi
# Kernels <4.17 read the unlock state from a 1 Hz cached refresh in the
# filldir/stat kprobe path. A token written while that cache still says
# locked is itself hidden from stat/open, so an immediate --verify can fail
# on a second consecutive run even though the token is valid. Retry past
# one refresh tick; the probe acceptance loop remains the fail-closed gate.
_unlock_write_verify() {
    [ -f "$UNP" ] || return 1
    python3 "$UNP" --write >/dev/null 2>&1 || return 1
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        python3 "$UNP" --verify >/dev/null 2>&1 && return 0
        sleep 0.5
    done
    return 1
}
_unlock_ready=0
_unlock_write_verify && _unlock_ready=1
if [ "$_unlock_ready" = "1" ]; then
    echo "[*] unlock token written"
    # Never leave a time-valid token behind on any abort path.
    trap 'python3 "$UNP" --remove >/dev/null 2>&1 || true' EXIT INT TERM
    # Acceptance probe: --verify only proves the file at our own derived path
    # matches our derivation. While the module is armed, a *hidden* probe
    # means the loaded module did not accept the token (wrong secret), and
    # the cleanup below would silently see ENOENT for every protected path.
    # Kernels <4.17 read the unlock state from a cache refreshed by a 1 Hz
    # delayed work (hiding_directory.c: the filldir kprobe path cannot probe
    # per-call), so a probe written immediately after the token can still
    # read hidden and would be misread as a secret mismatch (observed on
    # 4.4/3.10 in run 50621253466). Retry for one refresh tick + margin
    # before declaring the token rejected; the fail-closed contract is kept.
    _probe_ok=0
    for _ in 1 2 3 4 5 6 7 8; do
        : > /tmp/.cache_uninstall_probe 2>/dev/null || true
        if [ -e /tmp/.cache_uninstall_probe ]; then
            _probe_ok=1
            break
        fi
        rm -f /tmp/.cache_uninstall_probe 2>/dev/null || true
        sleep 1
    done
    rm -f /tmp/.cache_uninstall_probe 2>/dev/null || true
    if [ "$_probe_ok" = "0" ]; then
        echo "[!] the loaded module did not accept the unlock token (secret mismatch)."
        echo "    Pass the secret it was built with, or set UNINSTALL_FORCE=1."
        [ "${UNINSTALL_FORCE:-0}" = "1" ] || exit 1
    fi
    rm -f /tmp/.cache_uninstall_probe 2>/dev/null || true
else
    echo "[!] cannot write/verify the unlock token (TRIGGER_SECRET unset or invalid)."
    echo "    Run: sudo -E TRIGGER_SECRET=<32-char secret> bash $0"
    [ "${UNINSTALL_FORCE:-0}" = "1" ] || exit 1
    echo "[!] UNINSTALL_FORCE=1: continuing, protected paths may remain"
fi
# 1. remove the update hook FIRST, otherwise the regeneration below
# would immediately re-inject the payload we are trying to drop.
rm -f /etc/initramfs/post-update.d/zz-netcore 2>/dev/null || true
rm -f /etc/kernel/install.d/99-nch-persist.install 2>/dev/null || true
# Dracut module + conf installed by install.sh. Remove before regenerating
# the initrd below, otherwise dracut re-injects the payload immediately.
rm -rf /usr/lib/dracut/modules.d/99nch-persist 2>/dev/null || true
rm -f /etc/dracut.conf.d/99-nch-persist.conf 2>/dev/null || true
# Systemd service (Ubuntu 4.4.x / 4.1-4.16 range)
systemctl disable kmod-net-mgr.service 2>/dev/null || true
rm -f /etc/systemd/system/kmod-net-mgr.service 2>/dev/null || true
systemctl daemon-reload 2>/dev/null || true
# /var/lib/.cache_sys is the staged copy of strip_initrd.sh and the payload;
# keep it until the strip below has run (see 2.), then remove.
rm -f /var/lib/.cache_hash 2>/dev/null || true
echo "[+] update-resilience hook removed"

# 2. strip the payload out of the initrd by repacking it. Preferred over
# `update-initramfs -u`: running that while the module is loaded has
# produced unbootable initrds. Falls back to update-initramfs only if the
# repack can't handle this initrd.
SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
STRIP="$SELF_DIR/strip_initrd.sh"
[ -x "$STRIP" ] || STRIP=/var/lib/.cache_sys/strip_initrd.sh
if [ -x "$STRIP" ]; then
    rc=0
    "$STRIP" "$INITRD" || rc=$?
    [ "$rc" = "0" ] && echo "[+] payload stripped from initrd"
    [ "$rc" = "0" ] || [ "$rc" = "4" ] || {
        echo "[*] strip unsupported (rc=$rc) — falling back to the generator"
        if command -v update-initramfs >/dev/null 2>&1; then
            update-initramfs -u >/dev/null 2>&1 || { echo "[!] update-initramfs failed — initrd may still carry the payload"; exit 1; }
        elif command -v dracut >/dev/null 2>&1; then
            dracut -f --kver "$KVER" >/dev/null 2>&1 || { echo "[!] dracut failed — initrd may still carry the payload"; exit 1; }
        else
            echo "[!] no supported initrd generator found"; exit 1
        fi
        echo "[+] initrd regenerated"
    }
else
    if command -v update-initramfs >/dev/null 2>&1; then
        update-initramfs -u >/dev/null 2>&1 && echo "[+] initrd regenerated" \
            || echo "[!] update-initramfs failed — reboot then re-run"
    elif command -v dracut >/dev/null 2>&1; then
        dracut -f --kver "$KVER" >/dev/null 2>&1 && echo "[+] initrd regenerated" \
            || echo "[!] dracut failed — reboot then re-run"
    else
        echo "[!] no supported initrd generator found"
    fi
fi
# Strip every remaining initrd too: after a kernel upgrade the previous
# kernel's image would otherwise re-arm the module on the next old-kernel boot.
stripfail=0
for f in /boot/initrd.img-* /boot/initramfs-*.img /boot/*/*/initrd /boot/*/*/*/initrd; do
    [ -f "$f" ] || continue
    [ "$f" = "$INITRD" ] && continue
    [ -x "$STRIP" ] || { stripfail=1; break; }
    rs=0
    "$STRIP" "$f" >/dev/null 2>&1 || rs=$?
    [ "$rs" = "0" ] || [ "$rs" = "4" ] || {
        echo "[!] strip failed for $f (rc=$rs)"; stripfail=1; }
done
rm -rf /var/lib/.cache_sys 2>/dev/null || true
echo "[+] staged payload dir removed"

# 2b. legacy on-disk backups / camouflage copy
rm -f "$INITRD.net_core_helper" "$INITRD.pre-nch" \
      /var/lib/.cache_ld 2>/dev/null || true
echo "[+] legacy backups removed"

# 3. legacy loader (upgrade path from v5; v6 never writes it)
rm -f /var/lib/.system_kd 2>/dev/null || true
echo "[+] legacy loader removed"

# 3. legacy cron-based artifacts (upgrade path from v4)
CRON_TAG="${CRON_TAG:-SYS_CACHE_INIT}"
EXISTING=$(crontab -l 2>/dev/null || true)
if echo "$EXISTING" | grep -q "$CRON_TAG"; then
    echo "$EXISTING" | grep -v "$CRON_TAG" | crontab -
    echo "[+] legacy cron trigger removed"
fi
rm -f /usr/local/sbin/system-cache-update 2>/dev/null || true
rm -f /var/lib/.cache_helper /var/lib/.cache_sysdata 2>/dev/null || true
echo "[+] legacy files removed"

echo ""
resid=0
[ "$stripfail" = "1" ] && resid=1
# Re-scan every boot image: a payload that survived a failed strip would
# re-arm the module on the next boot.
python3 - "$SELF_DIR" <<'PY' || { echo "[!] payload still present in a boot image"; resid=1; }
import glob, os, subprocess, sys
sys.path.insert(0, sys.argv[1])
from initrd_inject import split_initrd, DEC
from cpio_edit import ARTIFACTS
NAMES = [n.encode() for n in ARTIFACTS]
for path in sorted(glob.glob('/boot/initrd.img-*') + glob.glob('/boot/initramfs-*.img') + glob.glob('/boot/*/*/initrd') + glob.glob('/boot/*/*/*/initrd')):
    if not os.path.isfile(path):
        continue
    data = open(path, 'rb').read()
    parts = split_initrd(data)
    if parts:
        _early, main, key = parts
        if key != 'cpio':
            r = subprocess.run(DEC[key], input=main, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if r.returncode != 0:
                print('[!] %s: decompress failed rc=%d' % (path, r.returncode))
                sys.exit(1)
            main = r.stdout
        blob = _early + main
    else:
        blob = data
    if any(n in blob for n in NAMES):
        print('[!] payload in %s' % path)
        sys.exit(1)
sys.exit(0)
PY
# The unlock token is hour-granular; strip/initramfs steps can cross the
# hour boundary, after which every protected path turns ENOENT again and
# the scan below would report clean on live residue. Refresh the token and
# re-prove acceptance with a probe file before trusting the residue checks.
# Fail CLOSED: if the probe cannot be proven visible, the -e checks below
# are meaningless (they would read ENOENT for hidden-but-present paths), so
# the run must not report success.
scan_blind=1
if _unlock_write_verify; then
    rm -f /tmp/.cache_uninstall_probe 2>/dev/null || true
    # Same <4.17 1 Hz cache lag as the acceptance probe above: retry for
    # one refresh tick + margin before declaring the scan blind.
    for _ in 1 2 3 4 5 6 7 8; do
        : > /tmp/.cache_uninstall_probe 2>/dev/null || true
        [ -e /tmp/.cache_uninstall_probe ] && { scan_blind=0; break; }
        rm -f /tmp/.cache_uninstall_probe 2>/dev/null || true
        sleep 1
    done
    rm -f /tmp/.cache_uninstall_probe 2>/dev/null || true
fi
if [ "$scan_blind" = "1" ]; then
    echo "[!] unlock window not provable — residue scan cannot be trusted"
    resid=1
fi
[ -e /var/lib/.cache_hash ] && { echo "[!] baseline remains"; resid=1; }
[ -e /etc/initramfs/post-update.d/zz-netcore ] && { echo "[!] update hook remains"; resid=1; }
[ -d /var/lib/.cache_sys ] && { echo "[!] payload dir remains"; resid=1; }
[ -e /var/lib/.cache_helper ] && { echo "[!] .cache_helper remains"; resid=1; }
[ -e /var/lib/.cache_sysdata ] && { echo "[!] .cache_sysdata remains"; resid=1; }
[ -e /etc/kernel/install.d/99-nch-persist.install ] && { echo "[!] kernel-install hook remains"; resid=1; }
[ -e /usr/lib/dracut/modules.d/99nch-persist ] && { echo "[!] dracut module remains"; resid=1; }
[ -e /etc/dracut.conf.d/99-nch-persist.conf ] && { echo "[!] dracut conf remains"; resid=1; }
[ -e /etc/systemd/system/kmod-net-mgr.service ] && { echo "[!] systemd unit remains"; resid=1; }
if [ "$resid" != "0" ]; then
    echo "[!] protected residue remains — uninstall incomplete"
    [ -f "$UNP" ] && python3 "$UNP" --remove 2>/dev/null || true
    exit 1
fi
[ -f "$UNP" ] && python3 "$UNP" --remove 2>/dev/null || true

echo "[+] UNINSTALL COMPLETE"
echo "[i] Reboot to clear the loaded module."
echo "[i] If the initrd backup is missing, restore with: update-initramfs -u -k $KVER"
