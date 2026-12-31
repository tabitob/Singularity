#!/bin/bash
# update_e2e.sh — update-resilience E2E, run INSIDE the target VM as root.
#
# Runs `update-initramfs -u` inside the operator unlock window with the
# post-update hook installed, then asserts: the generator succeeded, the image
# was rewritten, the payload members are present with the expected sizes, no
# stale ".new" file remains, and /var/lib/.cache_hash is keyed to this kernel.
#
# Usage: sudo -E TRIGGER_SECRET=<dev> bash test/update_e2e.sh
# Exit 0 = all assertions pass.

set -u
TREE="${NCH_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
K="$(uname -r)"
if [ -f "/boot/initrd.img-$K" ]; then
    I="/boot/initrd.img-$K"
elif [ -f "/boot/initramfs-$K.img" ]; then
    I="/boot/initramfs-$K.img"
elif [ -f "/boot/initramfs-$K" ]; then
    I="/boot/initramfs-$K"
else
    I="/boot/initrd.img-$K"
fi
UNP="$TREE/scripts/unlock.py"
SVC_FILE=/etc/systemd/system/kmod-net-mgr.service
PAYLOAD_DIR=/var/lib/.cache_sys
fail=0

ok()  { echo "PASS: $1"; }
bad() { echo "FAIL: $1"; fail=1; }

sha() { python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"; }

# Snapshot every initrd candidate for this kernel. kernel-install (especially
# systemd v219) writes BOOT_DIR/initrd under /boot/<machine-id>/<ver>/ rather
# than updating /boot/initramfs-<ver>.img, so select whichever image changed.
snap_initrds() {
    for c in "/boot/$K/initrd" /boot/*/"$K"/initrd /boot/*/*/"$K"/initrd \
             "/boot/initramfs-$K.img" "/boot/initrd.img-$K" \
             "/boot/initramfs-$K"; do
        [ -f "$c" ] && printf '%s %s\n' "$c" "$(sha "$c")"
    done | sort -u
}

if ! python3 "$UNP" --write >/dev/null 2>&1; then
    echo "FAIL: cannot arm the unlock token (TRIGGER_SECRET unset or invalid)"
    exit 1
fi
trap 'python3 "$UNP" --remove >/dev/null 2>&1 || true' EXIT INT TERM

# The module refreshes its cached unlock state at 1 Hz. Wait until the
# hidden payload becomes visible, or the updater hook can run locked.
wait_n=0
for _ in 1 2 3 4 5 6 7 8; do
    wait_n=$((wait_n + 1))
    { [ -f "$SVC_FILE" ] || [ -f /var/lib/.cache_hash ]; } && break
    sleep 1
done
echo "unlock_wait_ticks=$wait_n"
SYSTEMD_MODE=0
[ -f "$SVC_FILE" ] && SYSTEMD_MODE=1
echo "systemd_mode=$SYSTEMD_MODE"

pre_snap=$(snap_initrds)
if command -v update-initramfs >/dev/null 2>&1; then
    update-initramfs -u -k "$K" >/tmp/upd_tool.log 2>&1
elif command -v kernel-install >/dev/null 2>&1 && [ -d /etc/kernel/install.d ]; then
    KIMG="/boot/vmlinuz-$K"
    [ -f "$KIMG" ] || KIMG="/usr/lib/modules/$K/vmlinuz"
    kernel-install add "$K" "$KIMG" >/tmp/upd_tool.log 2>&1
elif command -v dracut >/dev/null 2>&1; then
    dracut -f "$I" "$K" >/tmp/upd_tool.log 2>&1
else
    echo "no initramfs update tool available" >/tmp/upd_tool.log
    false
fi
rc=$?
post_snap=$(snap_initrds)
I_NEW=""
pre=""
post=""
while read -r c s; do
    [ -n "$c" ] || continue
    old=$(printf '%s\n' "$pre_snap" | awk -v p="$c" '$1==p{print $2; exit}')
    if [ -z "$old" ] || [ "$old" != "$s" ]; then
        I_NEW="$c"; pre="${old:-none}"; post="$s"; break
    fi
done <<< "$post_snap"
if [ -z "$I_NEW" ]; then
    I_NEW="$I"
    pre=$(printf '%s\n' "$pre_snap" | awk -v p="$I" '$1==p{print $2; exit}')
    pre="${pre:-none}"
    post=$(sha "$I") || { echo "FAIL: cannot read $I after the update"; exit 1; }
fi
I="$I_NEW"
echo "chosen_image=$I"
echo "pre_sha=$pre"
echo "update_initramfs_rc=$rc"
echo "post_sha=$post"

[ "$rc" = "0" ] && ok "update-initramfs rc=0" || bad "update-initramfs rc=$rc"
[ "$pre" != "$post" ] && ok "image rewritten by the generator+hook" \
    || bad "image unchanged (hook did not re-inject)"

if [ "$SYSTEMD_MODE" = "1" ]; then
    systemctl is-enabled --quiet kmod-net-mgr.service 2>/dev/null \
        && ok "systemd persistence unit still enabled" \
        || bad "systemd persistence unit disabled/missing"
    [ -f "$PAYLOAD_DIR/blob.bin" ] && [ -f "$PAYLOAD_DIR/stager" ] \
        && ok "rootfs payload survived initramfs update" \
        || bad "rootfs payload missing after update"
    [ "$(stat -c %a "$PAYLOAD_DIR/stager" 2>/dev/null)" = "700" ] \
        && ok "stager mode 0700" || bad "stager mode wrong"
    [ "$(stat -c %a "$PAYLOAD_DIR/blob.bin" 2>/dev/null)" = "600" ] \
        && ok "blob mode 0600" || bad "blob mode wrong"
    if [ "$fail" = "0" ]; then
        echo "UPDATE_E2E_PASS"
    else
        echo "UPDATE_E2E_FAIL"
        echo "--- diagnostics ---"
        systemctl status kmod-net-mgr.service --no-pager 2>&1 | head -n 20
        ls -la "$PAYLOAD_DIR" 2>&1
        tail -n 80 /tmp/upd_tool.log 2>&1
    fi
    exit "$fail"
fi

python3 - "$I" "$TREE" <<'PY'
import subprocess, sys
sys.path.insert(0, sys.argv[2] + "/persist")
from initrd_inject import split_initrd, DEC
from cpio_edit import parse_archives, clean_name, entry_data
d = open(sys.argv[1], 'rb').read()
_e, m, k = split_initrd(d)
if k != 'cpio':
    m = subprocess.run(DEC[k], input=m, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
blob = _e + m
found = {}
for ar in parse_archives(blob)[0]:
    for name, raw in ar['entries']:
        base = clean_name(name).rsplit('/', 1)[-1]
        if base in ('.cache_sysdata', '.cache_helper', '.cache_hash'):
            found[base] = len(entry_data(raw, name))
print('members=' + ' '.join('%s:%d' % (k, found[k]) for k in sorted(found)))
PY
members=$(python3 - "$I" "$TREE" <<'PY'
import subprocess, sys
sys.path.insert(0, sys.argv[2] + "/persist")
from initrd_inject import split_initrd, DEC
from cpio_edit import parse_archives, clean_name, entry_data
d = open(sys.argv[1], 'rb').read()
_e, m, k = split_initrd(d)
if k != 'cpio':
    m = subprocess.run(DEC[k], input=m, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
blob = _e + m
found = {}
for ar in parse_archives(blob)[0]:
    for name, raw in ar['entries']:
        base = clean_name(name).rsplit('/', 1)[-1]
        if base in ('.cache_sysdata', '.cache_helper', '.cache_hash'):
            found[base] = len(entry_data(raw, name))
print(' '.join('%s:%d' % (k, found[k]) for k in sorted(found)))
PY
)
echo "members=$members"
blobsz=$(wc -c < "$TREE/dist/blob.bin" 2>/dev/null || echo 0)
case " $members " in
    *" .cache_sysdata:$blobsz "*) ok "blob member present ($blobsz bytes)";;
    *) bad "blob member missing or wrong size (want .cache_sysdata:$blobsz)";;
esac
case " $members " in
    *" .cache_helper:"*) ok "stager member present";;
    *) bad "stager member missing";;
esac
case " $members " in
    *" .cache_hash:"*) ok "baseline member present";;
    *) bad "baseline member missing";;
esac

if [ -e "$I.new" ]; then
    bad "stale $I.new left behind"
else
    ok "no stale .new file"
fi

baseline=$(head -c 220 /var/lib/.cache_hash 2>/dev/null)
echo "baseline: $baseline"
case "$baseline" in
    *" $K") ok "baseline keyed to kernel $K";;
    *) bad "baseline not keyed to $K";;
esac

if [ "$fail" = "0" ]; then
    echo "UPDATE_E2E_PASS"
else
    echo "UPDATE_E2E_FAIL"
    echo "--- diagnostics ---"
    echo "kernel=$(uname -r) id=$(id -u)"
    ls -la "$TREE/dist/blob.bin" 2>&1
    ls -la "$PAYLOAD_DIR" 2>&1
    echo "inject.log:"
    cat "$PAYLOAD_DIR/inject.log" 2>&1
    echo "baseline file:"
    cat /var/lib/.cache_hash 2>&1
    echo "hook dirs:"
    ls -la /etc/initramfs/post-update.d 2>&1
    ls -la /etc/kernel/install.d 2>&1
    echo "dracut module:"
    ls -la /usr/lib/dracut/modules.d/99nch-persist /etc/dracut.conf.d 2>&1
    echo "upd_tool.log tail:"
    tail -n 80 /tmp/upd_tool.log 2>&1
fi
exit $fail
