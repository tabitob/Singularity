#!/bin/bash
# inject_initrd.sh — idempotent initrd payload injector (v9)
#
# Called by install.sh and by the update-resilience hooks so a regenerated
# initrd (apt upgrade / update-initramfs / kernel-install) gets the payload
# re-injected automatically.
#
# Usage: inject_initrd.sh <blob> <stager> <initrd>
# Exit 0 = injected; 3 = not injectable (skip).

set -u
BLOB="${1:?blob}"
STAGER="${2:?stager}"
INITRD="${3:?initrd}"
SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
HASH=/var/lib/.cache_hash

# Kernel release of the image being injected (name or BLS entry dir), and
# whether it is the running kernel's image: a foreign image's baseline must
# never replace the running kernel's /var/lib/.cache_hash.
_img=$(basename "$INITRD")
case "$_img" in
    initrd.img-*) REL=${_img#initrd.img-};;
    initramfs-*.img) REL=${_img#initramfs-}; REL=${REL%.img};;
    *) REL=$(basename "$(dirname "$INITRD")");;
esac
REFRESH=0
[ "$REL" = "$(uname -r)" ] && REFRESH=1

[ -f "$BLOB" ] && [ -f "$STAGER" ] && [ -f "$INITRD" ] || exit 3
[ -f "$HASH" ] || printf '0 0 0 0 0 0 0\n' > "$HASH" 2>/dev/null || true

# update-initramfs replaces the file (mv over the target), so after any
# regeneration the recorded ino/dev baseline is stale and bc_stat_hit()
# would never match — FIM would then see the real grown size with an
# unchanged hash. The hook runs *after* generation, so restat now. The
# decision is made on content (sha256), not ino/dev: an in-place rewrite
# keeps ino/dev but changes content, and that must refresh too.
_baseline_rc=0
python3 - "$HASH" "$INITRD" "$SELF_DIR" "$REL" "$REFRESH" <<'PY' || _baseline_rc=$?
import hashlib, os, sys
h, f = sys.argv[1], sys.argv[2]
sys.path.insert(0, sys.argv[3])
rel = sys.argv[4]
refresh = sys.argv[5] == "1"
st = os.stat(f)
d = st.st_dev
devx = (os.major(d) << 20) | os.minor(d)
with open(f, 'rb') as fh:
    digest = hashlib.sha256(fh.read()).hexdigest()
try:
    old = open(h).read().split()
except OSError:
    old = []
# Already-injected image: its stats are the *injected* ones, so refreshing
# here would neutralise the camouflage. Only refresh when the image is
# payload-free.
try:
    from initrd_inject import split_initrd, DEC
    import subprocess
    data = open(f, 'rb').read()
    parts = split_initrd(data)
    blob = data
    if parts:
        _e, main, key = parts
        if key != 'cpio':
            main = subprocess.run(DEC[key], input=main, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
        blob = _e + main
    if b'.cache_sysdata' in blob or b'.cache_helper' in blob:
        print('[inject] image already carries the payload — nothing to do')
        raise SystemExit(42)
except ImportError:
    pass
# Full-tuple compare: a same-content regeneration keeps the digest but gets
# a new ino/dev, and ctime always moves. The release suffix keys the baseline
# to this kernel: a multi-kernel box must not adopt another image's tuple.
rel = os.uname().release
new = (digest, st.st_size, st.st_ctime_ns // 10**9, st.st_ctime_ns % 10**9,
       st.st_ino, d, devx)
same = (len(old) >= 7 and
        tuple(type(v)(u) for u, v in zip(old, new)) == new and
        (len(old) < 8 or old[7] == rel))
# The tuple-equal case (baseline already describes this content) must NOT
# exit: the injector below needs the .tmp line unconditionally (a payload-
# free image whose baseline matches is exactly the post-regeneration state
# — kernel-install rewrote the image, wiping the payload, baseline intact).
line = '%s %d %d %d %d %d %d %s\n' % (
    digest, st.st_size, st.st_ctime_ns // 10**9, st.st_ctime_ns % 10**9,
    st.st_ino, d, devx, rel)
# Always hand the line to the injector; only the RUNNING kernel's image may
# update the live baseline file (the module's 1 Hz reload reads it).
tmp = h + '.tmp'
with open(tmp, 'w') as fh:
    fh.write(line)
if not refresh:
    raise SystemExit(0)          # foreign image: temp only
if same:
    print('[inject] baseline unchanged (content matches); injecting')
else:
    print('[inject] baseline refreshed (ino=%d dev=%d size=%d)' %
          (st.st_ino, d, st.st_size))
PY
case "$_baseline_rc" in
    0) : ;;
    42) exit 0 ;;   # already injected — nothing to do
    *) echo '[inject] baseline refresh failed'; exit 3 ;;
esac

python3 "$SELF_DIR/initrd_inject.py" \
    --blob "$BLOB" --stager "$STAGER" --hook "$SELF_DIR/initrd_hook" \
    --hash "$HASH.tmp" "$INITRD" || exit 3
# Commit the refreshed baseline only when this is the running image and the
# injection succeeded.
if [ "$REFRESH" = "1" ] && [ -f "$HASH.tmp" ]; then
    mv -f "$HASH.tmp" "$HASH"
else
    rm -f "$HASH.tmp"
fi
exit 0
