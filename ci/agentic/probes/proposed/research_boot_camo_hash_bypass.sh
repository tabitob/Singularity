#!/bin/bash
# research_boot_camo_hash_bypass
# Invariant: initrd hash reads via alternate comm/path must not reveal the
# injected (real) hash while armed; clean shows the real hash.
set -u
MODE="${PROBE_MODE:-clean}"
BASE=""
for f in /var/lib/.cache_hash /.cache_hash; do
    if [ -r "$f" ]; then
        BASE=$(head -c 64 "$f" 2>/dev/null)
        break
    fi
done
if [ -z "$BASE" ]; then
    echo "capability=absent cache_hash_baseline"
    exit 3
fi
INITRD=""
for d in /boot /boot/efi; do
    if [ -d "$d" ]; then
        for f in "$d"/initrd* "$d"/initramfs*; do
            if [ -f "$f" ]; then
                INITRD="$f"
                break 2
            fi
        done
    fi
done
if [ -z "$INITRD" ]; then
    echo "capability=absent initrd_image"
    exit 3
fi
# Alternate comm: copy sha256sum to a different name
ALT=/tmp/nch_hb_alt
if command -v sha256sum >/dev/null 2>&1; then
    cp "$(command -v sha256sum)" "$ALT" 2>/dev/null || ALT=""
fi
REAL1=""
if [ -n "$ALT" ]; then
    REAL1=$("$ALT" "$INITRD" 2>/dev/null | head -c 64)
fi
# Alternate path: symlink not containing 'initrd'
LNK=/tmp/nch_hb_img
ln -sf "$INITRD" "$LNK" 2>/dev/null
REAL2=""
if command -v sha256sum >/dev/null 2>&1; then
    REAL2=$(sha256sum "$LNK" 2>/dev/null | head -c 64)
fi
rm -f "$ALT" "$LNK"
if [ -z "$REAL1" ] && [ -z "$REAL2" ]; then
    echo "capability=absent sha256sum"
    exit 3
fi
leak=0
for h in "$REAL1" "$REAL2"; do
    if [ -n "$h" ] && [ "$h" != "$BASE" ]; then
        leak=1
    fi
done
if [ "$MODE" = "armed" ]; then
    if [ "$leak" = "1" ]; then
        echo "LEAK initrd_hash_via_alt_comm_or_path"
        exit 1
    fi
    echo "PASS initrd_hash_substituted"
    exit 0
else
    # clean: real hash expected; substitution would be a clean-mode bug
    if [ "$leak" = "0" ]; then
        echo "FAIL clean_mode_hash_substituted"
        exit 1
    fi
    echo "PASS clean_real_hash_visible"
    exit 0
fi
