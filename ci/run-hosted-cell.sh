#!/usr/bin/env bash
# GitHub-hosted runner wrapper: provision a single lab cell from a cloud image,
# prepare its baseline (no snapshot; the disposable runner is the snapshot),
# then run the requested suite through ci/run-cell.sh.
# Usage: ci/run-hosted-cell.sh CELL SUITE TARGET_MINOR
set -euo pipefail

CELL="${1:?usage: run-hosted-cell.sh CELL SUITE TARGET_MINOR}"
SUITE="${2:-all}"
TARGET="${3:?missing target kernel minor}"

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
LABROOT="${LABROOT:-/var/lib/vm-lab}"
export LABROOT QEMU_ACCEL="${QEMU_ACCEL:-kvm}"

cd "$REPO_ROOT"

sudo bash ci/apt-update.sh
sudo apt-get install -yq --no-install-recommends \
    qemu-system-x86 qemu-utils genisoimage wget openssh-client

sudo mkdir -p "$LABROOT"
sudo chown -R "$(id -u):$(id -g)" "$LABROOT"

# Hosted runners may expose /dev/kvm only to root; enable it when present.
if [ -e /dev/kvm ] && [ ! -r /dev/kvm ]; then
    sudo chmod 666 /dev/kvm 2>/dev/null || true
fi
if [ -e /dev/kvm ] && [ -r /dev/kvm ]; then
    export QEMU_ACCEL="${QEMU_ACCEL:-kvm}"
else
    export QEMU_ACCEL=tcg
fi
echo "runner accelerator: ${QEMU_ACCEL}"

bash lab/vm-setup.sh images "$CELL"
bash lab/vm-setup.sh cell "$CELL"

# Disposable runner: prepare once in place and run without snapshot revert/apply.
export CI_SNAPSHOT=none
bash ci/prepare-cell.sh "$CELL"
set +e
bash ci/run-cell.sh "$CELL" "$SUITE" "$TARGET"
rc=$?
set -e
if [ "$rc" -ne 0 ]; then
    serial="$LABROOT/lab$CELL/serial.log"
    echo "--- serial log errors (cell $CELL) ---"
    # Diagnostic only, never the verdict: the exit code comes from run-cell.sh.
    # "usercopy" is not a standalone error token — boot prints "Spectre V1 :
    # Mitigation: usercopy/swapgs barriers" — so require an exposure/attempt
    # message (KASAN and SLUB variants). Match RIP: 0010 only with an
    # address, not a header.
    grep -nE 'BUG:|Oops|RIP: 0010[^ ]|RIP: 0020[^ ]|general protection|Unable to handle|segfault|invalid opcode|KASAN|usercopy.*(exposure|attempt)|bc_try|hooks_write' "$serial" 2>/dev/null | tail -120 || true
    echo "--- serial log tail (cell $CELL) ---"
    tail -80 "$serial" 2>/dev/null || true
fi
exit "$rc"
