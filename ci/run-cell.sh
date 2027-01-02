#!/usr/bin/env bash
# Self-hosted KVM runner: boot a snapshot-reverted lab cell, build in-guest,
# install persistence, reboot, and run the requested suite.
# Usage: ci/run-cell.sh CELL SUITE [TARGET_MINOR]
set -euo pipefail

CELL="${1:?usage: run-cell.sh CELL SUITE [TARGET_MINOR]}"
SUITE="${2:-all}"
TARGET="${3:-}"
REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
LAB_SETUP="${LAB_SETUP:-${REPO_ROOT}/lab/vm-setup.sh}"
LABROOT="${LABROOT:-/var/lib/vm-lab}"
KEY="${LABROOT}/id_ed25519"
DIR="${LABROOT}/lab${CELL}"
PORT_FILE="${DIR}/port"
SNAP="${CI_SNAPSHOT:-ci-clean}"

die() { echo "ERROR: $*" >&2; exit 1; }
[ -f "${DIR}/disk.qcow2" ] || die "cell ${CELL} missing at ${DIR}; create it with 'bash lab/vm-setup.sh cell ${CELL}'"
[ -f "${PORT_FILE}" ] || die "missing ${PORT_FILE}"
PORT=$(cat "${PORT_FILE}")
[ -f "${KEY}" ] || die "missing lab ssh key ${KEY}"
HOST_ART="${CI_ARTIFACTS_HOST:-${REPO_ROOT}/ci-artifacts-host}"
rm -f "${HOST_ART}/host-phases.jsonl"
SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o ServerAliveInterval=15 -o ServerAliveCountMax=60 -i "${KEY}" -p "${PORT}")
SCP_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "${KEY}" -P "${PORT}")

vmrun() { ssh "${SSH_OPTS[@]}" lab@127.0.0.1 "$@"; }
scp_to() { scp "${SCP_OPTS[@]}" "$1" "lab@127.0.0.1:$2"; }

# Prefer KVM when the host exposes it; run.sh falls back to TCG if unreadable.
export QEMU_ACCEL="${QEMU_ACCEL:-kvm}"

TMPDIR=$(mktemp -d)
collect_logs() {
    mkdir -p "${HOST_ART}"
    ssh "${SSH_OPTS[@]}" lab@127.0.0.1 \
        'cd /home/lab/ci-artifacts 2>/dev/null && tar czf - .' 2>/dev/null \
        | tar xzf - -C "${HOST_ART}" 2>/dev/null || true
}
cleanup() {
    collect_logs
    stop_cell
    rm -rf "${TMPDIR}"
}
trap cleanup EXIT

stop_cell() {
    local pid i
    pid=$(cat "${DIR}/qemu.pid" 2>/dev/null || true)
    bash "${LAB_SETUP}" stop "${CELL}" >/dev/null 2>&1 || true
    if [ -n "${pid}" ]; then
        for i in $(seq 1 40); do
            kill -0 "${pid}" 2>/dev/null || return 0
            sleep 0.5
        done
        kill -9 "${pid}" 2>/dev/null || true
    fi
    rm -f "${DIR}/qemu.pid"
}

wait_ssh() {
    local i
    for i in $(seq 1 180); do
        if vmrun true 2>/dev/null; then return 0; fi
        sleep 2
    done
    return 1
}

reboot_guest() {
    local old new i ok=0
    old=$(vmrun 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null | tr -d '\r')
    [ -n "${old}" ] || die "cannot read boot_id before reboot"
    # CentOS 7 (3.10) systemd 219 intermittently wedges mid-shutdown under
    # TCG contention (serial stops after a Stop job, no panic/hung-task
    # trace, 30m boot_id timeout). Sync explicitly, then force the reboot
    # syscall so persistence is tested without the userspace shutdown
    # transaction; fall back to systemctl for images without reboot -f.
    vmrun 'sudo -n sync; for fz in /usr/sbin/fsfreeze /sbin/fsfreeze /usr/sbin/xfs_freeze /sbin/xfs_freeze; do if [ -x "$fz" ] && timeout 5 sudo -n "$fz" -f / 2>/dev/null; then timeout 5 sudo -n "$fz" -u / 2>/dev/null || true; break; fi; done; sudo -n /sbin/reboot -f || sudo -n /usr/sbin/reboot -f || sudo -n /bin/systemctl reboot --force || sudo -n /usr/bin/systemctl reboot --force' >/dev/null 2>&1 || true
    sleep 3
    for i in $(seq 1 180); do
        new=$(vmrun 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null | tr -d '\r' || true)
        if [ -n "${new}" ] && [ "${new}" != "${old}" ]; then ok=1; break; fi
        sleep 2
    done
    [ "${ok}" = 1 ] || die "timeout waiting for guest reboot"
    wait_ssh || die "ssh did not come back after reboot"
    for i in $(seq 1 60); do
        vmrun 'test -f /home/lab/tk/config.mk' 2>/dev/null && break
        sleep 1
    done
    sleep 2
}

phase() {
    local name=$1 label=${2:-$1}
    echo "--- guest phase: ${name} (${label}) ---"
    set +e
    vmrun "LABEL='${label}' bash /home/lab/tk/ci/guest-run.sh '${name}'"
    local rc=$?
    set -e
    mkdir -p "${HOST_ART}"
    printf '{"phase":"%s","status":"%s","rc":%d}\n' \
        "$label" "$([ "$rc" -eq 0 ] && echo pass || echo fail)" "$rc" \
        >> "${HOST_ART}/host-phases.jsonl"
    return "$rc"
}

# Revert disk to the prepared baseline so every run starts unarmed and clean.
stop_cell
if [ "${SNAP}" != "none" ]; then
    if ! qemu-img snapshot -l "${DIR}/disk.qcow2" | grep -qE "[[:space:]]${SNAP}([[:space:]]|$)"; then
        die "snapshot '${SNAP}' missing on ${DIR}/disk.qcow2; run: bash ci/prepare-cell.sh ${CELL}"
    fi
    qemu-img snapshot -a "${SNAP}" "${DIR}/disk.qcow2"
fi

bash "${LAB_SETUP}" boot "${CELL}"
wait_ssh || die "timeout waiting for ssh in cell ${CELL}"

if [ -n "${TARGET}" ]; then
    guest_k=$(vmrun 'uname -r' | tr -d '\r')
    if [ "${guest_k}" != "${TARGET}" ] && [ "${guest_k#${TARGET}.}" = "${guest_k}" ]; then
        die "cell ${CELL} runs ${guest_k}, expected ${TARGET}"
    fi
fi

# Build a source archive respecting .gitignore (no large headers, no dist/).
(
    cd "${REPO_ROOT}"
    git ls-files -z -co --exclude-standard | tar --null -T - -czf "${TMPDIR}/src.tar.gz"
)
bash "${REPO_ROOT}/ci/prepare-config.sh" "${TMPDIR}/config.mk"

vmrun 'rm -rf /home/lab/tk /home/lab/ci-artifacts && mkdir -p /home/lab/tk /home/lab/ci-artifacts'
scp_to "${TMPDIR}/src.tar.gz" /home/lab/src.tar.gz
scp_to "${TMPDIR}/config.mk" /home/lab/config.mk
vmrun 'tar xzf /home/lab/src.tar.gz -C /home/lab/tk && mv /home/lab/config.mk /home/lab/tk/config.mk && chmod +x /home/lab/tk/ci/*.sh'

if [ -n "${PREBUILT_BUNDLE:-}" ]; then
    [ -f "${PREBUILT_BUNDLE}" ] || die "prebuilt bundle missing: ${PREBUILT_BUNDLE}"
    scp_to "${PREBUILT_BUNDLE}" /home/lab/prebuilt.tar.gz
    vmrun 'rm -rf /home/lab/prebuilt && mkdir -p /home/lab/prebuilt && tar xzf /home/lab/prebuilt.tar.gz -C /home/lab/prebuilt'
    vmrun 'cp /home/lab/prebuilt/module.ko /home/lab/tk/net_core_helper.ko && rm -rf /home/lab/tk/dist && cp -r /home/lab/prebuilt/dist /home/lab/tk/dist && cp /home/lab/prebuilt/config.mk /home/lab/tk/config.mk && chmod 600 /home/lab/tk/config.mk'
    phase build-prebuilt
else
    phase build
fi

case "${SUITE}" in
    all)
        phase seed seed
        reboot_guest
        phase battery battery-before
        phase c2 c2-before
        phase install
        reboot_guest
        phase e2e e2e-armed
        phase update update-armed
        phase regression regression-armed
        # Full battery against the armed-from-initrd module (persisted load
        # path, real C19 initrd strip). battery.sh's C19 strips initrds and
        # removes hooks while the module remains loaded; reboot first, then
        # prove the VM stays healthy with forensic commands after uninstall.
        phase battery battery-armed
        reboot_guest
        phase post-uninstall post-uninstall
        ;;
    battery)
        phase seed seed
        reboot_guest
        phase battery battery-before
        phase install
        reboot_guest
        phase regression regression-armed
        phase battery battery-armed
        reboot_guest
        phase post-uninstall post-uninstall
        ;;
    regression)
        phase install
        reboot_guest
        phase regression regression-armed
        ;;
    lkrg)
        phase lkrg lkrg
        reboot_guest
        phase lkrg-after lkrg-after
        ;;
    e2e)
        phase install
        reboot_guest
        phase e2e e2e-armed
        ;;
    update)
        phase install
        reboot_guest
        phase update update-armed
        ;;
    c2)
        phase c2 c2-before
        ;;
    seed)
        phase seed seed
        ;;
    *)
        die "unknown suite '${SUITE}' (all|battery|seed|e2e|update|c2|regression|lkrg)"
        ;;
esac

echo "CELL ${CELL} SUITE ${SUITE} PASS"
