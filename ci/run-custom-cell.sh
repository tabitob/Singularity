#!/usr/bin/env bash
# Provision a client kernel cell and run the requested suite.
#
# Usage: ci/run-custom-cell.sh CELL SUITE KERNEL DESCRIPTOR_JSON [MODULE_BUNDLE]
#
# Descriptor kinds:
#   distro-package  install kernel_pkg/headers_pkg from the base image repos
#   uploaded-bundle boot vmlinuz + initrd extracted from a kernel bundle
# The guest is verified with `uname -r == KERNEL` before any test runs.
set -euo pipefail

CELL="${1:?usage: run-custom-cell.sh CELL SUITE KERNEL DESCRIPTOR_JSON [MODULE_BUNDLE]}"
SUITE="${2:-all}"
KERNEL="${3:?missing kernel}"
DESC="${4:?missing descriptor}"
MODULE_BUNDLE="${5:-}"
REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
LABROOT="${LABROOT:-/var/lib/vm-lab}"
IMGDIR="${LABROOT}/images"
LAB_SETUP="${LAB_SETUP:-${REPO_ROOT}/lab/vm-setup.sh}"
DIR="${LABROOT}/lab${CELL}"
KEY="${LABROOT}/id_ed25519"
HOST_ART="${CI_ARTIFACTS_HOST:-${REPO_ROOT}/ci-artifacts-host}"
export LABROOT

die() { echo "ERROR: $*" >&2; exit 1; }
[ -f "$DESC" ] || die "descriptor missing: $DESC"

# Hosted runners start as an unprivileged user.  The base-cell wrapper
# installs the QEMU toolchain and prepares /var/lib/vm-lab, but the custom
# cell path is also called directly by matrix-armed-hosted.yml, so do the
# same setup here (kernel-gate.yml may have done it already; checks are
# idempotent).
SUDO=""
[ "$(id -u)" -eq 0 ] || SUDO="sudo"
if ! command -v qemu-system-x86_64 >/dev/null 2>&1 || \
   ! command -v qemu-img >/dev/null 2>&1 || \
   ! command -v genisoimage >/dev/null 2>&1 || \
   ! command -v wget >/dev/null 2>&1 || \
   ! command -v ssh >/dev/null 2>&1; then
    $SUDO bash "$REPO_ROOT/ci/apt-update.sh"
    $SUDO apt-get install -yq --no-install-recommends \
        qemu-system-x86 qemu-utils genisoimage wget openssh-client python3
fi
$SUDO mkdir -p "$LABROOT"
$SUDO chown -R "$(id -u):$(id -g)" "$LABROOT"
if [ -e /dev/kvm ] && [ ! -r /dev/kvm ]; then
    $SUDO chmod 666 /dev/kvm 2>/dev/null || true
fi
if [ -e /dev/kvm ] && [ -r /dev/kvm ]; then
    export QEMU_ACCEL="${QEMU_ACCEL:-kvm}"
else
    export QEMU_ACCEL="${QEMU_ACCEL:-tcg}"
fi
echo "runner accelerator: $QEMU_ACCEL"

# Descriptor fields (unit-separated; python keeps the shell parsing trivial).
IFS=$'\x1f' read -r KIND BASE_IMAGE DISTRO KERNEL_PKG HEADERS_PKG ARCH BUNDLE_SHA PACKAGE_VERSION HEADERS_COMMON_PKG MODULES_PKG < <(
python3 - "$DESC" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
def s(k):
    v = d.get(k, "")
    return str(v).replace("\x1f", " ").replace("\n", " ")
print("\x1f".join(s(k) for k in (
    "kind", "base_image", "distro", "kernel_pkg", "headers_pkg", "arch",
    "bundle_sha256", "package_version", "headers_common_pkg", "modules_pkg")))
PY
)
KIND="${KIND:-distro-package}"
BASE_IMAGE="${BASE_IMAGE:-base.qcow2}"
ARCH="${ARCH:-x86_64}"
PACKAGE_VERSION="${PACKAGE_VERSION:-}"
HEADERS_COMMON_PKG="${HEADERS_COMMON_PKG:-}"
MODULES_PKG="${MODULES_PKG:-}"
case "$ARCH" in x86_64|amd64) ;; *) die "unsupported arch for QEMU cell: $ARCH" ;; esac

mkdir -p "$IMGDIR" "$LABROOT"
bash "$LAB_SETUP" key

image_url() {
    case "$1" in
        base.qcow2) echo "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-generic-amd64.qcow2" ;;
        ubuntu-24.04.qcow2) echo "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img" ;;
        ubuntu-22.04.qcow2) echo "https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img" ;;
        ubuntu-20.04.qcow2) echo "https://cloud-images.ubuntu.com/focal/current/focal-server-cloudimg-amd64.img" ;;
        ubuntu-16.04.qcow2) echo "https://cloud-images.ubuntu.com/releases/xenial/release/ubuntu-16.04-server-cloudimg-amd64-disk1.img" ;;
        debian-11.qcow2) echo "https://cloud.debian.org/images/cloud/bullseye/latest/debian-11-generic-amd64.qcow2" ;;
        trixie.qcow2) echo "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2" ;;
        centos-7.qcow2) echo "https://cloud.centos.org/centos/7/images/CentOS-7-x86_64-GenericCloud-2009.qcow2" ;;
        *) return 1 ;;
    esac
}

if [ ! -s "$IMGDIR/$BASE_IMAGE" ]; then
    url=$(image_url "$BASE_IMAGE") || die "unknown base image: $BASE_IMAGE"
    echo "[*] downloading base image $BASE_IMAGE"
    wget -q -O "$IMGDIR/$BASE_IMAGE.tmp" "$url" || { rm -f "$IMGDIR/$BASE_IMAGE.tmp"; die "image download failed"; }
    mv "$IMGDIR/$BASE_IMAGE.tmp" "$IMGDIR/$BASE_IMAGE"
fi

# Pick a deterministic, non-colliding port for this custom cell.
PORT=$(python3 - "$CELL" <<'PY'
import sys, zlib
print(2500 + (zlib.crc32(sys.argv[1].encode()) % 3000))
PY
)
while grep -qxF "$PORT" "${LABROOT}"/lab*/port 2>/dev/null; do
    PORT=$((PORT + 1))
done

rm -rf "$DIR"
mkdir -p "$DIR/seed"
qemu-img create -f qcow2 -b "$IMGDIR/$BASE_IMAGE" -F qcow2 "$DIR/disk.qcow2" 20G >/dev/null

cat > "$DIR/seed/user-data" <<'UD'
#cloud-config
users:
  - name: lab
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      __PUBKEY__
ssh_pwauth: false
runcmd:
  - [ touch, /var/lib/.lab-ready ]
UD
sed -i "s|__PUBKEY__|$(awk '{print $1" "$2}' "$KEY.pub")|" "$DIR/seed/user-data"
printf "instance-id: %s\nlocal-hostname: %s\n" "$CELL" "$CELL" > "$DIR/seed/meta-data"
( cd "$DIR/seed" && genisoimage -quiet -output ../seed.iso -volid cidata -joliet -rock user-data meta-data )

cat > "$DIR/cell.env" <<EOF
PORT=$PORT
BASE=$BASE_IMAGE
DISTRO=${DISTRO:-debian}
BUS=virtio
EOF
echo "$PORT" > "$DIR/port"
printf '#!/bin/bash\nexec true\n' > "$DIR/run.sh"
chmod +x "$DIR/run.sh"

SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o ServerAliveInterval=15 -o ServerAliveCountMax=60 -i "$KEY" -p "$PORT")
vmrun() { ssh "${SSH_OPTS[@]}" lab@127.0.0.1 "$@"; }

wait_ssh() {
    local i
    for i in $(seq 1 180); do
        vmrun true 2>/dev/null && return 0
        sleep 2
    done
    return 1
}

reboot_guest() {
    local old new i ok=0
    old=$(vmrun 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null | tr -d '\r')
    [ -n "$old" ] || die "cannot read boot_id"
    vmrun 'sudo -n sync; sudo -n /sbin/reboot -f || sudo -n /usr/sbin/reboot -f || sudo -n /bin/systemctl reboot --force || sudo -n /usr/bin/systemctl reboot --force' >/dev/null 2>&1 || true
    sleep 3
    for i in $(seq 1 180); do
        new=$(vmrun 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null | tr -d '\r' || true)
        if [ -n "$new" ] && [ "$new" != "$old" ]; then ok=1; break; fi
        sleep 2
    done
    [ "$ok" = 1 ] || die "timeout waiting for reboot"
    wait_ssh || die "ssh did not return after reboot"
}

# For a custom-built kernel, extract the client-supplied boot artifacts before
# the first boot.  The base cloud rootfs still provides the userspace needed
# by the full battery.
if [ "$KIND" = "uploaded-bundle" ]; then
    if [ -z "${KERNEL_BUNDLE:-}" ] && [ -n "${CS_URL:-}" ]; then
        curl -fsS "$CS_URL/ci/kernel-bundle/$KERNEL" \
            -H "X-CS-Token: ${CS_CI_TOKEN:-}" -o "$DIR/kernel-bundle.tar.gz" \
            || die "failed to download kernel bundle"
        KERNEL_BUNDLE="$DIR/kernel-bundle.tar.gz"
    fi
    [ -n "${KERNEL_BUNDLE:-}" ] && [ -f "${KERNEL_BUNDLE}" ] || \
        die "uploaded-bundle descriptor requires KERNEL_BUNDLE (vmlinuz+initrd+modules)"
    if [ -n "${BUNDLE_SHA:-}" ]; then
        got_sha=$(sha256sum "$KERNEL_BUNDLE" | awk '{print $1}')
        [ "$got_sha" = "$BUNDLE_SHA" ] || die "kernel bundle sha256 mismatch"
    fi
    if tar tzf "$KERNEL_BUNDLE" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
        die "unsafe kernel bundle archive (absolute or .. path)"
    fi
    mkdir -p "$DIR/kb"
    tar --no-same-owner --no-same-permissions -xzf "$KERNEL_BUNDLE" -C "$DIR/kb"
    kimg=$(find "$DIR/kb" -maxdepth 2 -type f \( -name 'vmlinuz*' -o -name 'bzImage*' -o -name 'Image*' \) | head -1)
    kinit=$(find "$DIR/kb" -maxdepth 2 -type f \( -name 'initrd*' -o -name 'initramfs*' \) | head -1)
    [ -n "$kimg" ] && [ -n "$kinit" ] || die "kernel bundle lacks vmlinuz/initrd"
    cp "$kimg" "$DIR/vmlinuz"
    cp "$kinit" "$DIR/initrd"
    HDR_FILE="$DIR/kb/headers.tar.gz"
    [ -f "$HDR_FILE" ] || \
        die "uploaded-bundle requires headers.tar.gz (needed to build sysprobe/observer)"
    if tar tzf "$HDR_FILE" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
        die "unsafe headers archive (absolute or .. path)"
    fi
    hdr_list=$(tar tzf "$HDR_FILE")
    HDR_STRIP=""
    if printf '%s\n' "$hdr_list" | grep -Eq '^(\./)?Makefile$'; then
        HDR_STRIP=""
    elif printf '%s\n' "$hdr_list" | grep -Eq '^[^/]+/(\./)?Makefile$'; then
        HDR_STRIP="--strip-components=1"
    else
        die "headers.tar.gz lacks a top-level Makefile"
    fi
    if [ -f "$DIR/kb/append" ]; then
        cp "$DIR/kb/append" "$DIR/append"
    else
        printf 'root=/dev/vda console=ttyS0\n' > "$DIR/append"
    fi
fi

bash "$LAB_SETUP" boot "$CELL"
wait_ssh || die "ssh timeout for custom cell $CELL"
ready=0
for _ in $(seq 1 60); do
    if vmrun 'test -f /var/lib/.lab-ready' 2>/dev/null; then ready=1; break; fi
    sleep 5
done
[ "$ready" = 1 ] || die "cloud-init did not reach /var/lib/.lab-ready in $CELL"

if [ "$KIND" = "uploaded-bundle" ] && [ -f "$DIR/kb/headers.tar.gz" ]; then
    scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "$KEY" -P "$PORT" \
        "$DIR/kb/headers.tar.gz" lab@127.0.0.1:/tmp/kb-headers.tar.gz
    vmrun "sudo -n mkdir -p /usr/src/linux-headers-$KERNEL && sudo -n tar xzf /tmp/kb-headers.tar.gz $HDR_STRIP -C /usr/src/linux-headers-$KERNEL && sudo -n mkdir -p /lib/modules/$KERNEL && sudo -n ln -sfn /usr/src/linux-headers-$KERNEL /lib/modules/$KERNEL/build && sudo -n test -f /lib/modules/$KERNEL/build/Makefile" \
        || die "failed to install uploaded kernel headers"
fi

fetch_lp_deb() { # pkg version arch
    local pkg="$1" ver="$2" arch="$3"
    local f="${pkg}_${ver}_${arch}.deb"
    [ -s "$DIR/debs/$f" ] && return 0
    mkdir -p "$DIR/debs"
    if ! wget -q --timeout=60 --tries=3 -O "$DIR/debs/$f" \
        "https://launchpad.net/ubuntu/+archive/primary/+files/$f"; then
        rm -f "$DIR/debs/$f"
        return 1
    fi
    [ -s "$DIR/debs/$f" ]
}

install_launchpad_kernel_debs() {
    [ -n "$PACKAGE_VERSION" ] || return 1
    local headers_common="$HEADERS_COMMON_PKG"
    local modules_pkg="$MODULES_PKG"
    [ -n "$headers_common" ] || headers_common="linux-headers-${KERNEL%-generic}"
    [ -n "$modules_pkg" ] || modules_pkg="linux-modules-$KERNEL"
    echo "[*] apt lacks $KERNEL_PKG; fetching exact $PACKAGE_VERSION debs from Launchpad"
    fetch_lp_deb "$KERNEL_PKG" "$PACKAGE_VERSION" amd64 || return 1
    fetch_lp_deb "$HEADERS_PKG" "$PACKAGE_VERSION" amd64 || return 1
    fetch_lp_deb "$modules_pkg" "$PACKAGE_VERSION" amd64 || return 1
    fetch_lp_deb "$headers_common" "$PACKAGE_VERSION" all || return 1
    scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "$KEY" -P "$PORT" \
        "$DIR/debs/"*.deb lab@127.0.0.1:/tmp/ || return 1
    vmrun "sudo -n DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-install-recommends /tmp/*.deb" || return 1
    return 0
}

if [ "$KIND" = "distro-package" ]; then
    [ -n "$KERNEL_PKG" ] || die "distro-package descriptor lacks kernel_pkg"
    echo "[*] installing $KERNEL_PKG in $CELL"
    case "${DISTRO:-debian}" in
        centos|rhel)
            vmrun "sudo -n sed -i 's|^mirrorlist=|#mirrorlist=|; s|^#baseurl=http://mirror.centos.org|baseurl=http://vault.centos.org|' /etc/yum.repos.d/CentOS-*.repo || true" >/dev/null 2>&1 || true
            vmrun "sudo -n yum install -yq '$KERNEL_PKG' '${HEADERS_PKG:-$KERNEL_PKG}'" \
                || die "yum kernel install failed"
            vmrun "sudo -n grubby --set-default '/boot/vmlinuz-$KERNEL' || true" >/dev/null 2>&1 || true
            ;;
        *)
            if ! vmrun "sudo -n apt-get update -yq && sudo -n DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-install-recommends '$KERNEL_PKG' '${HEADERS_PKG:-$KERNEL_PKG}'"; then
                if ! install_launchpad_kernel_debs; then
                    vmrun "sudo -n sed -i -E 's|https?://([a-z0-9.-]*archive\\.ubuntu\\.com|security\\.ubuntu\\.com)/ubuntu|http://old-releases.ubuntu.com/ubuntu|g; s|https?://([a-z0-9.-]*)\\.debian\\.org/debian|http://archive.debian.org/debian|g' /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources 2>/dev/null || true" >/dev/null 2>&1 || true
                    vmrun "sudo -n apt-get -o Acquire::Check-Valid-Until=false update -yq && sudo -n DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Check-Valid-Until=false install -yq --no-install-recommends '$KERNEL_PKG' '${HEADERS_PKG:-$KERNEL_PKG}'" \
                        || die "apt kernel install failed"
                fi
            fi
            if [ "${DISTRO:-debian}" = ubuntu ]; then
                vmrun "grep -q '^GRUB_DEFAULT=' /etc/default/grub || echo 'GRUB_DEFAULT=0' | sudo -n tee -a /etc/default/grub" >/dev/null 2>&1 || true
                vmrun "sudo -n sed -i 's|^GRUB_DEFAULT=.*|GRUB_DEFAULT=\"Advanced options for Ubuntu>Ubuntu, with Linux $KERNEL\"|' /etc/default/grub" \
                    || die "failed to set GRUB_DEFAULT for $KERNEL"
            fi
            vmrun "sudo -n update-grub >/dev/null 2>&1 || true" || true
            ;;
    esac
    reboot_guest
fi

got=$(vmrun 'uname -r' | tr -d '\r')
if [ "$got" != "$KERNEL" ]; then
    die "guest kernel mismatch: got '$got', expected '$KERNEL'"
fi
echo "[+] cell $CELL booted exact kernel $got"

pid=$(cat "$DIR/qemu.pid" 2>/dev/null || true)
bash "$LAB_SETUP" stop "$CELL" >/dev/null 2>&1 || true
if [ -n "$pid" ]; then
    for _ in $(seq 1 40); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null || true
fi
if qemu-img snapshot -l "$DIR/disk.qcow2" 2>/dev/null | grep -qE '[[:space:]]ci-clean([[:space:]]|$)'; then
    sid=$(qemu-img snapshot -l "$DIR/disk.qcow2" | awk '$2=="ci-clean"{print $1; exit}')
    [ -n "$sid" ] && qemu-img snapshot -d "$sid" "$DIR/disk.qcow2" >/dev/null 2>&1 || true
fi
qemu-img snapshot -c ci-clean "$DIR/disk.qcow2"

export CI_SNAPSHOT=ci-clean
export CI_ARTIFACTS_HOST="$HOST_ART"
rm -rf "$HOST_ART"
mkdir -p "$HOST_ART"
if [ -n "$MODULE_BUNDLE" ]; then
    export PREBUILT_BUNDLE="$MODULE_BUNDLE"
fi
bash "$REPO_ROOT/ci/run-cell.sh" "$CELL" "$SUITE" "$KERNEL"
