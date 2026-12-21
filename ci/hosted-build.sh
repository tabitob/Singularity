#!/usr/bin/env bash
# Layer 1 on GitHub-hosted Ubuntu: build the current-kernel release + basic static checks.
set -euo pipefail
cd "$(dirname "$0")/.."

sudo apt-get update -qq
sudo apt-get install -yq --no-install-recommends build-essential linux-headers-generic python3

kdir=$(ls -d /usr/src/linux-headers-*-generic 2>/dev/null | sort -V | tail -1)
[ -n "$kdir" ] && [ -f "$kdir/Makefile" ] || { echo "no generic headers found" >&2; exit 1; }
kver=$(basename "$kdir" | sed 's/^linux-headers-//')

bash ci/prepare-config.sh config.mk
bash -n ci/*.sh ci/probes/*.sh lab/vm-setup.sh test/*.sh test/matrix/battery.sh
python3 -m py_compile scripts/*.py persist/*.py server/*.py ci/agentic/*.py
bash test/polymorphism_test.sh
python3 ci/agentic/harness.py --mode dry-run --artifacts /tmp/agentic-dryrun >/dev/null

make release TARGET_KVER="$kver" KDIR="$kdir" RELEASE_ALLOW_DEFAULT=1

test -s net_core_helper.ko
for f in dist/blob.bin dist/stager dist/loader dist/c2_session.py; do
    [ -s "$f" ] || { echo "missing artifact: $f" >&2; exit 1; }
done
file net_core_helper.ko dist/stager dist/loader
rm -f config.mk
