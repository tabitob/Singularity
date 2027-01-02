#!/usr/bin/env bash
# Layer 1 on GitHub-hosted Ubuntu: build the current-kernel release + basic static checks.
set -euo pipefail
cd "$(dirname "$0")/.."

sudo bash ci/apt-update.sh
sudo apt-get install -yq --no-install-recommends build-essential linux-headers-generic python3

kdir=$(ls -d /usr/src/linux-headers-*-generic 2>/dev/null | sort -V | tail -1)
[ -n "$kdir" ] && [ -f "$kdir/Makefile" ] || { echo "no generic headers found" >&2; exit 1; }
kver=$(basename "$kdir" | sed 's/^linux-headers-//')

bash ci/prepare-config.sh config.mk
mapfile -t shell_files < <(find ci lab test persist dropper deployer loader -name '*.sh' -type f | sort)
mapfile -t py_files < <(find scripts persist server ci obfuscator dropper deployer \
    -path 'server/cs_work' -prune -o -name '*.py' -type f -print | sort)
for f in "${shell_files[@]}"; do bash -n "$f"; done
python3 -m py_compile "${py_files[@]}"
python3 server/compile_gate_test.py -q
python3 test/ci_report_test.py -q
python3 test/dropper_bootstrap_test.py -q
python3 test/c2_session_tty_test.py -q
make audit KDIR="$kdir"
bash test/polymorphism_test.sh
python3 ci/agentic/harness.py --mode dry-run --artifacts /tmp/agentic-dryrun >/dev/null

make release TARGET_KVER="$kver" KDIR="$kdir" RELEASE_ALLOW_DEFAULT=1

test -s net_core_helper.ko
for f in dist/blob.bin dist/stager dist/loader dist/c2_session.py dist/net_seed_helper.ko; do
    [ -s "$f" ] || { echo "missing artifact: $f" >&2; exit 1; }
done
file net_core_helper.ko dist/stager dist/loader
python3 test/loader_shell_test.py
rm -f config.mk
