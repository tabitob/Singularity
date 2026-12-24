#!/usr/bin/env bash
# Integration: a randomized source tree must still compile (the randomizer
# must never rename one side of a reference). Needs kernel headers, so this
# runs in the KVM cell suite / a dedicated workflow, not in the fast
# host-only polymorphism test. Usage:
#   KDIR=/usr/src/linux-headers-$(uname -r) bash test/polymorphism_build_test.sh
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
python3 - "$ROOT" "$TMP" <<'PY'
import os, re, shutil, subprocess, sys

root, tmp = sys.argv[1], sys.argv[2]
fail = []

def check(name, cond, detail=""):
    if cond:
        print("PASS:", name)
    else:
        fail.append(name)
        print("FAIL:", name, ("\u2014 " + detail) if detail else "")

# --- 3. randomized tree still builds --------------------------------------
# The randomizer must never rename a symbol on one side of a reference:
# the generated tree is compiled with the same kbuild as the real one.
root_tree = os.path.join(tmp, "tree")
os.makedirs(root_tree)
for base, dirs, files in os.walk(root):
    dirs[:] = [d for d in dirs if d not in (".git", "obfuscator", "fragments", "cs_work")]
    rel = os.path.relpath(base, root)
    if rel.startswith(("test", "dist")):
        dirs[:] = []
        continue
    for n in files:
        if n.endswith((".o", ".ko", ".cmd")) or n == "config.mk":
            continue
        srcf = os.path.join(base, n)
        dstf = os.path.join(root_tree, rel, n)
        os.makedirs(os.path.dirname(dstf), exist_ok=True)
        shutil.copy2(srcf, dstf)
poly = os.path.join(tmp, "poly")
subprocess.run([sys.executable, os.path.join(root, "obfuscator", "name_randomizer.py"),
                "--input", root_tree, "--output", poly, "--seed", "77"],
               check=True, capture_output=True, text=True)
shutil.copy2(os.path.join(root, "config.mk"), poly) if os.path.exists(
    os.path.join(root, "config.mk")) else None
kdir = os.environ.get("KDIR", "")
if kdir:
    r = subprocess.run(["make", "-C", poly, "KDIR=" + kdir],
                       capture_output=True, text=True)
    check("randomized tree builds (0 errors)",
          r.returncode == 0,
          (r.stdout + r.stderr)[-2000:])
else:
    print("SKIP: randomized tree build (KDIR unset)")


if fail:
    print("POLYMORPHISM_BUILD_TEST_FAILED:", len(fail), "check(s)")
    sys.exit(1)
print("POLYMORPHISM_BUILD_TEST_OK")
PY
