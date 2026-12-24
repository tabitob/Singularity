#!/usr/bin/env bash
# Proves the build-obfuscation pipeline is genuinely per-run polymorphic:
#   1. name_randomizer.py: two unseeded runs yield different module names,
#      symbol mappings and renamed source files; --seed is deterministic.
#   2. ko_fragmenter.py: two runs over the same .ko emit different chunk bytes
#      and keys; the metadata XOR key decrypts byte-exact to the input.
# Host-side only (no kernel module load), safe on GitHub-hosted CI.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

python3 - "$ROOT" "$TMP" <<'PY'
import hashlib, json, os, re, shutil, subprocess, sys

root, tmp = sys.argv[1], sys.argv[2]
fail = []

def check(name, cond, detail=""):
    if cond:
        print("PASS:", name)
    else:
        fail.append(name)
        print("FAIL:", name, ("— " + detail) if detail else "")

# --- 1. name_randomizer.py -------------------------------------------------
src = os.path.join(tmp, "src")
os.makedirs(os.path.join(src, "modules"))
with open(os.path.join(src, "modules", "core.c"), "w") as f:
    f.write(
        '#include "core.h"\n'
        'static int hooked_alpha(void) { return 1; }\n'
        'static int hooked_beta(int x) { return x + 1; }\n'
        'static int should_hide_gamma(void) { return 0; }\n'
        'static int is_hidden_delta(int v) { return v == 0; }\n'
        'static int hook_epsilon(void) {\n'
        '    return hooked_alpha() + hooked_beta(2) + should_hide_gamma() + is_hidden_delta(3);\n'
        '}\n')
with open(os.path.join(src, "modules", "core.h"), "w") as f:
    f.write("#ifndef CORE_H\n#define CORE_H\nint hook_epsilon(void);\n#endif\n")
with open(os.path.join(src, "Makefile"), "w") as f:
    f.write("obj-m += singularity.o\nsingularity-objs := modules/core.o\n")

def run_randomizer(out, seed=None):
    cmd = [sys.executable, os.path.join(root, "obfuscator", "name_randomizer.py"),
           "--input", src, "--output", out]
    if seed is not None:
        cmd += ["--seed", str(seed)]
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout

def snapshot(d):
    files = {}
    for base, _, names in os.walk(d):
        for n in sorted(names):
            p = os.path.join(base, n)
            rel = os.path.relpath(p, d)
            files[rel] = open(p, "rb").read()
    return files

a, b, c, d = (os.path.join(tmp, x) for x in ("a", "b", "c", "d"))
for out, seed in ((a, None), (b, None), (c, 4242), (d, 4242)):
    run_randomizer(out, seed)

def module_name(d):
    t = open(os.path.join(d, "Makefile")).read()
    m = re.search(r"^MODULE_NAME\s*[?:+]?=\s*(\S+)", t, re.M)
    if m:
        return m.group(1)
    m = re.search(r"obj-m \+= (\S+)\.o", t)
    return m.group(1) if m else ""

def function_names(d):
    text = open(os.path.join(d, "modules", "core.c")).read()
    # rename moved core.c if 'core' itself were in the mapping; scan all .c
    for base, _, names in os.walk(d):
        for n in names:
            if n.endswith(".c") and n != "Makefile":
                text = open(os.path.join(base, n)).read()
    return set(re.findall(r"static int ([A-Za-z_][A-Za-z0-9_]*)\([^)]*\)\s*\{", text))

snap_a, snap_b = snapshot(a), snapshot(b)
check("module name differs between fresh runs",
      module_name(a) != module_name(b), f"{module_name(a)} == {module_name(b)}")
check("fresh runs produce different file trees/content",
      snap_a != snap_b)
orig = {"hooked_alpha", "hooked_beta", "should_hide_gamma", "is_hidden_delta", "hook_epsilon"}
fa, fb = function_names(a), function_names(b)
check("source symbols actually renamed (original names absent)",
      not (fa & orig) and len(fa) >= 5, f"still present: {sorted(fa & orig)}")
check("symbol mapping differs between fresh runs",
      fa.isdisjoint(fb) and fa and fb, f"shared: {sorted(fa & fb)}")
check("--seed is deterministic (same seed => identical tree)",
      snapshot(c) == snapshot(d))
check("different seeds/randomness yield different trees",
      snapshot(a) != snapshot(c))

# --- 2. ko_fragmenter.py ---------------------------------------------------
payload = bytes((i * 7 + 3) & 0xFF for i in range(150000))
ko = os.path.join(tmp, "fake.ko")
open(ko, "wb").write(payload)
f1, f2 = os.path.join(tmp, "frag1"), os.path.join(tmp, "frag2")

def run_fragmenter(out):
    subprocess.run([sys.executable, os.path.join(root, "obfuscator", "ko_fragmenter.py"),
                    "--input", ko, "--output", out, "--chunk", "65536"],
                   check=True, capture_output=True, text=True)

run_fragmenter(f1)
run_fragmenter(f2)

def fragments(d):
    return sorted(n for n in os.listdir(d) if n.startswith("chunk_") and n.endswith(".bin"))

def meta(d):
    return json.load(open(os.path.join(d, "metadata.json")))

def decrypt(d):
    m = meta(d)
    key = bytes.fromhex(m["xor_key"])
    out = bytearray()
    for name in fragments(d):
        raw = open(os.path.join(d, name), "rb").read()
        out.extend(bytes(b ^ key[i % 16] for i, b in enumerate(raw)))
    return bytes(out)

m1, m2 = meta(f1), meta(f2)
check("fragment count/size metadata correct",
      len(fragments(f1)) == 3 and m1["original_size"] == len(payload)
      and m1["num_fragments"] == 3 and m1["chunk_size"] == 65536)
check("fresh runs use different XOR keys and ciphertext",
      m1["xor_key"] != m2["xor_key"]
      and [hashlib.sha256(open(os.path.join(f1, n), "rb").read()).hexdigest() for n in fragments(f1)]
      != [hashlib.sha256(open(os.path.join(f2, n), "rb").read()).hexdigest() for n in fragments(f2)])
check("XOR key decrypts fragments byte-exact to original",
      decrypt(f1) == payload and decrypt(f2) == payload)

if fail:
    print("POLYMORPHISM_TEST_FAILED:", len(fail), "check(s)")
    sys.exit(1)
print("POLYMORPHISM_TEST_OK")
PY
