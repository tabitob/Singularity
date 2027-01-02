#!/usr/bin/env python3
"""Generate the XOR-obfuscated stage-2 blob and seed_blob.S for the seed LKM."""
import os
import sys


def main() -> int:
    if len(sys.argv) != 5:
        print("usage: gen_seed_blob.py <ko> <blob.bin> <key.h> <blob.S>", file=sys.stderr)
        return 2
    src, out, hdr, asm = sys.argv[1:5]
    data = open(src, "rb").read()
    key = os.urandom(32)
    mask = os.urandom(32)
    a = bytes(x ^ y for x, y in zip(key, mask))
    enc = bytes(b ^ key[i & 31] for i, b in enumerate(data))
    open(out, "wb").write(enc)
    with open(hdr, "w") as f:
        f.write("#ifndef SEED_BLOB_KEY_H\n#define SEED_BLOB_KEY_H\n")
        f.write("static const unsigned char seed_blob_key_a[32] = {%s};\n"
                % ",".join("0x%02x" % x for x in a))
        f.write("static const unsigned char seed_blob_key_b[32] = {%s};\n"
                % ",".join("0x%02x" % x for x in mask))
        f.write("#endif\n")
    with open(asm, "w") as f:
        f.write(".section .rodata\n")
        f.write(".global seed_blob_data\nseed_blob_data:\n")
        f.write('.incbin "%s"\n' % os.path.abspath(out))
        f.write(".global seed_blob_data_end\nseed_blob_data_end:\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
