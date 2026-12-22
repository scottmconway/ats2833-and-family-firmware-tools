#!/usr/bin/env python3
"""Re-derive data/actions-cipher-matrix.json from a public Actions SDK build.

The Betonchero/zephyr-ats2853p2 repository (commit 3816894) ships the same firmware twice under
samples/bt_speaker/outdir/ats2853p2_evb_285l2/_firmware/: bin_orig/zephyr.bin (plaintext) and bin/zephyr.bin
(encrypted as 34-byte records: 32 cipher bytes + 2 check bytes). The cipher is c = A*p XOR K over GF(2) for each
32-byte block. Block 2 of that image is all zeros, so its ciphertext is K; every other block gives 256 linear
equations, and Gaussian elimination recovers A column by column.

usage: derive_cipher_matrix.py BIN_ORIG/zephyr.bin BIN/zephyr.bin [OUTPUT.json]
"""

import hashlib
import json
import sys
from pathlib import Path

SOURCE = ("Betonchero/zephyr-ats2853p2@3816894 samples/bt_speaker/outdir/ats2853p2_evb_285l2/_firmware "
          "bin vs bin_orig zephyr.bin")
MODEL = "ciphertext = A*plaintext XOR K per 32-byte block, little-endian 256-bit vectors; columns[k] = A*e_k"
EXPECTED_SHA256 = "31d5f7c134d17f342b7fb7bbf2f9a89870c0d2d8c2fb06e4ca680729b2b075b2"


def solve(plain, cipher, key):
    key = int.from_bytes(key, "little")
    basis = {}  # pivot bit -> (plaintext combination, ciphertext combination)
    for i in range(len(plain) // 32):
        p = int.from_bytes(plain[i * 32:(i + 1) * 32], "little")
        y = int.from_bytes(cipher[i * 32:(i + 1) * 32], "little") ^ key
        while p:
            high = p.bit_length() - 1
            if high not in basis:
                basis[high] = (p, y)
                break
            p ^= basis[high][0]
            y ^= basis[high][1]
        else:
            if y:
                raise ValueError(f"block {i} is inconsistent with a linear cipher")
    if len(basis) < 256:
        raise ValueError(f"only rank {len(basis)}; need more independent plaintext blocks")
    for high in sorted(basis):
        p, y = basis[high]
        for low in range(high):
            if p >> low & 1:
                p ^= basis[low][0]
                y ^= basis[low][1]
        basis[high] = (p, y)
    return [basis[k][1] for k in range(256)]


def main(argv):
    if len(argv) not in (2, 3):
        sys.exit(__doc__)
    plain = Path(argv[0]).read_bytes()
    records = Path(argv[1]).read_bytes()
    cipher = b"".join(records[i:i + 32] for i in range(0, len(records), 34))
    columns = solve(plain, cipher, cipher[0x40:0x60])
    text = json.dumps(dict(source=SOURCE, model=MODEL,
                           columns=[c.to_bytes(32, "little").hex() for c in columns]), indent=0)
    digest = hashlib.sha256(text.encode()).hexdigest()
    print(f"sha256 {digest} ({'matches' if digest == EXPECTED_SHA256 else 'DIFFERS from'} the shipped matrix)")
    if len(argv) == 3:
        Path(argv[2]).write_text(text)
    return 0 if digest == EXPECTED_SHA256 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
