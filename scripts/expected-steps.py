#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Alex (Stoney)
# SPDX-License-Identifier: Apache-2.0
"""Exact expected WOTS+ chain steps per layer for SLH-DSA 128s (w = 16, len1 = 32,
len2 = 3) when the 32 message nibbles are uniform: steps = C + 45 - digitsum16(C)
with C = sum(15 - nibble). Exact arithmetic over the distribution of C; the
checksum digits are not uniform, so the mean is not 35 x 7.5 = 262.5.
Run it as python3 -I scripts/expected-steps.py; without -I it restarts itself with it.
"""
import sys

if not sys.flags.isolated:  # no file in this folder may stand in for a standard module
    import os
    os.execv(sys.executable, [sys.executable, "-I", *sys.argv])

from fractions import Fraction


def main():
    dist = {0: Fraction(1)}
    for _ in range(32):
        new = {}
        for c, p in dist.items():
            for d in range(16):
                new[c + d] = new.get(c + d, 0) + p / 16
        dist = new

    def ds(c):
        return (c >> 8 & 15) + (c >> 4 & 15) + (c & 15)

    mean = float(sum(p * (c + 45 - ds(c)) for c, p in dist.items()))
    print(f"expected chain steps per layer: {mean:.4f}")
    print(f"expected calls SLH-DSA-SHA2-128s (H_msg = 2): {2 + 183 + 70 + 7 * mean:.2f}")
    print(f"expected calls SLH-DSA-SHAKE-128s (H_msg = 1): {1 + 183 + 70 + 7 * mean:.2f}")


if __name__ == "__main__":
    main()
