#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Alex (Stoney)
# SPDX-License-Identifier: Apache-2.0
#
# Copies into third_party/licenses/ the licence files of the parts of the
# binaries that are not otherwise in this repository: the Go standard library
# and runtime, the Rust standard library, and the static C runtime (glibc,
# libgcc) of the build machine. Go modules and Rust crates carry their own
# licence files in gobench/vendor and rustbench/vendor; bor's are in
# third_party/bor (COPYING, COPYING.LESSER, crypto/secp256k1/libsecp256k1/COPYING).
# Run on the build machine after scripts/build.sh.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
dst=$root/third_party/licenses
rm -rf "$dst"

goroot=$(go env GOROOT) gover=$(go env GOVERSION)
mkdir -p "$dst/go-stdlib-$gover"
cp "$goroot/LICENSE" "$goroot/PATENTS" "$dst/go-stdlib-$gover/"

rustc_ver=$(rustc --version | awk '{print $2}')
sysroot=$(rustc --print sysroot)
mkdir -p "$dst/rust-std-$rustc_ver"
cp "$sysroot/share/doc/rust/COPYRIGHT-library.html" "$dst/rust-std-$rustc_ver/"
cp -r "$sysroot/share/doc/rust/licenses" "$dst/rust-std-$rustc_ver/"

# glibc: LGPL-2.1-or-later (Debian/Ubuntu copyright file of libc6);
# libgcc: GPL-3.0-or-later WITH GCC-exception-3.1 (copyright file of gcc-13-base).
mkdir -p "$dst/glibc" "$dst/libgcc"
cp /usr/share/doc/libc6/copyright "$dst/glibc/copyright"
cp /usr/share/doc/gcc-13-base/copyright "$dst/libgcc/copyright"

find "$dst" -type f | sed "s#$root/##" | sort
