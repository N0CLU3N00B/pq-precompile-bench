#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Alex (Stoney)
# SPDX-License-Identifier: Apache-2.0
#
# Copies into third_party/licenses/ the licence files of the parts of the
# binaries that are not otherwise in this repository: the Go standard library
# and runtime, the Rust standard library, and the static C runtime (musl,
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

# musl: MIT (copyright file of Ubuntu's musl package, from the musl-gcc tree in
# use; the Rust musl target ships the same library under the same licence);
# libgcc: GPL-3.0-or-later WITH GCC-exception-3.1 (copyright file of gcc-13-base).
musl_gcc=${MUSL_GCC:-musl-gcc}
musl_doc=/usr/share/doc/musl/copyright
specs=$(sed -n 's/.*-specs "\(.*\)".*/\1/p' "$(command -v "$musl_gcc")")
alt=$(sed -n 's#.*-isystem \(/[^ ]*\)/usr/include/x86_64-linux-musl.*#\1#p' "$specs" | head -1)
[ -r "$musl_doc" ] || musl_doc=$alt/usr/share/doc/musl/copyright
mkdir -p "$dst/musl" "$dst/libgcc"
cp "$musl_doc" "$dst/musl/copyright"
cp /usr/share/doc/gcc-13-base/copyright "$dst/libgcc/copyright"

find "$dst" -type f | sed "s#$root/##" | sort
