#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Alex (Stoney)
# SPDX-License-Identifier: Apache-2.0
#
# Builds the static x86-64 binaries of the bundle into bin/, writes
# bin/SHA256SUMS and compares it with release/SHA256SUMS, the tracked hashes
# of the published binaries. Baseline x86-64 only: GOAMD64=v1, no target-cpu, no
# -march; code paths for SHA-NI, AVX2 or AVX-512 exist only behind the
# libraries' own CPUID checks (see scripts/check-binaries.sh).
#
# Toolchain the published binaries were built with (other versions build,
# but give other bytes):
#   Go 1.22.12 linux/amd64 (go1.22.12.linux-amd64.tar.gz, SHA-256
#     4fa4f869b0f7fc6bb1eb2660e74657fbf04cdd290b5aef905585c86051b34d43)
#   Rust 1.99.1 with the target x86_64-unknown-linux-musl (rustup target add
#     x86_64-unknown-linux-musl), which links the musl C library shipped with it
#   gcc 13.3.0 and binutils 2.42 (Ubuntu 24.04 packages gcc-13 13.3.0-6ubuntu2~24.04.2,
#     binutils 2.42-4ubuntu2.12) with musl 1.2.4 through musl-gcc (Ubuntu 24.04:
#     apt install musl-tools; musl, musl-dev, musl-tools 1.2.4-2)
# The bytes depend on these exact package versions (a gcc/binutils update
# changes them); Ubuntu's snapshot archive (apt --snapshot <date>) installs
# the versions of a given date. See README, "Run it on your machine".
# Both C libraries are musl (MIT), linked statically; no glibc code is in the binaries.
# Network: none; Go modules and Rust crates are vendored, and the Go builds use
# an empty module cache of their own (build/empty-gomodcache) with GOPROXY=off.
#
# Usage: scripts/build.sh [output dir, default bin]
#   MUSL_GCC=<path>   the musl-gcc wrapper to use (default: musl-gcc on PATH)
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$root/bin}
mkdir -p "$out"
out=$(cd "$out" && pwd)

want_go=go1.22.12
want_rust=1.99.1
have_go=$(go env GOVERSION)
have_rust=$(rustc --version | awk '{print $2}')
[ "$have_go" = "$want_go" ] || echo "build.sh: warning: $have_go, the published binaries used $want_go" >&2
[ "$have_rust" = "$want_rust" ] || echo "build.sh: warning: rustc $have_rust, the published binaries used $want_rust" >&2

musl_gcc=${MUSL_GCC:-musl-gcc}
command -v "$musl_gcc" >/dev/null || { echo "build.sh: $musl_gcc not found (Ubuntu: apt install musl-tools, or set MUSL_GCC)" >&2; exit 1; }

# Go: cgo for libsecp256k1 (as bor builds it), compiled and linked statically
# against musl through musl-gcc. -trimpath and no C debug info keep local paths
# out of the binary. Go sources come from gobench/vendor (go mod vendor; bor's
# packages from third_party/bor), so the Go part builds without network.
export GOTOOLCHAIN=local CGO_ENABLED=1 GOAMD64=v1 GOOS=linux GOARCH=amd64 CGO_CFLAGS=-O2 GOFLAGS=-mod=vendor CC="$musl_gcc"
# An empty module cache of its own, and no proxy: with -mod=vendor Go still
# embeds a dependency's h1: hash in the binary when the builder's module cache
# happens to hold that module's .ziphash, and leaves it out otherwise, so the
# bytes would depend on what the machine downloaded before. With an empty
# cache no build embeds them.
gomodcache=$root/build/empty-gomodcache
rm -rf "${gomodcache:?}"
mkdir -p "$gomodcache"
export GOMODCACHE=$gomodcache GOPROXY=off GOSUMDB=off
gobuild() { # <module dir> <package> <output name>
  # netgo,osusergo: Go's own resolver and user lookup (bor pulls in package
  # net; the bench never resolves names), so no libc name-service code is used.
  # -buildvcs=false: no git revision in the binary, so the bytes depend on the
  # source only, not on whether it is a clean checkout, a dirty one or a tarball.
  (cd "$root/$1" && go build -trimpath -buildvcs=false -tags netgo,osusergo \
    -ldflags '-w -buildid= -linkmode external -extldflags "-static"' \
    -o "$out/$3" "$2")
}
for cmd in pqbench vecgen vecimport; do
  gobuild gobench "./cmd/$cmd" "$cmd"
done
# The thread's ECRECOVER anchor: go-ethereum v1.17.11's crypto/secp256k1, a
# module of its own (third_party/go-ethereum-v1.17.11, vendored in ecrbench/vendor).
gobuild ecrbench . ecrbench

# Rust: the musl target (static, self-contained), baseline x86-64. Paths of the
# crate sources and of this checkout are remapped so that panic locations carry
# no local path.
cargo_home=${CARGO_HOME:-$HOME/.cargo}
remap="--remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$root=/src"
build_rust() { # <name> <extra rustflags>
  (cd "$root/rustbench" && \
    CARGO_TARGET_DIR="$root/build/rust-$1" \
    RUSTFLAGS="-C target-feature=+crt-static $remap $2" \
    cargo build --release --locked --target x86_64-unknown-linux-musl)
  cp "$root/build/rust-$1/x86_64-unknown-linux-musl/release/slhbench" "$out/$1"
}
build_rust slhbench ""
# sha2's portable backend: the SHA-256 code a CPU without SHA-NI runs, for
# emulating such a CPU on one that has SHA-NI (run.sh --emulate-no-sha-ni).
build_rust slhbench-soft-sha2 '--cfg sha2_backend="soft"'

(cd "$out" && sha256sum pqbench ecrbench vecgen vecimport slhbench slhbench-soft-sha2 > SHA256SUMS)
cat "$out/SHA256SUMS"
# release/SHA256SUMS (tracked) holds the hashes of the published binaries.
if [ -r "$root/release/SHA256SUMS" ]; then
  if diff -q "$root/release/SHA256SUMS" "$out/SHA256SUMS" >/dev/null; then
    echo "build.sh: identical to the published binaries (release/SHA256SUMS)"
  else
    echo "build.sh: these binaries DIFFER from the published ones (release/SHA256SUMS):" >&2
    diff "$root/release/SHA256SUMS" "$out/SHA256SUMS" >&2 || true
  fi
fi
