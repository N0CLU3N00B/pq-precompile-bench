<!--
SPDX-FileCopyrightText: 2026 Alex (Stoney)
SPDX-License-Identifier: Apache-2.0
-->

# Third-party components

This project's own files (harness, scripts, documentation, vectors, results) are Apache-2.0
(`LICENSE`, `LICENSES/Apache-2.0.txt`), except the imported vectors below. The binaries built by
`scripts/build.sh` also contain the components below. Their full source is in this repository
unless the last column says otherwise; their licence texts are in the places named.

## Imported vectors

| Data | Source | Licence | Licence text |
|---|---|---|---|
| `vectors/glaux-fips205-evm-bench/pure-empty.jsonl` (verbatim) and `vectors/andreolf-sha2-128s.txt` (its ten `andreolf-*` rows in this project's format, made by `vecimport`) | glaux-eth/fips205-evm-bench at commit `c114449648b3259b4d2742e9507bce54e4cf89d0`; the `andreolf-*` signatures come from andreolf/mldsa-gas-bench at commit `4328ebd719831016b83fc9b93e60bf671aeece7d`, the other rows include NIST ACVP sample vectors (public domain in the US) | MIT (Copyright (c) 2026 Samuele Martinalli; the andreolf vectors Copyright (c) 2026 Francesco Andreoli) | `vectors/glaux-fips205-evm-bench/LICENSE` and `NOTICE`, kept with the files; provenance `vectors/glaux-fips205-evm-bench/PROVENANCE.md` |

## `ecrbench` (Go, cgo, statically linked)

| Component | Version | Licence | Source and licence text |
|---|---|---|---|
| go-ethereum `crypto/secp256k1` Go wrapper | v1.17.11 | BSD-3-Clause | `third_party/go-ethereum-v1.17.11/crypto/secp256k1/LICENSE`; provenance `third_party/go-ethereum-v1.17.11/PROVENANCE.md` |
| libsecp256k1 (C, bundled in it) | 0.6.1-dev, as in go-ethereum v1.17.11 | MIT | `third_party/go-ethereum-v1.17.11/crypto/secp256k1/libsecp256k1/COPYING` |
| go-ethereum `common/math` | v1.17.11 | LGPL-3.0-or-later | `third_party/go-ethereum-v1.17.11/` (`COPYING.LESSER`, `COPYING`) |
| golang.org/x/crypto (sha3), golang.org/x/sys (cpu, unix) | v0.30.0, v0.28.0 | BSD-3-Clause | `ecrbench/vendor/golang.org/x/*/LICENSE`, `PATENTS` |
| Go standard library and runtime, musl, GCC runtime | as for `pqbench` below | as below | as below |

`ecrbench` is a "Combined Work" with go-ethereum's LGPL code in the sense of section 4 of the GNU
LGPL v3, as `pqbench` is with bor (see the end of this file); the same applies.

## `pqbench`, `vecgen`, `vecimport` (Go, cgo, statically linked)

| Component | Version | Licence | Source and licence text |
|---|---|---|---|
| bor (go-ethereum fork) with this project's three precompile patches | `v1.3.9-bone` + 3 commits | LGPL-3.0-or-later | `third_party/bor/` (`COPYING.LESSER`, `COPYING`); provenance `third_party/PROVENANCE.md` |
| libsecp256k1 (C, bundled in bor) | as in bor | MIT | `third_party/bor/crypto/secp256k1/libsecp256k1/COPYING` |
| other code bundled in the linked bor packages: `crypto/bn256` (BSD-3-Clause), the `crypto/secp256k1` Go wrapper (BSD-3-Clause), `crypto/blake2b` (BSD-3-Clause, the Go Authors), `metrics` (BSD-2-Clause-style, go-metrics) | as in bor | permissive, as in each directory's licence file or header | `third_party/bor/<directory>/` |
| cloudflare/circl | v1.6.3 | BSD-3-Clause | `gobench/vendor/github.com/cloudflare/circl/LICENSE` |
| golang.org/x/crypto, x/exp, x/sync, x/sys | 0.30.0, 2024-06-04, 0.10.0, 0.28.0 | BSD-3-Clause | `gobench/vendor/golang.org/x/*/LICENSE`, `PATENTS` |
| BurntSushi/toml | v1.4.0 | MIT | `gobench/vendor/github.com/BurntSushi/toml/COPYING` |
| bits-and-blooms/bitset | v1.10.0 | BSD-3-Clause | `gobench/vendor/github.com/bits-and-blooms/bitset/LICENSE` |
| consensys/bavard, consensys/gnark-crypto | v0.1.13, v0.12.1 | Apache-2.0 | `gobench/vendor/github.com/consensys/*/LICENSE` |
| crate-crypto/go-kzg-4844 | v0.7.0 | Apache-2.0 | `gobench/vendor/github.com/crate-crypto/go-kzg-4844/LICENSE` |
| hashicorp/golang-lru | v1.0.2 | MPL-2.0 | `gobench/vendor/github.com/hashicorp/golang-lru/` (source and `LICENSE`) |
| holiman/uint256 | v1.2.4 | BSD-3-Clause | `gobench/vendor/github.com/holiman/uint256/COPYING` |
| mmcloughlin/addchain | v0.4.0 | BSD-3-Clause | `gobench/vendor/github.com/mmcloughlin/addchain/LICENSE` |
| shirou/gopsutil | v3.21.11 | BSD-3-Clause | `gobench/vendor/github.com/shirou/gopsutil/LICENSE` |
| tklauser/go-sysconf, tklauser/numcpus | v0.3.11, v0.6.0 | BSD-3-Clause, Apache-2.0 | `gobench/vendor/github.com/tklauser/*/LICENSE` |
| rsc.io/tmplfunc | v0.0.3 | BSD-3-Clause | `gobench/vendor/rsc.io/tmplfunc/LICENSE` |
| Go standard library and runtime | go1.22.12 | BSD-3-Clause | `third_party/licenses/go-stdlib-go1.22.12/`; source: the Go 1.22.12 distribution (https://go.dev/dl/) |
| musl C library (static, through musl-gcc) | 1.2.4 (Ubuntu musl 1.2.4-2) | MIT | `third_party/licenses/musl/copyright`; source: https://musl.libc.org/ |
| GCC runtime: crtbeginS.o/crtendS.o, libgcc (static; no libgcc helper function was found linked) | GCC 13.3.0 (Ubuntu 13.3.0-6ubuntu2~24.04.2) | GPL-3.0-or-later WITH GCC-exception-3.1 | `third_party/licenses/libgcc/copyright` |

## `slhbench`, `slhbench-soft-sha2` (Rust, statically linked)

| Component | Version | Licence | Source and licence text |
|---|---|---|---|
| RustCrypto slh-dsa and its dependencies (sha2, keccak, shake, hybrid-array, digest, signature, ...) | `rustbench/Cargo.lock` | MIT OR Apache-2.0 (zerocopy: BSD-2-Clause OR Apache-2.0 OR MIT) | `rustbench/vendor/<crate>-<version>/LICENSE-*` |
| Rust standard library | 1.99.1 | MIT OR Apache-2.0 (with the components listed in `COPYRIGHT-library.html`) | `third_party/licenses/rust-std-1.99.1/` |
| musl C library (static; the copy shipped with Rust's `x86_64-unknown-linux-musl` target) | as shipped with Rust 1.99.1 | MIT | `third_party/licenses/musl/copyright` |
| GCC crtbegin/crtend objects (static; shipped with the same target) | as shipped with Rust 1.99.1 | GPL-3.0-or-later WITH GCC-exception-3.1 | `third_party/licenses/rust-std-1.99.1/licenses/` |
| LLVM libunwind (static; shipped with the same target) | as shipped with Rust 1.99.1 | Apache-2.0 WITH LLVM-exception | `third_party/licenses/rust-std-1.99.1/licenses/` (`Apache-2.0.txt`, `LLVM-exception.txt`) |

## The static C runtime in a binary release

The binaries are linked statically against musl (MIT), so that they run on any x86-64 Linux,
including a live system without installation. They contain no glibc code, and a binary release
carries no obligation to provide C-library source. This repository contains none of the built
binaries (only upstream test and build files inside `third_party/bor`).

`pqbench`, `vecgen` and `vecimport` are also a "Combined Work" with bor, and `ecrbench` with
go-ethereum's `common/math`, under section 4 of the GNU LGPL v3 (statically linked). A binary
release meets that section with this repository at the release's commit, which the archive names
in `BUNDLE-COMMIT.txt` (commit and repository URL; `scripts/make-bundle.sh` refuses to pack an
archive without the URL): the licence notice
(`LICENSES/LGPL-3.0-or-later.txt`, `third_party/bor/COPYING`,
`third_party/go-ethereum-v1.17.11/COPYING`), the complete source of the libraries and of the
harness (`third_party/bor/`, `third_party/go-ethereum-v1.17.11/`, `gobench/`, `ecrbench/`), and
the means to relink against modified copies (`gobench/go.mod` and `ecrbench/go.mod` point at
them; `scripts/build.sh`).
