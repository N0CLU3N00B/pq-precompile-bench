<!--
SPDX-FileCopyrightText: 2026 Alex (Stoney)
SPDX-License-Identifier: Apache-2.0
-->

# Provenance of `third_party/`

## `third_party/bor/`: bor with three precompile patches (LGPL-3.0-or-later)

`third_party/bor/` is the complete source tree (`git archive`, no `.git`) of commit
`5eb1c78242260763c28b6929081e70ea2a5466ae`, which is three commits on top of the upstream tag
below. It is the "Library" in the sense of the GNU LGPL v3: the benchmark binary `pqbench` links its
packages `core/vm`, `crypto`, `crypto/secp256k1` (with the bundled C library libsecp256k1),
`common`, `params` and their dependencies. No package under `cmd/` (GPL-3.0-or-later in upstream) is
linked. The tree keeps every upstream licence file: `COPYING` (GPL-3.0), `COPYING.LESSER`
(LGPL-3.0), `crypto/secp256k1/libsecp256k1/COPYING` (MIT) and the licence files of other bundled code.

| | |
|---|---|
| Upstream repository | https://github.com/shibaone/bor (Shibarium's fork of Polygon bor, itself a fork of go-ethereum) |
| Upstream tag | `v1.3.9-bone`, commit `6c2cdbbd70a8ff4a08ab07760a2ea2024f80064e` (2025-02-01) |
| Patch 1 | `2273ff6504541544b5f090577547c2f8ca649e66` core/vm, params: Keccak-p[1600, n_r] permutation precompile `0x0102` behind a `KeccakF` fork block |
| Patch 2 | `3c733e08e5c133098766ea287ec3aad2ff0f045f` core/vm: prototype verifier precompiles (Merkle multiproof `0x0103`, WHIR `0x0104`) behind `VerifierBlock` |
| Patch 3 | `5eb1c78242260763c28b6929081e70ea2a5466ae` core/vm: ML-DSA-65 `0x0113` and SLH-DSA-SHA2-128s `0x0115` verification precompiles |
| Patch files | `third_party/bor-patches/0001-*.patch` to `0003-*.patch` (`git format-patch --no-signature v1.3.9-bone..5eb1c7824`) |

Patches 1 and 2 are this project's own research prototypes. Patch 3 ports the precompiles of the
draft pull request **0xPolygon/bor#2516** (https://github.com/0xPolygon/bor/pull/2516, head
`133a55d9252d4b21c140fe1a3d1507dc71d14493`, not activated in any Polygon fork) to the
`v1.3.9-bone` line. Addresses, input layout (`pk || sig || msg`), the 32-byte 0/1 result and the gas
formulas are Polygon's:

- `0x0113` ML-DSA-65: 17,000 + 6 per 32-byte word of message,
- `0x0115` SLH-DSA-SHA2-128s: 41,000 + 12 per 32-byte word of message.

Differences from Polygon's code (all in patch 3's commit message): cloudflare/circl v1.6.3 for both
schemes (Polygon: Go 1.27 `crypto/mldsa` and circl v1.6.5), because `v1.3.9-bone` builds with Go
1.22; circl v1.6.3 raises golang.org/x/crypto from 0.24.0 to 0.30.0; a new `PQSigBlock` fork; tests
that sign with circl; the per-block verification cache and the fuzz targets were not ported. The
test vectors in `core/vm/testdata/precompiles/` come from the same pull request (sources: C2SP
Wycheproof, NIST ACVP-Server and self-generated signatures; see
`core/vm/testdata/precompiles/pqsig/README.md`).

A fourth local commit (`667f07197`, `internal/cli/server/chains/developer.go` only: the precompiles
at block 20 of a `--dev` chain) is not included: nothing of it is linked into the benchmark.

The WHIR shim `crypto/whirffi/rust` (patch 2) is built only with the Go build tag `whirffi`; the
benchmark is built without it and links the stub `crypto/whirffi/whirffi_stub.go`.

To reproduce the tree: clone the upstream repository, check out `v1.3.9-bone`, apply the three
patch files with `git am`. The result has git tree `35a6c7c6acf284218625af2ff912055816273e2d`, the
tree of `5eb1c7824`, and its files are identical to `third_party/bor/` (checked 2026-12-16; the
commit hashes differ because `git am` sets a new committer date).

## `gobench/vendor/` and `rustbench/vendor/`

Unmodified copies made by `go mod vendor` (from `gobench/go.mod`, `gobench/go.sum`) and
`cargo vendor --locked --versioned-dirs` (from `rustbench/Cargo.lock`), so that the binaries build
without network. Every module and crate keeps its own licence files there.
`gobench/vendor/github.com/ethereum/go-ethereum/` is the subset of `third_party/bor/` that the build
uses (Go's vendoring copies replaced modules too).

## `third_party/licenses/`

Licence files of parts of the binaries that are not otherwise in this repository: the Go standard
library, the Rust standard library, and the static C runtime (glibc, libgcc) of the build machine.
Written by `scripts/collect-licenses.sh`. See `THIRD-PARTY-NOTICES.md`.
