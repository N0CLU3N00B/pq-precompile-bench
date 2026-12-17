<!--
SPDX-FileCopyrightText: 2026 Alex (Stoney)
SPDX-License-Identifier: Apache-2.0
-->

# go-ethereum v1.17.11: crypto/secp256k1 and common/math

Two packages of go-ethereum, copied for `ecrbench`, the ECRECOVER reference of
ethresear.ch thread 26443 (see the README, "Reference timing").

- Upstream: https://github.com/ethereum/go-ethereum, module version `v1.17.11`
  (Go module checksum `h1:Q0sVOeGVnOBOSvSWXYfS8TnAIGrh9eyHfHpwIXf+rNw=`, the same
  version and checksum as `go/go.sum` of andreolf/mldsa-gas-bench at commit
  4328ebd719831016b83fc9b93e60bf671aeece7d, whose arm64 runs the thread reports).
- Fetched with `go mod download github.com/ethereum/go-ethereum@v1.17.11`;
  the module zip's hash was checked against that checksum.
- Copied verbatim: `crypto/secp256k1/` (Go wrapper, `ext.h`, the bundled
  libsecp256k1 source tree, which is libsecp256k1 0.6.1-dev) and `common/math/`
  (used by `crypto/secp256k1/curve.go`), without the `_test.go` files;
  `COPYING`, `COPYING.LESSER` and `AUTHORS` from the module root.
- Added by this project: `go.mod` (module path `github.com/ethereum/go-ethereum`,
  Go 1.22, no requirements) and this file. Nothing else differs from the module.

Licences: `common/math` is LGPL-3.0-or-later (go-ethereum library code;
`COPYING.LESSER`); the Go files of `crypto/secp256k1` are BSD-3-Clause
(`crypto/secp256k1/LICENSE`); libsecp256k1 is MIT
(`crypto/secp256k1/libsecp256k1/COPYING`).

bor's own copy of these packages (`third_party/bor/crypto/secp256k1`) is older:
its libsecp256k1 reports version 0.1 and was last changed in bor's history in
2022. That is the library a Shibarium node links.
