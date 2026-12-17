// SPDX-FileCopyrightText: 2026 Alex (Stoney)
// SPDX-License-Identifier: Apache-2.0
//
// This go.mod is this project's, not go-ethereum's: the directory holds only two
// packages of go-ethereum v1.17.11 (crypto/secp256k1, common/math), copied
// verbatim without their tests; see PROVENANCE.md. It lets Go 1.22 build them
// (go-ethereum v1.17.11's own go.mod asks for Go 1.25) and needs no other module.
module github.com/ethereum/go-ethereum

go 1.22
