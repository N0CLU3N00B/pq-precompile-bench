// SPDX-FileCopyrightText: 2026 Alex (Stoney)
// SPDX-License-Identifier: Apache-2.0

module slhdsa-bench-pack/gobench

go 1.22.0

require (
	github.com/cloudflare/circl v1.6.3
	github.com/ethereum/go-ethereum v1.13.5
	golang.org/x/crypto v0.30.0
)

require (
	github.com/BurntSushi/toml v1.4.0 // indirect
	github.com/bits-and-blooms/bitset v1.10.0 // indirect
	github.com/btcsuite/btcd/btcec/v2 v2.3.3 // indirect
	github.com/consensys/bavard v0.1.13 // indirect
	github.com/consensys/gnark-crypto v0.12.1 // indirect
	github.com/crate-crypto/go-kzg-4844 v0.7.0 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.0.1 // indirect
	github.com/ethereum/c-kzg-4844 v0.4.3 // indirect
	github.com/go-ole/go-ole v1.3.0 // indirect
	github.com/hashicorp/golang-lru v1.0.2 // indirect
	github.com/holiman/uint256 v1.2.4 // indirect
	github.com/mmcloughlin/addchain v0.4.0 // indirect
	github.com/shirou/gopsutil v3.21.11+incompatible // indirect
	github.com/supranational/blst v0.3.12 // indirect
	github.com/tklauser/go-sysconf v0.3.11 // indirect
	github.com/tklauser/numcpus v0.6.0 // indirect
	github.com/yusufpapurcu/wmi v1.2.3 // indirect
	golang.org/x/exp v0.0.0-20240604190554-fc45aab8b7f8 // indirect
	golang.org/x/sync v0.10.0 // indirect
	golang.org/x/sys v0.28.0 // indirect
	rsc.io/tmplfunc v0.0.3 // indirect
)

// bor (Shibarium's go-ethereum fork) at the commit with the Keccak-f,
// verifier and ML-DSA/SLH-DSA precompile patches; see third_party/PROVENANCE.md.
replace github.com/ethereum/go-ethereum => ../third_party/bor
