// SPDX-FileCopyrightText: 2026 Alex (Stoney)
// SPDX-License-Identifier: Apache-2.0

module slhdsa-bench-pack/ecrbench

go 1.22.0

require (
	github.com/ethereum/go-ethereum v1.17.11
	golang.org/x/crypto v0.30.0
)

require golang.org/x/sys v0.28.0 // indirect

replace github.com/ethereum/go-ethereum => ../third_party/go-ethereum-v1.17.11
