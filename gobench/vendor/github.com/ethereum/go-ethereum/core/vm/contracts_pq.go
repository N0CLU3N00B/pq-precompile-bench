// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package vm

import (
	"math"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/slhdsa"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/params"
)

// Post-quantum signature verification precompiles (bor). Both take
// pk || sig || msg, verify in pure mode with the empty context, and always
// return 32 bytes: 1 for a valid signature, 0 for anything else, including
// malformed or short input. They never return an error.
//
// Ported from 0xPolygon/bor pull request 2516 (head 133a55d92, draft, not
// activated in any Polygon fork) to Shibarium's v1.3.9-bone line, research
// prototype only. Polygon uses Go 1.27's crypto/mldsa for ML-DSA-65 and
// cloudflare/circl v1.6.5 for SLH-DSA; this line builds with Go 1.22, so the
// port uses cloudflare/circl v1.6.3 for both (the newest circl that builds
// with Go 1.22; its pure-mode verify paths differ from v1.6.5 only in a
// signature-length check that a fixed-length slice never reaches). Addresses,
// input layout, output and gas are Polygon's. A production port must review
// the library choice and the golang.org/x/crypto bump that circl v1.6.3 needs.
var (
	mldsa65VerifyAddr        = common.BytesToAddress([]byte{0x01, 0x13})
	slhdsaSha2128sVerifyAddr = common.BytesToAddress([]byte{0x01, 0x15})
)

// PrecompiledContractsPQ contains the post-quantum verification precompiles,
// added to the active set by the PQSig fork (params.ChainConfig.PQSigBlock).
var PrecompiledContractsPQ = map[common.Address]PrecompiledContract{
	mldsa65VerifyAddr:        &mldsa65Verify{},
	slhdsaSha2128sVerifyAddr: &slhdsaSha2128sVerify{},
}

const (
	mldsa65PublicKeySize = mldsa65.PublicKeySize
	mldsa65SignatureSize = mldsa65.SignatureSize
	mldsa65InputPrefix   = mldsa65PublicKeySize + mldsa65SignatureSize

	slhdsaSha2128sPublicKeySize = 32
	slhdsaSha2128sSignatureSize = 7856
	slhdsaSha2128sInputPrefix   = slhdsaSha2128sPublicKeySize + slhdsaSha2128sSignatureSize
)

// pqVerifyGas returns base plus perWord for every 32-byte word of message
// after the fixed pk || sig prefix. It saturates instead of overflowing.
func pqVerifyGas(inputLen, fixed int, base, perWord uint64) uint64 {
	if inputLen <= fixed {
		return base
	}
	words := toWordSize(uint64(inputLen - fixed))
	if words > (math.MaxUint64-base)/perWord {
		return math.MaxUint64
	}
	return base + words*perWord
}

// mldsa65Verify implements ML-DSA-65 verification (FIPS 204) with the
// EIP-8355 input layout.
type mldsa65Verify struct{}

func (c *mldsa65Verify) RequiredGas(input []byte) uint64 {
	return pqVerifyGas(len(input), mldsa65InputPrefix, params.MLDSA65VerifyBaseGas, params.MLDSAVerifyPerWordGas)
}

func (c *mldsa65Verify) Run(input []byte) ([]byte, error) {
	if len(input) < mldsa65InputPrefix {
		return false32Byte, nil
	}
	var pk mldsa65.PublicKey
	if pk.UnmarshalBinary(input[:mldsa65PublicKeySize]) != nil {
		return false32Byte, nil
	}
	// Pure ML-DSA, empty context (nil), as Polygon's crypto/mldsa call.
	if !mldsa65.Verify(&pk, input[mldsa65InputPrefix:], nil, input[mldsa65PublicKeySize:mldsa65InputPrefix]) {
		return false32Byte, nil
	}
	return true32Byte, nil
}

func (c *mldsa65Verify) Name() string {
	return "MLDSA65VERIFY"
}

// slhdsaSha2128sVerify implements SLH-DSA-SHA2-128s verification (FIPS 205)
// with the same input layout as mldsa65Verify.
type slhdsaSha2128sVerify struct{}

func (c *slhdsaSha2128sVerify) RequiredGas(input []byte) uint64 {
	return pqVerifyGas(len(input), slhdsaSha2128sInputPrefix, params.SLHDSASha2128sVerifyBaseGas, params.SLHDSAVerifyPerWordGas)
}

func (c *slhdsaSha2128sVerify) Run(input []byte) ([]byte, error) {
	if len(input) < slhdsaSha2128sInputPrefix {
		return false32Byte, nil
	}
	// The ID must be set before unmarshalling: circl panics on an unknown one.
	pk := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
	if pk.UnmarshalBinary(input[:slhdsaSha2128sPublicKeySize]) != nil {
		return false32Byte, nil
	}
	sig := input[slhdsaSha2128sPublicKeySize:slhdsaSha2128sInputPrefix]
	if !slhdsa.Verify(&pk, slhdsa.NewMessage(input[slhdsaSha2128sInputPrefix:]), sig, nil) {
		return false32Byte, nil
	}
	return true32Byte, nil
}

func (c *slhdsaSha2128sVerify) Name() string {
	return "SLHDSASHA2128SVERIFY"
}
