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
	"errors"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto/whirffi"
	"github.com/ethereum/go-ethereum/params"
)

// WhirVerifyAddress is the address of the WHIR verification precompile (prototype).
var WhirVerifyAddress = common.BytesToAddress([]byte{0x01, 0x04})

// whirVerify verifies a WHIR opening proof: the vector committed in the proof has the
// multilinear-extension value `value` at `point`. PROTOTYPE: it calls the WHIR reference
// implementation through crypto/whirffi; the parameter sets are fixed in that library.
//
// Input:
//
//	version 1 byte   must be 1
//	setId   1 byte   parameter set (1..6 in the prototype: field Goldilocks^3, Merkle hash
//	                 Keccak-256; security level, regime, rate and folding per set)
//	numVars 1 byte   10..24: the committed vector has 2^numVars entries
//	session 32 bytes bound into the Fiat-Shamir transcript (the caller's statement hash)
//	point   numVars * 24 bytes, extension elements (3 x 8-byte little-endian, canonical)
//	value   24 bytes
//	proof   the rest, at most WhirVerifyMaxProof bytes
//
// Output: a 32-byte word, 1 for a valid proof, 0 for an invalid one. A malformed header,
// point or value fails the call.
type whirVerify struct{}

const (
	whirHeaderLength   = 3 + 32
	whirExtBytes       = 24
	whirMinVars        = 10
	whirMaxVars        = 24
	whirMaxSet         = 6
	WhirVerifyMaxProof = 256 * 1024
)

var errWhirMalformed = errors.New("malformed whir verify input")

func whirParse(input []byte) (set uint8, vars uint32, err error) {
	if len(input) < whirHeaderLength || input[0] != 1 {
		return 0, 0, errWhirMalformed
	}
	set, vars = input[1], uint32(input[2])
	if set < 1 || set > whirMaxSet || vars < whirMinVars || vars > whirMaxVars {
		return 0, 0, errWhirMalformed
	}
	fixed := whirHeaderLength + int(vars+1)*whirExtBytes
	if len(input) < fixed || len(input)-fixed > WhirVerifyMaxProof {
		return 0, 0, errWhirMalformed
	}
	return set, vars, nil
}

// RequiredGas: a base per call plus a price per input byte, which covers the proof's hashing
// and parsing. Placeholder values until the prototype's benchmark sets them.
func (c *whirVerify) RequiredGas(input []byte) uint64 {
	if _, _, err := whirParse(input); err != nil {
		return 0
	}
	return params.WhirVerifyBaseGas + uint64(len(input))*params.WhirVerifyPerByteGas
}

func (c *whirVerify) Run(input []byte) ([]byte, error) {
	set, vars, err := whirParse(input)
	if err != nil {
		return nil, err
	}
	pointEnd := whirHeaderLength + int(vars)*whirExtBytes
	session := input[3:whirHeaderLength]
	point := input[whirHeaderLength:pointEnd]
	value := input[pointEnd : pointEnd+whirExtBytes]
	proof := input[pointEnd+whirExtBytes:]
	switch whirffi.Verify(set, vars, session, point, value, proof) {
	case 1:
		return common.LeftPadBytes([]byte{1}, 32), nil
	case 0, -2:
		return make([]byte, 32), nil
	default:
		return nil, errWhirMalformed
	}
}
