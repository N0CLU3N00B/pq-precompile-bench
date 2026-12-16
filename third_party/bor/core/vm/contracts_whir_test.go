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
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/params"
)

func TestVerifierForkGating(t *testing.T) {
	cfg := *params.TestChainConfig
	cfg.ShanghaiBlock = big.NewInt(0)
	cfg.CancunBlock = big.NewInt(0)
	cfg.PragueBlock = nil
	cfg.VerkleBlock = nil
	cfg.KeccakFBlock = big.NewInt(5)
	cfg.VerifierBlock = big.NewInt(10)
	if err := cfg.CheckConfigForkOrder(); err != nil {
		t.Fatal(err)
	}
	has := func(addrs []common.Address, want common.Address) bool {
		for _, a := range addrs {
			if a == want {
				return true
			}
		}
		return false
	}
	for _, tc := range []struct {
		block            int64
		keccak, verifier bool
	}{{0, false, false}, {5, true, false}, {9, true, false}, {10, true, true}, {11, true, true}} {
		rules := cfg.Rules(big.NewInt(tc.block), false, 0)
		evm := &EVM{chainRules: rules}
		for _, a := range []struct {
			addr common.Address
			want bool
		}{{KeccakFAddress, tc.keccak}, {MerkleMultiproofAddress, tc.verifier}, {WhirVerifyAddress, tc.verifier}} {
			if got := has(ActivePrecompiles(rules), a.addr); got != a.want {
				t.Errorf("block %d: %x in ActivePrecompiles = %v, want %v", tc.block, a.addr, got, a.want)
			}
			if _, ok := evm.precompile(a.addr); ok != a.want {
				t.Errorf("block %d: evm.precompile(%x) = %v, want %v", tc.block, a.addr, ok, a.want)
			}
		}
		for addr := range PrecompiledContractsCancun {
			if _, ok := evm.precompile(addr); !ok {
				t.Errorf("block %d: Cancun precompile %x missing", tc.block, addr)
			}
		}
	}
	if len(PrecompiledAddressesVerifier) != len(PrecompiledAddressesKeccakF)+2 {
		t.Errorf("Verifier set has %d addresses, KeccakF %d", len(PrecompiledAddressesVerifier), len(PrecompiledAddressesKeccakF))
	}
	for addr := range PrecompiledContractsBLS {
		if addr == MerkleMultiproofAddress || addr == WhirVerifyAddress {
			t.Errorf("address %x collides with a BLS precompile", addr)
		}
	}
}

func TestVerifierForkOrder(t *testing.T) {
	base := *params.TestChainConfig
	base.ShanghaiBlock = big.NewInt(0)
	base.CancunBlock = big.NewInt(0)
	base.PragueBlock = nil
	base.VerkleBlock = nil
	for _, tc := range []struct {
		keccak, verifier *big.Int
		ok               bool
	}{
		{nil, nil, true},
		{big.NewInt(3), nil, true},
		{big.NewInt(3), big.NewInt(3), true},
		{big.NewInt(3), big.NewInt(7), true},
		{nil, big.NewInt(7), false},
		{big.NewInt(8), big.NewInt(7), false},
	} {
		cfg := base
		cfg.KeccakFBlock, cfg.VerifierBlock = tc.keccak, tc.verifier
		if err := cfg.CheckConfigForkOrder(); (err == nil) != tc.ok {
			t.Errorf("keccakF %v verifier %v: err %v, want ok %v", tc.keccak, tc.verifier, err, tc.ok)
		}
	}
}

// Header checks of WHIR_VERIFY that do not need the library.
func TestWhirVerifyMalformed(t *testing.T) {
	good := func(vars int) []byte {
		in := make([]byte, whirHeaderLength+(vars+1)*whirExtBytes+100)
		in[0], in[1], in[2] = 1, 1, byte(vars)
		return in
	}
	cases := map[string][]byte{
		"empty":       {},
		"short":       good(10)[:whirHeaderLength-1],
		"version 0":   func() []byte { b := good(10); b[0] = 0; return b }(),
		"set 0":       func() []byte { b := good(10); b[1] = 0; return b }(),
		"set 7":       func() []byte { b := good(10); b[1] = 7; return b }(),
		"vars 9":      func() []byte { b := good(10); b[2] = 9; return b }(),
		"vars 25":     func() []byte { b := good(10); b[2] = 25; return b }(),
		"no value":    good(10)[:whirHeaderLength+10*whirExtBytes+5],
		"proof large": append(good(10), make([]byte, WhirVerifyMaxProof)...),
	}
	for name, in := range cases {
		p := &whirVerify{}
		if g := p.RequiredGas(in); g != 0 {
			t.Errorf("%s: gas %d for a malformed input", name, g)
		}
		if _, err := p.Run(in); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// the gas of a well-formed input grows with its length
	p := &whirVerify{}
	a, b := good(10), append(good(10), make([]byte, 1000)...)
	if p.RequiredGas(b)-p.RequiredGas(a) != 1000*params.WhirVerifyPerByteGas {
		t.Errorf("per-byte gas")
	}
}
