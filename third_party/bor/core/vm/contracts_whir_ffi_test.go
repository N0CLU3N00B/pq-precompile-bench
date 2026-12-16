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

//go:build whirffi

package vm

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"os"
	"testing"
)

// whirVector is one line of testdata/precompiles/whir-vectors.jsonl, written by
// crypto/whirffi/rust/src/bin/gen.rs from proofs of the WHIR reference prover.
type whirVector struct {
	Name           string  `json:"name"`
	Set            int     `json:"set"`
	Vars           int     `json:"vars"`
	ProofBytes     int     `json:"proofBytes"`
	VerifyUsMedian float64 `json:"verifyUsMedian"`
	Expected       int     `json:"expected"`
	Input          string  `json:"input"`
}

func loadWhirVectors(t testing.TB) []whirVector {
	path := "testdata/precompiles/whir-vectors.jsonl"
	if p := os.Getenv("WHIR_VECTORS"); p != "" {
		path = p // larger vectors kept outside the tree, for benchmarks
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []whirVector
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4<<20), 4<<20)
	for sc.Scan() {
		var v whirVector
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	if len(out) == 0 {
		t.Fatal("no vectors")
	}
	return out
}

func TestWhirVerifyVectors(t *testing.T) {
	for _, v := range loadWhirVectors(t) {
		in, _ := hex.DecodeString(v.Input)
		p := &whirVerify{}
		out, _, err := RunPrecompiledContract(p, in, p.RequiredGas(in))
		if len(in)-whirHeaderLength-(v.Vars+1)*whirExtBytes > WhirVerifyMaxProof {
			// above the length cap: malformed whatever the proof (unique decoding at 2^22)
			if err == nil {
				t.Errorf("%s: proof above the cap accepted as input", v.Name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if int(out[31]) != v.Expected {
			t.Errorf("%s: got %d, want %d", v.Name, out[31], v.Expected)
		}
	}
}

// Random corruption of valid proofs: every one must give 0 or fail as malformed, never 1,
// and never panic the process.
func TestWhirVerifyCorruption(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	for _, v := range loadWhirVectors(t) {
		if v.Expected != 1 {
			continue
		}
		in, _ := hex.DecodeString(v.Input)
		proofStart := whirHeaderLength + (v.Vars+1)*whirExtBytes
		for trial := 0; trial < 64; trial++ {
			bad := append([]byte(nil), in...)
			pos := proofStart + rng.Intn(len(in)-proofStart)
			bad[pos] ^= byte(1 + rng.Intn(255))
			out, err := (&whirVerify{}).Run(bad)
			if err == nil && out[31] == 1 {
				t.Fatalf("%s: corrupted byte %d accepted", v.Name, pos-proofStart)
			}
		}
	}
}

// BenchmarkWhirVerify times the precompile on each vector: valid proofs, and the invalid ones
// (a failing proof must not cost more than a valid one).
func BenchmarkWhirVerify(b *testing.B) {
	for _, v := range loadWhirVectors(b) {
		in, _ := hex.DecodeString(v.Input)
		p := &whirVerify{}
		if _, _, err := whirParse(in); err != nil {
			continue // above the cap
		}
		b.Run(v.Name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := p.Run(in); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(p.RequiredGas(in)), "gas/op")
			b.ReportMetric(float64(len(in)), "inputBytes")
		})
	}
}
