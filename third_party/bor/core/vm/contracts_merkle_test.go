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
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"sort"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
)

func merkleAddrHex() string { return hex.EncodeToString(MerkleMultiproofAddress.Bytes()) }

// Through the precompile table and the generic runner, as the EVM calls it.
func TestPrecompiledMerkleMultiproofTable(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	tree := newTestTree(rng, 32, 10)
	in := tree.multiproof([]int{3, 700, 701, 1000})
	test := precompiledTest{Input: hex.EncodeToString(in), Expected: hex.EncodeToString(merkleOne),
		Name: "table", Gas: (&merkleMultiproof{}).RequiredGas(in)}
	testPrecompiled(merkleAddrHex(), test, t)
	testPrecompiledOOG(merkleAddrHex(), test, t)
}

// testTree is a full binary Merkle tree built the obvious way, level by level, as an oracle
// written independently of the precompile's in-place layer walk.
type testTree struct {
	d      int
	levels [][][]byte // levels[0] are the leaves, levels[h] the root
}

func newTestTree(rng *rand.Rand, d, h int) *testTree {
	leaves := make([][]byte, 1<<h)
	for i := range leaves {
		leaves[i] = make([]byte, d)
		rng.Read(leaves[i])
	}
	t := &testTree{d: d, levels: [][][]byte{leaves}}
	for l := 0; l < h; l++ {
		prev := t.levels[l]
		next := make([][]byte, len(prev)/2)
		for i := range next {
			next[i] = crypto.Keccak256(prev[2*i], prev[2*i+1])[:d]
		}
		t.levels = append(t.levels, next)
	}
	return t
}

func (t *testTree) root() []byte { return t.levels[len(t.levels)-1][0] }

// multiproof builds the precompile input for the sorted distinct indices. The sibling order is
// derived from the set of known nodes per level, not from the precompile's walk.
func (t *testTree) multiproof(indices []int) []byte {
	h := len(t.levels) - 1
	in := []byte{merkleVersion1, merkleHashKeccak, byte(t.d), byte(h), 0, 0}
	binary.BigEndian.PutUint16(in[4:], uint16(len(indices)))
	in = append(in, t.root()...)
	for _, i := range indices {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(i))
		in = append(in, b[:]...)
		in = append(in, t.levels[0][i]...)
	}
	known := map[int]bool{}
	for _, i := range indices {
		known[i] = true
	}
	for l := 0; l < h; l++ {
		keys := make([]int, 0, len(known))
		for k := range known {
			keys = append(keys, k)
		}
		sort.Ints(keys)
		next := map[int]bool{}
		for _, k := range keys {
			if !known[k^1] {
				in = append(in, t.levels[l][k^1]...)
			}
			next[k>>1] = true
		}
		known = next
	}
	return in
}

// verifyPaths is a second oracle: every leaf checked on its own authentication path.
func (t *testTree) verifyPaths(indices []int) bool {
	h := len(t.levels) - 1
	for _, i := range indices {
		node := t.levels[0][i]
		for l, k := 0, i; l < h; l, k = l+1, k>>1 {
			sib := t.levels[l][k^1]
			if k&1 == 0 {
				node = crypto.Keccak256(node, sib)[:t.d]
			} else {
				node = crypto.Keccak256(sib, node)[:t.d]
			}
		}
		if !bytes.Equal(node, t.root()) {
			return false
		}
	}
	return true
}

func merkleRun(t *testing.T, in []byte) ([]byte, uint64, error) {
	t.Helper()
	p := &merkleMultiproof{}
	gas := p.RequiredGas(in)
	out, _, err := RunPrecompiledContract(p, in, gas)
	return out, gas, err
}

var merkleOne = append(make([]byte, 31), 1)

func randomIndices(rng *rand.Rand, h, n int) []int {
	set := map[int]bool{}
	for len(set) < n {
		set[rng.Intn(1<<h)] = true
	}
	out := make([]int, 0, n)
	for k := range set {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

func TestMerkleMultiproofRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for _, d := range []int{16, 20, 32} {
		for _, h := range []int{1, 2, 5, 10, 14} {
			for _, n := range []int{1, 2, 3, 17, 100} {
				if n > 1<<h {
					continue
				}
				tree := newTestTree(rng, d, h)
				idx := randomIndices(rng, h, n)
				if !tree.verifyPaths(idx) {
					t.Fatal("oracle broken")
				}
				in := tree.multiproof(idx)
				out, gas, err := merkleRun(t, in)
				if err != nil || !bytes.Equal(out, merkleOne) {
					t.Fatalf("d=%d h=%d n=%d: want valid, got %x %v", d, h, n, out, err)
				}
				// the gas counts n + m - 1 hashes; recount them from the oracle's input
				_, _, nn, m, _ := merkleHeader(in)
				if gas != params.MerkleMultiproofBaseGas+uint64(nn+m-1)*params.MerkleMultiproofPerHashGas {
					t.Fatalf("gas %d", gas)
				}
				// one flipped bit anywhere in a leaf, a sibling or the root gives 0, never an error
				for trial := 0; trial < 8; trial++ {
					bad := append([]byte(nil), in...)
					pos := merkleHeaderLength + rng.Intn(len(in)-merkleHeaderLength)
					// skip index bytes: a changed index is a different statement, tested below
					if pos >= merkleHeaderLength+d && (pos-merkleHeaderLength-d)%(4+d) < 4 && pos < merkleHeaderLength+d+n*(4+d) {
						continue
					}
					bad[pos] ^= 1 << uint(rng.Intn(8))
					out, _, err := merkleRun(t, bad)
					if err != nil || !bytes.Equal(out, make([]byte, 32)) {
						t.Fatalf("d=%d h=%d n=%d flipped byte %d: want 0, got %x %v", d, h, n, pos, out, err)
					}
				}
			}
		}
	}
}

// A full opening (every leaf) needs no sibling at all.
func TestMerkleMultiproofAllLeaves(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	tree := newTestTree(rng, 32, 6)
	idx := make([]int, 64)
	for i := range idx {
		idx[i] = i
	}
	in := tree.multiproof(idx)
	if _, _, _, m, _ := merkleHeader(in); m != 0 {
		t.Fatalf("m = %d", m)
	}
	if out, _, err := merkleRun(t, in); err != nil || !bytes.Equal(out, merkleOne) {
		t.Fatalf("got %x %v", out, err)
	}
}

// Moving a leaf to another index, with the same siblings, must not verify.
func TestMerkleMultiproofIndexBinding(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	tree := newTestTree(rng, 32, 8)
	in := tree.multiproof([]int{5})
	for _, other := range []uint32{4, 6, 7, 133, 255} {
		bad := append([]byte(nil), in...)
		binary.BigEndian.PutUint32(bad[merkleHeaderLength+32:], other)
		out, _, err := merkleRun(t, bad)
		if err != nil || !bytes.Equal(out, make([]byte, 32)) {
			t.Fatalf("index %d: got %x %v", other, out, err)
		}
	}
}

func TestMerkleMultiproofMalformed(t *testing.T) {
	rng := rand.New(rand.NewSource(4))
	tree := newTestTree(rng, 32, 4)
	good := tree.multiproof([]int{1, 2, 9})
	mod := func(f func(b []byte) []byte) []byte { return f(append([]byte(nil), good...)) }
	cases := map[string][]byte{
		"empty":            {},
		"short header":     good[:5],
		"version 0":        mod(func(b []byte) []byte { b[0] = 0; return b }),
		"version 2":        mod(func(b []byte) []byte { b[0] = 2; return b }),
		"hash 0":           mod(func(b []byte) []byte { b[1] = 0; return b }),
		"hash 2":           mod(func(b []byte) []byte { b[1] = 2; return b }),
		"digest 15":        mod(func(b []byte) []byte { b[2] = 15; return b }),
		"digest 33":        mod(func(b []byte) []byte { b[2] = 33; return b }),
		"depth 0":          mod(func(b []byte) []byte { b[3] = 0; return b }),
		"depth 33":         mod(func(b []byte) []byte { b[3] = 33; return b }),
		"count 0":          mod(func(b []byte) []byte { b[4], b[5] = 0, 0; return b }),
		"count 4097":       mod(func(b []byte) []byte { binary.BigEndian.PutUint16(b[4:], 4097); return b }),
		"count above 2^h":  mod(func(b []byte) []byte { binary.BigEndian.PutUint16(b[4:], 17); return b }),
		"sibling missing":  good[:len(good)-32],
		"sibling extra":    append(append([]byte(nil), good...), make([]byte, 32)...),
		"partial sibling":  good[:len(good)-1],
		"index too large":  mod(func(b []byte) []byte { binary.BigEndian.PutUint32(b[38:], 16); return b }),
		"indices equal":    mod(func(b []byte) []byte { binary.BigEndian.PutUint32(b[38+36:], 1); return b }),
		"indices unsorted": mod(func(b []byte) []byte { binary.BigEndian.PutUint32(b[38+36:], 0); return b }),
	}
	for name, in := range cases {
		p := &merkleMultiproof{}
		gas := p.RequiredGas(in)
		if _, _, err := RunPrecompiledContract(p, in, gas+1_000_000); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// The work of Run is bounded by the gas: count the hashes Run performs on valid, invalid and
// malformed inputs and compare with RequiredGas.
func TestMerkleMultiproofGasBoundsWork(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	for trial := 0; trial < 200; trial++ {
		h := 1 + rng.Intn(10)
		n := 1 + rng.Intn(1<<h)
		if n > 40 {
			n = 40
		}
		tree := newTestTree(rng, 32, h)
		in := tree.multiproof(randomIndices(rng, h, n))
		// drop or add up to three siblings
		switch rng.Intn(3) {
		case 1:
			cut := 32 * rng.Intn(4)
			if cut < len(in)-38-n*36 {
				in = in[:len(in)-cut]
			}
		case 2:
			in = append(in, make([]byte, 32*rng.Intn(4))...)
		}
		_, _, nn, m, err := merkleHeader(in)
		if err != nil {
			continue
		}
		hashes := merkleCountHashes(in)
		if hashes > nn+m-1 {
			t.Fatalf("trial %d: %d hashes > charged %d", trial, hashes, nn+m-1)
		}
	}
}

// merkleCountHashes replays Run's walk and counts the hash calls (same loop, no hashing).
func merkleCountHashes(input []byte) int {
	d, h, n, m, _ := merkleHeader(input)
	idx := make([]uint32, n)
	pos := merkleHeaderLength + d
	for i := 0; i < n; i++ {
		idx[i] = binary.BigEndian.Uint32(input[pos:])
		pos += 4 + d
	}
	used, hashes := 0, 0
	for level := 0; level < h; level++ {
		k := 0
		for i := 0; i < n; {
			cur := idx[i]
			if i+1 < n && idx[i+1] == cur^1 {
				i += 2
			} else {
				if used == m {
					return hashes
				}
				used++
				i++
			}
			hashes++
			idx[k] = cur >> 1
			k++
		}
		n = k
	}
	return hashes
}

// TestMerkleMultiproofWriteVector writes one input (depth 20, 100 leaves, 32-byte nodes, the shape
// of one WHIR round's openings) as hex to the file named by MERKLE_VECTOR_OUT, for a devnet run.
func TestMerkleMultiproofWriteVector(t *testing.T) {
	out := os.Getenv("MERKLE_VECTOR_OUT")
	if out == "" {
		t.Skip("MERKLE_VECTOR_OUT not set")
	}
	rng := rand.New(rand.NewSource(20))
	tree := newTestTree(rng, 32, 20)
	in := tree.multiproof(randomIndices(rng, 20, 100))
	_, _, n, m, _ := merkleHeader(in)
	line := fmt.Sprintf("{\"leaves\":%d,\"siblings\":%d,\"hashes\":%d,\"gas\":%d,\"input\":\"%x\"}\n", n, m, n+m-1, (&merkleMultiproof{}).RequiredGas(in), in)
	if err := os.WriteFile(out, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The gas of the largest input a 30 M gas transaction can carry, as a sanity check of the
// price against the work: depth 32, 4096 leaves, every path disjoint below the top 12 levels.
func BenchmarkMerkleMultiproofShapes(b *testing.B) {
	rng := rand.New(rand.NewSource(6))
	for _, c := range []struct{ d, h, n int }{{32, 16, 1}, {32, 16, 64}, {20, 16, 64}, {32, 20, 256}, {32, 12, 4096}} {
		tree := newTestTree(rng, c.d, c.h)
		in := tree.multiproof(randomIndices(rng, c.h, c.n))
		p := &merkleMultiproof{}
		gas := p.RequiredGas(in)
		_, _, n, m, _ := merkleHeader(in)
		b.Run(fmt.Sprintf("d%d-h%d-n%d-hashes%d", c.d, c.h, c.n, n+m-1), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := p.Run(in); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(n+m-1), "hashes/op")
			b.ReportMetric(float64(gas), "gas/op")
		})
	}
}
