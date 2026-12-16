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
	"errors"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
)

// MerkleMultiproofAddress is the address of the Merkle multiproof precompile, the next free
// address of the EIP-7587 range after the Keccak-p[1600] precompile at 0x102.
var MerkleMultiproofAddress = common.BytesToAddress([]byte{0x01, 0x03})

// merkleMultiproof checks that a set of leaves lies in a binary Merkle tree with a given
// root, from one deduplicated multiproof. It is a building block for hash-based proof
// verifiers (FRI, STIR, WHIR), whose query phase opens many leaves of one tree.
//
// Input:
//
//	version   1 byte   must be 1
//	hashId    1 byte   1 = Keccak-256 (no other value is defined)
//	digestLen 1 byte   d, 16..32: a node is the first d bytes of the hash output
//	depth     1 byte   h, 1..32: the tree has 2^h leaves
//	count     2 bytes  n, big-endian, 1..4096: number of opened leaves
//	root      d bytes
//	n times:  index (4 bytes, big-endian, < 2^h, strictly increasing) || leaf node (d bytes)
//	siblings  m * d bytes, in the order the algorithm below consumes them
//
// Algorithm: the current layer is the list of (index, node) pairs, sorted by index. For each
// of the h levels, walk the layer from the left: if the next pair is the sibling of the
// current one (index ^ 1), combine the two; otherwise take the next node of the sibling
// stream as the sibling. The parent is (index >> 1, first d bytes of H(left || right)).
// After h levels the layer is one pair with index 0; the proof is valid when its node equals
// the root and every sibling was consumed.
//
// Output: a 32-byte word, 1 when the proof is valid, 0 when the computed root differs. A
// malformed input (any rule above broken, siblings missing or left over) fails the call.
//
// Leaf hashing (how a leaf's field elements become a leaf node) is left to the caller: it is
// one KECCAK256 opcode per leaf, and conventions differ between proof systems.
type merkleMultiproof struct{}

const (
	merkleHeaderLength = 6
	merkleMaxCount     = 4096
	merkleMaxDepth     = 32
	merkleMinDigest    = 16
	merkleMaxDigest    = 32
	merkleHashKeccak   = 1
	merkleVersion1     = 1
)

var (
	errMerkleMalformed = errors.New("malformed merkle multiproof input")
	errMerkleSiblings  = errors.New("merkle multiproof siblings missing or left over")
)

// merkleHeader parses and checks the fixed part of the input. It returns d, h, n and the
// number of sibling nodes m.
func merkleHeader(input []byte) (d, h, n, m int, err error) {
	if len(input) < merkleHeaderLength {
		return 0, 0, 0, 0, errMerkleMalformed
	}
	if input[0] != merkleVersion1 || input[1] != merkleHashKeccak {
		return 0, 0, 0, 0, errMerkleMalformed
	}
	d, h = int(input[2]), int(input[3])
	n = int(binary.BigEndian.Uint16(input[4:6]))
	if d < merkleMinDigest || d > merkleMaxDigest || h < 1 || h > merkleMaxDepth || n < 1 || n > merkleMaxCount {
		return 0, 0, 0, 0, errMerkleMalformed
	}
	if h < 12 && n > 1<<h {
		return 0, 0, 0, 0, errMerkleMalformed
	}
	fixed := merkleHeaderLength + d + n*(4+d)
	if len(input) < fixed || (len(input)-fixed)%d != 0 {
		return 0, 0, 0, 0, errMerkleMalformed
	}
	return d, h, n, (len(input) - fixed) / d, nil
}

// RequiredGas charges per hash. A valid proof with n leaves and m siblings computes exactly
// n + m - 1 hashes (every hash turns two nodes into one, and one node, the root, remains), so
// the price is fixed by the input length before any hashing. A malformed input costs
// nothing here; Run fails and the call consumes all the gas given to it.
func (c *merkleMultiproof) RequiredGas(input []byte) uint64 {
	_, _, n, m, err := merkleHeader(input)
	if err != nil {
		return 0
	}
	return params.MerkleMultiproofBaseGas + uint64(n+m-1)*params.MerkleMultiproofPerHashGas
}

func (c *merkleMultiproof) Run(input []byte) ([]byte, error) {
	d, h, n, m, err := merkleHeader(input)
	if err != nil {
		return nil, err
	}
	root := input[merkleHeaderLength : merkleHeaderLength+d]
	pos := merkleHeaderLength + d

	idx := make([]uint32, n)
	nodes := make([]byte, n*d)
	for i := 0; i < n; i++ {
		idx[i] = binary.BigEndian.Uint32(input[pos:])
		if h < 32 && idx[i]>>uint(h) != 0 {
			return nil, errMerkleMalformed
		}
		if i > 0 && idx[i] <= idx[i-1] {
			return nil, errMerkleMalformed
		}
		copy(nodes[i*d:], input[pos+4:pos+4+d])
		pos += 4 + d
	}
	siblings := input[pos:]
	used := 0

	hasher := crypto.NewKeccakState()
	var buf [64]byte
	var out [32]byte
	hash := func(dst, left, right []byte) {
		copy(buf[:d], left)
		copy(buf[d:2*d], right)
		hasher.Reset()
		hasher.Write(buf[:2*d])
		hasher.Read(out[:])
		copy(dst, out[:d])
	}
	for level := 0; level < h; level++ {
		k := 0 // write position of the next layer, in place
		for i := 0; i < n; {
			cur := idx[i]
			node := nodes[i*d : (i+1)*d]
			dst := nodes[k*d : (k+1)*d]
			if i+1 < n && idx[i+1] == cur^1 {
				// cur is even here: the list is sorted and the pair differs in the last bit
				hash(dst, node, nodes[(i+1)*d:(i+2)*d])
				i += 2
			} else {
				if used == m {
					return nil, errMerkleSiblings
				}
				sib := siblings[used*d : (used+1)*d]
				used++
				if cur&1 == 0 {
					hash(dst, node, sib)
				} else {
					hash(dst, sib, node)
				}
				i++
			}
			idx[k] = cur >> 1
			k++
		}
		n = k
	}
	if used != m {
		return nil, errMerkleSiblings
	}
	// n == 1 and idx[0] == 0 hold here: after h levels every index is below 2^0
	if bytes.Equal(nodes[:d], root) {
		return common.LeftPadBytes([]byte{1}, 32), nil
	}
	return make([]byte, 32), nil
}
