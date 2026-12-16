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
	"encoding/binary"
	"errors"
	"math/bits"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/params"
)

// KeccakFAddress is the address of the Keccak-p[1600, n_r] precompile: the lowest address of
// the range EIP-7587 reserves for chain-specific precompiles (0x100-0x1ff) that no RIP
// claimed when this was written (0x100 P256VERIFY, 0x101 RIP-7728, 0x1ff RIP-7875).
var KeccakFAddress = common.BytesToAddress([]byte{0x01, 0x02})

// keccakF implements the Keccak-p[1600, n_r] permutation (FIPS 202, section 3.3) as a
// precompiled contract.
//
// Input (204 bytes):  rounds (4 bytes, big-endian, 1..24) || state (200 bytes)
// Output (200 bytes): the permuted state.
//
// The state is the 25 lanes A[x, y] in the order x + 5y, each lane a 64-bit little-endian
// word: the byte order of FIPS 202 and of the Keccak team's reference code. With rounds = 24
// the permutation is Keccak-f[1600]; with rounds = n < 24 it is Keccak-p[1600, n], which runs
// the last n rounds (round indices 24-n .. 23), as TurboSHAKE and KangarooTwelve use with
// n = 12.
type keccakF struct{}

const (
	keccakFInputLength = 4 + 200
	keccakFStateLength = 200
	keccakFMaxRounds   = 24
)

var (
	errKeccakFInvalidInputLength = errors.New("invalid input length")
	errKeccakFInvalidRounds      = errors.New("invalid number of rounds")
)

// RequiredGas returns the gas required to execute the pre-compiled contract. A malformed
// input costs nothing here; Run then fails and the call consumes all the gas given to it.
func (c *keccakF) RequiredGas(input []byte) uint64 {
	if len(input) != keccakFInputLength {
		return 0
	}
	rounds := binary.BigEndian.Uint32(input[0:4])
	if rounds == 0 || rounds > keccakFMaxRounds {
		return 0
	}
	return params.KeccakFBaseGas + uint64(rounds)*params.KeccakFPerRoundGas
}

func (c *keccakF) Run(input []byte) ([]byte, error) {
	if len(input) != keccakFInputLength {
		return nil, errKeccakFInvalidInputLength
	}
	rounds := binary.BigEndian.Uint32(input[0:4])
	if rounds == 0 || rounds > keccakFMaxRounds {
		return nil, errKeccakFInvalidRounds
	}
	var a [25]uint64
	for i := 0; i < 25; i++ {
		a[i] = binary.LittleEndian.Uint64(input[4+8*i:])
	}
	keccakP1600(&a, int(rounds))

	output := make([]byte, keccakFStateLength)
	for i := 0; i < 25; i++ {
		binary.LittleEndian.PutUint64(output[8*i:], a[i])
	}
	return output, nil
}

// keccakRoundConstants are RC[i_r] for i_r = 0..23 (FIPS 202, Algorithm 6). The test
// recomputes them from the rc(t) LFSR of Algorithm 5.
var keccakRoundConstants = [24]uint64{
	0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
	0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
	0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
	0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

// keccakRho[x+5y] is the rotation offset of lane (x, y) (FIPS 202, Table 2).
var keccakRho = [25]int{
	0, 1, 62, 28, 27,
	36, 44, 6, 55, 20,
	3, 10, 43, 25, 39,
	41, 45, 15, 21, 8,
	18, 2, 61, 56, 14,
}

// keccakPi[x+5y] is the index the lane (x, y) moves to under pi: A'[y, 2x+3y] = A[x, y].
var keccakPi = func() (pi [25]int) {
	for x := 0; x < 5; x++ {
		for y := 0; y < 5; y++ {
			pi[x+5*y] = y + 5*((2*x+3*y)%5)
		}
	}
	return pi
}()

// keccakP1600 applies the last n rounds of Keccak-f[1600] to a, 1 <= n <= 24.
func keccakP1600(a *[25]uint64, n int) {
	var b [25]uint64
	for ir := keccakFMaxRounds - n; ir < keccakFMaxRounds; ir++ {
		// theta
		c0 := a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20]
		c1 := a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21]
		c2 := a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22]
		c3 := a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23]
		c4 := a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24]
		d0 := c4 ^ bits.RotateLeft64(c1, 1)
		d1 := c0 ^ bits.RotateLeft64(c2, 1)
		d2 := c1 ^ bits.RotateLeft64(c3, 1)
		d3 := c2 ^ bits.RotateLeft64(c4, 1)
		d4 := c3 ^ bits.RotateLeft64(c0, 1)
		for y := 0; y < 25; y += 5 {
			a[y] ^= d0
			a[y+1] ^= d1
			a[y+2] ^= d2
			a[y+3] ^= d3
			a[y+4] ^= d4
		}
		// rho and pi
		for i := 0; i < 25; i++ {
			b[keccakPi[i]] = bits.RotateLeft64(a[i], keccakRho[i])
		}
		// chi
		for y := 0; y < 25; y += 5 {
			b0, b1, b2, b3, b4 := b[y], b[y+1], b[y+2], b[y+3], b[y+4]
			a[y] = b0 ^ (^b1 & b2)
			a[y+1] = b1 ^ (^b2 & b3)
			a[y+2] = b2 ^ (^b3 & b4)
			a[y+3] = b3 ^ (^b4 & b0)
			a[y+4] = b4 ^ (^b0 & b1)
		}
		// iota
		a[0] ^= keccakRoundConstants[ir]
	}
}
