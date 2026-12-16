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
	"math/big"
	"math/rand"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/params"
	"golang.org/x/crypto/sha3"
)

func TestPrecompiledKeccakF(t *testing.T)      { testJson("keccakF", keccakFAddrHex(), t) }
func TestPrecompiledKeccakFFail(t *testing.T)  { testJsonFail("keccakF", keccakFAddrHex(), t) }
func BenchmarkPrecompiledKeccakF(b *testing.B) { benchJson("keccakF", keccakFAddrHex(), b) }
func keccakFAddrHex() string                   { return hex.EncodeToString(KeccakFAddress.Bytes()) }

// BenchmarkKeccakFReference times one permutation through golang.org/x/crypto/sha3 (the code
// behind the KECCAK256 opcode: a 32-byte message is one block) and through keccakP1600, for
// comparison with the precompile benchmark.
func BenchmarkKeccakFReference(b *testing.B) {
	b.Run("x/crypto-Keccak256-32B", func(b *testing.B) {
		msg := make([]byte, 32)
		h := sha3.NewLegacyKeccak256()
		out := make([]byte, 0, 32)
		for i := 0; i < b.N; i++ {
			h.Reset()
			h.Write(msg)
			out = h.Sum(out[:0])
		}
	})
	for _, n := range []int{24, 12} {
		b.Run(fmt.Sprintf("keccakP1600-%d", n), func(b *testing.B) {
			var a [25]uint64
			for i := 0; i < b.N; i++ {
				keccakP1600(&a, n)
			}
		})
	}
}

func TestPrecompiledKeccakFOOG(t *testing.T) {
	tests, err := loadJson("keccakF")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range tests {
		testPrecompiledOOG(keccakFAddrHex(), test, t)
	}
}

// keccakFCall runs the precompile on (rounds, state) through RunPrecompiledContract.
func keccakFCall(t *testing.T, rounds uint32, state []byte) []byte {
	t.Helper()
	in := make([]byte, keccakFInputLength)
	binary.BigEndian.PutUint32(in, rounds)
	copy(in[4:], state)
	p := &keccakF{}
	out, _, err := RunPrecompiledContract(p, in, p.RequiredGas(in))
	if err != nil {
		t.Fatalf("rounds %d: %v", rounds, err)
	}
	return out
}

// sponge is a plain sponge over the precompile: rate in bytes, domain byte ds (0x01 Keccak,
// 0x06 SHA-3, 0x1F SHAKE, 0x01..0x7F TurboSHAKE), final bit 0x80 in the last rate byte.
func sponge(t *testing.T, rounds uint32, rate int, ds byte, msg []byte, outLen int) []byte {
	t.Helper()
	state := make([]byte, 200)
	padded := append(append([]byte{}, msg...), ds)
	for len(padded)%rate != 0 {
		padded = append(padded, 0)
	}
	padded[len(padded)-1] |= 0x80
	for off := 0; off < len(padded); off += rate {
		for i := 0; i < rate; i++ {
			state[i] ^= padded[off+i]
		}
		state = keccakFCall(t, rounds, state)
	}
	var out []byte
	for {
		out = append(out, state[:rate]...)
		if len(out) >= outLen {
			return out[:outLen]
		}
		state = keccakFCall(t, rounds, state)
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Published vectors. Keccak-f[1600]: the Keccak team's KeccakF-1600-IntermediateValues.txt
// (XKCP, tests/TestVectors), the all-zero state and the second permutation of its output.
// Keccak-p[1600, 12]: TurboSHAKE, RFC 9861 section 5. SHA-3 and SHAKE: the NIST examples
// SHA3-256_Msg0, SHA3-512_Msg0 and SHAKE256_Msg0 (csrc.nist.gov).
const (
	xkcpZeroAfterOne = "E7DDE140798F25F18A47C033F9CCD584EEA95AA61E2698D54D49806F304715BD57D05362054E288BD46F8E7F2DA497FFC44746A4A0E5FE90762E19D60CDA5B8C9C05191BF7A630AD64FC8FD0B75A933035D617233FA95AEB0321710D26E6A6A95F55CFDB167CA58126C84703CD31B8439F56A5111A2FF20161AED9215A63E505F270C98CF2FEBE641166C47B95703661CB0ED04F555A7CB8C832CF1C8AE83E8C14263AAE22790C94E409C5A224F94118C26504E72635F5163BA1307FE944F67549A2EC5C7BFFF1EA"
	xkcpZeroAfterTwo = "3CCB6EF94D955C2D6DB55770D02C336A6C6BD770128D3D0994D06955B2D9208A56F1E7E5994F9C4F38FB65DAA2B957F90DAF7512AE3D7785F710D8C347F2F4FA59879AF7E69E1B1F25B498EE0FCCFEE4A168CEB9B661CE684F978FBAC466EADEF5B1AF6E833DC433D9DB1927045406E065128309F0A9F87C434717BFA64954FD404B99D833ADDD9774E70B5DFCD5EA483CB0B755EEC8B8E3E9429E646E22A0917BDDBAE729310E90E8CCA3FAC59E2A20B63D1C4E4602345B59104CA4624E9F605CBF8F6AD26CD020"
)

func TestKeccakFPublishedVectors(t *testing.T) {
	one := keccakFCall(t, 24, make([]byte, 200))
	if want := unhex(t, xkcpZeroAfterOne); !bytes.Equal(one, want) {
		t.Fatalf("Keccak-f[1600](0): got %X", one)
	}
	if got, want := keccakFCall(t, 24, one), unhex(t, xkcpZeroAfterTwo); !bytes.Equal(got, want) {
		t.Fatalf("Keccak-f[1600](Keccak-f[1600](0)): got %X", got)
	}
	for _, v := range []struct {
		name   string
		rounds uint32
		rate   int
		ds     byte
		msg    string
		outLen int
		want   string
	}{
		{"TurboSHAKE128(empty, D=1F, 32), RFC 9861", 12, 168, 0x1f, "", 32,
			"1E 41 5F 1C 59 83 AF F2 16 92 17 27 7D 17 BB 53 8C D9 45 A3 97 DD EC 54 1F 1C E4 1A F2 C1 B7 4C"},
		{"TurboSHAKE128(empty, D=1F, 64), RFC 9861", 12, 168, 0x1f, "", 64,
			"1E 41 5F 1C 59 83 AF F2 16 92 17 27 7D 17 BB 53 8C D9 45 A3 97 DD EC 54 1F 1C E4 1A F2 C1 B7 4C 3E 8C CA E2 A4 DA E5 6C 84 A0 4C 23 85 C0 3C 15 E8 19 3B DF 58 73 73 63 32 16 91 C0 54 62 C8 DF"},
		{"TurboSHAKE256(empty, D=1F, 64), RFC 9861", 12, 136, 0x1f, "", 64,
			"36 7A 32 9D AF EA 87 1C 78 02 EC 67 F9 05 AE 13 C5 76 95 DC 2C 66 63 C6 10 35 F5 9A 18 F8 E7 DB 11 ED C0 E1 2E 91 EA 60 EB 6B 32 DF 06 DD 7F 00 2F BA FA BB 6E 13 EC 1C C2 0D 99 55 47 60 0D B0"},
		{"SHA3-256(empty), NIST", 24, 136, 0x06, "", 32,
			"A7 FF C6 F8 BF 1E D7 66 51 C1 47 56 A0 61 D6 62 F5 80 FF 4D E4 3B 49 FA 82 D8 0A 4B 80 F8 43 4A"},
		{"SHA3-512(empty), NIST", 24, 72, 0x06, "", 64,
			"A6 9F 73 CC A2 3A 9A C5 C8 B5 67 DC 18 5A 75 6E 97 C9 82 16 4F E2 58 59 E0 D1 DC C1 47 5C 80 A6 15 B2 12 3A F1 F5 F9 4C 11 E3 E9 40 2C 3A C5 58 F5 00 19 9D 95 B6 D3 E3 01 75 85 86 28 1D CD 26"},
		{"SHAKE256(empty, 64), NIST", 24, 136, 0x1f, "", 64,
			"46 B9 DD 2B 0B A8 8D 13 23 3B 3F EB 74 3E EB 24 3F CD 52 EA 62 B8 1B 82 B5 0C 27 64 6E D5 76 2F D7 5D C4 DD D8 C0 F2 00 CB 05 01 9D 67 B5 92 F6 FC 82 1C 49 47 9A B4 86 40 29 2E AC B3 B7 C4 BE"},
	} {
		if got := sponge(t, v.rounds, v.rate, v.ds, unhex(t, v.msg), v.outLen); !bytes.Equal(got, unhex(t, v.want)) {
			t.Errorf("%s: got %X", v.name, got)
		}
	}
}

// TestKeccakFRoundConstants recomputes RC from the rc(t) LFSR (FIPS 202, Algorithms 5 and 6).
func TestKeccakFRoundConstants(t *testing.T) {
	rc := func(tt int) uint64 {
		if tt%255 == 0 {
			return 1
		}
		r := uint16(1) // R = 10000000 as bits R[0..7], R[0] is the low bit here
		for i := 1; i <= tt%255; i++ {
			r <<= 1 // R = 0 || R
			b8 := (r >> 8) & 1
			r ^= b8 | b8<<4 | b8<<5 | b8<<6
			r &= 0xff
		}
		return uint64(r & 1)
	}
	for ir := 0; ir < 24; ir++ {
		var want uint64
		for j := 0; j <= 6; j++ {
			want |= rc(j+7*ir) << ((1 << j) - 1)
		}
		if keccakRoundConstants[ir] != want {
			t.Errorf("RC[%d] = %#x, want %#x", ir, keccakRoundConstants[ir], want)
		}
	}
}

// TestKeccakFAgainstXCrypto checks the 24-round permutation against golang.org/x/crypto/sha3
// through four sponges (SHA3-256, SHA3-512, SHAKE256, legacy Keccak-256) on random messages
// of every length from 0 to 300 bytes, which crosses one to three rate blocks.
func TestKeccakFAgainstXCrypto(t *testing.T) {
	rng := rand.New(rand.NewSource(1600))
	for n := 0; n <= 300; n++ {
		msg := make([]byte, n)
		rng.Read(msg)

		h256 := sha3.Sum256(msg)
		if got := sponge(t, 24, 136, 0x06, msg, 32); !bytes.Equal(got, h256[:]) {
			t.Fatalf("SHA3-256 len %d: got %x want %x", n, got, h256)
		}
		h512 := sha3.Sum512(msg)
		if got := sponge(t, 24, 72, 0x06, msg, 64); !bytes.Equal(got, h512[:]) {
			t.Fatalf("SHA3-512 len %d: got %x want %x", n, got, h512)
		}
		shake := make([]byte, 300) // longer than one rate block: exercises the squeeze
		sha3.ShakeSum256(shake, msg)
		if got := sponge(t, 24, 136, 0x1f, msg, 300); !bytes.Equal(got, shake) {
			t.Fatalf("SHAKE256 len %d: got %x want %x", n, got, shake)
		}
		k := sha3.NewLegacyKeccak256()
		k.Write(msg)
		if got := sponge(t, 24, 136, 0x01, msg, 32); !bytes.Equal(got, k.Sum(nil)) {
			t.Fatalf("Keccak-256 len %d: got %x want %x", n, got, k.Sum(nil))
		}
	}
}

// TestKeccakFRoundsCompose checks that Keccak-p[1600, n] runs the last n rounds: applying
// rounds 0..23-n by hand and then the precompile with n rounds gives Keccak-f[1600].
func TestKeccakFRoundsCompose(t *testing.T) {
	rng := rand.New(rand.NewSource(12))
	var a [25]uint64
	for i := range a {
		a[i] = rng.Uint64()
	}
	full := a
	keccakP1600(&full, 24)
	for n := 1; n < 24; n++ {
		b := a
		for ir := 0; ir < 24-n; ir++ {
			keccakRound(&b, ir)
		}
		state := lanesToBytes(b)
		got := keccakFCall(t, uint32(n), state)
		if !bytes.Equal(got, lanesToBytes(full)) {
			t.Fatalf("n = %d: first rounds + precompile(n) != Keccak-f[1600]", n)
		}
	}
}

// keccakRound runs the one round with index ir, spelled out from FIPS 202 section 3.2
// independently of keccakP1600's loop and its pi table.
func keccakRound(a *[25]uint64, ir int) {
	var c, d [5]uint64
	for x := 0; x < 5; x++ {
		c[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20]
	}
	for x := 0; x < 5; x++ {
		d[x] = c[(x+4)%5] ^ (c[(x+1)%5]<<1 | c[(x+1)%5]>>63)
	}
	for i := 0; i < 25; i++ {
		a[i] ^= d[i%5]
	}
	var b [25]uint64
	for x := 0; x < 5; x++ {
		for y := 0; y < 5; y++ {
			r := uint(keccakRho[x+5*y])
			v := a[x+5*y]
			b[y+5*((2*x+3*y)%5)] = v<<r | v>>((64-r)%64)
		}
	}
	for y := 0; y < 5; y++ {
		for x := 0; x < 5; x++ {
			a[x+5*y] = b[x+5*y] ^ (^b[(x+1)%5+5*y] & b[(x+2)%5+5*y])
		}
	}
	a[0] ^= keccakRoundConstants[ir]
}

func lanesToBytes(a [25]uint64) []byte {
	out := make([]byte, 200)
	for i := 0; i < 25; i++ {
		binary.LittleEndian.PutUint64(out[8*i:], a[i])
	}
	return out
}

// TestKeccakFInputUntouched checks that Run neither changes its input nor aliases it.
func TestKeccakFInputUntouched(t *testing.T) {
	in := make([]byte, keccakFInputLength)
	in[3] = 24
	for i := 4; i < len(in); i++ {
		in[i] = byte(i)
	}
	orig := append([]byte{}, in...)
	out, err := (&keccakF{}).Run(in)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(in, orig) {
		t.Fatal("input modified")
	}
	out[0] ^= 0xff
	if !bytes.Equal(in, orig) {
		t.Fatal("output aliases input")
	}
}

// TestKeccakFGas checks the gas formula and that malformed input prices at zero.
func TestKeccakFGas(t *testing.T) {
	p := &keccakF{}
	for _, r := range []uint32{1, 12, 24} {
		in := make([]byte, keccakFInputLength)
		binary.BigEndian.PutUint32(in, r)
		if got, want := p.RequiredGas(in), params.KeccakFBaseGas+uint64(r)*params.KeccakFPerRoundGas; got != want {
			t.Errorf("rounds %d: gas %d want %d", r, got, want)
		}
	}
	for _, r := range []uint32{0, 25, 0xffffffff} {
		in := make([]byte, keccakFInputLength)
		binary.BigEndian.PutUint32(in, r)
		if got := p.RequiredGas(in); got != 0 {
			t.Errorf("rounds %d: gas %d want 0", r, got)
		}
		if _, err := p.Run(in); err != errKeccakFInvalidRounds {
			t.Errorf("rounds %d: err %v", r, err)
		}
	}
	for _, n := range []int{0, 203, 205, 213} {
		if got := p.RequiredGas(make([]byte, n)); got != 0 {
			t.Errorf("len %d: gas %d want 0", n, got)
		}
	}
}

// TestKeccakFForkGating checks that the precompile exists only from the KeccakF block on,
// and only on top of Cancun, both for the EVM's lookup and for the warm access list.
func TestKeccakFForkGating(t *testing.T) {
	cfg := *params.TestChainConfig
	cfg.ShanghaiBlock = big.NewInt(0)
	cfg.CancunBlock = big.NewInt(0)
	cfg.PragueBlock = nil
	cfg.VerkleBlock = nil
	cfg.KeccakFBlock = big.NewInt(10)
	if err := cfg.CheckConfigForkOrder(); err != nil {
		t.Fatal(err)
	}
	has := func(addrs []common.Address) bool {
		for _, a := range addrs {
			if a == KeccakFAddress {
				return true
			}
		}
		return false
	}
	for _, tc := range []struct {
		block int64
		want  bool
	}{{0, false}, {9, false}, {10, true}, {11, true}} {
		rules := cfg.Rules(big.NewInt(tc.block), false, 0)
		if got := has(ActivePrecompiles(rules)); got != tc.want {
			t.Errorf("block %d: in ActivePrecompiles = %v, want %v", tc.block, got, tc.want)
		}
		evm := &EVM{chainRules: rules}
		_, ok := evm.precompile(KeccakFAddress)
		if ok != tc.want {
			t.Errorf("block %d: evm.precompile = %v, want %v", tc.block, ok, tc.want)
		}
		// every Cancun precompile stays in place
		for addr := range PrecompiledContractsCancun {
			if _, ok := evm.precompile(addr); !ok {
				t.Errorf("block %d: Cancun precompile %x missing", tc.block, addr)
			}
		}
	}
	if len(PrecompiledAddressesKeccakF) != len(PrecompiledAddressesCancun)+1 {
		t.Errorf("KeccakF set has %d addresses, Cancun %d", len(PrecompiledAddressesKeccakF), len(PrecompiledAddressesCancun))
	}
	// the address collides with no other precompile known to this client
	for addr := range allPrecompiles {
		if addr == KeccakFAddress {
			if _, ok := allPrecompiles[addr].(*keccakF); !ok {
				t.Errorf("address %x is taken by %T", addr, allPrecompiles[addr])
			}
		}
	}
	for addr := range PrecompiledContractsBLS {
		if addr == KeccakFAddress {
			t.Errorf("address %x collides with a BLS precompile", addr)
		}
	}
}

func TestKeccakFForkOrder(t *testing.T) {
	cfg := *params.TestChainConfig
	cfg.ShanghaiBlock = big.NewInt(0)
	cfg.PragueBlock = nil
	cfg.VerkleBlock = nil
	cfg.CancunBlock = nil
	cfg.KeccakFBlock = big.NewInt(5)
	if err := cfg.CheckConfigForkOrder(); err == nil {
		t.Error("KeccakF without Cancun accepted")
	}
	cfg.CancunBlock = big.NewInt(6)
	if err := cfg.CheckConfigForkOrder(); err == nil {
		t.Error("KeccakF before Cancun accepted")
	}
	cfg.CancunBlock = big.NewInt(5)
	if err := cfg.CheckConfigForkOrder(); err != nil {
		t.Errorf("KeccakF at Cancun refused: %v", err)
	}
}
