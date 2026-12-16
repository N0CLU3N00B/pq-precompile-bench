// SPDX-FileCopyrightText: 2026 Alex (Stoney)
// SPDX-License-Identifier: Apache-2.0

// Package slh is a small, independent SLH-DSA verifier for the two 128s
// parameter sets of FIPS 205 (SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s) that
// counts every hash call it makes. It exists for two jobs only: to report the
// hash-call count of each benchmark vector, and to grind invalid signatures
// towards the worst-case count. It is not constant time and not meant for
// production use. The benchmarked verifiers are the libraries (bor's
// precompile with cloudflare/circl, RustCrypto slh-dsa), not this code.
package slh

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"hash"

	"golang.org/x/crypto/sha3"
)

// Set selects the hash family.
type Set int

const (
	SHA2_128s Set = iota
	SHAKE_128s
)

func (s Set) String() string {
	if s == SHA2_128s {
		return "slh-sha2-128s"
	}
	return "slh-shake-128s"
}

// FIPS 205, Table 2, rows SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s.
const (
	N    = 16
	H    = 63
	D    = 7
	HP   = 9 // h'
	A    = 12
	K    = 14
	LGW  = 4
	W    = 16
	M    = 30
	LEN1 = 32
	LEN2 = 3
	LEN  = LEN1 + LEN2

	ForsSigSize = K * (1 + A) * N
	XmssSigSize = (LEN + HP) * N
	SigSize     = N + ForsSigSize + D*XmssSigSize // 7856
	PKSize      = 2 * N

	// FixedCalls is the number of hash calls every verification makes apart
	// from the WOTS+ chains: H_msg, FORS (K leaves, K*A auth steps, 1 T_k) and
	// per hypertree layer 1 T_len and HP auth steps.
	ForsCalls = K*(1+A) + 1 // 183
	HTCalls   = D * (1 + HP) // 70
)

// HmsgCalls is H_msg's share of the call count in the convention of the
// ethresear.ch thread 26443 (ceiling 3,825 for SHA2-128s): 2 for SHA2
// (SHA-256 of the message, then MGF1-SHA-256), 1 for SHAKE.
func (s Set) HmsgCalls() int {
	if s == SHA2_128s {
		return 2
	}
	return 1
}

// Ceiling is the largest possible call count: every one of the D layers at
// the maximum of 510 chain steps (checksum 480 = 0x1E0).
func (s Set) Ceiling() int { return s.HmsgCalls() + ForsCalls + HTCalls + D*MaxSteps }

// MaxSteps is the largest number of chain steps of one WOTS+ verification.
const MaxSteps = 510

// Count records the work of one verification.
type Count struct {
	Calls int    // hash calls (F, H, T_l, H_msg as in HmsgCalls)
	Prims int    // SHA-256 compressions (no cached seed block) or Keccak-f[1600] permutations
	Steps [D]int // WOTS+ chain steps per hypertree layer
}

// ChainSteps returns the number of F calls wots_pkFromSig makes for message m
// (n bytes): sum over the len1 message digits and len2 checksum digits of
// (w-1-digit).
func ChainSteps(m []byte) int {
	csum := 0
	for _, b := range m[:N] {
		csum += 15 - int(b>>4)
		csum += 15 - int(b&15)
	}
	steps := csum
	// The checksum digits: csum << 4 as 2 bytes, first 3 nibbles = the 3
	// hex digits of csum (csum <= 480 < 4096).
	steps += 15 - (csum >> 8 & 15)
	steps += 15 - (csum >> 4 & 15)
	steps += 15 - (csum & 15)
	return steps
}

// adrs is the 32-byte address of FIPS 205, section 4.2.
type adrs [32]byte

const (
	wotsHash  = 0
	wotsPK    = 1
	tree      = 2
	forsTree  = 3
	forsRoots = 4
)

func (a *adrs) setLayer(l uint32) { binary.BigEndian.PutUint32(a[0:4], l) }
func (a *adrs) setTree(t uint64) {
	binary.BigEndian.PutUint32(a[4:8], 0)
	binary.BigEndian.PutUint64(a[8:16], t)
}
func (a *adrs) setTypeAndClear(t uint32) {
	binary.BigEndian.PutUint32(a[16:20], t)
	for i := 20; i < 32; i++ {
		a[i] = 0
	}
}
func (a *adrs) setKeyPair(v uint32)    { binary.BigEndian.PutUint32(a[20:24], v) }
func (a *adrs) keyPair() uint32        { return binary.BigEndian.Uint32(a[20:24]) }
func (a *adrs) setChain(v uint32)      { binary.BigEndian.PutUint32(a[24:28], v) }
func (a *adrs) setTreeHeight(v uint32) { binary.BigEndian.PutUint32(a[24:28], v) }
func (a *adrs) setHash(v uint32)       { binary.BigEndian.PutUint32(a[28:32], v) }
func (a *adrs) setTreeIndex(v uint32)  { binary.BigEndian.PutUint32(a[28:32], v) }
func (a *adrs) treeIndex() uint32      { return binary.BigEndian.Uint32(a[28:32]) }

// compressed returns ADRSc (22 bytes, FIPS 205 section 11.2).
func (a *adrs) compressed(dst []byte) []byte {
	dst = append(dst, a[3])
	dst = append(dst, a[8:16]...)
	dst = append(dst, a[19])
	return append(dst, a[20:32]...)
}

// Hasher evaluates F, H and T_l (one tweakable hash) and H_msg, counting.
type Hasher struct {
	set   Set
	seed  []byte
	cnt   *Count
	sha   hash.Hash
	shake sha3.ShakeHash
	buf   []byte
	out   [32]byte
}

func NewHasher(set Set, pkSeed []byte, cnt *Count) *Hasher {
	h := &Hasher{set: set, seed: append([]byte(nil), pkSeed...), cnt: cnt, buf: make([]byte, 0, 1024)}
	if set == SHA2_128s {
		h.sha = sha256.New()
	} else {
		h.shake = sha3.NewShake256()
	}
	return h
}

func shaBlocks(l int) int { return (l + 9 + 63) / 64 }
func keccakPerms(l int) int {
	// SHAKE256: rate 136 bytes, at least one padding byte; 16- or 30-byte outputs need no extra squeeze.
	return (l + 1 + 135) / 136
}

// T is the tweakable hash F/H/T_l: Trunc_n(SHA-256(seed || 0^48 || ADRSc || m))
// or SHAKE256(seed || ADRS || m, 8n). The result is written into dst (n bytes).
func (h *Hasher) T(dst []byte, a *adrs, m ...[]byte) {
	h.buf = h.buf[:0]
	if h.set == SHA2_128s {
		h.buf = append(h.buf, h.seed...)
		h.buf = append(h.buf, make([]byte, 64-N)...)
		h.buf = a.compressed(h.buf)
	} else {
		h.buf = append(h.buf, h.seed...)
		h.buf = append(h.buf, a[:]...)
	}
	for _, x := range m {
		h.buf = append(h.buf, x...)
	}
	if h.set == SHA2_128s {
		h.sha.Reset()
		h.sha.Write(h.buf)
		copy(dst[:N], h.sha.Sum(h.out[:0]))
		if h.cnt != nil {
			h.cnt.Prims += shaBlocks(len(h.buf))
		}
	} else {
		h.shake.Reset()
		h.shake.Write(h.buf)
		h.shake.Read(dst[:N])
		if h.cnt != nil {
			h.cnt.Prims += keccakPerms(len(h.buf))
		}
	}
	if h.cnt != nil {
		h.cnt.Calls++
	}
}

// Hmsg returns the m-byte message digest (FIPS 205 section 11.1 and 11.2.1).
func (h *Hasher) Hmsg(r, pkRoot, msgPrime []byte) []byte {
	out := make([]byte, M)
	if h.set == SHA2_128s {
		in := bytes.Join([][]byte{r, h.seed, pkRoot, msgPrime}, nil)
		inner := sha256.Sum256(in)
		mgfIn := bytes.Join([][]byte{r, h.seed, inner[:], {0, 0, 0, 0}}, nil)
		blk := sha256.Sum256(mgfIn) // MGF1 counter 0 gives 32 >= m bytes
		copy(out, blk[:M])
		if h.cnt != nil {
			h.cnt.Prims += shaBlocks(len(in)) + shaBlocks(len(mgfIn))
		}
	} else {
		x := sha3.NewShake256()
		x.Write(r)
		x.Write(h.seed)
		x.Write(pkRoot)
		x.Write(msgPrime)
		x.Read(out)
		if h.cnt != nil {
			h.cnt.Prims += keccakPerms(3*N + len(msgPrime))
		}
	}
	if h.cnt != nil {
		h.cnt.Calls += h.set.HmsgCalls()
	}
	return out
}

// Digest splits H_msg's output (FIPS 205 Algorithm 20, lines 7-12).
func Digest(d []byte) (md []byte, idxTree uint64, idxLeaf uint32) {
	md = d[:(K*A+7)/8] // 21 bytes
	var t [8]byte
	copy(t[1:], d[21:28])
	idxTree = binary.BigEndian.Uint64(t[:]) & (1<<(H-H/D) - 1)
	idxLeaf = uint32(binary.BigEndian.Uint16(d[28:30])) & (1<<(H/D) - 1)
	return
}

// forsIndices is base_2b(md, a, k).
func forsIndices(md []byte) [K]uint32 {
	var out [K]uint32
	var total uint64
	bits, in := 0, 0
	for i := range out {
		for bits < A {
			total = total<<8 | uint64(md[in])
			in++
			bits += 8
		}
		bits -= A
		out[i] = uint32(total>>bits) & (1<<A - 1)
	}
	return out
}

// climb runs one authentication path from height `from` to height `to`.
func (h *Hasher) climb(node []byte, a *adrs, idx uint32, auth []byte, from, to int) {
	for j := from; j < to; j++ {
		a.setTreeHeight(uint32(j + 1))
		sib := auth[j*N : (j+1)*N]
		if (idx>>j)&1 == 0 {
			a.setTreeIndex(a.treeIndex() / 2)
			h.T(node, a, node, sib)
		} else {
			a.setTreeIndex((a.treeIndex() - 1) / 2)
			h.T(node, a, sib, node)
		}
	}
}

// forsRoot computes the root of FORS tree i from its part of the signature.
func (h *Hasher) forsRoot(root []byte, a adrs, i int, idx uint32, part []byte) {
	a.setTreeHeight(0)
	a.setTreeIndex(uint32(i)<<A + idx)
	h.T(root, &a, part[:N])
	h.climb(root, &a, idx, part[N:], 0, A)
}

func forsAdrs(idxTree uint64, idxLeaf uint32) adrs {
	var a adrs
	a.setTree(idxTree)
	a.setTypeAndClear(forsTree)
	a.setKeyPair(idxLeaf)
	return a
}

func (h *Hasher) forsPK(a adrs, roots []byte) []byte {
	kp := a.keyPair()
	a.setTypeAndClear(forsRoots)
	a.setKeyPair(kp)
	pk := make([]byte, N)
	h.T(pk, &a, roots)
	return pk
}

// wotsLeaf returns the WOTS+ public key (the XMSS leaf) for message m.
func (h *Hasher) wotsLeaf(sig, m []byte, layer uint32, t uint64, idx uint32) []byte {
	var digits [LEN]int
	csum := 0
	for i := 0; i < N; i++ {
		digits[2*i] = int(m[i] >> 4)
		digits[2*i+1] = int(m[i] & 15)
		csum += 30 - digits[2*i] - digits[2*i+1]
	}
	digits[32], digits[33], digits[34] = csum>>8&15, csum>>4&15, csum&15
	var a adrs
	a.setLayer(layer)
	a.setTree(t)
	a.setTypeAndClear(wotsHash)
	a.setKeyPair(idx)
	tmp := make([]byte, LEN*N)
	for i := 0; i < LEN; i++ {
		a.setChain(uint32(i))
		x := tmp[i*N : (i+1)*N]
		copy(x, sig[i*N:(i+1)*N])
		for j := digits[i]; j < W-1; j++ {
			a.setHash(uint32(j))
			h.T(x, &a, x)
		}
	}
	var pa adrs
	pa.setLayer(layer)
	pa.setTree(t)
	pa.setTypeAndClear(wotsPK)
	pa.setKeyPair(idx)
	leaf := make([]byte, N)
	h.T(leaf, &pa, tmp)
	return leaf
}

func xmssAdrs(layer uint32, t uint64, idx uint32) adrs {
	var a adrs
	a.setLayer(layer)
	a.setTree(t)
	a.setTypeAndClear(tree)
	a.setTreeIndex(idx)
	return a
}

// Verify is FIPS 205 slh_verify (Algorithm 24, pure, empty context) for a
// 128s set. It fills cnt (may be nil) and reports the result.
func Verify(set Set, pk, msg, sig []byte, cnt *Count) bool {
	if len(pk) != PKSize || len(sig) != SigSize {
		return false
	}
	h := NewHasher(set, pk[:N], cnt)
	msgPrime := append([]byte{0, 0}, msg...)
	r := sig[:N]
	md, idxTree, idxLeaf := Digest(h.Hmsg(r, pk[N:], msgPrime))
	fa := forsAdrs(idxTree, idxLeaf)
	ind := forsIndices(md)
	roots := make([]byte, K*N)
	sf := sig[N : N+ForsSigSize]
	for i := 0; i < K; i++ {
		h.forsRoot(roots[i*N:(i+1)*N], fa, i, ind[i], sf[i*(A+1)*N:(i+1)*(A+1)*N])
	}
	node := h.forsPK(fa, roots)
	sh := sig[N+ForsSigSize:]
	t, leaf := idxTree, idxLeaf
	for j := 0; j < D; j++ {
		if j > 0 {
			leaf = uint32(t & (1<<HP - 1))
			t >>= HP
		}
		if cnt != nil {
			cnt.Steps[j] = ChainSteps(node)
		}
		xs := sh[j*XmssSigSize : (j+1)*XmssSigSize]
		node = h.wotsLeaf(xs[:LEN*N], node, uint32(j), t, leaf)
		a := xmssAdrs(uint32(j), t, leaf)
		h.climb(node, &a, leaf, xs[LEN*N:], 0, HP)
	}
	return bytes.Equal(node, pk[N:])
}
