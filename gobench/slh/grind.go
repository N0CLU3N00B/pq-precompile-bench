// SPDX-FileCopyrightText: 2026 Alex (Stoney)
// SPDX-License-Identifier: Apache-2.0

package slh

import (
	"encoding/binary"
	"io"
	"sync"
)

// Grinding an invalid signature towards the worst-case hash count.
//
// The verifier's work is fixed except for the WOTS+ chains: layer j makes
// ChainSteps(m_j) F calls, where m_j is the n-byte message that layer signs.
// m_0 is the FORS public key; m_j (j >= 1) is the XMSS root that layer j-1
// computes. The verifier walks all D layers before it compares the last root
// with PK.root, so an invalid signature costs as much as a valid one, and
// every m_j is a function of signature bytes the attacker chooses freely:
//
//   - m_0 depends on the top authentication node (height A-1) of the last
//     FORS tree: one attempt = 1 H + 1 T_k;
//   - m_{j+1} depends on the top authentication node (height HP-1) of the
//     XMSS path of layer j: one attempt = 1 H.
//
// The layers are ground one after another (m_j fixes layer j's chains, the
// node below the top auth node, then the choice for m_{j+1}). For each m_j
// the grinder tries 2^bits candidates and keeps the one with the most chain
// steps; ties go to the smallest candidate number, so the result does not
// depend on the number of workers. Reaching 510 steps on a layer needs all
// 32 message nibbles zero (2^-128 per attempt), so the ceiling itself is out
// of reach; the grinder shows how far a given budget gets.

// GrindResult describes one ground signature.
type GrindResult struct {
	Sig   []byte
	Steps [D]int
	Bits  int
}

type cand struct {
	steps int
	c     uint64
}

func better(a, b cand) bool { return a.steps > b.steps || (a.steps == b.steps && a.c < b.c) }

func candidate(base []byte, c uint64, dst []byte) {
	copy(dst, base)
	var t [8]byte
	binary.LittleEndian.PutUint64(t[:], c)
	for i := 0; i < 8; i++ {
		dst[N-8+i] ^= t[i]
	}
}

// search runs try(c, worker hasher) for c in [0, 2^bits) on workers and returns the best.
func search(set Set, seed []byte, bits, workers int, try func(h *Hasher, c uint64) int) cand {
	total := uint64(1) << bits
	if workers < 1 {
		workers = 1
	}
	res := make([]cand, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			h := NewHasher(set, seed, nil)
			best := cand{-1, 0}
			lo := total * uint64(w) / uint64(workers)
			hi := total * uint64(w+1) / uint64(workers)
			for c := lo; c < hi; c++ {
				if s := try(h, c); better(cand{s, c}, best) {
					best = cand{s, c}
				}
			}
			res[w] = best
		}(w)
	}
	wg.Wait()
	best := res[0]
	for _, r := range res[1:] {
		if better(r, best) {
			best = r
		}
	}
	return best
}

// Grind builds an invalid signature for (pk, msg) with random bytes from rnd
// and 2^bits attempts per layer message.
func Grind(set Set, pk, msg []byte, rnd io.Reader, bits, workers int) (GrindResult, error) {
	sig := make([]byte, SigSize)
	if _, err := io.ReadFull(rnd, sig); err != nil {
		return GrindResult{}, err
	}
	bases := make([]byte, D*N)
	if _, err := io.ReadFull(rnd, bases); err != nil {
		return GrindResult{}, err
	}
	seed, root := pk[:N], pk[N:]
	h := NewHasher(set, seed, nil)
	msgPrime := append([]byte{0, 0}, msg...)
	md, idxTree, idxLeaf := Digest(h.Hmsg(sig[:N], root, msgPrime))
	fa := forsAdrs(idxTree, idxLeaf)
	ind := forsIndices(md)
	sf := sig[N : N+ForsSigSize]
	roots := make([]byte, K*N)
	for i := 0; i < K-1; i++ {
		h.forsRoot(roots[i*N:(i+1)*N], fa, i, ind[i], sf[i*(A+1)*N:(i+1)*(A+1)*N])
	}
	// Last FORS tree: climb to height A-1, then grind the top auth node.
	last := sf[(K-1)*(A+1)*N:]
	idx := ind[K-1]
	below := make([]byte, N)
	ta := fa
	ta.setTreeHeight(0)
	ta.setTreeIndex(uint32(K-1)<<A + idx)
	h.T(below, &ta, last[:N])
	h.climb(below, &ta, idx, last[N:], 0, A-1)
	topSlot := last[N+(A-1)*N : N+A*N]
	ta.setTreeHeight(A)
	if (idx>>(A-1))&1 == 0 {
		ta.setTreeIndex(ta.treeIndex() / 2)
	} else {
		ta.setTreeIndex((ta.treeIndex() - 1) / 2)
	}
	leftBelow := (idx>>(A-1))&1 == 0
	best := search(set, seed, bits, workers, func(wh *Hasher, c uint64) int {
		var sib, r [N]byte
		candidate(bases[:N], c, sib[:])
		a := ta
		if leftBelow {
			wh.T(r[:], &a, below, sib[:])
		} else {
			wh.T(r[:], &a, sib[:], below)
		}
		rs := make([]byte, K*N)
		copy(rs, roots)
		copy(rs[(K-1)*N:], r[:])
		return ChainSteps(wh.forsPK(fa, rs))
	})
	candidate(bases[:N], best.c, topSlot)
	h.forsRoot(roots[(K-1)*N:], fa, K-1, idx, last)
	node := h.forsPK(fa, roots)

	var res GrindResult
	res.Bits = bits
	sh := sig[N+ForsSigSize:]
	t, leaf := idxTree, idxLeaf
	for j := 0; j < D; j++ {
		if j > 0 {
			leaf = uint32(t & (1<<HP - 1))
			t >>= HP
		}
		res.Steps[j] = ChainSteps(node)
		xs := sh[j*XmssSigSize : (j+1)*XmssSigSize]
		node = h.wotsLeaf(xs[:LEN*N], node, uint32(j), t, leaf)
		a := xmssAdrs(uint32(j), t, leaf)
		auth := xs[LEN*N:]
		if j == D-1 {
			break // the last root is only compared with PK.root
		}
		h.climb(node, &a, leaf, auth, 0, HP-1)
		a.setTreeHeight(HP)
		left := (leaf>>(HP-1))&1 == 0
		if left {
			a.setTreeIndex(a.treeIndex() / 2)
		} else {
			a.setTreeIndex((a.treeIndex() - 1) / 2)
		}
		cur := append([]byte(nil), node...)
		base := bases[(j+1)*N : (j+2)*N]
		b := search(set, seed, bits, workers, func(wh *Hasher, c uint64) int {
			var sib, r [N]byte
			candidate(base, c, sib[:])
			aa := a
			if left {
				wh.T(r[:], &aa, cur, sib[:])
			} else {
				wh.T(r[:], &aa, sib[:], cur)
			}
			return ChainSteps(r[:])
		})
		candidate(base, b.c, auth[(HP-1)*N:HP*N])
		if left {
			h.T(node, &a, cur, auth[(HP-1)*N:HP*N])
		} else {
			h.T(node, &a, auth[(HP-1)*N:HP*N], cur)
		}
	}
	res.Sig = sig
	return res, nil
}
