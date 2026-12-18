// SPDX-FileCopyrightText: 2026 Alex (Stoney)
// SPDX-License-Identifier: Apache-2.0

// Command ecrbench times ECRECOVER the way ethresear.ch thread 26443 anchors
// its implied gas: go-ethereum's crypto/secp256k1.RecoverPubkey (cgo
// libsecp256k1) followed by the Keccak-256 address of the recovered key and a
// comparison, as ecrecoverCgo in go/main.go of andreolf/mldsa-gas-bench. The
// package is go-ethereum v1.17.11's (libsecp256k1 0.6.1-dev), the version that
// harness's go.mod pins; see third_party/go-ethereum-v1.17.11/PROVENANCE.md.
//
// It is a separate program because bor's older copy of the same package (in
// pqbench) defines the same C symbols.
//
// Output (stdout), the format of pqbench:
//
//	I <key> <value...>
//	C thread-libsecp256k1 ecrecover honest all ok|FAIL
//	S <pass> thread-libsecp256k1 ecrecover <tag> e<NN> - <ns>
package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"math/big"
	"os"
	"runtime"
	"time"

	"github.com/ethereum/go-ethereum/crypto/secp256k1"
	"golang.org/x/crypto/sha3"
	"golang.org/x/sys/unix"
)

// pinThread locks the calling goroutine to its OS thread and pins only that
// thread to cpu (cpu < 0: no pinning), as pqbench does: Go's other threads
// stay free to run elsewhere instead of preempting the timed cgo calls.
func pinThread(cpu int) error {
	runtime.LockOSThread()
	if cpu < 0 {
		return nil
	}
	var set unix.CPUSet
	set.Set(cpu)
	return unix.SchedSetaffinity(0, &set) // 0: the calling thread
}

const impl = "thread-libsecp256k1"

type vec struct {
	hash, sig []byte
	addr      [20]byte
}

// keccakAddr is the thread harness's: Keccak-256 of the 64-byte key, last 20 bytes.
func keccakAddr(pub65 []byte) (a [20]byte) {
	h := sha3.NewLegacyKeccak256()
	h.Write(pub65[1:])
	copy(a[:], h.Sum(nil)[12:])
	return
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "ecrbench: "+format+"\n", a...)
	os.Exit(1)
}

func main() {
	samples := flag.Int("samples", 500, "timed calls = samples x 10, over 100 inputs")
	pass := flag.Int("pass", 1, "pass number written into the S lines")
	tag := flag.String("tag", "first", "label written into the S lines (first, last)")
	cpu := flag.Int("cpu", -1, "pin the timing thread (only it) to this CPU; -1: no pinning")
	flag.Parse()
	if err := pinThread(*cpu); err != nil {
		fail("pin the timing thread to CPU %d: %v", *cpu, err)
	}

	w := bufio.NewWriterSize(os.Stdout, 1<<20)
	defer w.Flush()
	fmt.Fprintf(w, "I ecrbench go=%s impl=%s go-ethereum=v1.17.11 libsecp256k1=0.6.1-dev gomaxprocs=%d timing_thread_cpu=%d\n",
		runtime.Version(), impl, runtime.GOMAXPROCS(0), *cpu)

	// 100 deterministic keys and message hashes (the thread uses 100 random ones).
	seed := sha3.NewShake256()
	seed.Write([]byte("slhdsa-bench-pack/ecrbench/v1"))
	n := secp256k1.S256().Params().N
	vs := make([]vec, 0, 100)
	for len(vs) < 100 {
		sk := make([]byte, 32)
		seed.Read(sk)
		if k := new(big.Int).SetBytes(sk); k.Sign() == 0 || k.Cmp(n) >= 0 {
			continue
		}
		h := make([]byte, 32)
		seed.Read(h)
		sig, err := secp256k1.Sign(h, sk)
		if err != nil {
			fail("sign: %v", err)
		}
		// Public key from the pure-Go curve code, independent of the C library.
		x, y := secp256k1.S256().ScalarBaseMult(sk)
		pub := make([]byte, 65)
		pub[0] = 4
		x.FillBytes(pub[1:33])
		y.FillBytes(pub[33:])
		vs = append(vs, vec{hash: h, sig: sig, addr: keccakAddr(pub)})
		if got, err := secp256k1.RecoverPubkey(h, sig); err != nil || !bytes.Equal(got, pub) {
			fmt.Fprintf(w, "C %s ecrecover honest all FAIL\n", impl)
			w.Flush()
			fail("recovered key differs for input %d", len(vs)-1)
		}
	}
	fmt.Fprintf(w, "C %s ecrecover honest all ok\n", impl)

	recover := func(v *vec) bool {
		pub, err := secp256k1.RecoverPubkey(v.hash, v.sig)
		if err != nil {
			return false
		}
		return keccakAddr(pub) == v.addr
	}
	for i := 0; i < 2000; i++ { // untimed warm-up of caches and branch predictors
		recover(&vs[i%100])
	}
	for i := 0; i < *samples*10; i++ {
		v := &vs[i%100]
		t0 := time.Now()
		ok := recover(v)
		ns := time.Since(t0).Nanoseconds()
		if !ok {
			fail("recover failed on input %d", i%100)
		}
		fmt.Fprintf(w, "S %d %s ecrecover %s e%02d - %d\n", *pass, impl, *tag, i%100, ns)
	}
}
