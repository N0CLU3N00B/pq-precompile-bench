// SPDX-FileCopyrightText: 2026 Alex (Stoney)
// SPDX-License-Identifier: Apache-2.0

// Command pqbench times bor's precompiles as Go function calls (Run of the
// PrecompiledContract, as the EVM calls it, without a node): ECRECOVER (0x01,
// cgo libsecp256k1), ML-DSA-65 (0x0113), SLH-DSA-SHA2-128s (0x0115) and the
// Keccak-p[1600, n_r] permutation (0x0102); plus SLH-DSA-SHAKE-128s through
// the same circl call as 0x0115 (bor has no SHAKE precompile) and the raw
// libsecp256k1 recover call.
//
// Output (stdout), one line each:
//
//	I <key> <value...>                         information
//	C <impl> <set> <kind> <id> ok|FAIL         correctness check before timing
//	S <pass> <impl> <set> <kind> <id> <calls> <ns>   one timed call
//	B <pass> <impl> <set> <kind> <id> <n> <ns>       one timed batch of n calls
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/secp256k1"
	"golang.org/x/crypto/sha3"
	"golang.org/x/sys/unix"
)

// pinThread locks the calling goroutine to its OS thread and pins only that
// thread to cpu (cpu < 0: no pinning). The process stays unpinned, so Go's
// other threads (sysmon, which retakes the P during long cgo calls, and the
// garbage collector) run on other CPUs, as in a node, instead of preempting
// the timed calls on the one pinned CPU.
func pinThread(cpu int) error {
	runtime.LockOSThread()
	if cpu < 0 {
		return nil
	}
	var set unix.CPUSet
	set.Set(cpu)
	return unix.SchedSetaffinity(0, &set) // 0: the calling thread
}

type vector struct {
	set, kind, id, calls string
	input                []byte // pk || sig || msg (the precompile layout)
	pk, msg, sig         []byte
	want                 bool
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "pqbench: "+format+"\n", a...)
	os.Exit(1)
}

// validKind: the vector kinds whose signatures must verify (this project's
// honest vectors and the andreolf-valid half of the imported pairs); every
// other kind (ground, andreolf-worst, invalid) must be rejected.
func validKind(kind string) bool { return kind == "honest" || kind == "andreolf-valid" }

// loadVectors reads a comma-separated list of vector files.
func loadVectors(paths string) []vector {
	var out []vector
	for _, p := range strings.Split(paths, ",") {
		out = append(out, loadVectorFile(p)...)
	}
	return out
}

func loadVectorFile(path string) []vector {
	f, err := os.Open(path)
	if err != nil {
		fail("%v", err)
	}
	defer f.Close()
	var out []vector
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) != 10 || fs[0] != "V" {
			continue
		}
		dec := func(s string) []byte {
			b, err := hex.DecodeString(s)
			if err != nil {
				fail("bad hex in %s", path)
			}
			return b
		}
		v := vector{set: fs[1], kind: fs[2], id: fs[3], calls: fs[4], pk: dec(fs[7]), msg: dec(fs[8]), sig: dec(fs[9])}
		v.want = validKind(v.kind)
		v.input = bytes.Join([][]byte{v.pk, v.sig, v.msg}, nil)
		out = append(out, v)
	}
	if err := sc.Err(); err != nil {
		fail("%v", err)
	}
	return out
}

var (
	addrECR    = common.BytesToAddress([]byte{0x01})
	addrMLDSA  = common.BytesToAddress([]byte{0x01, 0x13})
	addrSLHDSA = common.BytesToAddress([]byte{0x01, 0x15})
)

var true32 = common.LeftPadBytes([]byte{1}, 32)

// slhShake128sRun is 0x0115's Run with the parameter set SHAKE-128s: the same
// circl calls, the same input layout and result rule.
func slhShake128sRun(input []byte) []byte {
	const pkSize, sigSize = 32, 7856
	if len(input) < pkSize+sigSize {
		return make([]byte, 32)
	}
	pk := slhdsa.PublicKey{ID: slhdsa.SHAKE_128s}
	if pk.UnmarshalBinary(input[:pkSize]) != nil {
		return make([]byte, 32)
	}
	if !slhdsa.Verify(&pk, slhdsa.NewMessage(input[pkSize+sigSize:]), input[pkSize:pkSize+sigSize], nil) {
		return make([]byte, 32)
	}
	return true32
}

type target struct {
	impl, set string
	vecs      []vector
	run       func(in []byte) bool
	input     func(v vector) []byte
}

func main() {
	vecPath := flag.String("vectors", "vectors/pq-vectors.txt", "vector files, comma-separated")
	samples := flag.Int("samples", 300, "timed calls per vector and pass (ECRECOVER: x10, over 16 inputs)")
	pass := flag.Int("pass", 1, "pass number written into the S lines")
	warmup := flag.Duration("warmup", 0, "busy ECRECOVER loop before timing")
	only := flag.String("only", "", "comma list of impls to time (default all)")
	cpu := flag.Int("cpu", -1, "pin the timing thread (only it) to this CPU; -1: no pinning")
	flag.Parse()
	if err := pinThread(*cpu); err != nil {
		fail("pin the timing thread to CPU %d: %v", *cpu, err)
	}

	w := bufio.NewWriterSize(os.Stdout, 1<<20)
	defer w.Flush()
	fmt.Fprintf(w, "I pqbench go=%s gomaxprocs=%d godebug=%q timing_thread_cpu=%d\n", runtime.Version(), runtime.GOMAXPROCS(0), os.Getenv("GODEBUG"), *cpu)
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if strings.Contains(d.Path, "circl") || strings.Contains(d.Path, "go-ethereum") || d.Path == "golang.org/x/crypto" {
				fmt.Fprintf(w, "I dep %s %s\n", d.Path, d.Version)
			}
		}
		for _, s := range bi.Settings {
			if s.Key == "CGO_ENABLED" || s.Key == "GOAMD64" || s.Key == "-trimpath" {
				fmt.Fprintf(w, "I build %s=%s\n", s.Key, s.Value)
			}
		}
	}

	ecr := vm.PrecompiledContractsHomestead[addrECR]
	mldsa := vm.PrecompiledContractsPQSig[addrMLDSA]
	slh := vm.PrecompiledContractsPQSig[addrSLHDSA]
	kf := vm.PrecompiledContractsKeccakF[vm.KeccakFAddress]
	if ecr == nil || mldsa == nil || slh == nil || kf == nil {
		fail("precompile missing from bor's sets")
	}
	fmt.Fprintf(w, "I gas 0x0115 base %d per-word %d; 0x0113 base %d per-word %d (32-byte message: %d, %d)\n",
		uint64(41000), uint64(12), uint64(17000), uint64(6),
		slh.RequiredGas(make([]byte, 32+7856+32)), mldsa.RequiredGas(make([]byte, 1952+3309+32)))

	// ECRECOVER inputs: 16 deterministic keys, hash || v || r || s.
	var ecrIn, rawHash, rawSig [][]byte
	seed := sha3.NewShake256()
	seed.Write([]byte("slhdsa-bench-pack/ecrecover/v1"))
	for i := 0; i < 16; i++ {
		var key *ecdsa.PrivateKey
		for key == nil {
			b := make([]byte, 32)
			seed.Read(b)
			key, _ = crypto.ToECDSA(b)
		}
		h := make([]byte, 32)
		seed.Read(h)
		sig, err := crypto.Sign(h, key)
		if err != nil {
			fail("%v", err)
		}
		in := make([]byte, 128)
		copy(in, h)
		in[63] = sig[64] + 27
		copy(in[64:], sig[:64])
		out, err := ecr.Run(in)
		if err != nil || !bytes.Equal(out[12:], crypto.PubkeyToAddress(key.PublicKey).Bytes()) {
			fail("ecrecover check failed")
		}
		ecrIn = append(ecrIn, in)
		rawHash = append(rawHash, h)
		rawSig = append(rawSig, sig)
	}
	fmt.Fprintln(w, "C bor-0x01 ecrecover honest all ok")

	if *warmup > 0 {
		end := time.Now().Add(*warmup)
		for n := 0; time.Now().Before(end); n++ {
			ecr.Run(ecrIn[n%16])
		}
	}

	vecs := loadVectors(*vecPath)
	pick := func(set string) []vector {
		var out []vector
		for _, v := range vecs {
			if v.set == set {
				out = append(out, v)
			}
		}
		return out
	}
	ok32 := func(out []byte, err error) bool { return err == nil && bytes.Equal(out, true32) }
	targets := []target{
		{impl: "bor-0x0113", set: "mldsa65", vecs: pick("mldsa65"),
			run: func(in []byte) bool { return ok32(mldsa.Run(in)) }},
		{impl: "bor-0x0115", set: "slh-sha2-128s", vecs: pick("slh-sha2-128s"),
			run: func(in []byte) bool { return ok32(slh.Run(in)) }},
		{impl: "circl-0x0115-path", set: "slh-shake-128s", vecs: pick("slh-shake-128s"),
			run: func(in []byte) bool { return bytes.Equal(slhShake128sRun(in), true32) }},
	}
	enabled := func(impl string) bool {
		if *only == "" {
			return true
		}
		for _, s := range strings.Split(*only, ",") {
			if s == impl {
				return true
			}
		}
		return false
	}
	for _, t := range targets {
		if len(t.vecs) == 0 {
			fail("no vectors for %s", t.set)
		}
		for _, v := range t.vecs {
			got := t.run(v.input)
			res := "ok"
			if got != v.want {
				res = "FAIL"
			}
			fmt.Fprintf(w, "C %s %s %s %s %s\n", t.impl, t.set, v.kind, v.id, res)
			if got != v.want {
				w.Flush()
				fail("%s %s %s: result %v, want %v", t.impl, t.set, v.id, got, v.want)
			}
		}
	}

	ecrecover := func(tag string) {
		if !enabled("bor-0x01") {
			return
		}
		n := *samples * 10
		for i := 0; i < n; i++ {
			in := ecrIn[i%16]
			t0 := time.Now()
			ecr.Run(in)
			fmt.Fprintf(w, "S %d bor-0x01 ecrecover %s e%02d - %d\n", *pass, tag, i%16, time.Since(t0).Nanoseconds())
		}
		for i := 0; i < n; i++ {
			t0 := time.Now()
			secp256k1.RecoverPubkey(rawHash[i%16], rawSig[i%16])
			fmt.Fprintf(w, "S %d libsecp256k1-recover ecrecover %s e%02d - %d\n", *pass, tag, i%16, time.Since(t0).Nanoseconds())
		}
	}

	ecrecover("first")

	// Keccak-f: batches of 1000 calls (one call is well below a microsecond).
	if enabled("bor-0x0102") {
		for _, rounds := range []uint32{24, 12} {
			in := make([]byte, 204)
			binary.BigEndian.PutUint32(in, rounds)
			for i := 0; i < *samples; i++ {
				t0 := time.Now()
				for j := 0; j < 1000; j++ {
					kf.Run(in)
				}
				fmt.Fprintf(w, "B %d bor-0x0102 keccakf%d honest r%d 1000 %d\n", *pass, rounds, rounds, time.Since(t0).Nanoseconds())
			}
		}
	}

	// Signature precompiles: one timed call each; the vectors of a set are
	// interleaved so that slow drift hits all of them alike.
	for _, t := range targets {
		if !enabled(t.impl) {
			continue
		}
		for i := 0; i < *samples; i++ {
			for _, v := range t.vecs {
				t0 := time.Now()
				t.run(v.input)
				fmt.Fprintf(w, "S %d %s %s %s %s %s %d\n", *pass, t.impl, t.set, v.kind, v.id, v.calls, time.Since(t0).Nanoseconds())
			}
		}
	}

	ecrecover("last")
}
