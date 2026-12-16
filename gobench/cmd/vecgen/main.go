// SPDX-FileCopyrightText: 2026 Alex (Stoney)
// SPDX-License-Identifier: Apache-2.0

// Command vecgen writes the benchmark vectors: honest SLH-DSA-SHA2-128s,
// SLH-DSA-SHAKE-128s and ML-DSA-65 signatures (cloudflare/circl as signer),
// invalid ML-DSA-65 cases, and invalid SLH-DSA signatures ground towards the
// worst-case hash count (package slh). All randomness comes from SHAKE256 of
// a fixed label, so the output is the same on every run and machine.
//
// Every honest SLH-DSA vector must be accepted by circl and by the counting
// verifier; every ground vector must be rejected by both, and the counting
// verifier's per-layer chain steps must equal the grinder's.
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/slhdsa"
	"golang.org/x/crypto/sha3"

	"slhdsa-bench-pack/gobench/slh"
)

const label = "slhdsa-bench-pack/vectors/v1/"

func drbg(name string) io.Reader {
	x := sha3.NewShake256()
	x.Write([]byte(label + name))
	return x
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "vecgen:", err)
		os.Exit(1)
	}
}

func read(r io.Reader, n int) []byte {
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	must(err)
	return b
}

type out struct {
	w     io.Writer
	lines int
}

func (o *out) vec(set, kind, id string, cnt *slh.Count, pk, msg, sig []byte) {
	calls, prims, steps := "-", "-", "-"
	if cnt != nil {
		calls, prims = fmt.Sprint(cnt.Calls), fmt.Sprint(cnt.Prims)
		s := make([]string, slh.D)
		for i, v := range cnt.Steps {
			s[i] = fmt.Sprint(v)
		}
		steps = strings.Join(s, ",")
	}
	fmt.Fprintf(o.w, "V %s %s %s %s %s %s %s %s %s\n", set, kind, id, calls, prims, steps,
		hex.EncodeToString(pk), hex.EncodeToString(msg), hex.EncodeToString(sig))
	o.lines++
}

func circlID(set slh.Set) slhdsa.ID {
	if set == slh.SHA2_128s {
		return slhdsa.SHA2_128s
	}
	return slhdsa.SHAKE_128s
}

func circlVerify(set slh.Set, pk, msg, sig []byte) bool {
	key := slhdsa.PublicKey{ID: circlID(set)}
	if key.UnmarshalBinary(pk) != nil {
		return false
	}
	return slhdsa.Verify(&key, slhdsa.NewMessage(msg), sig, nil)
}

func main() {
	outPath := flag.String("out", "", "output file (required)")
	honest := flag.Int("honest", 16, "honest SLH-DSA vectors per set")
	ground := flag.Int("ground", 4, "ground SLH-DSA vectors per set")
	bits := flag.Int("bits", 30, "log2 of the attempts per layer message when grinding")
	workers := flag.Int("workers", runtime.NumCPU(), "grinding goroutines (does not change the output)")
	mlHonest := flag.Int("mldsa-honest", 16, "honest ML-DSA-65 vectors")
	mlInvalid := flag.Int("mldsa-invalid", 4, "invalid ML-DSA-65 vectors (message changed after signing)")
	flag.Parse()
	if *outPath == "" {
		flag.Usage()
		os.Exit(2)
	}
	f, err := os.Create(*outPath)
	must(err)
	defer f.Close()
	o := &out{w: f}
	fmt.Fprintf(f, "# slhdsa-bench-pack vectors v1 (vecgen): honest=%d ground=%d bits=%d mldsa-honest=%d mldsa-invalid=%d\n",
		*honest, *ground, *bits, *mlHonest, *mlInvalid)
	fmt.Fprintln(f, "# V <set> <kind> <id> <hash calls> <sha256 compressions | keccak-f perms> <chain steps per layer> <pk> <msg> <sig> (hex)")
	fmt.Fprintln(f, "# messages are 32 bytes, pure mode, empty context")

	for _, set := range []slh.Set{slh.SHA2_128s, slh.SHAKE_128s} {
		r := drbg(set.String() + "/honest")
		for i := 0; i < *honest; i++ {
			pub, priv, err := slhdsa.GenerateKey(r, circlID(set))
			must(err)
			pk, err := pub.MarshalBinary()
			must(err)
			msg := read(r, 32)
			sig, err := slhdsa.SignRandomized(&priv, r, slhdsa.NewMessage(msg), nil)
			must(err)
			var cnt slh.Count
			if !slh.Verify(set, pk, msg, sig, &cnt) || !circlVerify(set, pk, msg, sig) {
				must(fmt.Errorf("%v honest %d: not accepted by both verifiers", set, i))
			}
			o.vec(set.String(), "honest", fmt.Sprintf("h%02d", i), &cnt, pk, msg, sig)
			fmt.Fprintf(os.Stderr, "%v honest %02d: %d calls\n", set, i, cnt.Calls)
		}
		r = drbg(set.String() + "/ground")
		for i := 0; i < *ground; i++ {
			pub, _, err := slhdsa.GenerateKey(r, circlID(set))
			must(err)
			pk, err := pub.MarshalBinary()
			must(err)
			msg := read(r, 32)
			start := time.Now()
			g, err := slh.Grind(set, pk, msg, r, *bits, *workers)
			must(err)
			var cnt slh.Count
			if slh.Verify(set, pk, msg, g.Sig, &cnt) || circlVerify(set, pk, msg, g.Sig) {
				must(fmt.Errorf("%v ground %d: accepted", set, i))
			}
			if cnt.Steps != g.Steps {
				must(fmt.Errorf("%v ground %d: verifier steps %v != grinder steps %v", set, i, cnt.Steps, g.Steps))
			}
			o.vec(set.String(), "ground", fmt.Sprintf("g%02d", i), &cnt, pk, msg, g.Sig)
			fmt.Fprintf(os.Stderr, "%v ground %02d: %d calls (steps %v) in %s\n", set, i, cnt.Calls, cnt.Steps,
				time.Since(start).Round(time.Second))
		}
	}

	r := drbg("mldsa65")
	for i := 0; i < *mlHonest+*mlInvalid; i++ {
		var seed [mldsa65.SeedSize]byte
		copy(seed[:], read(r, len(seed)))
		pub, priv := mldsa65.NewKeyFromSeed(&seed)
		msg := read(r, 32)
		sig := make([]byte, mldsa65.SignatureSize)
		must(mldsa65.SignTo(priv, msg, nil, false, sig))
		kind, id := "honest", fmt.Sprintf("h%02d", i)
		want := true
		if i >= *mlHonest {
			msg[0] ^= 1
			kind, id, want = "invalid", fmt.Sprintf("i%02d", i-*mlHonest), false
		}
		if mldsa65.Verify(pub, msg, nil, sig) != want {
			must(fmt.Errorf("mldsa65 %s %s: unexpected result", kind, id))
		}
		o.vec("mldsa65", kind, id, nil, pub.Bytes(), msg, sig)
	}
	fmt.Fprintf(os.Stderr, "vecgen: %d vectors\n", o.lines)
}
