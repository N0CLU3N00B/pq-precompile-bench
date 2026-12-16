// SPDX-FileCopyrightText: 2026 Alex (Stoney)
// SPDX-License-Identifier: Apache-2.0

package slh

import (
	"bytes"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
	"golang.org/x/crypto/sha3"
)

func TestChainStepsBounds(t *testing.T) {
	// All digits 0: checksum 480 = 0x1E0, 480 + (15-1)+(15-14)+(15-0) = 510.
	if got := ChainSteps(make([]byte, N)); got != MaxSteps {
		t.Fatalf("all-zero message: %d steps, want %d", got, MaxSteps)
	}
	// All digits 15: checksum 0, only the three checksum chains of 15 steps.
	if got := ChainSteps(bytes.Repeat([]byte{0xff}, N)); got != 45 {
		t.Fatalf("all-0xff message: %d steps, want 45", got)
	}
	if SHA2_128s.Ceiling() != 3825 || SHAKE_128s.Ceiling() != 3824 {
		t.Fatalf("ceilings %d, %d; want 3825 (thread 26443), 3824", SHA2_128s.Ceiling(), SHAKE_128s.Ceiling())
	}
}

func rng(label string) *sha3.ShakeHash {
	x := sha3.NewShake256()
	x.Write([]byte(label))
	return &x
}

// The counting verifier must agree with circl on honest and tampered
// signatures, and its call count must be the closed form.
func TestVerifyAgainstCircl(t *testing.T) {
	for _, set := range []Set{SHA2_128s, SHAKE_128s} {
		id := slhdsa.SHA2_128s
		if set == SHAKE_128s {
			id = slhdsa.SHAKE_128s
		}
		r := *rng("slh test " + set.String())
		for i := 0; i < 3; i++ {
			pub, priv, err := slhdsa.GenerateKey(r, id)
			if err != nil {
				t.Fatal(err)
			}
			pk, _ := pub.MarshalBinary()
			msg := make([]byte, 32)
			r.Read(msg)
			sig, err := slhdsa.SignRandomized(&priv, r, slhdsa.NewMessage(msg), nil)
			if err != nil {
				t.Fatal(err)
			}
			var c Count
			if !Verify(set, pk, msg, sig, &c) {
				t.Fatalf("%v %d: honest signature rejected", set, i)
			}
			sum := 0
			for _, s := range c.Steps {
				sum += s
			}
			if want := set.HmsgCalls() + ForsCalls + HTCalls + sum; c.Calls != want {
				t.Fatalf("%v %d: %d calls, closed form %d", set, i, c.Calls, want)
			}
			bad := append([]byte(nil), sig...)
			bad[len(bad)-1] ^= 1
			if Verify(set, pk, msg, bad, nil) {
				t.Fatalf("%v %d: tampered signature accepted", set, i)
			}
			if slhdsa.Verify(&pub, slhdsa.NewMessage(msg), bad, nil) {
				t.Fatalf("%v %d: circl accepted the tampered signature", set, i)
			}
		}
	}
}

// A ground signature: rejected by both verifiers, its step counts equal the
// counting verifier's, no layer below what an unground signature would give
// on average, and the result does not depend on the number of workers.
func TestGrind(t *testing.T) {
	for _, set := range []Set{SHA2_128s, SHAKE_128s} {
		id := slhdsa.SHA2_128s
		if set == SHAKE_128s {
			id = slhdsa.SHAKE_128s
		}
		r := *rng("grind test " + set.String())
		pub, _, err := slhdsa.GenerateKey(r, id)
		if err != nil {
			t.Fatal(err)
		}
		pk, _ := pub.MarshalBinary()
		msg := make([]byte, 32)
		r.Read(msg)
		seedA, seedB := *rng("grind A"), *rng("grind A")
		g1, err := Grind(set, pk, msg, seedA, 12, 1)
		if err != nil {
			t.Fatal(err)
		}
		g2, err := Grind(set, pk, msg, seedB, 12, 7)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(g1.Sig, g2.Sig) {
			t.Fatalf("%v: result depends on the number of workers", set)
		}
		var c Count
		if Verify(set, pk, msg, g1.Sig, &c) || slhdsa.Verify(&pub, slhdsa.NewMessage(msg), g1.Sig, nil) {
			t.Fatalf("%v: ground signature accepted", set)
		}
		if c.Steps != g1.Steps {
			t.Fatalf("%v: verifier steps %v, grinder %v", set, c.Steps, g1.Steps)
		}
		for j, s := range c.Steps {
			if s < 300 { // 2^12 attempts: expected best well above the mean 267.1
				t.Fatalf("%v: layer %d only %d steps", set, j, s)
			}
		}
	}
}
