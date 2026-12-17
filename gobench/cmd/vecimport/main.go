// SPDX-FileCopyrightText: 2026 Alex (Stoney)
// SPDX-License-Identifier: Apache-2.0

// Command vecimport turns the paired SLH-DSA-SHA2-128s vectors andreolf-valid-<i>
// and andreolf-worst-<i> of glaux-eth/fips205-evm-bench (corpus/pure-empty.jsonl,
// copied verbatim into vectors/glaux-fips205-evm-bench/) into this project's
// vector lines, kinds "andreolf-valid" (ids av<i>) and "andreolf-worst" (ids aw<i>).
//
// Every row must be a 32-byte message with an empty context; circl and the
// counting verifier (package slh) must both agree with the row's "expected"
// verdict. The hash-call count and the chain steps per layer come from the
// counting verifier, as for the project's own vectors.
//
// Usage: vecimport -in vectors/glaux-fips205-evm-bench/pure-empty.jsonl -out vectors/andreolf-sha2-128s.txt
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/cloudflare/circl/sign/slhdsa"

	"slhdsa-bench-pack/gobench/slh"
)

type row struct {
	ID       string `json:"id"`
	Ctx      string `json:"ctx"`
	Expected bool   `json:"expected"`
	Message  string `json:"message"`
	PK       string `json:"pk"`
	Sig      string `json:"sig"`
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "vecimport:", err)
		os.Exit(1)
	}
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	must(err)
	return b
}

func main() {
	in := flag.String("in", "", "pure-empty.jsonl of glaux-eth/fips205-evm-bench (required)")
	outPath := flag.String("out", "", "output vector file (required)")
	flag.Parse()
	if *in == "" || *outPath == "" {
		flag.Usage()
		os.Exit(2)
	}
	f, err := os.Open(*in)
	must(err)
	defer f.Close()
	var rows []row
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<22)
	for sc.Scan() {
		var r row
		must(json.Unmarshal(sc.Bytes(), &r))
		if strings.HasPrefix(r.ID, "andreolf-valid-") || strings.HasPrefix(r.ID, "andreolf-worst-") {
			rows = append(rows, r)
		}
	}
	must(sc.Err())
	if len(rows) == 0 || len(rows)%2 != 0 {
		must(fmt.Errorf("%d andreolf rows, want a positive even number", len(rows)))
	}
	// valid-0, worst-0, valid-1, ...: sort by index, valid first
	idx := func(r row) string { return r.ID[len("andreolf-valid-"):] }
	sort.SliceStable(rows, func(i, j int) bool {
		if idx(rows[i]) != idx(rows[j]) {
			return len(idx(rows[i])) < len(idx(rows[j])) || (len(idx(rows[i])) == len(idx(rows[j])) && idx(rows[i]) < idx(rows[j]))
		}
		return strings.HasPrefix(rows[i].ID, "andreolf-valid-")
	})

	o, err := os.Create(*outPath)
	must(err)
	defer o.Close()
	fmt.Fprintln(o, "# slhdsa-bench-pack vectors v1 (vecimport): andreolf-valid/andreolf-worst pairs of glaux-eth/fips205-evm-bench")
	fmt.Fprintln(o, "# source: vectors/glaux-fips205-evm-bench/pure-empty.jsonl (MIT; see LICENSE and NOTICE there and PROVENANCE.md)")
	fmt.Fprintln(o, "# V <set> <kind> <id> <hash calls> <sha256 compressions> <chain steps per layer> <pk> <msg> <sig> (hex)")
	fmt.Fprintln(o, "# messages are 32 bytes, pure mode, empty context")
	for i, r := range rows {
		valid := strings.HasPrefix(r.ID, "andreolf-valid-")
		if r.Expected != valid {
			must(fmt.Errorf("%s: expected=%v", r.ID, r.Expected))
		}
		if i%2 == 1 {
			p := rows[i-1]
			if idx(p) != idx(r) || p.PK != r.PK || p.Message != r.Message {
				must(fmt.Errorf("%s: not paired with %s (same key and message)", r.ID, p.ID))
			}
		}
		if r.Ctx != "0x" && r.Ctx != "" {
			must(fmt.Errorf("%s: context %q, want empty", r.ID, r.Ctx))
		}
		pk, msg, sig := unhex(r.PK), unhex(r.Message), unhex(r.Sig)
		if len(pk) != slh.PKSize || len(msg) != 32 || len(sig) != slh.SigSize {
			must(fmt.Errorf("%s: sizes pk %d msg %d sig %d", r.ID, len(pk), len(msg), len(sig)))
		}
		var cnt slh.Count
		got := slh.Verify(slh.SHA2_128s, pk, msg, sig, &cnt)
		key := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
		must(key.UnmarshalBinary(pk))
		gotCircl := slhdsa.Verify(&key, slhdsa.NewMessage(msg), sig, nil)
		if got != valid || gotCircl != valid {
			must(fmt.Errorf("%s: counting verifier %v, circl %v, want %v", r.ID, got, gotCircl, valid))
		}
		kind, id := "andreolf-worst", "aw"+idx(r)
		if valid {
			kind, id = "andreolf-valid", "av"+idx(r)
		}
		s := make([]string, slh.D)
		for k, v := range cnt.Steps {
			s[k] = fmt.Sprint(v)
		}
		fmt.Fprintf(o, "V %s %s %s %d %d %s %s %s %s\n", slh.SHA2_128s, kind, id, cnt.Calls, cnt.Prims, strings.Join(s, ","),
			hex.EncodeToString(pk), hex.EncodeToString(msg), hex.EncodeToString(sig))
		fmt.Fprintf(os.Stderr, "%s -> %s %s: %d calls, steps %s\n", r.ID, kind, id, cnt.Calls, strings.Join(s, ","))
	}
}
