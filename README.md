<!--
SPDX-FileCopyrightText: 2026 Alex (Stoney)
SPDX-License-Identifier: Apache-2.0
-->

# slhdsa-bench-pack

A self-contained benchmark that prices post-quantum signature precompiles by time, including invalid
SLH-DSA signatures ground towards the worst-case hash count. It is meant for CPUs with and without
SHA-NI. So far it has run on two CPUs: one with SHA-NI (an Intel Core i7-12700H laptop, also once
with its non-SHA-NI code paths switched on) and one without (an Intel Core i7-8700K desktop). The
figures for CPUs without SHA-NI are measured on that one machine.

It times, as plain function calls with the timing thread pinned to one core (no node, no EVM around
them):

| What | Code | Price (32-byte message), source |
|---|---|---|
| ECRECOVER `0x01` (the yardstick, 3,000 gas) | bor, cgo libsecp256k1 (bor's copy, version 0.1) | 3,000, current price |
| ECRECOVER as the thread times it (second yardstick) | go-ethereum v1.17.11 `crypto/secp256k1`, cgo libsecp256k1 0.6.1-dev (`ecrbench`) | 3,000, current price |
| ML-DSA-65 verify `0x0113` | bor + cloudflare/circl v1.6.3 | 17,000 + 6/word = 17,006, Polygon draft |
| SLH-DSA-SHA2-128s verify `0x0115` | bor + cloudflare/circl v1.6.3 | 41,000 + 12/word = 41,012, Polygon draft |
| SLH-DSA-SHAKE-128s verify (no precompile) | circl v1.6.3, the same call as `0x0115` | - |
| SLH-DSA-SHA2-128s and SHAKE-128s verify | RustCrypto `slh-dsa` 0.2.0 (reference) | - |
| Keccak-p[1600, 24] and [1600, 12] `0x0102` | bor (this project's patch) | 12 + 3 x rounds = 84, 48, this project's bor patch 0001 |

The ML-DSA-65 and SLH-DSA prices are those of Polygon's draft pull request
[0xPolygon/bor#2516](https://github.com/0xPolygon/bor/pull/2516), ported unchanged to Shibarium's
bor (see [third_party/PROVENANCE.md](third_party/PROVENANCE.md)). They are draft prices: no Polygon
or Shibarium fork activates them. The code measured here is this port, not Polygon's own build
(see Limits).

## Method

Implied gas follows andreolf's post "What should native SLH-DSA verification cost?"
(ethresear.ch, thread 26443, 2026-12-15):

    implied gas = 3000 x t(verify) / t(ECRECOVER)

with both times measured on the same machine in the same run. Every figure is given against two
ECRECOVER references (see "Reference timing" below): bor's ECRECOVER precompile `Run` as built here,
and the thread's own anchor. Every signature precompile is timed the same way,
as its `Run` on the input `pk || sig || msg`, so parsing is included. Each timed sample is one call
(Keccak-f: a batch of 1,000 calls); the vectors of a parameter set are interleaved sample by sample,
so slow drift hits all of them alike. A run has at least three passes (Go, then Rust), with both
ECRECOVER references timed at the start and end of every pass; `run.sh` adds passes, up to eight,
until the per-pass medians of both ECRECOVER references and of `0x0115` (valid median and slowest
vector) agree within 2 %, and records the spread; the summary line says `NOT STABLE` if they never
do. The tables give every row's own spread as well, since the rule covers only those four series.

Only the timing thread is pinned: the Go programs lock their measuring goroutine to its OS thread and
pin that thread alone (`-cpu`), so Go's other threads (the scheduler's monitor, which takes the
processor back during every cgo call longer than 20 µs, and the garbage collector) run on other
cores, as they do in a node. Pinning the whole Go process to one core, as the bundles up to
`207e452e6` did, preempted the ECRECOVER loops about 6,000 times a second; the thread anchor's
median was 0.3 % slower then, bor's `0x01` within 0.1 % either way (the 01:42 run against the two
later ones, see Results); the Rust binary is single-threaded and is pinned as a process. For
every program of every pass the result file records the time, the core's frequency while it ran
and the throttle counters after it, and it records the kernel's clock
source (`run.sh` warns if it is not `tsc`: a slow clock weighs more on the short ECRECOVER samples
and lowers the gas).

`scripts/evaluate.py` reports per implementation and parameter set:

- **median**: the median of all calls on valid vectors (this project's honest vectors and the
  `andreolf-valid` ones);
- **slowest measured**: the largest per-vector median over all vectors (for SLH-DSA the invalid
  ground and `andreolf-worst` ones), with its hash-call count; this is not the worst case, which
  the next column estimates;
- **ceiling (extrapolated)**: a least-squares line `t = a + b x calls` through the per-vector
  medians, evaluated at the ceiling hash count (no signature reaches the ceiling; see below).

### Reference timing: which ECRECOVER

The thread anchors its gas figures to "C libsecp256k1": in its harness
(andreolf/mldsa-gas-bench, `go/main.go`, `ecrecoverCgo`) that is go-ethereum's
`crypto/secp256k1.RecoverPubkey` through cgo, followed by the Keccak-256 address of the recovered
key and a comparison; its arm64 runs use go-ethereum v1.17.11. The build here measures two
references in every pass:

| Reference | What is timed | libsecp256k1 | Who runs it |
|---|---|---|---|
| **bor** (`pqbench`, impl `bor-0x01`) | bor's ECRECOVER precompile `Run` (input checks, recovery, Keccak-256 address) | bor's bundled copy, which reports version 0.1 (unchanged in bor since 2022) | **a Shibarium node**: bor's release build (`third_party/bor/.goreleaser.yml`, linux-amd64) and its Dockerfile build with cgo (`CC=gcc`, `CGO_ENABLED=1`), so `crypto/signature_cgo.go` and this library are linked, as here |
| **thread** (`ecrbench`, impl `thread-libsecp256k1`) | `RecoverPubkey` + Keccak-256 address, the thread harness's function | 0.6.1-dev, go-ethereum v1.17.11's (`third_party/go-ethereum-v1.17.11`) | the thread's reference machines; current go-ethereum |

Both are cgo libsecp256k1; neither is a pure-Go fallback. Our static musl build uses cgo too: the
binary links `secp256k1_ext_ecdsa_recover`, and `signature_nocgo.go` (decred, pure Go) is not
built. The two differ in library version: libsecp256k1 0.6 recovers 1.51 times faster than bor's
copy on the laptop and 1.40 times on the i7-8700K (results below), so the same verification time
gives 1.4 to 1.5 times the gas against the thread's anchor on these two CPUs. Which reference
prices a Shibarium precompile is a policy question; the bor column is what a node's own ECRECOVER
costs, the thread column is comparable with the thread.
`ecrbench` is a program of its own because the two library copies define the same C symbols.

`ecrbench` reproduces the thread harness's function, library version and number of inputs (100), not
its statistic: the harness takes the median of 15 round means of 2,000 calls, unpinned; here every
call is one sample and the median runs over all of them, like every other figure of this pack. On
the 2026-12-18 laptop run (before the pinning fix) the mean was 1.9 % above the median.

### Imported worst-case vectors (andreolf)

Next to this project's vectors the benchmark runs the five `andreolf-valid-<i>`/`andreolf-worst-<i>`
pairs of SLH-DSA-SHA2-128s that glaux-eth/fips205-evm-bench carries (MIT, commit `c114449`; they
come from andreolf/mldsa-gas-bench). Each pair shares public key and 32-byte message; the worst
signature was ground with 2^24 candidates per layer and fails at the final root comparison. The
upstream file is in `vectors/glaux-fips205-evm-bench/` verbatim with its LICENSE and NOTICE;
`bin/vecimport` turns the ten rows into `vectors/andreolf-sha2-128s.txt` after checking every verdict
with circl and the counting verifier. Our hash-call counts for the five worst rows (3,105, 3,090,
3,090, 3,075, 3,090) equal the `hash_calls` that andreolf's file states.

### Hash calls and the ceiling

SLH-DSA verification makes a fixed number of hash calls apart from the WOTS+ chains: H_msg, the FORS
part (14 x 13 + 1 = 183) and per hypertree layer one T_len and nine authentication-path H calls
(7 x 10 = 70). Layer j adds `ChainSteps(m_j)` F calls, where m_j is the 16-byte message that layer
signs: `C + 45 - digitsum(C)` with the checksum `C = sum(15 - nibble)` over its 32 nibbles. The
maximum is 510 (all nibbles zero, C = 480 = 0x1E0), so the ceiling is
2 + 183 + 70 + 7 x 510 = **3,825** calls for SHA2-128s, counting H_msg as 2 (SHA-256 of the
message, then MGF1) as in the thread, and 3,824 for SHAKE-128s (H_msg is one SHAKE256 call). A
random message gives 267.12 steps per layer on average, 2,124.9 calls in all (SHA2; exact
expectation over the distribution of C, `scripts/expected-steps.py`). The earlier figures in the
thread, 262.5 steps (bernalli, post 2) and 2,092.5 calls (andreolf, post 3), treat the three checksum
digits as uniform; they are not (C lies near 240, so its top digit is 0 or 1). Post 5
(siriusthemaster, 2026-12-16) gives the exact 2,124.9 and names that cause. The 224 honest layer
values of this benchmark's vectors average 269.9. Because a hex digit sum is congruent to its value
modulo 15, every layer's step count is a multiple of 15.

`gobench/slh` is an independent counting verifier for the two 128s sets. It accepts every honest
vector that circl accepts and reports the per-layer steps of every vector; the vector file records
them, with the number of SHA-256 compressions (circl hashes each call from scratch, without a cached
seed block) or Keccak-f permutations.

### Grinding invalid signatures (how, and how far)

The verifier walks all seven layers before it compares the last root with the public key, so an
invalid signature costs as much as a valid one with the same layer messages, and every layer message
is a function of signature bytes an attacker picks freely:

- m_0 (the FORS public key) depends on the top authentication node of the last FORS tree:
  one attempt costs 1 H + 1 T_k;
- m_{j+1} (the root that layer j computes) depends on the top authentication node of layer j's
  XMSS path: one attempt costs 1 H.

`gobench/slh/grind.go` grinds the layers one after another: it fixes m_j, computes layer j's chains
and the node below the top, then tries 2^30 candidate top nodes and keeps the one whose root gives
the most chain steps for layer j+1 (ties to the smallest candidate, so the result does not depend on
the number of workers). All bytes come from SHAKE256 of a fixed label, so `scripts/make-vectors.sh`
regenerates the same vectors on any machine. The ceiling itself needs all 32 nibbles of a layer
message zero, a 2^-128 event per attempt; the budget shows how far an attacker with modest means gets.

How far it got (the 2^30 row: `vectors/vecgen.log`, 4 signatures per set, each on its own key; the
2^16 and 2^24 rows: one signature per set from trial runs of the same code, not part of the
published vectors, reproducible with `bin/vecgen -honest 0 -ground 1 -bits 16` or `-bits 24`):

| Attempts per layer message | Steps per layer reached | Calls (SHA2-128s) | Share of the ceiling |
|---|---|---|---|
| none (16 honest vectors per set) | 195 to 360 | 2,025 to 2,250 (median 2,137.5) | 53 to 59 % |
| 2^16 (smoke test) | 375 to 390 | 2,895 | 76 % |
| 2^24 (upper end of the 2^20 to 2^24 per layer suggested in the thread by bernalli) | 405 | 3,090 | 81 % |
| **2^30 (published vectors)** | **420 on all 7 layers** (SHAKE g02: one layer 435) | **3,195** (SHAKE: 3,194, 3,194, 3,209, 3,194) | **84 %** |
| 2^128 per layer | 510 | 3,825 | 100 % |

At 2^30 a SHA2 signature took about 2 min 50 s and a SHAKE signature about 9 min on 20 hardware
threads of an i7-12700H. Each further 2^6 attempts buys about one more step of 15 per layer, so
the ceiling is out of reach by grinding, and 3,195 calls (1.50 times the random-digest expectation
of 2,124.9) is what a modest attacker gets. The ceiling column of the results extrapolates the rest
of the way.

## Results

Raw result files: `results/*.txt.xz`; the tables below are `python3 -I scripts/evaluate.py results/*.xz`.
Implied gas rounded to 100. All prices for a 32-byte message: 41,012 (`0x0115`) and 17,006
(`0x0113`) are Polygon's draft prices, 84 / 48 (`0x0102`) this project's bor patch 0001, and 3,000
(`0x01`) ECRECOVER's current price. The summary lines below are quoted as their bundles
produced them; those say "Polygon price", bundles from this version on say "Polygon draft
price". "Ceiling ÷ price" is the extrapolated ceiling over the price for SLH-DSA, the slowest
vector for ML-DSA ("slowest") and the median for Keccak-f ("median"), which has no
input-dependent worst case.

### Intel Core i7-12700H (Alder Lake laptop, P-core, SHA-NI, no AVX-512), 2026-12-18 06:28 UTC

Bundle `269b7d2eb` run as packed (all 170 files checked), with the timing thread alone pinned,
the heavy-job lock held and no CI job running before or after the run (load 0.6 before it).
Stable after 3 passes. The summary line:

    slhdsa-bench-pack 269b7d2eb | 12th Gen Intel(R) Core(TM) i7-12700H | sha_ni yes | ECRECOVER: bor 0x01 41.0 us, thread libsecp256k1 0.6 27.2 us | SLH-DSA-SHA2-128s bor 0x0115: median 207.3 us, slowest measured 303.0 us (ground g00, 3,195 calls), andreolf-worst max 294.4 us | gas vs bor ECRECOVER: median 15,200, slowest measured 22,200, ceiling (extrapolated, 3,825 calls) 26,500 | gas vs thread ECRECOVER: median 22,900, slowest measured 33,400, ceiling (extrapolated, 3,825 calls) 39,900 | Polygon price 41,012 | 3 passes, spread 0.2%

t(ECRECOVER): bor's `0x01` 41.0 µs (1 µs = 73.2 gas); the thread's anchor 27.2 µs (1 µs = 110.3 gas),
1.51 times faster. The last column is each row's spread of the per-pass medians (valid median /
slowest vector); RustCrypto SHA2 is the only row above 2 %.

| Set | Price | Implementation | Median gas, bor / thread | Slowest measured gas (calls), bor / thread | Ceiling gas (extrapolated), bor / thread | Ceiling ÷ price, bor / thread | Spread, median / slowest |
|---|---:|---|---:|---:|---:|---:|---:|
| SLH-DSA-SHA2-128s `0x0115` | 41,012 | bor + circl | 15,200 / 22,900 | 22,200 / 33,400 (3,195) | 26,500 / 39,900 | 0.64 / **0.97** | 0.0 / 0.1 % |
| SLH-DSA-SHA2-128s | | RustCrypto 0.2.0 | 9,400 / 14,100 | 13,600 / 20,500 (3,195) | 16,200 / 24,300 | 0.39 / 0.59 | 2.5 / 2.5 % |
| SLH-DSA-SHAKE-128s | - | circl (0x0115 path) | 45,600 / 68,800 | 66,900 / 100,700 (3,209) | 79,300 / 119,400 | - | 0.9 / 0.7 % |
| SLH-DSA-SHAKE-128s | | RustCrypto 0.2.0 | 40,100 / 60,400 | 59,600 / 89,900 (3,209) | 70,900 / 106,800 | - | 1.0 / 0.9 % |
| ML-DSA-65 `0x0113` | 17,006 | bor + circl | 4,700 / 7,100 | 4,800 / 7,200 | - | 0.28 / 0.42 (slowest) | 0.2 / 0.4 % |
| Keccak-f[1600] 24 rounds `0x0102` | 84 | bor | 50.8 / 76.5 | - | - | 0.60 / 0.91 (median) | 0.9 % |
| Keccak-p[1600] 12 rounds `0x0102` | 48 | bor | 27.2 / 40.9 | - | - | 0.57 / 0.85 (median) | 0.1 % |

The andreolf worst-case signatures (3,075 to 3,105 calls) take at most 294.4 µs with `0x0115`
(21,500 / 32,500 gas), a little below this project's 2^30 ground vectors (303.0 µs, 3,195 calls),
as their hash counts predict: the 30 SLH-DSA-SHA2-128s vectors lie on one line `t = 5.7 µs +
93.0 ns x calls` within 0.13 %.

#### The run before it, 2026-12-18 04:51 UTC: NOT STABLE

The same binaries (bundle `a05e82f82`), the same conditions (lock held, no CI job, load 1.3). Its
result file stays in `results/`. The summary line:

    slhdsa-bench-pack a05e82f82 | 12th Gen Intel(R) Core(TM) i7-12700H | sha_ni yes | ECRECOVER: bor 0x01 40.9 us, thread libsecp256k1 0.6 27.2 us | SLH-DSA-SHA2-128s bor 0x0115: median 207.2 us, slowest measured 302.3 us (ground g00, 3,195 calls), andreolf-worst max 293.9 us | gas vs bor ECRECOVER: median 15,200, slowest measured 22,200, ceiling (extrapolated, 3,825 calls) 26,400 | gas vs thread ECRECOVER: median 22,900, slowest measured 33,400, ceiling (extrapolated, 3,825 calls) 39,800 | Polygon price 41,012 | 8 passes, spread 2.3% | NOT STABLE (per-pass medians differ by more than 2% or only one pass)

`NOT STABLE` comes from one block: the thread anchor's first block of pass 3 (0.14 s, 5,000
calls) took 28.1 µs per call, 3.7 % above the other fifteen blocks, which agree within 0.8 %
(27.05 to 27.27 µs). The core ran at 4.6 GHz during it and no throttle event fell into it; the
cause is not known. The other three series of the rule stay within 0.33 % over all eight passes.
Because the spread runs over all passes, one such block keeps a run from ever counting as
stable. Its pooled figures agree with the stable run above within 100 gas (ceiling 26,400 /
39,800, 0.64 / 0.97 of the price). The stability rule was left unchanged for the rerun.

#### Earlier binaries

Runs with the earlier binaries that pinned the whole Go process (their result files name those
binaries' hashes): 2026-12-18 01:42 UTC, bundle `264a03df0`, 3 passes, spread 0.6 %: ECRECOVER
40.9 / 27.3 µs, `0x0115` median 15,300 / 23,000 gas, slowest measured 22,400 / 33,600, ceiling
26,700 / 40,100 (0.65 / 0.98 of the price); and 2026-12-16 (bor's `0x01` only), the same `0x0115`,
ML-DSA and Keccak figures within 1 %. With only the timing thread pinned, the share of thread-anchor
ECRECOVER samples more than 3 % above their input's median fell from 23 % to 15 and 16 % (the two
runs above); for bor's `0x01` it was 28 % before and 18 and 25 % after, so no clear change. The
ECRECOVER medians moved by less than 0.4 %.

### Intel Core i7-8700K (Coffee Lake desktop, 2017, no SHA-NI, AVX2), 2026-12-18 15:27 UTC

Measured, not emulated: a CPU without SHA-NI. Run by the project's owner, Alex (Stoney), on his own
desktop machine, with bundle `28df277cf` as packed (all 171 files checked; the binary and vector
hashes in the result file equal the published ones). Stable after 3 passes (spread 0.7 %), load
0.12 before the run, no throttle event, the pinned core sampled at 4.4 to 4.7 GHz, median 4.7 GHz,
in every program (SMT on; the governor `powersave` with `intel_pstate`, turbo on). The kernel
reported the CPU's microcode as outdated ("Old microcode: Vulnerable"; see Limits). The summary
line:

    slhdsa-bench-pack 28df277cf | Intel(R) Core(TM) i7-8700K CPU @ 3.70GHz | sha_ni no | ECRECOVER: bor 0x01 48.9 us, thread libsecp256k1 0.6 35.0 us | SLH-DSA-SHA2-128s bor 0x0115: median 646.1 us, slowest measured 942.4 us (ground g03, 3,195 calls), andreolf-worst max 916.4 us | gas vs bor ECRECOVER: median 39,600, slowest measured 57,800, ceiling (extrapolated, 3,825 calls) 68,900 | gas vs thread ECRECOVER: median 55,400, slowest measured 80,800, ceiling (extrapolated, 3,825 calls) 96,400 | Polygon price 41,012 | 3 passes, spread 0.7%

t(ECRECOVER): bor's `0x01` 48.9 µs (1 µs = 61.3 gas); the thread's anchor 35.0 µs (1 µs = 85.7 gas),
1.40 times faster (1.51 on the laptop).

| Set | Price | Implementation | Median gas, bor / thread | Slowest measured gas (calls), bor / thread | Ceiling gas (extrapolated), bor / thread | Ceiling ÷ price, bor / thread | Spread, median / slowest |
|---|---:|---|---:|---:|---:|---:|---:|
| SLH-DSA-SHA2-128s `0x0115` | 41,012 | bor + circl | 39,600 / 55,400 | 57,800 / 80,800 (3,195) | 68,900 / 96,400 | **1.68 / 2.35** | 0.0 / 0.0 % |
| SLH-DSA-SHA2-128s | | RustCrypto 0.2.0 | 33,900 / 47,300 | 49,200 / 68,800 (3,195) | 58,600 / 81,900 | 1.43 / 2.00 | 1.4 / 0.1 % |
| SLH-DSA-SHAKE-128s | - | circl (0x0115 path) | 52,100 / 72,900 | 77,600 / 108,500 (3,209) | 92,200 / 128,900 | - | 0.2 / 0.0 % |
| SLH-DSA-SHAKE-128s | | RustCrypto 0.2.0 | 44,200 / 61,800 | 66,100 / 92,400 (3,209) | 78,500 / 109,800 | - | 0.1 / 0.1 % |
| ML-DSA-65 `0x0113` | 17,006 | bor + circl | 3,600 / 5,000 | 3,600 / 5,000 | - | 0.21 / 0.30 (slowest) | 4.4 / 4.6 % |
| Keccak-f[1600] 24 rounds `0x0102` | 84 | bor | 58.0 / 81.0 | - | - | 0.69 / 0.96 (median) | 0.1 % |
| Keccak-p[1600] 12 rounds `0x0102` | 48 | bor | 31.6 / 44.2 | - | - | 0.66 / 0.92 (median) | 0.3 % |

The andreolf worst-case signatures take at most 916.4 µs (56,200 / 78,600 gas); the 30
SLH-DSA-SHA2-128s vectors lie on one line `t = 21.1 µs + 288.3 ns x calls` within 0.05 %. Every
row of the table is within the 2 % rule except ML-DSA-65 (4.4 / 4.6 %), which the rule does not
cover and which has no effect on the summary.

This is one machine: a desktop CPU of 2017, not validator server hardware. Its ratios to ECRECOVER
are its own; other CPUs without SHA-NI will land elsewhere (the thread's Skylake gives 52,200 gas
for the RustCrypto median against the thread's anchor, this machine 47,300).

### The same laptop core with the non-SHA-NI code paths (`run.sh --emulate-no-sha-ni`), 2026-12-16

Not a CPU without SHA-NI: the SHA-NI laptop running the code such a CPU runs (see Limits), with the
earlier binaries, before `ecrbench` existed, so gas is against bor's `0x01` only. t(ECRECOVER) =
40.9 µs, 1 µs = 73.3 gas. Only the SHA-256 code changes: against the laptop's SHA-NI run two minutes
earlier with the same binaries (2026-12-16 01:40 UTC), SHAKE, ML-DSA and Keccak-f agree within
0.4 %. Against the laptop table above (2026-12-18 06:28, later binaries) the emulated run differs by
+1.1 % (SHAKE, circl), +0.7 % (SHAKE, RustCrypto), -0.2 % (ML-DSA) and +5.4 / +6.4 % (Keccak-f
24 / 12 rounds: 53.5 / 28.9 against 50.8 / 27.2 gas). The Keccak gap follows the binaries, not
SHA-NI: 53.4 and 53.1 gas for 24 rounds with the earlier binaries (2026-12-16 01:40, 2026-12-18
01:42), 51.2 and 50.8 with the current ones (04:51, 06:28); the cause was not profiled.

| Set | Price | Implementation | Median gas | Slowest measured gas (calls) | Ceiling gas, extrapolated | Ceiling ÷ price |
|---|---:|---|---:|---:|---:|---:|
| SLH-DSA-SHA2-128s `0x0115` | 41,012 | bor + circl | 39,900 | 58,300 (3,195) | 69,500 | **1.70** |
| SLH-DSA-SHA2-128s | | RustCrypto 0.2.0 | 26,900 | 39,000 (3,195) | 46,400 | 1.13 |

What the i7-8700K measurement makes of this estimate:

- **Confirmed for `0x0115` against bor's `0x01`:** emulated 39,900 / 58,300 / 69,500 gas (median /
  slowest / ceiling, 1.70 of the price), measured 39,600 / 57,800 / 68,900 (1.68), within 1 %.
- **Corrected against the thread's anchor:** the cross-run estimate of about 105,000 gas (2.6 times
  the price) for the ceiling was 9 % too high; measured 96,400 (2.35 times). The estimate used the
  laptop's ECRECOVER ratio (libsecp256k1 0.6 1.51 times faster than bor's copy); on the 8700K it is
  1.40 times.
- **Corrected for RustCrypto:** the emulated 26,900 gas median (against bor's `0x01`) was 21 % too
  low; measured 33,900. RustCrypto is relatively slower on the 8700K than on the laptop's Alder
  Lake core with the same code path (cause not profiled), so the emulation flattered RustCrypto,
  not circl.

### Observations

Figures from the laptop's 2026-12-18 06:28 run unless the i7-8700K or another run is named.

- Verification time is linear in the hash-call count for all four SLH-DSA implementations: a line
  through the vectors of a set (20 per set; 30 for SHA2-128s with the andreolf pairs) misses none by
  more than 0.5 %. This is the assumption the thread made for its worst-case scaling; here it is
  measured up to 3,209 calls.
- The ECRECOVER reference moves every figure by 1.51 times (1.40 on the i7-8700K). Against bor's
  own `0x01` (what a Shibarium node runs) `0x0115` is priced well above its cost with SHA-NI;
  against the thread's anchor (libsecp256k1 0.6) its extrapolated ceiling comes close to the price
  (0.97) even with SHA-NI, and the slowest measured vectors reach 0.81 of it. bor's ECRECOVER is
  the slow one here because its libsecp256k1 copy is old; a bor that updates it makes its own
  3,000-gas yardstick 1.4 to 1.5 times faster.
- "Below parity" here means only this: the draft price buys less than the verification's time
  cost at ECRECOVER's rate of 3,000 gas per recovery (the method, see Limits). With SHA-NI,
  `0x0115` at the draft price of 41,012 gas is above parity even at the extrapolated ceiling
  against bor's ECRECOVER (26,500 gas). On the i7-8700K, a CPU without SHA-NI, the three levels
  are, as gas and as a share of the draft price:

  | `0x0115` on the i7-8700K | against bor's `0x01` | against the thread's anchor |
  |---|---:|---:|
  | honest signatures (median) | 39,600 (0.97) | 55,400 (1.35) |
  | invalid worst-case vectors (slowest measured) | 57,800 (1.41) | 80,800 (1.97) |
  | extrapolated ceiling (3,825 hash calls) | 68,900 (1.68) | 96,400 (2.35) |

  So on this machine `0x0115` (circl v1.6.3) is priced below ECRECOVER parity for the slowest
  measured inputs and the extrapolated ceiling at both references, and for honest signatures
  against the thread's anchor; honest signatures against bor's own `0x01` sit just under the
  price. The emulated run had estimated 39,900 / 58,300 / 69,500 against bor's `0x01`. One CPU
  does not show how far this holds for others without SHA-NI, and parity with ECRECOVER is not by
  itself a finding about a chain's denial-of-service margin.
- circl's SHA2-128s verification takes 1.62 times as long as RustCrypto's with SHA-NI; without
  SHA-NI 1.17 times on the i7-8700K (the emulated run had 1.49). circl hashes every call from
  scratch (two SHA-256 compressions for each F, the first being the same padded public seed every
  time); RustCrypto reuses that first block.
- SHAKE-128s does not depend on SHA-NI and costs 45,600 (circl) and 40,100 (RustCrypto) gas at the
  median, 66,900 and 59,600 on the slowest vector (against bor's `0x01`).
- ML-DSA-65 takes about 4,700 gas worth of time against a price of 17,006; invalid signatures cost
  the same as valid ones.
- Laptop caveat: the core-throttle counter rose during every run (thermal events: 4,552 in the
  three passes of 2026-12-18 06:28, 12,557 in the eight of 04:51, 4,287 in the three of 01:42,
  4,337 and 4,941 in the two runs of 2026-12-16). The result file now records the frequency during
  every program and the counters after it: in both runs of 2026-12-18 with these binaries the
  core counter rose during `pqbench` and the Rust binary (sampled 3.9 to 4.6 GHz, median 4.4 to
  4.5) and never during the thread anchor's blocks (`ecrbench`, 4.5 to 4.6 GHz; in the 04:51 run
  the package counter rose during four of them). bor's `0x01` is timed inside `pqbench`, at its
  start and end, and stayed at 40.9 to 41.0 µs in every pass. Consequence: the laptop's SLH-DSA
  programs ran at a lower sampled clock than the thread anchor, so if cycles per call are constant
  the laptop's SLH-DSA gas against the thread's anchor may be up to about 3 % high, the
  conservative direction (the 0.97 ceiling ratio could be about 0.94); within `pqbench` bor's
  `0x01` after the SLH-DSA work was only 0.6 % slower than before it (41.12 against 40.89 µs), so
  the real effect is probably smaller. The i7-8700K desktop had no throttle event and ran at
  4.7 GHz (median) in every program.
- The C library matters mainly for the Rust reference. Two runs of the same code linked against
  glibc instead of musl (2026-12-16, `results/glibc-build-20261216/`) gave the same figures for bor
  `0x0115`, `0x0113`, `0x0102` and ECRECOVER within 0.6 % (the circl SHAKE path was 0.9 to 1.5 % slower
  then, within run-to-run variation), but RustCrypto 3 to 6 % faster: under musl each verification
  costs about 3.6 µs more in its fixed part and 2 to 5 % more per hash call. Parsing and
  verification in slh-dsa 0.2.0 do not allocate (the signature is copied into stack arrays), so the
  likely cause is musl's plain `memcpy`/`memset`, where glibc picks vectorised versions at run
  time; this was not profiled. The precompile figures do not depend on it; the RustCrypto figures
  here are slightly conservative.
- Compared with the thread's figures for RustCrypto (SHA2-128s median, gas): 10,800 (Apple M5 Max),
  14,900 (Sapphire Rapids) and 52,200 (Skylake, no SHA-NI), all against libsecp256k1 as the thread
  anchors them. Against the same anchor this laptop gives 14,100 with SHA-NI (9,400 against bor's
  `0x01`). The i7-8700K, without SHA-NI, gives 47,300 against the thread's anchor (33,900 against
  bor's `0x01`), 9 % below the thread's Skylake figure (52,200). Coffee Lake cores share Skylake's
  microarchitecture by Intel's specification; that is not measured here. The emulated run had given
  26,900 against bor's `0x01` and about 40,000 (40,400) against the thread's anchor (cross-run
  estimate), too low by 21 % and 15 % (measured 33,900 and 47,300): emulation on a modern core is
  no substitute for an old one.

## Limits

- Implied gas is parity with ECRECOVER's 3,000 gas, the thread's convention: a precompile is
  "priced below parity" when its draft price buys less than its time at ECRECOVER's rate. The
  method does not test whether ECRECOVER's own price is right, and it says nothing about a chain's
  gas-per-second budget or its denial-of-service margin.
- Polygon's own build was not measured. The code here is this project's port of Polygon's draft
  pull request into Shibarium's bor (`third_party/PROVENANCE.md`, patch 0003). The differences:
  circl v1.6.3 instead of v1.6.5 for SLH-DSA, whose verification path is identical (the two
  versions differ only in reading signing randomness and a pre-hash bounds check); Go 1.22.12
  instead of Go 1.27, so Go's `crypto/sha256`, which circl's SHA2 path uses, may differ in speed;
  ML-DSA-65 through circl here, through Go 1.27's `crypto/mldsa` in Polygon's build; and Polygon's
  per-block verification cache was not ported, which an attacker who sends distinct signatures
  does not hit anyway (its fuzzers were not ported either).
- Library calls, not a node: no EVM, no gas metering, no block context, no state access; per-call
  overhead of a real `CALL` to a precompile is not included, and the same holds for ECRECOVER, so it
  cancels in the ratio only to the extent it is equal.
- Two CPUs so far, neither validator server hardware: an Intel Core i7-12700H with SHA-NI (Alder
  Lake laptop, P-core, turbo on, thermally limited in a laptop chassis) and an Intel Core i7-8700K
  without SHA-NI (Coffee Lake desktop CPU of 2017, one machine, SMT on, turbo on). Ratios to
  ECRECOVER differ between CPUs: the thread's three machines give 10,800 to 52,200 gas for the same
  library (RustCrypto SHA2-128s), and even the ratio between the two ECRECOVER references differs
  (1.51 on the laptop, 1.40 on the 8700K).
- Timings depend on the CPU's microcode and the kernel's mitigations for it. The result files up to
  `5bf6e46` do not record the microcode revision (`run.sh` records it from `/proc/cpuinfo` since
  then); they record the kernel's vulnerability lines (`L` lines from `lscpu`). On the i7-8700K the
  kernel reported "Old microcode: Vulnerable" and "Gather data sampling: Vulnerable: No
  microcode", with page-table isolation and IBRS among the mitigations. The timed loops make no
  system calls, so kernel-entry mitigations should matter little, but a different microcode can
  change user-space timings; the same CPU with current microcode may give other figures.
- The compiler is not the node's. A Shibarium release (`third_party/bor/Makefile`,
  `third_party/bor/.goreleaser.yml`) builds with Go 1.22.1 and the gcc of `goreleaser-cross:v1.22.1`
  against glibc; here Go 1.22.12, gcc 13.3.0 and musl. cgo and the libsecp256k1 source are the
  node's, but libsecp256k1's speed depends on the C compiler, so a node's `0x01` may differ somewhat.
- Go's garbage collector runs normally (the precompiles allocate as they do in a node), which adds
  some spread; medians are used for that reason.
- "Slowest measured" is the slowest vector of this set, not a proven maximum. The ceiling column is
  a linear extrapolation from the measured vectors to a hash count no signature reaches.
- Hash calls are counted in the thread's convention (H_msg = 2 for SHA2). Time does not follow
  calls exactly: T_len (560 bytes) costs more than F; the fit absorbs this into its constant.
- The no-SHA-NI numbers on a SHA-NI machine (`--emulate-no-sha-ni`) switch Go's SHA-256 to its AVX2
  path (`GODEBUG=cpu.sha=off`) and Rust's sha2 to its portable backend (a separate binary built with
  `--cfg sha2_backend="soft"`); this is the code a CPU without SHA-NI runs, on a different
  microarchitecture. Only a run on such a CPU measures that CPU: the i7-8700K confirmed the
  emulated `0x0115` figures against bor's `0x01` within 1 %, but not RustCrypto's (21 % too low)
  or the cross-run estimate against the thread's anchor (9 % too high). golang.org/x/sys/cpu does
  not know the GODEBUG switch and prints `unknown cpu feature "sha"` to stderr; the Go runtime's
  `crypto/sha256`, which circl uses, honours it (its SHA2 times rise 2.6-fold).
- One message length (32 bytes), pure mode, empty context; no pre-hash variants. Signature and
  calldata costs are not priced.
- On hybrid CPUs (P- and E-cores) the result depends on the pinned core; `run.sh` records its type.

## Run it on your machine

Results from other CPUs are welcome, especially CPUs without SHA-NI: Intel Core desktop CPUs
before the 11th generation (Rocket Lake), laptop CPUs before Ice Lake, Xeons before Ice Lake-SP,
Atom-class CPUs before Goldmont; AMD has had SHA-NI since Zen (2017). `grep -m1 -wo sha_ni
/proc/cpuinfo` prints `sha_ni` if a CPU has it. There is no image to boot: run the checked binaries
on the Linux you have, or build them yourself.

**What it needs:** Linux on x86-64 with bash, coreutils, util-linux (`lscpu`, `taskset`) and
python3 and xz; a plain Ubuntu live system has all of them. No network, no root, no installation.
Unpack the archive on a Linux file system (your home folder, not a FAT-formatted stick, whose files
cannot be executed). Close other programs that use the CPU; a laptop should be on mains power. A
run takes a few minutes (on the i7-12700H 20 s of warm-up and about 22 s per pass, so 1.5 minutes
for three passes; an older CPU takes longer) and writes one xz-compressed result file of under 1 MB
per three passes (11 to 15 MB of text for three passes, up to about 40 MB for eight).

**With the published binaries** (the release archive `slhdsa-bench-pack-<date>-<commit>.tar.gz`):

    sha256sum -c slhdsa-bench-pack-*.tar.gz.sha256     # the download is intact
    tar xzf slhdsa-bench-pack-*.tar.gz && cd slhdsa-bench-pack-*/
    ./run.sh                                             # or: bash run.sh

The `.sha256` travels with the archive, so it shows only that the download is intact, not that the
archive is the one this repository describes. The independent check is `release/SHA256SUMS` in
the git repository, the tracked hashes of the published binaries: with the repository at the
commit in `BUNDLE-COMMIT.txt`, `grep -v -e vecgen -e vecimport release/SHA256SUMS | diff -
bin/SHA256SUMS` (run in the unpacked folder, `release/` taken from the repository) prints nothing.
The release notes of each version also give the archive's SHA-256.

`run.sh` checks every file listed in the archive's `SHA256SUMS` before anything runs, and refuses
files it does not list (outside `results/`, where it writes). If a file differs or is extra it
names the files and stops (exit 1); `--allow-modified` runs them on purpose and marks the result
`NOT VALID`. It then detects the CPU model and `sha_ni`, pins its timing
thread to one performance core, runs this project's vectors and the andreolf worst-case pairs until
the medians are stable, and ends with one line to copy, for example:

    slhdsa-bench-pack <commit> | <CPU model> | sha_ni no | ECRECOVER: bor 0x01 <t> us, thread libsecp256k1 0.6 <t> us | SLH-DSA-SHA2-128s bor 0x0115: median <t> us, slowest measured <t> us (<vector>, <calls> calls), andreolf-worst max <t> us | gas vs bor ECRECOVER: median <g>, slowest measured <g>, ceiling (extrapolated, 3,825 calls) <g> | gas vs thread ECRECOVER: median <g>, slowest measured <g>, ceiling (extrapolated, 3,825 calls) <g> | Polygon draft price 41,012 | <n> passes, spread <s>%

The line ends with `NOT STABLE` if the per-pass medians never agreed within 2 %, with the clock
source if it is not `tsc`, and with `NOT VALID` after a self-check failure or a modified file.
The raw timings and the machine state (CPU model and flags, kernel version, clock source, governor,
turbo, frequency and throttle counters after every program, load; no hostname, user name or path)
are in `results/<cpu>-<time>.txt.xz`; send that file with the line.
`python3 -I scripts/evaluate.py results/<file>` prints the full gas tables (`-I`: no file in
`scripts/` can stand in for a standard module; the scripts restart themselves with it if it is
missing). Options: `bash run.sh --help`.

**Building the binaries yourself** (instead of trusting ours): Linux x86-64, Go 1.22.12, Rust
1.99.1 with the target `x86_64-unknown-linux-musl`, gcc and musl-gcc (Ubuntu 24.04: `gcc`,
`musl-tools`); the binaries link musl statically, not glibc. Go modules and Rust crates are
vendored, so the build itself needs no network.

    git clone https://github.com/N0CLU3N00B/pq-precompile-bench && cd pq-precompile-bench && git checkout <commit>
    rustup toolchain install 1.99.1 && rustup target add x86_64-unknown-linux-musl --toolchain 1.99.1
    PATH=/path/to/go1.22.12/bin:$PATH RUSTUP_TOOLCHAIN=1.99.1 scripts/build.sh
    bash run.sh

`scripts/build.sh` writes `bin/SHA256SUMS` and compares it with `release/SHA256SUMS`, the tracked
hashes of the published binaries, saying whether they are identical. With the toolchain versions it
names (Go 1.22.12, Rust 1.99.1, Ubuntu 24.04's gcc-13 13.3.0-6ubuntu2~24.04.2, binutils
2.42-4ubuntu2.12, musl 1.2.4-2) they are, byte for byte. The Go builds use an empty module cache
of their own (`build/empty-gomodcache`, no proxy): Go would otherwise embed a hash for every
dependency whose download happens to be in the builder's module cache, and the bytes would depend on
what the machine fetched before. Other package versions build working binaries with other bytes: an Ubuntu gcc or
binutils update alone changes them, and `apt --snapshot <date>` (Ubuntu's snapshot archive)
installs the versions of a past date. `scripts/check-binaries.sh` then shows that the binaries are
static, baseline x86-64 and use SHA-NI or AVX-512 only behind CPUID checks; with
`QEMU=/path/to/qemu-x86_64` it also runs all of them on an emulated Haswell, which faults on SHA-NI
and AVX-512.

Other maintenance commands:

    scripts/make-vectors.sh          # regenerates vectors/pq-vectors.txt (about an hour on 20 threads)
    bin/vecimport -in vectors/glaux-fips205-evm-bench/pure-empty.jsonl -out vectors/andreolf-sha2-128s.txt
    SOURCE_URL=https://github.com/N0CLU3N00B/pq-precompile-bench scripts/make-bundle.sh
                                     # the release archive and its .sha256 (needs a clean checkout,
                                     # binaries equal to release/SHA256SUMS, and the source URL)
    cd gobench && go test ./slh/     # counting verifier against circl, grinder against the verifier

## Layout

| Path | Content | Licence |
|---|---|---|
| `gobench/` | Go harness: `cmd/pqbench` (timing), `cmd/vecgen` (vectors), `cmd/vecimport` (imported vectors), `slh/` (counting verifier, grinder), `vendor/` | Apache-2.0; vendor: each module's own |
| `ecrbench/` | the thread's ECRECOVER reference (go-ethereum v1.17.11 `crypto/secp256k1`), `vendor/` | Apache-2.0; vendor: each module's own |
| `rustbench/` | Rust harness for RustCrypto `slh-dsa`, `vendor/` | Apache-2.0; vendor: each crate's own |
| `run.sh`, `scripts/` | start script, build, checks, vectors, evaluation, bundle | Apache-2.0 |
| `vectors/` | this project's vectors and the grinder's log; `andreolf-sha2-128s.txt` | Apache-2.0; the andreolf file MIT |
| `vectors/glaux-fips205-evm-bench/` | upstream corpus file with its LICENSE, NOTICE, provenance | MIT |
| `results/` | raw result files of the runs (xz) | Apache-2.0 |
| `third_party/bor/` | bor `v1.3.9-bone` with three precompile patches, full source | LGPL-3.0-or-later (upstream files keep theirs) |
| `third_party/bor-patches/` | the three patches as `git format-patch` files | LGPL-3.0-or-later |
| `third_party/go-ethereum-v1.17.11/` | go-ethereum's `crypto/secp256k1` (with libsecp256k1 0.6.1-dev) and `common/math`, verbatim | BSD-3-Clause, MIT, LGPL-3.0-or-later (see its PROVENANCE.md) |
| `third_party/licenses/` | licence files of the Go and Rust standard libraries, musl, libgcc | as stated in each |

See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for every component of the binaries and what a
binary release has to carry (the LGPL-3.0 terms for bor; the C library is musl, MIT). `reuse lint` (REUSE 3.3)
finds licence and copyright information for every file; its one remaining complaint, which makes it
report the project as not compliant, is the deprecated identifier `GPL-3.0` in four unmodified bor
test files (Solidity sources embedded as strings), which this repository does not change.

## Licence

The harness, scripts, documentation, vectors and results are licensed under the Apache License 2.0
(`LICENSE`). `third_party/bor/` and `third_party/bor-patches/` are licensed under the GNU Lesser
General Public License v3.0 or later (`LICENSES/LGPL-3.0-or-later.txt`; the GPL v3 text it refers to
is `third_party/bor/COPYING`). `third_party/go-ethereum-v1.17.11/` keeps go-ethereum's licences, and
the imported vectors keep theirs (MIT, with their LICENSE and NOTICE); see THIRD-PARTY-NOTICES.md.
