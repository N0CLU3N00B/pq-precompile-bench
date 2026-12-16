#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Alex (Stoney)
# SPDX-License-Identifier: Apache-2.0
"""Turns run.sh result files into a gas table (Markdown on stdout).

Method (ethresear.ch thread 26443): implied gas = 3000 * t(verify) / t(ECRECOVER),
both timed on the same machine in the same run. t(ECRECOVER) is the median of
bor's ECRECOVER precompile (0x01, cgo libsecp256k1) over all passes.

Per implementation and parameter set:
  median     median of all timed calls on honest vectors
  worst      the largest per-vector median among all vectors (for SLH-DSA the
             ground invalid vectors), with that vector's hash-call count
  ceiling    least-squares line t = a + b * calls through the per-vector
             medians, evaluated at the parameter set's ceiling (3,825 calls for
             SHA2-128s, 3,824 for SHAKE-128s; no signature reaches it, see
             README), i.e. an extrapolation, marked as such

Usage: python3 scripts/evaluate.py RESULT [RESULT ...]   (.txt or .txt.xz)
Standard library only.
"""
import lzma
import statistics
import sys
from collections import defaultdict

ECR_GAS = 3000

# Current prices for a 32-byte message (1 word).
#   0x0113, 0x0115: Polygon's draft (0xPolygon/bor pull request 2516), ported unchanged:
#                   17,000 + 6/word and 41,000 + 12/word.
#   0x0102:         this project's Keccak-p[1600, n_r] precompile, 12 + 3 * rounds.
PRICES = {
    "mldsa65": ("0x0113", 17000 + 6, "Polygon PR 2516"),
    "slh-sha2-128s": ("0x0115", 41000 + 12, "Polygon PR 2516"),
    "slh-shake-128s": ("-", None, "no precompile"),
    "keccakf24": ("0x0102", 12 + 3 * 24, "bor patch 0001"),
    "keccakf12": ("0x0102", 12 + 3 * 12, "bor patch 0001"),
}
CEILING = {"slh-sha2-128s": 3825, "slh-shake-128s": 3824}
SET_ORDER = ["slh-sha2-128s", "slh-shake-128s", "mldsa65", "keccakf24", "keccakf12"]


def open_text(path):
    if path.endswith(".xz"):
        return lzma.open(path, "rt", encoding="utf-8", newline="")
    return open(path, "r", encoding="utf-8", newline="")


def load(path):
    meta, lscpu, fails = {}, {}, []
    samples = defaultdict(list)  # (impl, set, kind, id) -> [ns]
    calls = {}  # (set, id) -> calls
    batches = defaultdict(list)  # (impl, set) -> [ns per call]
    ecr_pass = defaultdict(list)  # (impl, pass) -> [ns]
    with open_text(path) as f:
        for line in f:
            p = line.rstrip("\n").split(" ")
            tag = p[0]
            if tag == "S":
                _, ps, impl, st, kind, vid, c, ns = p
                samples[(impl, st, kind, vid)].append(int(ns))
                if c != "-":
                    calls[(st, vid)] = int(c)
                if st == "ecrecover":
                    ecr_pass[(impl, int(ps))].append(int(ns))
            elif tag == "B":
                _, ps, impl, st, kind, vid, n, ns = p
                batches[(impl, st)].append(int(ns) / int(n))
            elif tag == "C" and p[-1] != "ok":
                fails.append(line.strip())
            elif tag == "H":
                meta[p[1]] = " ".join(p[2:])
            elif tag == "L":
                k, _, v = " ".join(p[1:]).partition(":")
                lscpu[k.strip()] = v.strip()
    return meta, lscpu, fails, samples, calls, batches, ecr_pass


def fit(points):
    """Least squares y = a + b x over (x, y) points."""
    n = len(points)
    mx = sum(x for x, _ in points) / n
    my = sum(y for _, y in points) / n
    sxx = sum((x - mx) ** 2 for x, _ in points)
    if sxx == 0:
        return my, 0.0
    b = sum((x - mx) * (y - my) for x, y in points) / sxx
    return my - b * mx, b


def gas(t_ns, ecr_ns):
    return ECR_GAS * t_ns / ecr_ns


def fmt_us(ns):
    return f"{ns / 1000:,.1f}"


def fmt_gas(g):
    return f"{round(g, -2):,.0f}" if g >= 1000 else f"{g:,.0f}"


def report(path):
    meta, lscpu, fails, samples, calls, batches, ecr_pass = load(path)
    out = []
    w = out.append
    ecr_all = [ns for (impl, st, _, _), v in samples.items() if impl == "bor-0x01" for ns in v]
    raw_all = [ns for (impl, st, _, _), v in samples.items() if impl == "libsecp256k1-recover" for ns in v]
    if not ecr_all:
        sys.exit(f"{path}: no ECRECOVER samples")
    ecr = statistics.median(ecr_all)

    w(f"## {meta.get('cpu_model', lscpu.get('Model name', '?'))}")
    w("")
    w(f"- result file: `{path.rsplit('/', 1)[-1]}`; start {meta.get('start_utc', '?')}, end {meta.get('end_utc', '?')}")
    w(f"- SHA-NI: {meta.get('flag_sha_ni', '?')}; AVX2: {meta.get('flag_avx2', '?')}; AVX-512F: {meta.get('flag_avx512f', '?')}; "
      f"emulated no-SHA-NI run: {'yes' if meta.get('emulate_no_sha_ni') == '1' else 'no'}")
    w(f"- kernel {meta.get('kernel', '?')}; pinned CPU {meta.get('pinned_cpu', '?')} (core type {meta.get('core_type', '?')}); "
      f"governor {meta.get('governor', '?')} ({meta.get('scaling_driver', '?')}); intel_pstate no_turbo {meta.get('intel_pstate_no_turbo', '?')}; "
      f"boost {meta.get('cpufreq_boost', '?')}")
    w(f"- throttle counters before/after (core): {meta.get('before_core_throttle_count', '?')} / {meta.get('after_core_throttle_count', '?')}; "
      f"bundle checksums: {meta.get('bundle_sha256', '?')}; passes {meta.get('passes', '?')} x {meta.get('samples', '?')} samples")
    per_pass = sorted(p for (impl, p) in ecr_pass if impl == "bor-0x01")
    pp = ", ".join(fmt_us(statistics.median(ecr_pass[("bor-0x01", p)])) for p in per_pass)
    w(f"- **t(ECRECOVER)** bor precompile 0x01 (cgo libsecp256k1): median **{fmt_us(ecr)} µs** "
      f"(per pass: {pp}); raw `secp256k1.RecoverPubkey`: {fmt_us(statistics.median(raw_all)) if raw_all else '-'} µs. "
      f"1 µs = {gas(1000, ecr):,.1f} gas.")
    if fails:
        w(f"- **{len(fails)} self-check failures** (first: `{fails[0]}`): results not usable")
    w("")
    w("| Set | Precompile, current price (32-byte msg) | Implementation | Median µs | Median gas | Worst measured µs (vector, calls) | Worst gas | Ceiling extrapolated µs (calls) | Ceiling gas | Ceiling gas ÷ price |")
    w("|---|---|---|---:|---:|---:|---:|---:|---:|---:|")

    impls = sorted({(impl, st) for (impl, st, _, _) in samples if st != "ecrecover"}
                   | set(batches.keys()), key=lambda x: (SET_ORDER.index(x[1]) if x[1] in SET_ORDER else 99, x[0]))
    for impl, st in impls:
        addr, price, src = PRICES.get(st, ("-", None, ""))
        price_s = f"{addr}: {price:,} ({src})" if price else f"{addr} ({src})"
        if (impl, st) in batches:
            t = statistics.median(batches[(impl, st)])
            g = gas(t, ecr)
            w(f"| {st} | {price_s} | {impl} | {t / 1000:,.3f} | {g:,.1f} | - | - | - | - | {g / price:,.2f} |" if price else
              f"| {st} | {price_s} | {impl} | {t / 1000:,.3f} | {g:,.1f} | - | - | - | - | - |")
            continue
        vecs = {(k, v): ns for (i, s, k, v), ns in samples.items() if i == impl and s == st}
        honest = [ns for (k, _), v in vecs.items() if k == "honest" for ns in v]
        med = statistics.median(honest)
        per_vec = {(k, v): statistics.median(ns) for (k, v), ns in vecs.items()}
        (wk, wid), wt = max(per_vec.items(), key=lambda kv: kv[1])
        wcalls = calls.get((st, wid))
        worst_s = f"{fmt_us(wt)} ({wk} {wid}{', ' + format(wcalls, ',') if wcalls else ''})"
        if st in CEILING:
            pts = [(calls[(st, v)], t) for (k, v), t in per_vec.items() if (st, v) in calls]
            a, b = fit(pts)
            tc = a + b * CEILING[st]
            ceil_s, ceil_g = f"{fmt_us(tc)} ({CEILING[st]:,})", fmt_gas(gas(tc, ecr))
            ratio = f"{gas(tc, ecr) / price:,.2f}" if price else "-"
        else:
            ceil_s, ceil_g, ratio = "-", "-", (f"{gas(wt, ecr) / price:,.2f} (worst)" if price else "-")
        w(f"| {st} | {price_s} | {impl} | {fmt_us(med)} | {fmt_gas(gas(med, ecr))} | {worst_s} | {fmt_gas(gas(wt, ecr))} | {ceil_s} | {ceil_g} | {ratio} |")

    # Hash-call summary and the fit's quality per SLH-DSA implementation.
    w("")
    w("Hash calls per vector (thread convention: F, H, T_l and H_msg, H_msg counted 2 for SHA2, 1 for SHAKE):")
    w("")
    for st in ("slh-sha2-128s", "slh-shake-128s"):
        hc = sorted(c for (s, v), c in calls.items() if s == st and v.startswith("h"))
        gc = sorted(c for (s, v), c in calls.items() if s == st and v.startswith("g"))
        if hc:
            w(f"- {st}: honest median {statistics.median(hc):,.1f} (min {hc[0]:,}, max {hc[-1]:,}, n={len(hc)}); "
              f"ground {', '.join(format(c, ',') for c in gc)}; ceiling {CEILING[st]:,}")
    for impl, st in impls:
        if st not in CEILING:
            continue
        per_vec = {v: statistics.median(ns) for (i, s, k, v), ns in samples.items() if i == impl and s == st}
        pts = [(calls[(st, v)], t) for v, t in per_vec.items()]
        a, b = fit(pts)
        resid = max(abs(t - (a + b * c)) / t for c, t in pts)
        w(f"- fit {impl} {st}: t = {a / 1000:,.1f} µs + {b:,.1f} ns x calls; largest relative residual {resid:.1%} over {len(pts)} vectors")
    w("")
    return "\n".join(out)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    print("# Gas table (implied gas = 3000 x t / t(ECRECOVER))")
    print()
    for path in sys.argv[1:]:
        print(report(path))


if __name__ == "__main__":
    main()
