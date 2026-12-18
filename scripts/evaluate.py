#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Alex (Stoney)
# SPDX-License-Identifier: Apache-2.0
"""Turns run.sh result files into a gas table (Markdown on stdout).

Method (ethresear.ch thread 26443): implied gas = 3000 * t(verify) / t(ECRECOVER),
both timed on the same machine in the same run, against two ECRECOVER references:
  bor        bor's ECRECOVER precompile 0x01 as built here (cgo, bor's
             libsecp256k1, version 0.1): what a Shibarium node runs
  thread     the thread's anchor: go-ethereum v1.17.11 crypto/secp256k1 (cgo,
             libsecp256k1 0.6.1-dev) RecoverPubkey + Keccak-256 address check
             (ecrbench; absent from result files made before it existed)
t(ECRECOVER) is the median of all timed calls over all passes.

Per implementation and parameter set:
  median     median of all timed calls on valid vectors (honest, andreolf-valid)
  worst      the largest per-vector median among all vectors (for SLH-DSA the
             invalid ground and andreolf-worst vectors), with its hash-call count
  ceiling    least-squares line t = a + b * calls through the per-vector
             medians, evaluated at the parameter set's ceiling (3,825 calls for
             SHA2-128s, 3,824 for SHAKE-128s; no signature reaches it, see
             README), i.e. an extrapolation, marked as such

Usage:
  python3 -I scripts/evaluate.py RESULT [RESULT ...]   gas tables (.txt or .txt.xz)
  python3 -I scripts/evaluate.py --line RESULT          the one-line summary
  python3 -I scripts/evaluate.py --stable RESULT        exit 0 if the per-pass medians
                                                        agree within 2 %, else 1
Standard library only. Without -I the script restarts itself with it, so that no
file in its own folder (or on PYTHONPATH) can stand in for a standard module.
"""
import sys

if not sys.flags.isolated:  # sys and os are loaded before any folder is searched
    import os
    os.execv(sys.executable, [sys.executable, "-I", *sys.argv])

import lzma
import statistics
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
VALID_KINDS = ("honest", "andreolf-valid")
ECR_BOR, ECR_THREAD = "bor-0x01", "thread-libsecp256k1"
STABLE_LIMIT = 0.02  # largest allowed spread of the per-pass medians, (max - min) / min
SET_ORDER = ["slh-sha2-128s", "slh-shake-128s", "mldsa65", "keccakf24", "keccakf12"]


def open_text(path):
    if path.endswith(".xz"):
        return lzma.open(path, "rt", encoding="utf-8", newline="")
    return open(path, "r", encoding="utf-8", newline="")


class Result:
    """One result file: header (H), lscpu (L), failed checks (C), timings (S, B)."""

    def __init__(self, path):
        self.path = path
        self.meta, self.lscpu, self.fails = {}, {}, []
        self.samples = defaultdict(list)  # (impl, set, kind, id) -> [ns]
        self.by_pass = defaultdict(list)  # (impl, set, kind, id, pass) -> [ns]
        self.calls = {}  # (set, id) -> hash calls
        self.batches = defaultdict(list)  # (impl, set) -> [ns per call]
        self.batches_by_pass = defaultdict(list)  # (impl, set, pass) -> [ns per call]
        with open_text(path) as f:
            for line in f:
                p = line.rstrip("\n").split(" ")
                tag = p[0]
                if tag == "S":
                    _, ps, impl, st, kind, vid, c, ns = p
                    self.samples[(impl, st, kind, vid)].append(int(ns))
                    self.by_pass[(impl, st, kind, vid, int(ps))].append(int(ns))
                    if c != "-":
                        self.calls[(st, vid)] = int(c)
                elif tag == "B":
                    _, ps, impl, st, kind, vid, n, ns = p
                    self.batches[(impl, st)].append(int(ns) / int(n))
                    self.batches_by_pass[(impl, st, int(ps))].append(int(ns) / int(n))
                elif tag == "C" and p[-1] != "ok":
                    self.fails.append(line.strip())
                elif tag == "H":
                    if p[1] in ("vectors_sha256", "binary_sha256", "step"):
                        self.meta.setdefault(p[1], []).append(" ".join(p[2:]))  # several lines
                    else:
                        self.meta[p[1]] = " ".join(p[2:])
                elif tag == "L":
                    k, _, v = " ".join(p[1:]).partition(":")
                    self.lscpu[k.strip()] = v.strip()
        self.ecr = self.ecr_median(ECR_BOR)
        if self.ecr is None:
            sys.exit(f"{path}: no ECRECOVER samples")
        self.ecr_thread = self.ecr_median(ECR_THREAD)

    def ecr_median(self, impl):
        v = [ns for (i, st, _, _), l in self.samples.items() if i == impl and st == "ecrecover" for ns in l]
        return statistics.median(v) if v else None

    def passes(self):
        return sorted({k[4] for k in self.by_pass})

    def pass_median(self, pred, ps):
        v = [ns for k, l in self.by_pass.items() if k[4] == ps and pred(*k[:4]) for ns in l]
        return statistics.median(v) if v else None

    def row_spread(self, impl, st):
        """Spread (max - min) / min of the per-pass medians: valid median and slowest vector (batches: median)."""
        ps = self.passes()
        if len(ps) < 2:
            return None
        if (impl, st) in self.batches:
            m = [statistics.median(self.batches_by_pass[(impl, st, p)]) for p in ps if (impl, st, p) in self.batches_by_pass]
            return ((max(m) - min(m)) / min(m),) if len(m) > 1 else None
        _, (wk, wid, _), _, _ = self.stats(impl, st)
        out = []
        for pred in (lambda i, s, k, v: i == impl and s == st and k in VALID_KINDS,
                     lambda i, s, k, v: i == impl and s == st and v == wid):
            m = [x for x in (self.pass_median(pred, p) for p in ps) if x is not None]
            if len(m) > 1:
                out.append((max(m) - min(m)) / min(m))
        return tuple(out) or None

    def impls(self):
        keys = {(impl, st) for (impl, st, _, _) in self.samples if st != "ecrecover"} | set(self.batches)
        return sorted(keys, key=lambda x: (SET_ORDER.index(x[1]) if x[1] in SET_ORDER else 99, x[0]))

    def stats(self, impl, st):
        """median, (worst kind, id, t), ceiling t or None, per-vector medians."""
        vecs = {(k, v): ns for (i, s, k, v), ns in self.samples.items() if i == impl and s == st}
        valid = [ns for (k, _), l in vecs.items() if k in VALID_KINDS for ns in l]
        med = statistics.median(valid)
        per_vec = {(k, v): statistics.median(ns) for (k, v), ns in vecs.items()}
        (wk, wid), wt = max(per_vec.items(), key=lambda kv: kv[1])
        tc = None
        if st in CEILING:
            a, b = fit([(self.calls[(st, v)], t) for (k, v), t in per_vec.items() if (st, v) in self.calls])
            tc = a + b * CEILING[st]
        return med, (wk, wid, wt), tc, per_vec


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


def table(r, w, ecr, label):
    w(f"Implied gas against {label} (t = {fmt_us(ecr)} µs, 1 µs = {gas(1000, ecr):,.1f} gas):")
    w("")
    w("| Set | Precompile, price (32-byte msg; source per row) | Implementation | Median µs | Median gas | Slowest measured µs (vector, calls) | Slowest measured gas | Ceiling extrapolated µs (calls) | Ceiling gas | Ceiling gas ÷ price | Spread over passes (median / slowest) |")
    w("|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for impl, st in r.impls():
        addr, price, src = PRICES.get(st, ("-", None, ""))
        price_s = f"{addr}: {price:,} ({src})" if price else f"{addr} ({src})"
        rs = r.row_spread(impl, st)
        spread_s = " / ".join(f"{x:.1%}" for x in rs) if rs else "-"
        if (impl, st) in r.batches:
            t = statistics.median(r.batches[(impl, st)])
            g = gas(t, ecr)
            ratio = f"{g / price:,.2f} (median)" if price else "-"
            w(f"| {st} | {price_s} | {impl} | {t / 1000:,.3f} | {g:,.1f} | - | - | - | - | {ratio} | {spread_s} |")
            continue
        med, (wk, wid, wt), tc, _ = r.stats(impl, st)
        wcalls = r.calls.get((st, wid))
        worst_s = f"{fmt_us(wt)} ({wk} {wid}{', ' + format(wcalls, ',') if wcalls else ''})"
        if tc is not None:
            ceil_s, ceil_g = f"{fmt_us(tc)} ({CEILING[st]:,})", fmt_gas(gas(tc, ecr))
            ratio = f"{gas(tc, ecr) / price:,.2f}" if price else "-"
        else:
            ceil_s, ceil_g, ratio = "-", "-", (f"{gas(wt, ecr) / price:,.2f} (slowest)" if price else "-")
        w(f"| {st} | {price_s} | {impl} | {fmt_us(med)} | {fmt_gas(gas(med, ecr))} | {worst_s} | {fmt_gas(gas(wt, ecr))} | {ceil_s} | {ceil_g} | {ratio} | {spread_s} |")
    w("")
    w(f"The stability rule of run.sh covers the four series of the summary line (limit {STABLE_LIMIT:.0%}); "
      "the last column shows every row's own spread of the per-pass medians.")
    w("")


def report(path):
    r = Result(path)
    meta = r.meta
    out = []
    w = out.append
    raw = r.ecr_median("libsecp256k1-recover")

    w(f"## {meta.get('cpu_model', r.lscpu.get('Model name', '?'))}")
    w("")
    w(f"- result file: `{path.rsplit('/', 1)[-1]}`; start {meta.get('start_utc', '?')}, end {meta.get('end_utc', '?')}; "
      f"bench pack {meta.get('pack_version', '?')}")
    w(f"- SHA-NI: {meta.get('flag_sha_ni', '?')}; AVX2: {meta.get('flag_avx2', '?')}; AVX-512F: {meta.get('flag_avx512f', '?')}; "
      f"emulated no-SHA-NI run: {'yes' if meta.get('emulate_no_sha_ni') == '1' else 'no'}")
    w(f"- kernel {meta.get('kernel', '?')}; microcode {meta.get('microcode', 'not recorded')}; pinned CPU {meta.get('pinned_cpu', '?')} (core type {meta.get('core_type', '?')}); "
      f"governor {meta.get('governor', '?')} ({meta.get('scaling_driver', '?')}); intel_pstate no_turbo {meta.get('intel_pstate_no_turbo', '?')}; "
      f"boost {meta.get('cpufreq_boost', '?')}")
    w(f"- throttle counters before/after (core): {meta.get('before_core_throttle_count', '?')} / {meta.get('after_core_throttle_count', '?')}; "
      f"load average before: {meta.get('before_loadavg', '?')}; checksums: {meta.get('bundle_sha256', '?')}; "
      f"passes {len(r.passes())} x {meta.get('samples', '?')} samples")
    pp = ", ".join(fmt_us(r.pass_median(lambda i, s, k, v: i == ECR_BOR and s == "ecrecover", p)) for p in r.passes())
    w(f"- **t(ECRECOVER), bor** precompile 0x01 (cgo, bor's libsecp256k1 0.1): median **{fmt_us(r.ecr)} µs** "
      f"(per pass: {pp}); raw `secp256k1.RecoverPubkey` of the same library: {fmt_us(raw) if raw else '-'} µs.")
    if r.ecr_thread:
        w(f"- **t(ECRECOVER), thread** anchor (go-ethereum v1.17.11 `crypto/secp256k1`, cgo libsecp256k1 0.6.1-dev, "
          f"recover + Keccak-256 address): median **{fmt_us(r.ecr_thread)} µs** ({r.ecr / r.ecr_thread:,.2f} x faster than bor's 0x01).")
    st_s = stability(r)
    if st_s:
        w(f"- per-pass medians: {st_s[1]}")
    if r.fails:
        w(f"- **{len(r.fails)} self-check failures** (first: `{r.fails[0]}`): results not usable")
    w("")
    table(r, w, r.ecr, "bor's ECRECOVER 0x01 (what a Shibarium node runs)")
    if r.ecr_thread:
        table(r, w, r.ecr_thread, "the thread's ECRECOVER anchor (libsecp256k1 0.6.1-dev)")

    # Hash-call summary and the fit's quality per SLH-DSA implementation.
    w("Hash calls per vector (thread convention: F, H, T_l and H_msg, H_msg counted 2 for SHA2, 1 for SHAKE):")
    w("")
    for st in ("slh-sha2-128s", "slh-shake-128s"):
        def cs(prefix):
            return sorted(c for (s, v), c in r.calls.items() if s == st and v.startswith(prefix))
        hc, gc, av, aw = cs("h"), cs("g"), cs("av"), cs("aw")
        if hc:
            line = (f"- {st}: honest median {statistics.median(hc):,.1f} (min {hc[0]:,}, max {hc[-1]:,}, n={len(hc)}); "
                    f"ground {', '.join(format(c, ',') for c in gc)}")
            if av:
                line += f"; andreolf-valid {', '.join(format(c, ',') for c in av)}; andreolf-worst {', '.join(format(c, ',') for c in aw)}"
            w(line + f"; ceiling {CEILING[st]:,}")
    for impl, st in r.impls():
        if st not in CEILING:
            continue
        _, _, _, per_vec = r.stats(impl, st)
        pts = [(r.calls[(st, v)], t) for (k, v), t in per_vec.items()]
        a, b = fit(pts)
        resid = max(abs(t - (a + b * c)) / t for c, t in pts)
        w(f"- fit {impl} {st}: t = {a / 1000:,.1f} µs + {b:,.1f} ns x calls; largest relative residual {resid:.1%} over {len(pts)} vectors")
    w("")
    return "\n".join(out)


def stability(r):
    """(largest spread, text) of the per-pass medians that the summary line uses."""
    ps = r.passes()
    if len(ps) < 2:
        return None
    impl, st = "bor-0x0115", "slh-sha2-128s"
    keys = [("ECRECOVER bor", lambda i, s, k, v: i == ECR_BOR and s == "ecrecover")]
    if r.ecr_thread:
        keys.append(("ECRECOVER thread", lambda i, s, k, v: i == ECR_THREAD and s == "ecrecover"))
    if any(i == impl for (i, _, _, _) in r.samples):
        _, (wk, wid, _), _, _ = r.stats(impl, st)
        keys.append(("0x0115 valid", lambda i, s, k, v: i == impl and s == st and k in VALID_KINDS))
        keys.append((f"0x0115 {wid}", lambda i, s, k, v: i == impl and s == st and v == wid))
    worst, parts = 0.0, []
    for name, pred in keys:
        m = [r.pass_median(pred, p) for p in ps]
        spread = (max(m) - min(m)) / min(m)
        worst = max(worst, spread)
        parts.append(f"{name} {spread:.1%}")
    return worst, f"spread (max - min) / min over {len(ps)} passes: " + ", ".join(parts)


def line(path):
    """The copy-paste summary for others to post."""
    r = Result(path)
    m = r.meta
    impl, st = "bor-0x0115", "slh-sha2-128s"
    med, (wk, wid, wt), tc, per_vec = r.stats(impl, st)
    aw = [t for (k, v), t in per_vec.items() if k == "andreolf-worst"]
    sha = m.get("flag_sha_ni", "?") + (" (SHA-NI code paths off)" if m.get("emulate_no_sha_ni") == "1" else "")
    price = PRICES[st][1]

    def gas_part(name, ecr):
        return (f"gas vs {name} ECRECOVER: median {fmt_gas(gas(med, ecr))}, slowest measured {fmt_gas(gas(wt, ecr))}, "
                f"ceiling (extrapolated, {CEILING[st]:,} calls) {fmt_gas(gas(tc, ecr))}")

    parts = [
        f"slhdsa-bench-pack {m.get('pack_version', '?')}",
        m.get("cpu_model", "?"),
        f"sha_ni {sha}",
        f"ECRECOVER: bor 0x01 {fmt_us(r.ecr)} us" + (f", thread libsecp256k1 0.6 {fmt_us(r.ecr_thread)} us" if r.ecr_thread else ""),
        f"SLH-DSA-SHA2-128s bor 0x0115: median {fmt_us(med)} us, slowest measured {fmt_us(wt)} us ({wk} {wid}, {r.calls[(st, wid)]:,} calls)"
        + (f", andreolf-worst max {fmt_us(max(aw))} us" if aw else ""),
        gas_part("bor", r.ecr),
    ]
    if r.ecr_thread:
        parts.append(gas_part("thread", r.ecr_thread))
    parts.append(f"Polygon draft price {price:,}")
    s = stability(r)
    parts.append(f"{len(r.passes())} passes, spread {s[0]:.1%}" if s else f"{len(r.passes())} pass")
    if not s or s[0] > STABLE_LIMIT or m.get("stable") == "no":
        parts.append(f"NOT STABLE (per-pass medians differ by more than {STABLE_LIMIT:.0%} or only one pass)")
    cs = m.get("clocksource")
    if cs and cs != "tsc":
        parts.append(f"clock source {cs} (not tsc: gas figures low)")
    if r.fails or m.get("bundle_sha256", "").startswith("MISMATCH") or m.get("allow_modified") == "1":
        parts.append("NOT VALID: self-check failure or files differ from the published ones")
    return " | ".join(parts)


def main():
    a = sys.argv[1:]
    if len(a) == 2 and a[0] == "--line":
        print(line(a[1]))
        return
    if len(a) == 2 and a[0] == "--stable":
        s = stability(Result(a[1]))
        if s:
            print(s[1])
        sys.exit(0 if s and s[0] <= STABLE_LIMIT else 1)
    if not a or a[0].startswith("--"):
        sys.exit(__doc__)
    print("# Gas table (implied gas = 3000 x t / t(ECRECOVER))")
    print()
    for path in a:
        print(report(path))


if __name__ == "__main__":
    main()
