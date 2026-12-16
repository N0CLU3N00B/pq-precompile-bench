#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Alex (Stoney)
# SPDX-License-Identifier: Apache-2.0
#
# Start script of the benchmark bundle. Needs no network, no installation and
# no root: bash, coreutils, util-linux (lscpu, taskset) and the static
# binaries in bin/. Writes all raw timings and the machine state into one
# result file, results/<cpu>-<UTC time>.txt, and prints its name.
#
#   bash run.sh                        # default: CPU 2, 3 passes, 500 samples
#   bash run.sh --emulate-no-sha-ni    # on a SHA-NI CPU: run the non-SHA-NI code paths
#   options: --cpu N  --passes P  --samples S  --warmup DURATION  --out DIR  --vectors FILE
#
# The result file records: date (UTC), kernel release, lscpu, the pinned
# CPU's flags (sha_ni, avx2, avx512f), core type on hybrid CPUs, frequency
# governor, scaling driver, turbo state, energy-performance preference,
# frequencies and thermal-throttle counters before and after. It records no
# hostname, user name or path.
set -euo pipefail
export LC_ALL=C

root=$(cd "$(dirname "$0")" && pwd)
cpu=2 passes=3 samples=500 warmup=20s emulate=0 outdir=$root/results vec_opt=
while [ $# -gt 0 ]; do
  case $1 in
    --cpu) cpu=$2; shift 2 ;;
    --passes) passes=$2; shift 2 ;;
    --samples) samples=$2; shift 2 ;;
    --warmup) warmup=$2; shift 2 ;;
    --out) outdir=$2; shift 2 ;;
    --vectors) vec_opt=$2; shift 2 ;;
    --emulate-no-sha-ni) emulate=1; shift ;;
    -h|--help) sed -n '5,13p' "$0"; exit 0 ;;
    *) echo "run.sh: unknown option $1" >&2; exit 2 ;;
  esac
done

bin=$root/bin vec=${vec_opt:-$root/vectors/pq-vectors.txt}
for f in "$bin/pqbench" "$bin/slhbench" "$bin/slhbench-soft-sha2" "$vec"; do
  [ -e "$f" ] || { echo "run.sh: missing $f" >&2; exit 1; }
done
[ -d "/sys/devices/system/cpu/cpu$cpu" ] || { echo "run.sh: no CPU $cpu" >&2; exit 1; }

model=$(lscpu | sed -n 's/^Model name: *//p' | head -1)
slug=$(printf '%s' "$model" | tr 'A-Z' 'a-z' | sed 's/(r)\|(tm)//g; s/[^a-z0-9]\{1,\}/-/g; s/^-//; s/-$//')
[ "$emulate" = 1 ] && slug=$slug-emulated-no-sha-ni
mkdir -p "$outdir"
out=$outdir/$slug-$(date -u +%Y%m%dT%H%M%SZ).txt

rd() { cat "$1" 2>/dev/null || echo n/a; }
flag() { grep -m1 -w "$1" <<<"$cpuflags" >/dev/null && echo yes || echo no; }
cpuflags=$(awk -v c="$cpu" '$1=="processor" {p=$3} p==c && /^flags/ {print; exit}' /proc/cpuinfo | tr ' ' '\n')
cpufreq=/sys/devices/system/cpu/cpu$cpu/cpufreq
state() { # <tag>
  echo "H $1_cur_freq_khz $(rd $cpufreq/scaling_cur_freq)"
  echo "H $1_core_throttle_count $(rd /sys/devices/system/cpu/cpu$cpu/thermal_throttle/core_throttle_count)"
  echo "H $1_package_throttle_count $(rd /sys/devices/system/cpu/cpu$cpu/thermal_throttle/package_throttle_count)"
  echo "H $1_loadavg $(cut -d' ' -f1-3 /proc/loadavg)"
}

core_type=n/a
for t in core atom; do
  if [ -r /sys/devices/cpu_$t/cpus ]; then
    list=$(cat /sys/devices/cpu_$t/cpus)
    for range in ${list//,/ }; do
      lo=${range%-*} hi=${range#*-}
      [ "$cpu" -ge "$lo" ] && [ "$cpu" -le "$hi" ] && core_type=$t
    done
  fi
done

godebug=
rustbin=slhbench
if [ "$emulate" = 1 ]; then
  godebug=cpu.sha=off     # Go: crypto/sha256 without SHA-NI (its AVX2 path, as on Haswell)
  rustbin=slhbench-soft-sha2  # Rust: sha2's portable backend, as on a CPU without SHA-NI
fi

{
  echo "# slhdsa-bench-pack result v1"
  echo "H start_utc $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "H kernel $(uname -srm)"
  echo "H cpu_model $model"
  echo "H pinned_cpu $cpu"
  echo "H core_type $core_type"
  echo "H flag_sha_ni $(flag sha_ni)"
  echo "H flag_avx2 $(flag avx2)"
  echo "H flag_avx512f $(flag avx512f)"
  echo "H flag_bmi2 $(flag bmi2)"
  echo "H emulate_no_sha_ni $emulate"
  echo "H godebug ${godebug:-none}"
  echo "H rust_binary $rustbin"
  echo "H passes $passes"
  echo "H samples $samples"
  echo "H warmup $warmup"
  echo "H scaling_driver $(rd $cpufreq/scaling_driver)"
  echo "H governor $(rd $cpufreq/scaling_governor)"
  echo "H governors_all $(cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor 2>/dev/null | sort | uniq -c | tr -s ' \n' ' ' || echo n/a)"
  echo "H energy_performance_preference $(rd $cpufreq/energy_performance_preference)"
  echo "H min_max_freq_khz $(rd $cpufreq/scaling_min_freq) $(rd $cpufreq/scaling_max_freq) cpuinfo_max $(rd $cpufreq/cpuinfo_max_freq)"
  echo "H intel_pstate_no_turbo $(rd /sys/devices/system/cpu/intel_pstate/no_turbo)"
  echo "H intel_pstate_status $(rd /sys/devices/system/cpu/intel_pstate/status)"
  echo "H cpufreq_boost $(rd /sys/devices/system/cpu/cpufreq/boost)"
  echo "H thread_siblings $(rd /sys/devices/system/cpu/cpu$cpu/topology/thread_siblings_list)"
  echo "H smt_active $(rd /sys/devices/system/cpu/smt/active)"
  echo "H bundle_sha256 $(cd "$bin" && sha256sum -c SHA256SUMS --quiet >/dev/null 2>&1 && echo ok || echo MISMATCH)"
  echo "H vectors_sha256 $(sha256sum "$vec" | cut -d' ' -f1)"
  for b in pqbench "$rustbin"; do echo "H binary_sha256 $b $(sha256sum "$bin/$b" | cut -d' ' -f1)"; done
  state before
  lscpu | sed 's/^/L /'
} > "$out"

echo "run.sh: writing $out"
echo "run.sh: warm-up ($warmup on CPU $cpu)"
taskset -c "$cpu" env GODEBUG="$godebug" "$bin/pqbench" -vectors "$vec" -only none -warmup "$warmup" -samples 0 >> "$out"
for p in $(seq 1 "$passes"); do
  echo "run.sh: pass $p of $passes"
  echo "H pass_${p}_start_utc $(date -u +%Y-%m-%dT%H:%M:%SZ) cur_freq_khz $(rd $cpufreq/scaling_cur_freq)" >> "$out"
  taskset -c "$cpu" env GODEBUG="$godebug" "$bin/pqbench" -vectors "$vec" -samples "$samples" -pass "$p" >> "$out"
  taskset -c "$cpu" "$bin/$rustbin" -vectors "$vec" -samples "$samples" -pass "$p" >> "$out"
done
{
  state after
  echo "H end_utc $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} >> "$out"
if grep -q '^C .* FAIL$' "$out"; then
  echo "run.sh: a self-check FAILED, see C lines in $out" >&2
  exit 1
fi
echo "run.sh: done: $out"
echo "run.sh: evaluate with: python3 scripts/evaluate.py $out"
