#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Alex (Stoney)
# SPDX-License-Identifier: Apache-2.0
#
# Start script of the benchmark. Needs no network, no installation and no
# root: bash, coreutils, util-linux (lscpu, taskset), python3 for the summary
# (all on a plain Ubuntu live system) and the static binaries in bin/. Writes
# all raw timings and the machine state into one result file,
# results/<cpu>-<UTC time>.txt, and prints one summary line to copy.
#
#   bash run.sh                        # CPU auto, 3 to 8 passes, 500 samples
#   bash run.sh --emulate-no-sha-ni    # on a SHA-NI CPU: run the non-SHA-NI code paths
#   options: --cpu N  --passes P  --max-passes M  --samples S  --warmup DURATION
#            --out DIR  --vectors FILE[,FILE...]
#
# Passes: at least P (3); then more, up to M (8), until the per-pass medians of
# both ECRECOVER references and of 0x0115 (valid and worst vector) agree within
# 2 % (scripts/evaluate.py --stable).
#
# The result file records: date (UTC), kernel release, lscpu, the pinned
# CPU's flags (sha_ni, avx2, avx512f), core type on hybrid CPUs, frequency
# governor, scaling driver, turbo state, energy-performance preference,
# frequencies, load and thermal-throttle counters before and after, and the
# SHA-256 of the binaries and vectors used. It records no hostname, user name
# or path.
set -euo pipefail
export LC_ALL=C

root=$(cd "$(dirname "$0")" && pwd)
cpu=auto passes=3 max_passes=8 samples=500 warmup=20s emulate=0 outdir=$root/results vec_opt=
while [ $# -gt 0 ]; do
  case $1 in
    --cpu) cpu=$2; shift 2 ;;
    --passes) passes=$2; shift 2 ;;
    --max-passes) max_passes=$2; shift 2 ;;
    --samples) samples=$2; shift 2 ;;
    --warmup) warmup=$2; shift 2 ;;
    --out) outdir=$2; shift 2 ;;
    --vectors) vec_opt=$2; shift 2 ;;
    --emulate-no-sha-ni) emulate=1; shift ;;
    -h|--help) sed -n '5,18p' "$0"; exit 0 ;;
    *) echo "run.sh: unknown option $1" >&2; exit 2 ;;
  esac
done
[ "$max_passes" -ge "$passes" ] || max_passes=$passes

bin=$root/bin
vec=${vec_opt:-$root/vectors/pq-vectors.txt,$root/vectors/andreolf-sha2-128s.txt}
for f in "$bin/pqbench" "$bin/ecrbench" "$bin/slhbench" "$bin/slhbench-soft-sha2" ${vec//,/ }; do
  [ -e "$f" ] || { echo "run.sh: missing $f" >&2; exit 1; }
done

# CPU: a performance core on hybrid CPUs; otherwise CPU 2 (on most desktops a
# physical core away from CPU 0, which takes more interrupts), or 0 on small machines.
in_list() { # <cpu> <list such as 0-11,16>
  local range lo hi
  for range in ${2//,/ }; do
    lo=${range%-*} hi=${range#*-}
    [ "$1" -ge "$lo" ] && [ "$1" -le "$hi" ] && return 0
  done
  return 1
}
if [ "$cpu" = auto ]; then
  cpu=0
  [ -d /sys/devices/system/cpu/cpu2 ] && cpu=2
  if [ -r /sys/devices/cpu_core/cpus ] && ! in_list "$cpu" "$(cat /sys/devices/cpu_core/cpus)"; then
    first=$(cut -d, -f1 /sys/devices/cpu_core/cpus); cpu=${first%-*}
  fi
fi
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
  [ -r /sys/devices/cpu_$t/cpus ] && in_list "$cpu" "$(cat /sys/devices/cpu_$t/cpus)" && core_type=$t
done

godebug=
rustbin=slhbench
if [ "$emulate" = 1 ]; then
  godebug=cpu.sha=off     # Go: crypto/sha256 without SHA-NI (its AVX2 path, as on Haswell)
  rustbin=slhbench-soft-sha2  # Rust: sha2's portable backend, as on a CPU without SHA-NI
fi

# Version: the bundle's source commit, else the checkout's.
version=unknown
if [ -r "$root/BUNDLE-COMMIT.txt" ]; then
  version=$(sed -n 's/^source commit //p' "$root/BUNDLE-COMMIT.txt" | cut -c1-9)
elif command -v git >/dev/null && git -C "$root" rev-parse --git-dir >/dev/null 2>&1; then
  version=$(git -C "$root" rev-parse --short=9 HEAD)
  [ -z "$(git -C "$root" status --porcelain --untracked-files=no)" ] || version=$version-modified
fi
# Checksums: every file of the bundle (SHA256SUMS at its top), else in a
# checkout the binaries (bin/SHA256SUMS from scripts/build.sh).
if [ -r "$root/SHA256SUMS" ]; then
  sums=$(cd "$root" && sha256sum -c SHA256SUMS --quiet >/dev/null 2>&1 && echo "ok (all $(wc -l < SHA256SUMS) files of the bundle)" || echo "MISMATCH (bundle)")
else
  sums=$(cd "$bin" && sha256sum -c SHA256SUMS --quiet >/dev/null 2>&1 && echo "ok (bin/SHA256SUMS)" || echo "MISMATCH (bin/SHA256SUMS)")
fi
case $sums in MISMATCH*) echo "run.sh: checksum $sums: files differ from the published ones; the result will be marked" >&2 ;; esac

{
  echo "# slhdsa-bench-pack result v2"
  echo "H start_utc $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "H pack_version $version"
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
  echo "H passes $passes max $max_passes"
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
  echo "H bundle_sha256 $sums"
  for v in ${vec//,/ }; do echo "H vectors_sha256 ${v##*/} $(sha256sum "$v" | cut -d' ' -f1)"; done
  for b in pqbench ecrbench "$rustbin"; do echo "H binary_sha256 $b $(sha256sum "$bin/$b" | cut -d' ' -f1)"; done
  state before
  lscpu | sed 's/^/L /'
} > "$out"

echo "run.sh: CPU $cpu of: $model (sha_ni $(flag sha_ni)); checksums $sums"
echo "run.sh: writing $out"
echo "run.sh: warm-up ($warmup on CPU $cpu)"
taskset -c "$cpu" env GODEBUG="$godebug" "$bin/pqbench" -vectors "$vec" -only none -warmup "$warmup" -samples 0 >> "$out"
p=0
while :; do
  p=$((p + 1))
  echo "run.sh: pass $p (at least $passes, at most $max_passes)"
  echo "H pass_${p}_start_utc $(date -u +%Y-%m-%dT%H:%M:%SZ) cur_freq_khz $(rd $cpufreq/scaling_cur_freq)" >> "$out"
  taskset -c "$cpu" "$bin/ecrbench" -samples "$samples" -pass "$p" -tag first >> "$out"
  taskset -c "$cpu" env GODEBUG="$godebug" "$bin/pqbench" -vectors "$vec" -samples "$samples" -pass "$p" >> "$out"
  taskset -c "$cpu" "$bin/$rustbin" -vectors "$vec" -samples "$samples" -pass "$p" >> "$out"
  taskset -c "$cpu" "$bin/ecrbench" -samples "$samples" -pass "$p" -tag last >> "$out"
  [ "$p" -ge "$passes" ] || continue
  [ "$p" -lt "$max_passes" ] || { echo "run.sh: $max_passes passes done; medians still differ by more than 2 % (noted in the summary)"; break; }
  command -v python3 >/dev/null || break
  if spread=$(python3 "$root/scripts/evaluate.py" --stable "$out"); then
    echo "run.sh: stable: $spread"; break
  fi
  echo "run.sh: not yet stable ($spread), one more pass"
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
if command -v python3 >/dev/null; then
  summary=$(python3 "$root/scripts/evaluate.py" --line "$out")
  echo "R $summary" >> "$out"
  echo
  echo "Copy this line:"
  echo
  echo "$summary"
  echo
  echo "run.sh: full gas tables: python3 scripts/evaluate.py $out"
else
  echo "run.sh: python3 not found; send the result file, the summary is made from it"
fi
