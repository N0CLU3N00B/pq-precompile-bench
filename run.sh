#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Alex (Stoney)
# SPDX-License-Identifier: Apache-2.0
#
# Start script of the benchmark. Needs no network, no installation and no
# root: bash, coreutils, util-linux (lscpu, taskset), python3 for the summary
# and xz for the result file (all on a plain Ubuntu live system), and the
# static binaries in bin/. Writes all raw timings and the machine state into
# one result file, results/<cpu>-<UTC time>.txt.xz, and prints one summary line.
#
#   bash run.sh                        # CPU auto, 3 to 8 passes, 500 samples
#   bash run.sh --emulate-no-sha-ni    # on a SHA-NI CPU: run the non-SHA-NI code paths
#   options: --cpu N  --passes P  --max-passes M  --samples S  --warmup DURATION
#            --out DIR  --vectors FILE[,FILE...]  --allow-modified
#
# Checksums: every file is checked against SHA256SUMS before any binary runs; a
# mismatch stops the run (exit 1) and names the files. --allow-modified runs
# anyway, on purpose, and marks the result NOT VALID.
#
# Passes: at least P (3); then more, up to M (8), until the per-pass medians of
# both ECRECOVER references and of 0x0115 (valid and slowest vector) agree
# within 2 % (scripts/evaluate.py --stable); the summary says NOT STABLE if
# they never do.
#
# The result file records: date (UTC), kernel release, lscpu, the pinned
# CPU's microcode revision and flags (sha_ni, avx2, avx512f), core type on hybrid CPUs, clock source,
# frequency governor, scaling driver, turbo state, energy-performance
# preference, and after every program the time, the CPU's frequency and its
# thermal-throttle counters; the SHA-256 of the binaries and vectors used. It
# records no hostname, user name or path.
set -Eeuo pipefail
export LC_ALL=C

die() { echo "run.sh: $*" >&2; exit 1; }
root=$(cd "$(dirname "$0")" && pwd)
case $root in *,*) die "the folder path contains a comma, which the vector list cannot carry: $root (move the folder)" ;; esac
cpu=auto passes=3 max_passes=8 samples=500 warmup=20s emulate=0 outdir=$root/results vec_opt= allow_modified=0
need() { [ $# -ge 2 ] || die "option $1 needs a value (see bash run.sh --help)"; }
while [ $# -gt 0 ]; do
  case $1 in
    --cpu) need "$@"; cpu=$2; shift 2 ;;
    --passes) need "$@"; passes=$2; shift 2 ;;
    --max-passes) need "$@"; max_passes=$2; shift 2 ;;
    --samples) need "$@"; samples=$2; shift 2 ;;
    --warmup) need "$@"; warmup=$2; shift 2 ;;
    --out) need "$@"; outdir=$2; shift 2 ;;
    --vectors) need "$@"; vec_opt=$2; shift 2 ;;
    --emulate-no-sha-ni) emulate=1; shift ;;
    --allow-modified) allow_modified=1; shift ;;
    -h|--help) sed -n '5,30p' "$0"; exit 0 ;;
    *) die "unknown option $1 (see bash run.sh --help)" ;;
  esac
done
isint() { [[ $1 =~ ^[0-9]+$ ]]; }
for o in "passes:$passes" "max-passes:$max_passes" "samples:$samples"; do
  isint "${o#*:}" && [ "${o#*:}" -ge 1 ] || die "--${o%%:*} must be a whole number of at least 1, not '${o#*:}'"
done
[ "$cpu" = auto ] || isint "$cpu" || die "--cpu must be a CPU number or auto, not '$cpu'"
[[ $warmup =~ ^[0-9]+(ms|s|m)$ ]] || die "--warmup must look like 20s, 500ms or 1m, not '$warmup'"
[ "$max_passes" -ge "$passes" ] || max_passes=$passes

[ "$(uname -m)" = x86_64 ] || die "this machine is $(uname -m); the binaries are for x86-64 (amd64) Linux only"
bin=$root/bin
if [ -n "$vec_opt" ]; then IFS=, read -r -a vecs <<<"$vec_opt"; else vecs=("$root/vectors/pq-vectors.txt" "$root/vectors/andreolf-sha2-128s.txt"); fi
for v in "${vecs[@]}"; do
  [ -r "$v" ] || die "missing vector file: $v"
  case $v in *,*) die "a vector file path contains a comma: $v" ;; esac
done
vec=$(IFS=,; echo "${vecs[*]}")
for b in pqbench ecrbench slhbench slhbench-soft-sha2; do
  [ -e "$bin/$b" ] || die "missing $bin/$b"
  [ -x "$bin/$b" ] || die "$bin/$b is not executable: unpack the archive on a Linux file system (not FAT or a noexec mount), e.g. into your home folder"
done

# Checksums, before anything runs: every file of the bundle (SHA256SUMS at its
# top); in a checkout (no BUNDLE-COMMIT.txt) the binaries (bin/SHA256SUMS).
if [ -e "$root/BUNDLE-COMMIT.txt" ]; then sumdir=$root what="the bundle"; else sumdir=$bin what="bin/"; fi
if [ ! -r "$sumdir/SHA256SUMS" ]; then
  sums="MISMATCH ($what: SHA256SUMS missing)"; bad="SHA256SUMS: missing"
elif bad=$(cd "$sumdir" && sha256sum -c --quiet SHA256SUMS 2>&1); then
  sums="ok (all $(wc -l < "$sumdir/SHA256SUMS") files of $what)"
else
  sums="MISMATCH ($what)"
fi
# Files SHA256SUMS does not list (outside results/, which run.sh writes to): a
# planted scripts/statistics.py, or an older copy unpacked underneath, would
# otherwise run unchecked. In a checkout only bin/ is checked this way.
if [ -r "$sumdir/SHA256SUMS" ]; then
  extra=$(cd "$sumdir" && comm -23 \
    <(find . \( -path ./results -o -path '*/__pycache__' \) -prune -o \( -type f -o -type l \) -print | sed 's|^\./||' | grep -vx SHA256SUMS | LC_ALL=C sort) \
    <(sed 's/^[0-9a-f]\{64\}  //' SHA256SUMS | LC_ALL=C sort)) || extra="(the file listing failed)"
  if [ -n "$extra" ]; then
    sums="MISMATCH ($what: files not in SHA256SUMS)"
    bad="${bad:+$bad
}$(printf '%s\n' "$extra" | sed 's/$/: not in SHA256SUMS/')"
  fi
fi
case $sums in MISMATCH*)
  echo "run.sh: checksum check failed, these files differ from the published ones:" >&2
  printf '%s\n' "$bad" | sed 's/^/  /' >&2
  [ "$allow_modified" = 1 ] || die "stopped before running anything. Use a fresh copy of the archive, or --allow-modified to run modified files on purpose (the result is then marked NOT VALID)."
  echo "run.sh: --allow-modified: running anyway; the result is marked NOT VALID" >&2 ;;
esac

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
[ -d "/sys/devices/system/cpu/cpu$cpu" ] || die "no CPU $cpu"
taskset -c "$cpu" true 2>/dev/null || die "CPU $cpu is not available to this process (try --cpu with one of: $(taskset -cp $$ | sed 's/.*: //'))"

model=$(lscpu | sed -n 's/^Model name: *//p' | head -1)
slug=$(printf '%s' "$model" | tr 'A-Z' 'a-z' | sed 's/(r)\|(tm)//g; s/[^a-z0-9]\{1,\}/-/g; s/^-//; s/-$//')
[ "$emulate" = 1 ] && slug=$slug-emulated-no-sha-ni
mkdir -p "$outdir"
out=$outdir/$slug-$(date -u +%Y%m%dT%H%M%SZ).txt
where="setup"
trap 'echo "run.sh: FAILED during: $where (line $LINENO). The partial result file is $out" >&2' ERR

rd() { cat "$1" 2>/dev/null || echo n/a; }
flag() { grep -m1 -w "$1" <<<"$cpuflags" >/dev/null && echo yes || echo no; }
cpuflags=$(awk -v c="$cpu" '$1=="processor" {p=$3} p==c && /^flags/ {print; exit}' /proc/cpuinfo | tr ' ' '\n')
cpufreq=/sys/devices/system/cpu/cpu$cpu/cpufreq
thr=/sys/devices/system/cpu/cpu$cpu/thermal_throttle
clocksource=$(rd /sys/devices/system/clocksource/clocksource0/current_clocksource)
state() { # <tag>
  echo "H $1_cur_freq_khz $(rd $cpufreq/scaling_cur_freq)"
  echo "H $1_core_throttle_count $(rd $thr/core_throttle_count)"
  echo "H $1_package_throttle_count $(rd $thr/package_throttle_count)"
  echo "H $1_loadavg $(cut -d' ' -f1-3 /proc/loadavg)"
}
# step <pass> <label> <command...>: runs one program with its output into the
# result file while sampling the pinned CPU's frequency every 0.2 s, then
# records the time, that frequency (min, median, max of the samples) and the
# throttle counters, so a result shows which program they hit.
step() {
  local p=$1 label=$2 sp fs rc=0
  shift 2
  ( while sleep 0.2; do rd $cpufreq/scaling_cur_freq; done ) > "$out.freq" &
  sp=$!
  "$@" >> "$out" || rc=$?
  kill "$sp" 2>/dev/null; wait "$sp" 2>/dev/null || true
  fs=$( { grep -E '^[0-9]+$' "$out.freq" || true; } | sort -n | awk '{a[NR]=$1} END {if (NR) printf "min=%d,median=%d,max=%d,n=%d", a[1], a[int((NR+1)/2)], a[NR], NR; else printf "n=0"}')
  rm -f "$out.freq"
  echo "H step pass=$p after=$label utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) freq_khz_during=$fs core_throttle=$(rd $thr/core_throttle_count) package_throttle=$(rd $thr/package_throttle_count) loadavg=$(cut -d' ' -f1 /proc/loadavg)" >> "$out"
  return "$rc"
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

{
  echo "# slhdsa-bench-pack result v3"
  echo "H start_utc $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "H pack_version $version"
  echo "H kernel $(uname -srm)"
  echo "H cpu_model $model"
  echo "H microcode $(awk -F': *' -v c="$cpu" '$1~/^processor/ {p=$2} p==c && $1~/^microcode/ {print $2; exit}' /proc/cpuinfo)"
  echo "H pinned_cpu $cpu"
  echo "H pinning Go: timing thread only (process unpinned); Rust: process (single-threaded)"
  echo "H core_type $core_type"
  echo "H flag_sha_ni $(flag sha_ni)"
  echo "H flag_avx2 $(flag avx2)"
  echo "H flag_avx512f $(flag avx512f)"
  echo "H flag_bmi2 $(flag bmi2)"
  echo "H clocksource $clocksource"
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
  [ "$allow_modified" = 0 ] || echo "H allow_modified 1"
  for v in "${vecs[@]}"; do echo "H vectors_sha256 ${v##*/} $(sha256sum "$v" | cut -d' ' -f1)"; done
  for b in pqbench ecrbench "$rustbin"; do echo "H binary_sha256 $b $(sha256sum "$bin/$b" | cut -d' ' -f1)"; done
  state before
  lscpu | sed 's/^/L /'
} > "$out"

echo "run.sh: CPU $cpu of: $model (sha_ni $(flag sha_ni)); checksums $sums"
[ "$clocksource" = tsc ] || echo "run.sh: WARNING: clock source is '$clocksource', not tsc: every timestamp is a slow read, which weighs more on ECRECOVER than on SLH-DSA and lowers the gas figures (noted in the result)" >&2
echo "run.sh: writing $out"
echo "run.sh: warm-up ($warmup on CPU $cpu)"
where="warm-up"
step 0 warmup env GODEBUG="$godebug" "$bin/pqbench" -cpu "$cpu" -vectors "$vec" -only none -warmup "$warmup" -samples 0
p=0 stable=no
while :; do
  p=$((p + 1))
  echo "run.sh: pass $p (at least $passes, at most $max_passes)"
  echo "H pass_${p}_start_utc $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$out"
  where="pass $p: ecrbench (first)"; step "$p" ecrbench-first "$bin/ecrbench" -cpu "$cpu" -samples "$samples" -pass "$p" -tag first
  where="pass $p: pqbench"; step "$p" pqbench env GODEBUG="$godebug" "$bin/pqbench" -cpu "$cpu" -vectors "$vec" -samples "$samples" -pass "$p"
  where="pass $p: $rustbin"; step "$p" "$rustbin" taskset -c "$cpu" "$bin/$rustbin" -vectors "$vec" -samples "$samples" -pass "$p"
  where="pass $p: ecrbench (last)"; step "$p" ecrbench-last "$bin/ecrbench" -cpu "$cpu" -samples "$samples" -pass "$p" -tag last
  [ "$p" -ge "$passes" ] || continue
  command -v python3 >/dev/null || { echo "run.sh: python3 not found; no stability check, $p passes"; break; }
  where="stability check"
  if [ "$p" -ge 2 ] && spread=$(python3 -I "$root/scripts/evaluate.py" --stable "$out"); then
    echo "run.sh: stable: $spread"; stable=yes; break
  fi
  if [ "$p" -ge "$max_passes" ]; then
    if [ "$p" -lt 2 ]; then echo "run.sh: one pass only, so no stability check; the summary says NOT STABLE"
    else echo "run.sh: $max_passes passes done and the medians still differ by more than 2 % ($spread); the summary says NOT STABLE"; fi
    break
  fi
  echo "run.sh: not yet stable (${spread:-one pass}), one more pass"
done
where="finish"
{
  state after
  echo "H stable $stable"
  echo "H end_utc $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} >> "$out"
if grep -q '^C .* FAIL$' "$out"; then
  die "a self-check FAILED, see the C lines in $out"
fi
summary=
if command -v python3 >/dev/null; then
  summary=$(python3 -I "$root/scripts/evaluate.py" --line "$out")
  echo "R $summary" >> "$out"
fi
if command -v xz >/dev/null; then
  xz -T1 "$out" && out=$out.xz
fi
echo "run.sh: done: $out ($(du -h "$out" | cut -f1))"
if [ -n "$summary" ]; then
  echo
  echo "Copy this line:"
  echo
  echo "$summary"
  echo
  echo "run.sh: full gas tables: python3 -I scripts/evaluate.py $out"
else
  echo "run.sh: python3 not found; send the result file, the summary is made from it"
fi
