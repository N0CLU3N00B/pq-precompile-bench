#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Alex (Stoney)
# SPDX-License-Identifier: Apache-2.0
#
# Checks the bundle's binaries for a CPU without SHA-NI and without AVX-512
# (the target is a Haswell i7-4790K):
#   1. each binary is a static x86-64 executable;
#   2. objdump: which functions contain SHA-NI instructions (sha1*, sha256*)
#      or AVX-512 code (zmm registers, opmask registers k0-k7, EVEX-only
#      xmm/ymm16-31). Their presence alone is allowed: the libraries choose
#      such code at run time from CPUID. The listed functions must be exactly
#      those dispatch targets (Go crypto/sha256 behind useSHA; Rust sha2
#      x86_sha behind cpufeatures "sha"; Rust keccak avx512 behind cpufeatures
#      "avx512f"/"avx512vl"); anything else fails the check;
#   3. optional (QEMU=<qemu-x86_64 binary>): the binaries' self-checks and a
#      few timed calls run under "qemu -cpu Haswell", which raises SIGILL on
#      any SHA-NI or AVX-512 instruction (scripts/isa-probe.c shows that it does).
#
# Usage: scripts/check-binaries.sh [bin dir, default bin] [vector file]
set -euo pipefail
ulimit -c 0

root=$(cd "$(dirname "$0")/.." && pwd)
bin=${1:-$root/bin}
vec=${2:-$root/vectors/pq-vectors.txt,$root/vectors/andreolf-sha2-128s.txt}
status=0

# Functions allowed to hold such code, because their callers pick them from
# CPUID at run time (extended regexes on the demangled symbol):
#   Go crypto/sha256.block: SHA-NI branch taken only if useSHA (cpu.X86.HasSHA);
#   Rust sha2 x86_sha::compress: called only if cpufeatures reports "sha";
#   Rust keccak p1600_avx512*: called only if cpufeatures reports avx512f+avx512vl;
#   glibc's *_evex / *_avx512 string functions: chosen by glibc's IFUNC resolvers
#   (only in a glibc build; scripts/build.sh links musl, which has none).
allow_sha='^(crypto/sha256\.block(\.abi0)?|sha2(\[[0-9a-f]+\])?::sha256::x86_sha::.*)$'
allow_avx512='^(__[a-z0-9_]+_(evex|avx512)[a-z0-9_]*|keccak(\[[0-9a-f]+\])?::backends::x86::.*avx512.*)$'

# One objdump pass; prints "<class>\t<function>\t<count>" for class SHA and
# AVX512. An instruction is AVX-512 if it is EVEX-encoded (opcode byte 0x62
# after legacy prefixes; in 64-bit mode 0x62 is always EVEX), uses a zmm or
# opmask register, or is an opmask instruction (k*). Continuation lines of
# long instructions (bytes only, no instruction names) are skipped. gawk's \b is a
# backspace, so the patterns use explicit separators.
scan_classes() {
  LC_ALL=C objdump -d -M att "$1" | awk -F'\t' '
    /^[0-9a-f]+ <.*>:$/ { split($0, a, " "); fn = a[2]; sub(/^</, "", fn); sub(/>:$/, "", fn); next }
    /^ *[0-9a-f]+:\t/ {
      if ($3 == "") next
      ins = $3
      split(ins, m, " ")
      if (m[1] ~ /^(sha1rnds4|sha1nexte|sha1msg1|sha1msg2|sha256rnds2|sha256msg1|sha256msg2)$/) sha[fn]++
      nb = split($2, by, " "); i = 1
      while (i <= nb && by[i] ~ /^(66|67|f2|f3|f0|2e|3e|26|36|64|65)$/) i++
      if ((i <= nb && by[i] == "62") || ins ~ /%zmm|%k[0-7]/ || m[1] ~ /^k(mov|and|or|xor|not|test|shift|add|unpck)/) avx[fn]++
    }
    END {
      for (k in sha) printf "SHA\t%s\t%d\n", k, sha[k]
      for (k in avx) printf "AVX512\t%s\t%d\n", k, avx[k]
    }' | sort
}

report() { # <class lines> <class> <label> <allow>
  local lines=$1 class=$2 label=$3 allow=$4 any=0 glibc=0 glibc_n=0
  echo "  $label:"
  while IFS=$'\t' read -r c fn n; do
    [ "$c" = "$class" ] || continue
    any=1
    local demangled
    demangled=$(printf '%s\n' "$fn" | c++filt)
    if printf '%s\n' "$demangled" | grep -Eq '^__[a-z0-9_]+_(evex|avx512)'; then
      glibc=$((glibc + 1)); glibc_n=$((glibc_n + n))
    elif printf '%s\n' "$demangled" | grep -Eq "$allow"; then
      echo "    $demangled ($n) - runtime-dispatched"
    else
      echo "    $demangled ($n) - NOT A KNOWN DISPATCH TARGET"
      status=1
    fi
  done <<<"$lines"
  [ "$glibc" = 0 ] || echo "    glibc IFUNC variants __*_evex/__*_avx512: $glibc functions ($glibc_n instructions) - runtime-dispatched"
  [ "$any" = 1 ] || echo "    none"
}

for b in pqbench ecrbench vecgen vecimport slhbench slhbench-soft-sha2; do
  f=$bin/$b
  # The bundle leaves out vecgen and vecimport (they only make the vector files); the others are required.
  case $b in vecgen|vecimport) if [ ! -e "$f" ]; then echo "== $b: not present (bundle), skipped"; continue; fi ;; esac
  echo "== $b ($(sha256sum "$f" | cut -c1-16)...)"
  desc=$(LC_ALL=C file -b "$f")
  echo "  file: $desc"
  case "$desc" in
    *"ELF 64-bit"*"x86-64"*"statically linked"* | *"ELF 64-bit"*"x86-64"*"static-pie linked"*) ;;
    *) echo "  FAIL: not a static x86-64 executable"; status=1 ;;
  esac
  classes=$(scan_classes "$f")
  report "$classes" SHA "SHA-NI instructions" "$allow_sha"
  report "$classes" AVX512 "AVX-512 instructions" "$allow_avx512"
done

if [ -n "${QEMU:-}" ]; then
  echo "== under $("$QEMU" --version | head -1) -cpu Haswell (SIGILL on SHA-NI/AVX-512)"
  probe=$(mktemp -d)
  trap 'rm -rf "$probe"' EXIT
  gcc -O1 -static -o "$probe/isa-probe" "$root/scripts/isa-probe.c"
  for p in none sha avx512; do
    set +e; "$QEMU" -cpu Haswell "$probe/isa-probe" "$p" >/dev/null 2>&1; rc=$?; set -e
    case "$p:$rc" in none:0|sha:3|avx512:3) r="as expected (exit $rc)" ;; *) r="UNEXPECTED (exit $rc)"; status=1 ;; esac
    echo "  isa-probe $p: $r"
  done
  for cmd in "pqbench -vectors $vec -samples 2" "ecrbench -samples 2" "slhbench -vectors $vec -samples 2" "slhbench-soft-sha2 -vectors $vec -samples 2"; do
    set -- $cmd
    exe=$1; shift
    if out=$("$QEMU" -cpu Haswell "$bin/$exe" "$@" 2>&1); then
      fails=$(printf '%s\n' "$out" | grep -c '^C .* FAIL$' || true)
      checks=$(printf '%s\n' "$out" | grep -c '^C ' || true)
      timed=$(printf '%s\n' "$out" | grep -c '^[SB] ' || true)
      echo "  $exe: exit 0, $checks self-checks ($fails failed), $timed timed lines"
      [ "$fails" = 0 ] || status=1
    else
      echo "  $exe: FAILED under -cpu Haswell (exit $?)"
      status=1
    fi
  done
fi

if [ "$status" = 0 ]; then echo "check-binaries: PASS"; else echo "check-binaries: FAIL"; fi
exit "$status"
