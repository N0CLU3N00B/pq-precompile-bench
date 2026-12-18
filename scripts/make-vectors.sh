#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Alex (Stoney)
# SPDX-License-Identifier: Apache-2.0
#
# Regenerates vectors/pq-vectors.txt with the published parameters: 16 honest
# and 4 ground vectors per SLH-DSA set, 2^30 grinding attempts per layer
# message, 16 honest + 4 invalid ML-DSA-65 vectors. The output does not depend
# on the machine or the number of workers; the grinding takes about an hour
# on 20 hardware threads. Writes the grinder's log to vectors/vecgen.log.
#
# Usage: scripts/make-vectors.sh [vecgen binary, default bin/vecgen]
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
vecgen=${1:-$root/bin/vecgen}
mkdir -p "$root/vectors"
"$vecgen" -out "$root/vectors/pq-vectors.txt" -honest 16 -ground 4 -bits 30 \
  -mldsa-honest 16 -mldsa-invalid 4 2> "$root/vectors/vecgen.log"
sha256sum "$root/vectors/pq-vectors.txt" | sed "s#$root/##"
