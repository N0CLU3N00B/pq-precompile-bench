#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Alex (Stoney)
# SPDX-License-Identifier: Apache-2.0
#
# Packs the run-time bundle for a machine without network and without
# installation: the binaries (bin/, with SHA256SUMS), the vectors, run.sh,
# the evaluation script, the results so far, README and licence files.
# The source is not in this archive; it is this repository at the commit
# named in BUNDLE-COMMIT.txt.
#
# Usage: scripts/make-bundle.sh [output dir, default dist]
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
outdir=${1:-$root/dist}
mkdir -p "$outdir"
outdir=$(cd "$outdir" && pwd)

cd "$root"
(cd bin && sha256sum -c SHA256SUMS --quiet)
commit=$(git rev-parse HEAD)
dirty=$(git status --porcelain --untracked-files=no -- . ':!bin' | wc -l)
[ "$dirty" = 0 ] || { echo "make-bundle: uncommitted changes; commit first" >&2; exit 1; }

name=slhdsa-bench-pack-$(git log -1 --format=%cd --date=format:%Y%m%d)-${commit:0:9}
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/$name"
# Licence files of everything in the binaries travel with them: this project's, bor's, the toolchain
# runtimes' and every vendored module's and crate's.
git archive HEAD run.sh README.md LICENSE LICENSES THIRD-PARTY-NOTICES.md vectors results \
  scripts/evaluate.py scripts/check-binaries.sh scripts/isa-probe.c scripts/expected-steps.py \
  third_party/PROVENANCE.md third_party/licenses \
  third_party/bor/COPYING third_party/bor/COPYING.LESSER third_party/bor/crypto/secp256k1/libsecp256k1/COPYING \
  ':(glob)gobench/vendor/**/LICENSE*' ':(glob)gobench/vendor/**/COPYING*' ':(glob)gobench/vendor/**/PATENTS' \
  ':(glob)rustbench/vendor/*/LICENSE*' ':(glob)rustbench/vendor/*/COPYRIGHT*' | tar -x -C "$stage/$name"
cp -r bin "$stage/$name/bin"
rm -f "$stage/$name/bin/vecgen" && (cd "$stage/$name/bin" && grep -v ' vecgen$' SHA256SUMS > SHA256SUMS.new && mv SHA256SUMS.new SHA256SUMS)
printf 'slhdsa-bench-pack bundle\nsource commit %s\nbinaries built by scripts/build.sh at that commit\nThe complete source of the binaries (third_party/bor, gobench, rustbench with their vendor\ntrees, build scripts) is the repository at that commit; this archive holds only what a run needs\nand the licence files.\n' "$commit" > "$stage/$name/BUNDLE-COMMIT.txt"
# Fixed owner, mode and time stamps, sorted entries: the same inputs give the same archive.
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$(git log -1 --format=%ct)" \
  -C "$stage" -cf - "$name" | gzip -9n > "$outdir/$name.tar.gz"
(cd "$outdir" && sha256sum "$name.tar.gz" | tee "$name.tar.gz.sha256")
