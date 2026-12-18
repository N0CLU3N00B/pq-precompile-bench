#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Alex (Stoney)
# SPDX-License-Identifier: Apache-2.0
#
# Packs the run-time bundle for a machine without network and without
# installation: the binaries (bin/, with SHA256SUMS), the vectors, run.sh,
# the evaluation script, the results so far, README and licence files, and
# SHA256SUMS at the top over every file. The source is not in this archive;
# it is this repository at the commit named in BUNDLE-COMMIT.txt.
#
# Usage: SOURCE_URL=https://github.com/N0CLU3N00B/pq-precompile-bench scripts/make-bundle.sh [output dir, default dist]
#
# SOURCE_URL is required: the archive holds LGPL-3.0 binaries (pqbench: bor;
# ecrbench: go-ethereum's common/math) and an MPL-2.0 module without their
# source, so BUNDLE-COMMIT.txt must say where that source is. Without it the
# script refuses.
set -euo pipefail
[ -n "${SOURCE_URL:-}" ] || {
  echo "make-bundle: SOURCE_URL is not set. A bundle must name the public repository that holds the source of its" >&2
  echo "  LGPL binaries: SOURCE_URL=https://github.com/N0CLU3N00B/pq-precompile-bench scripts/make-bundle.sh" >&2
  exit 1
}
case $SOURCE_URL in https://*) ;; *) echo "make-bundle: SOURCE_URL must be an https:// URL, not '$SOURCE_URL'" >&2; exit 1 ;; esac
root=$(cd "$(dirname "$0")/.." && pwd)
outdir=${1:-$root/dist}
mkdir -p "$outdir"
outdir=$(cd "$outdir" && pwd)

cd "$root"
(cd bin && sha256sum -c SHA256SUMS --quiet)
# The binaries must be the published ones (release/SHA256SUMS, tracked).
diff -q release/SHA256SUMS bin/SHA256SUMS >/dev/null || {
  echo "make-bundle: bin/SHA256SUMS differs from release/SHA256SUMS; rebuild (scripts/build.sh) or update and commit release/SHA256SUMS" >&2
  exit 1
}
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
  third_party/go-ethereum-v1.17.11/PROVENANCE.md third_party/go-ethereum-v1.17.11/COPYING \
  third_party/go-ethereum-v1.17.11/COPYING.LESSER third_party/go-ethereum-v1.17.11/crypto/secp256k1/LICENSE \
  third_party/go-ethereum-v1.17.11/crypto/secp256k1/libsecp256k1/COPYING \
  ':(glob)gobench/vendor/**/LICENSE*' ':(glob)gobench/vendor/**/COPYING*' ':(glob)gobench/vendor/**/PATENTS' \
  ':(glob)ecrbench/vendor/**/LICENSE*' ':(glob)ecrbench/vendor/**/COPYING*' ':(glob)ecrbench/vendor/**/PATENTS' \
  ':(glob)rustbench/vendor/*/LICENSE*' ':(glob)rustbench/vendor/*/COPYRIGHT*' | tar -x -C "$stage/$name"
cp -r bin "$stage/$name/bin"
# vecgen and vecimport only make the vector files; a run does not need them.
rm -f "$stage/$name/bin/vecgen" "$stage/$name/bin/vecimport"
(cd "$stage/$name/bin" && grep -v -e ' vecgen$' -e ' vecimport$' SHA256SUMS > SHA256SUMS.new && mv SHA256SUMS.new SHA256SUMS)
printf 'slhdsa-bench-pack bundle\nsource commit %s\nsource repository %s\nbinaries built by scripts/build.sh at that commit\nThe complete source of the binaries (third_party/bor, third_party/go-ethereum-v1.17.11, gobench,\necrbench, rustbench with their vendor trees, build scripts) is that repository at that commit; this\narchive holds only what a run needs and the licence files.\n' \
  "$commit" "$SOURCE_URL" > "$stage/$name/BUNDLE-COMMIT.txt"
# Every script (a file that starts with #!) and every binary in bin/ must be
# executable, or "./run.sh" fails with "Permission denied" after unpacking. The
# modes come from git (git archive), so a script must be committed as 100755.
need_x() { # <dir>: lists files that must be executable
  (cd "$1" && { find . -type f -path './bin/*' ! -name SHA256SUMS -printf '%P\n'
    find . -type f ! -path './bin/*' -printf '%P\n' | while IFS= read -r f; do
      if [ "$(head -c2 "$f")" = '#!' ]; then printf '%s\n' "$f"; fi; done; } | LC_ALL=C sort)
}
noexec=$(need_x "$stage/$name" | while IFS= read -r f; do if [ ! -x "$stage/$name/$f" ]; then printf '%s\n' "$f"; fi; done)
[ -z "$noexec" ] || {
  echo "make-bundle: these files lack the exec bit (commit them as 100755: git update-index --chmod=+x):" >&2
  printf '  %s\n' $noexec >&2
  exit 1
}
# SHA256SUMS at the top: every file of the bundle except itself, bin/SHA256SUMS
# included (run.sh checks them all).
(cd "$stage/$name" && find . -type f ! -path ./SHA256SUMS -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum > SHA256SUMS)
# Fixed owner, mode, time stamps and sorted entries: the same inputs give the
# same archive whatever the packer's umask.
tar --sort=name --owner=0 --group=0 --numeric-owner --mode=u+rwX,go+rX,go-w --mtime="@$(git log -1 --format=%ct)" \
  -C "$stage" -cf - "$name" | gzip -9n > "$outdir/$name.tar.gz"
# The same check on the finished archive: every file that must be executable
# carries x for owner, group and others in the tar headers.
archived_x=$(tar -tvzf "$outdir/$name.tar.gz" | awk '$1 ~ /^-rwxr-xr-x/ {sub(/^[^\/]*\//, "", $NF); print $NF}' | LC_ALL=C sort)
missing=$(LC_ALL=C comm -23 <(need_x "$stage/$name") <(printf '%s\n' "$archived_x"))
[ -z "$missing" ] || {
  echo "make-bundle: the archive lost the exec bit of:" >&2
  printf '  %s\n' $missing >&2
  rm -f "$outdir/$name.tar.gz"
  exit 1
}
echo "make-bundle: exec bit present on $(need_x "$stage/$name" | wc -l) scripts and binaries"
(cd "$outdir" && sha256sum "$name.tar.gz" | tee "$name.tar.gz.sha256")
