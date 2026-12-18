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
# The binaries a run needs, and only those, go into the bundle: exactly the names
# of release/SHA256SUMS (tracked) except vecgen and vecimport. A stray file in bin/
# (an extra executable, notes) fails the build instead of shipping unchecked.
ship=(pqbench ecrbench slhbench slhbench-soft-sha2)
want=$(sed 's/^[0-9a-f]\{64\}  //' release/SHA256SUMS | grep -vx -e vecgen -e vecimport | LC_ALL=C sort)
[ "$want" = "$(printf '%s\n' "${ship[@]}" | LC_ALL=C sort)" ] || {
  echo "make-bundle: release/SHA256SUMS names other binaries than this script ships (${ship[*]}); update one of them" >&2
  exit 1
}
stray=$(cd bin && find . -mindepth 1 -printf '%P\n' | grep -vx -e SHA256SUMS -e vecgen -e vecimport $(printf -- '-e %s ' "${ship[@]}") | LC_ALL=C sort || true)
[ -z "$stray" ] || {
  echo "make-bundle: bin/ holds files other than the binaries build.sh writes; remove them (git does not track bin/):" >&2
  printf '%s\n' "$stray" | sed 's/^/  /' >&2
  exit 1
}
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
# Only the listed binaries; vecgen and vecimport only make the vector files, a run does not need them.
mkdir "$stage/$name/bin"
for b in "${ship[@]}"; do cp -p "bin/$b" "$stage/$name/bin/$b"; done
(cd "$stage/$name/bin" && grep -v -e ' vecgen$' -e ' vecimport$' "$root/bin/SHA256SUMS" > SHA256SUMS)
printf 'slhdsa-bench-pack bundle\nsource commit %s\nsource repository %s\nbinaries built by scripts/build.sh at that commit\nThe complete source of the binaries (third_party/bor, third_party/go-ethereum-v1.17.11, gobench,\necrbench, rustbench with their vendor trees, build scripts) is that repository at that commit; this\narchive holds only what a run needs and the licence files.\n' \
  "$commit" "$SOURCE_URL" > "$stage/$name/BUNDLE-COMMIT.txt"
# Exactly the scripts (files that start with #!) and the binaries in bin/ carry
# the exec bit, nothing else. A script without it makes "./run.sh" fail with
# "Permission denied" after unpacking; a data file with it (a result file, a
# licence) is wrong in a published archive. The modes come from git (git
# archive), so scripts are committed as 100755 and every other file as 100644.
need_x() { # <dir>: lists files that must be executable
  (cd "$1" && { find . -type f -path './bin/*' ! -name SHA256SUMS -printf '%P\n'
    find . -type f ! -path './bin/*' -printf '%P\n' | while IFS= read -r f; do
      if [ "$(head -c2 "$f")" = '#!' ]; then printf '%s\n' "$f"; fi; done; } | LC_ALL=C sort)
}
has_x() { # <dir>: lists files with any exec bit (user, group or other)
  (cd "$1" && find . -type f -perm /111 -printf '%P\n' | LC_ALL=C sort)
}
indent() { sed 's/^/  /'; }
noexec=$(LC_ALL=C comm -23 <(need_x "$stage/$name") <(has_x "$stage/$name"))
[ -z "$noexec" ] || {
  echo "make-bundle: these files lack the exec bit (commit them as 100755: git update-index --chmod=+x):" >&2
  printf '%s\n' "$noexec" | indent >&2
  exit 1
}
extra_x=$(LC_ALL=C comm -13 <(need_x "$stage/$name") <(has_x "$stage/$name"))
[ -z "$extra_x" ] || {
  echo "make-bundle: these files are neither a #! script nor a binary in bin/ but carry the exec bit" >&2
  echo "  (commit them as 100644: git update-index --chmod=-x):" >&2
  printf '%s\n' "$extra_x" | indent >&2
  exit 1
}
# SHA256SUMS at the top: every file of the bundle except itself, bin/SHA256SUMS
# included (run.sh checks them all).
(cd "$stage/$name" && find . -type f ! -path ./SHA256SUMS -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum > SHA256SUMS)
# Fixed owner, mode, time stamps and sorted entries: the same inputs give the
# same archive whatever the packer's umask.
tar --sort=name --owner=0 --group=0 --numeric-owner --mode=u+rwX,go+rX,go-w --mtime="@$(git log -1 --format=%ct)" \
  -C "$stage" -cf - "$name" | gzip -9n > "$outdir/$name.tar.gz"
# The same check on the finished archive, from its tar headers: every file that
# must be executable is rwxr-xr-x, and no other regular file has any x bit.
tar_files() { # <archive> full|any: regular files that are rwxr-xr-x / have any x bit, path below the top folder
  tar -tvzf "$1" | awk -v cond="$2" '
    substr($1, 1, 1) == "-" {
      m = $1; name = $0
      for (i = 0; i < 5; i++) sub(/^[^ ]+ +/, "", name)   # mode owner size date time
      sub(/^[^\/]*\//, "", name)
      if ((cond == "full" && m == "-rwxr-xr-x") || (cond == "any" && m ~ /x/)) print name
    }' | LC_ALL=C sort
}
missing=$(LC_ALL=C comm -23 <(need_x "$stage/$name") <(tar_files "$outdir/$name.tar.gz" full))
extra_x=$(LC_ALL=C comm -13 <(need_x "$stage/$name") <(tar_files "$outdir/$name.tar.gz" any))
[ -z "$missing$extra_x" ] || {
  [ -z "$missing" ] || { echo "make-bundle: the archive lost the exec bit of:" >&2; printf '%s\n' "$missing" | indent >&2; }
  [ -z "$extra_x" ] || { echo "make-bundle: the archive gives the exec bit to files that are neither a #! script nor a binary:" >&2
    printf '%s\n' "$extra_x" | indent >&2; }
  rm -f "$outdir/$name.tar.gz"
  exit 1
}
echo "make-bundle: exec bit on exactly the $(need_x "$stage/$name" | wc -l) scripts and binaries, on no other file"
(cd "$outdir" && sha256sum "$name.tar.gz" | tee "$name.tar.gz.sha256")
