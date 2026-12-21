#!/usr/bin/env bash
# Copy the library sources of libsatp521d1 at a given commit into
# satp521d1-sys/depend/libsatp521d1. Tests, benchmarks and tools are left out.
# Usage: scripts/vendor-libsatp521d1.sh <path-to-libsatp521d1-checkout> <commit>
set -euo pipefail
src=$1 rev=$2
root=$(cd "$(dirname "$0")/.." && pwd)
dst="$root/satp521d1-sys/depend/libsatp521d1"
full=$(git -C "$src" rev-parse --verify "$rev^{commit}")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C "$src" archive "$full" COPYING include src secp256k1/COPYING secp256k1/include secp256k1/src | tar -x -C "$tmp"
rm -rf "$dst"
mkdir -p "$dst/src" "$dst/secp256k1/src"
cp "$tmp/COPYING" "$dst/"
cp -r "$tmp/include" "$dst/"
cp "$tmp"/src/*.h "$dst/src/"
cp "$tmp"/src/satp521d1.c "$tmp"/src/precomputed_ecmult_satp521d1.c \
   "$tmp"/src/precomputed_ecmult_gen_satp521d1.c "$dst/src/"
cp -r "$tmp/src/curves" "$tmp/src/modules" "$dst/src/"
rm -f "$dst/src/testrand.h" "$dst"/src/tests_*.h
cp "$tmp/secp256k1/COPYING" "$dst/secp256k1/"
cp -r "$tmp/secp256k1/include" "$dst/secp256k1/"
( cd "$tmp/secp256k1/src" && find . -name '*.h' ! -name 'testrand*' ! -name '*tests*' -print0 ) |
  ( cd "$tmp/secp256k1/src" && xargs -0 cp --parents -t "$dst/secp256k1/src" )
echo "$full" > "$dst/REVISION"
echo "vendored libsatp521d1 $full"
