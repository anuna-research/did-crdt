#!/usr/bin/env bash
# Rebuild from the same aws-lc-sys package as Cargo.lock. Requires emcmake and emcc.
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
curl -fsSL https://static.crates.io/crates/aws-lc-sys/aws-lc-sys-0.48.0.crate -o "$work/source"
echo "82ec955e13eec806cd038e664fd67b891ed5df90d973b525ce6b61464f0e2563  $work/source" | shasum -a 256 -c -
tar -xf "$work/source" -C "$work"
src="$work/aws-lc-sys-0.48.0/aws-lc"
emcmake cmake -S "$src" -B "$work/build" -DBUILD_TESTING=OFF -DBUILD_LIBSSL=OFF \
  -DDISABLE_GO=ON -DDISABLE_PERL=ON -DOPENSSL_NO_ASM=ON -DCMAKE_BUILD_TYPE=MinSizeRel \
  -DDISABLE_CPU_JITTER_ENTROPY=ON
cmake --build "$work/build" --target crypto -j4
emcc -Os -I"$src/include" pq.c "$work/build/crypto/libcrypto.a" -Wl,--gc-sections \
  --no-entry -sSTACK_SIZE=1048576 -sSTANDALONE_WASM \
  -sEXPORTED_FUNCTIONS=_malloc,_release,_public87,_sign87,_verify87,_public1024,_encaps1024,_decaps1024 \
  -o "$work/pq.wasm"
diff -b "$src/LICENSE" LICENSE-AWS-LC
shasum -a 256 "$work/pq.wasm"
cp "$work/pq.wasm" pq.wasm
