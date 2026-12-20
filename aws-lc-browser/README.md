# Browser AWS-LC provider

The Rust wrapper loads the embedded standalone WASM reactor with wasm-bindgen.
Only WASI random_get and three file operations are imported. getrandom supplies
browser Web Crypto entropy. The file calls return BADF. CPU jitter is disabled
as in aws-lc-sys for Emscripten. A missing RNG fails the operation.

Run `bash build.sh` to regenerate pq.wasm from the checksum-pinned
aws-lc-sys 0.48.0 sources. The checked-in build used Emscripten 4.0.15,
LLVM and LLD 21.1.8, and Binaryen 124. The compiler warned that Emscripten
expects LLVM 22. The SHA-256 of pq.wasm is
`474e3ef80939d520b4e855e14ef29f2cd49eea01e82b1a5e6bab5c1b30c429bf`.
Check hashes and repeat browser interoperability tests after a rebuild.

The module calls AWS-LC EVP functions with pure ML-DSA-87 and ML-KEM-1024.
MLS needs deterministic key expansion from a 64-byte seed, which uses the
experimental AWS-LC KEM deterministic API. This build has no FIPS certificate.
Review the adapter and build provenance before production deployment.
