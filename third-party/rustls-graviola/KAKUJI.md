# Building rustls-graviola 0.4.6

Kakuji builds the [upstream provider](../graviola/rustls-graviola/) from the Graviola submodule at [8e9010a](https://github.com/ctz/graviola/tree/8e9010ad7c46e36ef7c3226edefd2db7920ca94b/rustls-graviola) under the [ISC license](../../LICENSES/graviola-ISC.txt). The local manifest pins the unmodified cryptography library to `graviola` 0.4.6 from crates.io and omits upstream development dependencies.

Run `git submodule update --init third-party/graviola` from the repository root after cloning. The release source archive already includes the provider sources. Cargo runs [build.rs](build.rs) to copy them into `OUT_DIR` and apply [x86_64-kx.patch](x86_64-kx.patch) with Git. The checkout stays unchanged.

On x86_64 the patch excludes X25519MLKEM768 at compile time. Filtering the group list at runtime left Graviola's [Apache-2.0-only Keccak implementation](https://github.com/ctz/graviola/blob/8e9010ad7c46e36ef7c3226edefd2db7920ca94b/graviola/src/low/x86_64/sha3_keccak_f1600.rs) in the executable. P-384, X25519 and P-256 remain available. AArch64 keeps the upstream group list.
