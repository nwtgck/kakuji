# Kakuji's copy of rustls-graviola 0.4.6

This Rustls provider comes from the [crates.io archive](https://static.crates.io/crates/rustls-graviola/rustls-graviola-0.4.6.crate) at [upstream revision 8e9010a](https://github.com/ctz/graviola/tree/8e9010ad7c46e36ef7c3226edefd2db7920ca94b/rustls-graviola). Kakuji uses the [ISC license](../../LICENSES/graviola-ISC.txt) for the provider. Cargo fetches the unmodified `graviola` 0.4.6 cryptography library from crates.io.

On x86_64, the hybrid X25519MLKEM768 group pulls in Graviola's [Apache-2.0-only Keccak implementation](https://github.com/ctz/graviola/blob/8e9010ad7c46e36ef7c3226edefd2db7920ca94b/graviola/src/low/x86_64/sha3_keccak_f1600.rs). Replacing the group list after constructing the provider left that code in the executable. To keep it out of Kakuji's x86_64 binaries, [src/kx.rs](src/kx.rs) excludes the hybrid and ML-KEM modules, the group declaration and its registration at compile time. P-384, X25519 and P-256 remain available. AArch64 retains the upstream group list.

The copy includes the upstream README and library sources. The manifest is based on `Cargo.toml.orig` with publishing disabled, an exact registry dependency on Graviola and no development dependencies. The upstream examples, integration tests and lockfile are omitted. Some inline tests refer to fixtures from the sibling Graviola source tree.

## Verify the upstream copy

Run these commands in this directory. Verify the checksum before extracting the archive. The two diffs should show only the changes to `src/kx.rs` and the manifest described above.

```sh
dir=$(mktemp -d)
curl -fsSL https://static.crates.io/crates/rustls-graviola/rustls-graviola-0.4.6.crate -o "$dir/provider.crate"
printf '%s  %s\n' 79daba81c4eb8e5ff0cd7288a6b04ea571a5a8ecbc04e2f5d3361955b0293893 "$dir/provider.crate" | shasum -a 256 -c - &&
    tar -xzf "$dir/provider.crate" -C "$dir"
upstream="$dir/rustls-graviola-0.4.6"
cmp "$upstream/README.md" README.md
diff -ru "$upstream/src" src
diff -u "$upstream/Cargo.toml.orig" Cargo.toml
```
