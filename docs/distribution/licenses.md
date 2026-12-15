# Checking Cargo licenses

Run the check from the repository root after changing dependencies, features or release targets. It uses Cargo and the Rust standard library. It does not build the guest or require the target toolchains.

With a fresh checkout, populate Cargo's cache once. Skip this step if the locked dependencies are already cached or vendored.

```bash
cargo fetch --locked
cargo fetch --locked --manifest-path guest/init/Cargo.toml
cargo fetch --locked --manifest-path tools/kernel-build/Cargo.toml
```

Both checks run offline and print every pending review.

```bash
# During development, fail when the pending reviews change.
cargo run --manifest-path tools/check-licenses/Cargo.toml --frozen

# Before distribution, fail if any reviews remain.
cargo run --manifest-path tools/check-licenses/Cargo.toml --frozen -- --strict
```

The [pending report](../../tools/check-licenses/pending.txt) records unresolved questions. The development check compares the output with this file, including versions, targets, enabled features, license expressions and dependency paths. A resolved finding also changes the report. Review each difference before editing the file. The strict check ignores the recorded report.

## What needs review

- The three `ciborium` crates declare `Apache-2.0`. Check the terms for combining them with Linux-derived code.
- `ring` declares `Apache-2.0 AND ISC`. Review both sets of terms. It enters through TLS as well as a direct dependency.
- `webpki-roots` provides certificate data under `CDLA-Permissive-2.0`. Check the data and notices in the distributed files.

The [policy](../../tools/check-licenses/src/main.rs) matches complete expressions. For example, `MIT OR Apache-2.0` offers the MIT option. Unrecognized expressions and missing license fields always require review. Document the rationale for policy changes and test them with `cargo test --manifest-path tools/check-licenses/Cargo.toml --frozen`.

## Scope

The tool runs `cargo tree --frozen` with the default release feature selection for each [build target](../../.github/workflows/build.yml). It checks the host program on Linux ARM64 and x86-64 with musl and on macOS ARM64, the guest init on Linux ARM64 with musl, and the kernel build tool on Linux ARM64 with GNU libc. Update the selection in `inspect` when the release matrix or feature flags change.

`runtime` covers normal dependency paths. `build` covers build-only dependencies, procedural macros and the kernel build tool. Development dependencies are excluded. Identical findings across targets share a heading.

The graph describes potential inputs. Check the actual linked code, generated files, bundled data, third-party notices and corresponding source separately. A clean report alone cannot establish permission to distribute a binary.
