# Distribution licenses

Kakuji's original code uses the [MIT License](../../LICENSE). The [Linux kernel](https://docs.kernel.org/process/license-rules.html), [kernel overlay](../../kernel/overlay/) and [patches](../../kernel/patches/) are covered by GPLv2. The executable includes this kernel and is distributed as a whole under the [GNU GPL version 2 only](https://opensource.org/license/gpl-2-0) (`GPL-2.0-only`), without warranty.

Each ZIP includes the full terms in `LICENSES/linux/LICENSES/preferred/GPL-2.0`. Third-party components retain their own licenses, including [musl](../../LICENSES/musl-COPYRIGHT) and [wland](../../assets/gui/NOTICE). See the [ZIP instructions](README.txt) for notices and corresponding source.

## Guest display and browser viewer

The Linux and macOS builds embed Kakuji's [guest Wayland server](../../guest/display/) and its [US keyboard layout](../../guest/display/us.xkb), both under MIT. The server uses the Rust implementation of the Wayland backend. Its protocol descriptors are generated from `wayland-client`'s `wayland.xml` and the `wayland-protocols` XML files. The source archive includes the XML in `vendor/`. The ZIPs include the crates' licenses in `LICENSES/crates/` and the XML copyright and permission notices, labelled by source path, in `LICENSES/wayland-protocols.txt`.

The browser viewer uses wland's JavaScript under MIT and `wland.wasm` under MPL-2.0. The source archive includes the viewer in `assets/gui/node_modules` and the matching upstream sources in `third-party/wland`. Packaging omits the npm package's unused `wlandr` executables and verifies the viewer files byte for byte. The ZIPs include the package license and [source notice](../../assets/gui/NOTICE) in `LICENSES/wland/`. When updating the [locked package](../../assets/gui/package-lock.json), review its license and pin the matching source revision in the notice. The [distribution workflow](../../.github/workflows/build.yml) checks the version and fetches that revision.

The WebSocket opening handshake uses RustCrypto's `sha1` under its MIT option.

## VNC

VNC password authentication on Linux and macOS uses `des`, `cipher`, `inout` and `zeroize` under their MIT options and `subtle` under BSD-3-Clause. The ZIPs include their license files in `LICENSES/crates/`.

## Apple Hypervisor

The macOS ARM64 build uses [`applevisor` and `applevisor-sys`](https://github.com/Impalabs/applevisor) under their MIT option. The source archive includes both crates. The ZIP includes their license files in `LICENSES/crates/`. macOS supplies Hypervisor.framework.

## Windows runtime

The Windows builds use [LLVM-MinGW 20261215](https://github.com/mstorsjo/llvm-mingw/releases/tag/20261215). [LLVM's Apache 2.0 license with LLVM exceptions](../../LICENSES/windows/LLVM.txt) addresses both code embedded during compilation and combinations with GPLv2 software. See the [LLVM licensing policy](https://llvm.org/docs/DeveloperPolicy.html). CI compares the license file with the one in the compiler package.

Both Windows executables link MinGW-w64 startup and runtime code. CI packages the [MinGW-w64 license](https://github.com/mingw-w64/mingw-w64/blob/6bbf64ca2c67b4571e8bd46024f6cdfe2f9c4875/COPYING) and [runtime notices](https://github.com/mingw-w64/mingw-w64/blob/6bbf64ca2c67b4571e8bd46024f6cdfe2f9c4875/COPYING.MinGW-w64-runtime/COPYING.MinGW-w64-runtime.txt) under `LICENSES/windows/` in the shared notice bundle. The source archive includes the same revision under `third-party/mingw-w64/`. When updating LLVM-MinGW, check its [runtime revision](https://github.com/mstorsjo/llvm-mingw/blob/20261215/build-mingw-w64.sh) and update the workflow and notices together.

## Checking Cargo licenses

Run the check from the repository root after changing dependencies, features or release targets. It uses Cargo and the Rust standard library. It does not build the guest or require the target toolchains.

With a fresh checkout, fetch the pinned submodules and populate Cargo's cache once. Skip this step if you extracted `kakuji-source-with-linux.tar.gz`, which includes the sources and vendored dependencies.

```bash
git submodule update --init --depth 1 -- third-party/graviola third-party/crosvm
cargo fetch --locked
cargo fetch --locked --manifest-path guest/display/Cargo.toml
cargo fetch --locked --manifest-path guest/init/Cargo.toml
cargo fetch --locked --manifest-path tools/kernel-build/Cargo.toml
cargo fetch --locked --manifest-path tools/release-integrity/Cargo.toml
```

Both checks run offline and print every pending review.

```bash
# During development, fail when the pending reviews change.
cargo run --manifest-path tools/check-licenses/Cargo.toml --frozen

# Before distribution, fail if any reviews remain.
cargo run --manifest-path tools/check-licenses/Cargo.toml --frozen -- --strict
```

The [pending report](../../tools/check-licenses/pending.txt) records unresolved questions. The development check compares the output with this file, including versions, targets, enabled features, license expressions and dependency paths. A resolved finding also changes the report. Review each difference before editing the file. The strict check ignores the recorded report. CI requires both a successful strict check and an empty report before packaging.

## KVM on Linux arm64

The Linux arm64 executable uses [crosvm](https://github.com/google/crosvm) under BSD-3-Clause. The source archive includes the required files from the pinned revision and [the manifests and patches used by Kakuji](../../third-party/crosvm-kvm/KAKUJI.md). The build uses crosvm's KVM and interrupt controller code. It omits the CBOR snapshot dependency.

The ZIPs include `LICENSES/third-party/crosvm/LICENSE` and the separate notice at `LICENSES/third-party/crosvm/common/data_model/LICENSE`. When updating the submodule, check the notices in all selected modules and the release dependency graph.

## Zstandard

`zstd` and `zstd-safe` use BSD-3-Clause. We build the C library bundled with `zstd-sys` under its BSD option. The source archive also contains the legacy decoders, which include BSD-2-Clause code. The binaries omit legacy support. CI checks that the notices for the bindings and library accompany the binaries, including both BSD licenses.

## Registry cryptography

The registry client uses the [patched rustls-graviola provider](../../third-party/rustls-graviola/KAKUJI.md) from the [Graviola submodule](../../third-party/graviola) with the Graviola 0.4.6 cryptography library from crates.io. The source archive contains the pinned provider's library sources, manifest, README and upstream license. It also includes Kakuji's patch and build script. Building from either a checkout or this archive requires Git to apply the patch offline.

The source archive and binary packages include the [ISC notices](../../LICENSES/graviola-ISC.txt) for the files offering that option. Review the headers again when updating either crate.

Graviola includes an [x86-64 scalar Keccak routine](https://github.com/ctz/graviola/blob/8e9010ad7c46e36ef7c3226edefd2db7920ca94b/graviola/src/low/x86_64/sha3_keccak_f1600.rs#L5-L10) marked Apache-2.0 only. The provider excludes the hybrid key exchange that pulls in this routine on x86-64. ARM64 uses a separate implementation and retains the hybrid group. The local check verifies the provider path, versions, license expressions and features. CI also checks the x86-64 release link map for Graviola symbols and rejects any `sha3_keccak_f1600` entry. The source archive retains the original file and includes the Apache 2.0 terms in `third-party/graviola/LICENSE`.

Image digests use Graviola's SHA-256 on supported CPUs. Other CPUs and container session paths use `sha2` under its MIT option.

Cargo still locks and vendors `ring` as an optional dependency of `rustls-webpki`. The selected features leave it out of the release dependency graphs. Keep the complete lockfile and vendored sources for offline builds.

## Certificate data

`webpki-roots` 1.0.12 contains a generated table of Mozilla trust anchors. [CDLA-Permissive-2.0, section 2.1](https://cdla.dev/permissive-2-0/) requires sharing the agreement with the data. The source archive includes `vendor/webpki-roots-1.0.12/LICENSE`. CI compares it with the copy in `LICENSES/crates/webpki-roots-1.0.12/LICENSE` for the binary packages. Review the data and both paths again when the version, features or license change.

## Policy

The [policy](../../tools/check-licenses/src/main.rs) matches complete expressions. For example, `MIT OR Apache-2.0` offers the MIT option. Unrecognized expressions and missing license fields always require review. Document the rationale for policy changes and test them with `cargo test --manifest-path tools/check-licenses/Cargo.toml --frozen`.

## Scope

The tool runs `cargo tree --frozen` with the default release feature selection for each [build target](../../.github/workflows/build.yml). It checks the host program on Linux ARM64 and x86-64 with musl, macOS ARM64 and Windows x64 and ARM64 with LLVM-MinGW, the guest init and display server on Linux ARM64 with musl, and the kernel build and release integrity tools on Linux ARM64 with GNU libc. Update the selection in `inspect` when the release matrix or feature flags change.

`runtime` covers normal dependency paths. `build` covers build-only dependencies, procedural macros and both build tools. Development dependencies are excluded. Identical findings across targets share a heading.

The graph describes potential inputs. Check the actual linked code, generated files, bundled data, third-party notices and corresponding source separately. A clean report alone cannot establish permission to distribute a binary.
