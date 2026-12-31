# Building crosvm for Linux arm64

Kakuji uses the [crosvm submodule](../crosvm/) at [c3078af](https://github.com/google/crosvm/tree/c3078afcdee84145688de0416cc82095d10b0765) under its [BSD license](../crosvm/LICENSE). From the repository root, run `git submodule update --init third-party/crosvm`. Release source archives include the required files.

The local manifests select crosvm's Linux arm64 KVM backend. The [hypervisor dependencies](hypervisor/Cargo.toml) omit those used only by x86-64 and HAXM. [The adapter](src/lib.rs) imports the two upstream Arm interrupt controller modules directly. Kakuji supplies its own device bus, so only the Arm interface and a marker for its bus trait are needed. The KVM, memory mapping and interrupt controller operations come from crosvm.

[The build script](patch.rs) applies three patches with Git in Cargo's `OUT_DIR`. The submodule stays unchanged.

- [base](base/source.patch) omits the audio interface, libcap helper, syslog backend and UUID generator. The KVM code still uses the `log` macros. Kakuji does not initialize crosvm's logger. The local module declarations keep crosvm's exported macros outside `include!`.
- [vm_memory](vm_memory/source.patch) omits the crosvm command-line parser derive and async I/O adapter.
- [snapshot](snapshot/source.patch) builds only `AnySnapshot`, using `serde_json` for the intermediate value. Kakuji does not use crosvm's snapshot save or restore operations. Do not assume compatibility with its CBOR snapshots.

When updating the submodule, compare the local manifests and patches with the new upstream sources. Check the Arm interrupt controller layout against Kakuji's device tree. Update the revision above and the root Cargo lockfile, then build the Linux arm64 GNU and musl targets and run the KVM tests.
