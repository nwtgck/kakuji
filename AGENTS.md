## Kernel architecture

- Kakuji runs a separate instance of Linux translated to Safe Rust for each guest. Keep Linux in charge of kernel behavior.
- Treat execution speed as a design requirement. Measure real workloads in default release builds and optimize the translation and runtime while preserving Linux behavior and guest isolation.
- When a feature is missing, trace the Linux implementation and extend the translation to cover the logic and state it needs. Translating only the syscall entry point is insufficient.
- Use handwritten Rust for the execution environment and its interfaces to Linux. If translation is blocked, identify the missing dependency and explain the tradeoff before introducing a substitute. Existing handwritten substitutes are not a precedent.

## Coding

- Prefer Rust newtypes for distinct units, IDs, or roles that share a representation. Make their meaning clear in reviews and let the compiler catch mix-ups. Prioritize runtime performance over adding newtypes while preserving correctness and guest isolation.
- Keep newtype fields private. Carry the typed value as far as possible and prefer `as_raw()` over `.0` where a raw value is required.
- For binary or protocol stdout, call `cli::output::reserve_stdout()` before starting threads or workers. Pass the writer explicitly (`PrepareOutput::Stream`). Send diagnostics to stderr.
- Omit `Result` if no failure reaches the caller. Otherwise use a narrow error type like `PageError` and prefer an exhaustive `match` so new variants require a decision. Tests may return `anyhow::Result`.
- Scrutinize `?` like a panic. Use it only if every failure, including any future variant, should end the enclosing operation here. A guest errno must not abort the guest.
- For diagnostics only, use `#[error(transparent)] Anyhow(anyhow::Error)` without `#[from]`. Convert explicitly with `.map_err(MyError::Anyhow)?`.
- Use `crate::secret::Secret<T>` for passwords, tokens and other secrets. It redacts `Debug` output. Call `expose_secret()` or `expose_secret_mut()` only where the value is needed.
- Use imports that keep the role clear at the call site. Qualify generic operations with the owning module, e.g. `files::open`. Avoid glob imports and aliases that hide a policy type.

## Host policy

- Implement `CliCommand` for each public command. Split permissions from ordinary input in `build_host_policy_and_input` without host I/O. Route the command through `launcher.dispatch`.
- Use `*HostPolicy` for permissions and `host_policy` or `*_host_policy` at decisions and calls. Keep ordinary inputs, reports and open handles distinct.
- Policies describe and check permissions. Pass only the required policy to each host operation. Preview the same policy without execution-only inputs.

## Changelog

- When implementing a notable change, follow [changelog-unreleased/AGENTS.md](changelog-unreleased/AGENTS.md). Add or update a Markdown entry in that directory in the same change.
- Keep the entries accurate relative to the last release. Do not edit the `[Unreleased]` section of `CHANGELOG.md` directly during ordinary development.
