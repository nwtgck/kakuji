## CLI responsibilities

- Keep command entry points in directories matching the command path, e.g. `container/build/mod.rs`.
- Parse arguments, build the host policy and input, call the internal API from `execute`, and present the result. Keep reusable logic outside `src/cli` and independent of clap and CLI types.
- Keep shared CLI parsing in `shared` and policy descriptions in `policy`.
- Return `ExitCode` from CLI commands and workers. Keep `GuestExitCode` and `WorkerExitCode` distinct until that boundary.
- Only the launcher issues `ExecutionPermit`. Policy previews must never execute the command.

## CLI naming

- Specify long and short option names and subcommand names explicitly in clap, even when they match Rust identifiers. Renaming Rust code must preserve the public CLI.
- Name `*Args` fields for what they hold. Include the target and units where useful, e.g. `#[arg(long = "memory")]` on `guest_memory_bytes` when the value is in bytes.
