## CLI naming

- Specify long and short option names and subcommand names explicitly in clap, even when they match Rust identifiers. Renaming Rust code must preserve the public CLI.
- Name `*Args` fields for what they hold. Include the target and units where useful, e.g. `#[arg(long = "memory")]` on `guest_memory_bytes` when the value is in bytes.
