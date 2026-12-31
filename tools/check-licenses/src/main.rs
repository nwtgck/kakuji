#![forbid(unsafe_code)]
//! Report licenses that need review in Kakuji's release dependency graphs.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;
use std::process::{Command, ExitCode};

#[cfg(test)]
mod test;

const HELP: &str =
    "Usage: cargo run --manifest-path tools/check-licenses/Cargo.toml --frozen [-- --strict]

Report all pending Cargo license reviews. Fail if the report has changed.
With --strict, fail if any reviews remain. See docs/distribution/licenses.md.";

// Match whole expressions. A permissive option in one branch of an AND
// expression cannot discharge obligations in another branch.
fn reviewed(expression: &str, build_only: bool) -> bool {
    match expression {
        "MIT"
        | "MIT OR Apache-2.0"
        | "Apache-2.0 OR MIT"
        | "MIT/Apache-2.0"
        | "Unlicense OR MIT"
        | "BSD-2-Clause OR Apache-2.0 OR MIT"
        | "Apache-2.0 OR ISC OR MIT"
        | "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT"
        | "BSD-2-Clause OR Apache-2.0"
        | "BSD-3-Clause"
        | "ISC"
        | "Zlib" => true,
        "(MIT OR Apache-2.0) AND Unicode-3.0" => build_only,
        _ => false,
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Package {
    name_version: String,
    expression: String,
    features: String,
    local_provider: bool,
}

impl Package {
    fn reviewed(&self, build_only: bool) -> bool {
        match self.name_version.split_once(" v") {
            // The source archive includes the C library and legacy decoders.
            // Keep their notices even though we build without legacy formats.
            Some(("zstd-sys", version)) => {
                version == "2.2.1+zstd.1.6.0"
                    && self.expression == "BSD-3-Clause AND BSD-2-Clause"
                    && self.features == "std"
            }
            // CI checks that the CDLA text accompanies the trust anchors.
            Some(("webpki-roots", version)) => {
                version == "1.0.12"
                    && self.expression == "CDLA-Permissive-2.0"
                    && self.features.is_empty()
            }
            // Recheck file headers on upgrade. Only the local provider excludes
            // the Apache-only Keccak routine from the x86-64 release link.
            Some((name @ ("graviola" | "rustls-graviola"), version)) => {
                version == "0.4.6"
                    && self.expression == "Apache-2.0 OR ISC OR MIT-0"
                    && self.features == "default"
                    && (name == "graviola" || self.local_provider)
            }
            _ => reviewed(&self.expression, build_only),
        }
    }
}

type Tree = BTreeMap<Package, BTreeSet<String>>;

fn parse(text: &str) -> io::Result<Tree> {
    let mut tree = Tree::new();
    let mut path = Vec::new();
    let mut provider = None;
    for line in text.lines() {
        let invalid = || io::Error::other(format!("Unexpected cargo tree entry {line:?}"));
        let fields: Vec<_> = line.split('|').collect();
        let [depth, package, expression, features] = fields[..] else {
            return Err(invalid());
        };
        let depth = depth.parse::<usize>().map_err(|_| invalid())?;
        if depth > path.len() || (depth == 0 && !path.is_empty()) {
            return Err(invalid());
        }
        // Drop absolute checkout paths and the root's own release version.
        let (name_version, source) = match package.split_once(" (") {
            Some((id, location)) => (id, location.strip_suffix(')').map(Path::new)),
            None => (package, None),
        };
        let (name, version) = name_version.split_once(" v").ok_or_else(invalid)?;
        if name.is_empty() || version.is_empty() {
            return Err(invalid());
        }
        if depth == 0 {
            provider = source.map(|root| root.join("third-party/rustls-graviola"));
            path.push(name);
            continue;
        }
        path.truncate(depth);
        path.push(name_version);
        let key = Package {
            name_version: name_version.into(),
            expression: expression.into(),
            features: features.into(),
            local_provider: source.is_some() && source == provider.as_deref(),
        };
        tree.entry(key).or_default().insert(path.join(" -> "));
    }
    if path.is_empty() {
        return Err(io::Error::other("Missing cargo tree root"));
    }
    Ok(tree)
}

fn tree(manifest: &str, target: &str, edges: &str) -> io::Result<Tree> {
    let output = Command::new(env!("CARGO"))
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
        .args(["tree", "--frozen", "--color", "never", "--no-dedupe"])
        .args([
            "--manifest-path",
            manifest,
            "--target",
            target,
            "--edges",
            edges,
        ])
        .args(["--prefix", "depth", "--format", "|{p}|{l}|{f}"])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "cargo tree failed for {manifest} ({target})\n{}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    parse(std::str::from_utf8(&output.stdout).map_err(io::Error::other)?)
}

fn findings(runtime: &Tree, all: &Tree) -> io::Result<String> {
    if runtime.keys().any(|key| !all.contains_key(key)) {
        return Err(io::Error::other("Inconsistent cargo tree results"));
    }
    let mut report = String::new();
    for (package, paths) in all {
        let normal = runtime.get(package);
        if package.reviewed(normal.is_none()) {
            continue;
        }
        let kind = if normal.is_some() { "runtime" } else { "build" };
        let Package {
            name_version,
            expression,
            features,
            ..
        } = package;
        report.push_str(&format!(
            "  {kind} {name_version} | license={expression} | features={features}\n"
        ));
        for path in normal.unwrap_or(paths) {
            report.push_str(&format!("    {path}\n"));
        }
    }
    Ok(report)
}

fn inspect() -> io::Result<String> {
    // Keep these targets and the default feature selection in sync with build.yml.
    const HOST: &str = "Cargo.toml";
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for (manifest, target) in [
        (HOST, "aarch64-unknown-linux-musl"),
        (HOST, "x86_64-unknown-linux-musl"),
        (HOST, "aarch64-apple-darwin"),
        (HOST, "x86_64-pc-windows-gnullvm"),
        (HOST, "aarch64-pc-windows-gnullvm"),
        ("guest/display/Cargo.toml", "aarch64-unknown-linux-musl"),
        ("guest/init/Cargo.toml", "aarch64-unknown-linux-musl"),
        ("tools/kernel-build/Cargo.toml", "aarch64-unknown-linux-gnu"),
        (
            "tools/release-integrity/Cargo.toml",
            "aarch64-unknown-linux-gnu",
        ),
    ] {
        let runtime = if manifest.starts_with("tools/") {
            Tree::new()
        } else {
            tree(manifest, target, "normal,no-proc-macro")?
        };
        let all = tree(manifest, target, "normal,build")?;
        let rows = findings(&runtime, &all)?;
        if !rows.is_empty() {
            groups.entry((manifest, rows)).or_default().push(target);
        }
    }
    let mut report = String::new();
    for ((manifest, rows), targets) in groups {
        report.push_str(&format!("{manifest} [{}]\n{rows}", targets.join(", ")));
    }
    Ok(report)
}

fn check(report: &str, pending: &str, strict: bool) -> Result<(), &'static str> {
    if strict {
        if !report.is_empty() {
            return Err("Unresolved license reviews. See docs/distribution/licenses.md.");
        }
    } else if !report.lines().eq(pending.lines()) {
        return Err(
            "License reviews changed. Compare this report with tools/check-licenses/pending.txt.",
        );
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let strict = match args.as_slice() {
        [] => false,
        [arg] if arg == "--strict" => true,
        [arg] if arg == "--help" || arg == "-h" => {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("{HELP}");
            return ExitCode::from(2);
        }
    };
    let report = match inspect() {
        Ok(report) => report,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    print!("{report}");
    if let Err(message) = check(&report, include_str!("../pending.txt"), strict) {
        eprintln!("{message}");
        return ExitCode::FAILURE;
    }
    if !report.is_empty() {
        eprintln!("Pending license reviews are unchanged. Release review is still required.");
    }
    ExitCode::SUCCESS
}
