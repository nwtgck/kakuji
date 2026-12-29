#![forbid(unsafe_code)]
//! Build-time checks. Any error must stop the candidate before signing.
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::{env, fs, io, path::Path};

mod manifest;
#[cfg(test)]
mod test;
mod tree;

const SOURCE: &str = "kakuji-source-with-linux.tar.gz";
const MANIFEST: &str = "kakuji-release-integrity.yaml";
const TARGETS: [(&str, &str); 5] = [
    ("kakuji-linux-arm64", "aarch64-unknown-linux-musl"),
    ("kakuji-linux-x86_64", "x86_64-unknown-linux-musl"),
    ("kakuji-macos-arm64", "aarch64-apple-darwin"),
    ("kakuji-windows-x86_64", "x86_64-pc-windows-gnullvm"),
    ("kakuji-windows-arm64", "aarch64-pc-windows-gnullvm"),
];

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

fn digest(bytes: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<T> {
    serde_json::from_slice(&fs::read(path)?)
        .map_err(|e| invalid(format!("{}: {e}", path.display())))
}

struct Run {
    repo: String,
    git_ref: String,
    commit: String,
    id: String,
    attempt: u32,
    rust: String,
    inventory: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upload {
    repository: String,
    git_ref: String,
    commit: String,
    run_id: String,
    attempt: u32,
    inventory: String,
    revisions: String,
    artifact_id: u64,
    name: String,
    size: u64,
    sha256: String,
    target: Option<String>,
    executable: Option<Executable>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Executable {
    path: String,
    size: u64,
    sha256: String,
}

impl Upload {
    fn check(
        &self,
        run: &Run,
        revisions: &str,
        name: &str,
        target: Option<&str>,
    ) -> io::Result<()> {
        if self.repository != run.repo
            || self.git_ref != run.git_ref
            || self.commit != run.commit
            || self.run_id != run.id
            || !(1..=run.attempt).contains(&self.attempt)
            || self.inventory != run.inventory
            || self.revisions != revisions
            || self.name != name
            || self.artifact_id == 0
            || self.size == 0
            || !hex(&self.sha256, 64)
            || self.target.as_deref() != target
        {
            return Err(invalid(format!("Inconsistent upload for {name}")));
        }
        match (&self.executable, target) {
            (None, None) => Ok(()),
            (Some(exe), Some(target)) => {
                let bin = if target.contains("-windows-") {
                    "kakuji.exe"
                } else {
                    "kakuji"
                };
                if exe.path != format!("{}/{bin}", name.trim_end_matches(".zip"))
                    || exe.size == 0
                    || !hex(&exe.sha256, 64)
                {
                    return Err(invalid(format!("Invalid executable for {name}")));
                }
                Ok(())
            }
            _ => Err(invalid(format!(
                "Unexpected or missing executable for {name}"
            ))),
        }
    }
}

struct Guest {
    tree: tree::SourceTree,
    mingw: String,
    wland: &'static str,
    version: String,
    release: String,
    format: String,
    inputs: BTreeMap<String, String>,
    config: String,
    revisions: String,
}

// wland is a separate checkout, so the source tree has no gitlink for it.
// The build verifies this notice against the checkout and the npm package.
fn wland_commit() -> io::Result<&'static str> {
    let mut commits = include_str!("../../../assets/gui/NOTICE")
        .lines()
        .filter_map(|line| line.strip_prefix("https://github.com/pithings/wland/tree/"));
    match (commits.next(), commits.next()) {
        (Some(id), None) if hex(id, 40) => Ok(id),
        _ => Err(invalid("Expected one wland commit in assets/gui/NOTICE")),
    }
}

fn line(dir: &Path, name: &str) -> io::Result<String> {
    let value = fs::read_to_string(dir.join(name))?;
    let line = value.strip_suffix('\n').unwrap_or(&value);
    if line.is_empty() || line.chars().any(char::is_control) {
        return Err(invalid(format!("Invalid {name}")));
    }
    Ok(line.to_owned())
}

impl Guest {
    fn load(dir: &Path, run: &Run) -> io::Result<Self> {
        let tree: tree::SourceTree = read_json(&dir.join("tree.json"))?;
        if tree.commit != run.commit
            || !hex(&tree.commit, 40)
            || !hex(&tree.sha256, 64)
            || tree.submodules.len() != 3
        {
            return Err(invalid("Unexpected source tree"));
        }
        // REVISIONS is shipped both in the source and each ZIP. Check the
        // gitlinks that actually contributed to the committed tree fingerprint.
        let mut expected = format!("Kakuji {}\n", tree.commit);
        for (label, path) in [
            ("Linux", "kernel/linux"),
            ("Graviola", "third-party/graviola"),
            ("crosvm", "third-party/crosvm"),
        ] {
            let module = tree
                .submodules
                .iter()
                .find(|m| m.path == Path::new(path))
                .ok_or_else(|| invalid(format!("Missing gitlink {path}")))?;
            if !hex(&module.commit, 40) || !hex(&module.tree_sha256, 64) {
                return Err(invalid(format!("Invalid gitlink {path}")));
            }
            expected.push_str(&format!("{label} {}\n", module.commit));
        }
        let revisions = fs::read_to_string(dir.join("REVISIONS"))?;
        let wland = wland_commit()?;
        let mingw = revisions
            .strip_prefix(&expected)
            .and_then(|s| s.strip_prefix("MinGW-w64 "))
            .and_then(|s| s.strip_suffix(&format!("\nwland {wland}\n")))
            .filter(|id| hex(id, 40))
            .ok_or_else(|| invalid("Mismatched REVISIONS"))?
            .to_owned();

        let inventory = fs::read_to_string(dir.join("guest.sha256"))?;
        if digest(&inventory) != run.inventory {
            return Err(invalid("Guest inventory digest mismatch"));
        }
        let mut inputs = BTreeMap::new();
        for line in inventory.lines() {
            let (hash, name) = line
                .split_once("  ")
                .ok_or_else(|| invalid("Invalid guest checksum"))?;
            if !hex(hash, 64) || inputs.insert(name.to_owned(), hash.to_owned()).is_some() {
                return Err(invalid(format!("Invalid or duplicate checksum for {name}")));
            }
        }
        for name in ["kernel.release", "format"] {
            if inputs.get(name) != Some(&digest(fs::read(dir.join(name))?)) {
                return Err(invalid(format!("Unverified {name}")));
            }
        }
        inputs.remove("kernel.release");
        let config = inputs
            .remove("linux.config")
            .ok_or_else(|| invalid("Missing kernel configuration"))?;
        if !inputs.keys().map(String::as_str).eq([
            "board-el2.dtb",
            "board-kvm-v2.dtb",
            "board-kvm-v3.dtb",
            "board.dtb",
            "format",
            "guest-init",
            "kakuji-display",
            "kernel.rs",
            "linux.bin",
            "observation.rs",
            "operands.bin",
            "sites.bin",
        ]) {
            return Err(invalid("Unexpected set of guest inputs"));
        }
        Ok(Self {
            tree,
            mingw,
            wland,
            version: line(dir, "version")?,
            release: line(dir, "kernel.release")?,
            format: line(dir, "format")?,
            inputs,
            config,
            revisions: digest(revisions),
        })
    }
}

fn collect(run: &Run, metadata: &Path, platforms: &Path, out: &Path) -> io::Result<()> {
    let guest = Guest::load(metadata, run)?;
    if fs::read_dir(platforms)?.count() != TARGETS.len() {
        return Err(invalid("Expected exactly five platform reports"));
    }
    let mut uploads = Vec::new();
    for (asset, target) in TARGETS {
        let upload: Upload = read_json(
            &platforms
                .join(format!("platform-{asset}"))
                .join("result.json"),
        )?;
        upload.check(run, &guest.revisions, &format!("{asset}.zip"), Some(target))?;
        uploads.push(upload);
    }
    let source: Upload = read_json(&metadata.join("source.json"))?;
    source.check(run, &guest.revisions, SOURCE, None)?;
    uploads.push(source);

    let mut sums = String::new();
    let mut seen = BTreeSet::new();
    let mut ids = Vec::new();
    for upload in &uploads {
        if !seen.insert(upload.artifact_id) {
            return Err(invalid(format!("Reused artifact ID for {}", upload.name)));
        }
        ids.push(upload.artifact_id.to_string());
        sums.push_str(&format!("{}  {}\n", upload.sha256, upload.name));
    }
    let yaml = manifest::render(run, &guest, &uploads, &sums)?;
    let mut subjects = format!(
        "{sums}{}  SHA256SUMS\n{}  {MANIFEST}\n",
        digest(&sums),
        digest(&yaml)
    );
    for exe in uploads.iter().filter_map(|u| u.executable.as_ref()) {
        subjects.push_str(&format!("{}  {}\n", exe.sha256, exe.path));
    }
    fs::write(out.join("SHA256SUMS"), sums)?;
    fs::write(out.join(MANIFEST), yaml)?;
    fs::write(out.join("subjects.sha256"), subjects)?;
    fs::write(out.join("artifact-ids"), ids.join(","))?;
    Ok(())
}

fn main() -> io::Result<()> {
    match env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [command] if command == "fingerprint" => {
            println!("{}", tree::fingerprint(Path::new("."))?.sha256)
        }
        [command] if command == "tree" => println!(
            "{}",
            serde_json::to_string(&tree::fingerprint(Path::new("."))?)?
        ),
        [command, metadata, platforms, out] if command == "collect" => {
            let var = |key| env::var(key).map_err(|e| invalid(format!("{key}: {e}")));
            let run = Run {
                repo: var("GITHUB_REPOSITORY")?,
                git_ref: var("GITHUB_REF")?,
                commit: var("GITHUB_SHA")?,
                id: var("GITHUB_RUN_ID")?,
                attempt: var("GITHUB_RUN_ATTEMPT")?.parse().map_err(invalid)?,
                rust: var("RUST_VERSION")?,
                inventory: var("GUEST_SHA256")?,
            };
            collect(
                &run,
                Path::new(metadata),
                Path::new(platforms),
                Path::new(out),
            )?;
        }
        _ => {
            return Err(invalid(
                "Expected fingerprint, tree or collect METADATA PLATFORMS OUTPUT",
            ));
        }
    }
    Ok(())
}
