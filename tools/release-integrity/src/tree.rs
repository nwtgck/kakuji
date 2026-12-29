//! kakuji-git-tree-sha256-v1. See docs/distribution/attestation.md.
//! Paths and link targets are raw Git bytes. Never follow a tracked symlink.
use crate::{hex, invalid};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SourceTree {
    pub commit: String,
    pub sha256: String,
    pub submodules: Vec<Submodule>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Submodule {
    pub path: PathBuf,
    pub commit: String,
    pub tree_sha256: String,
}

fn git(repo: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(repo)
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1");
    cmd
}

fn head(repo: &Path) -> io::Result<String> {
    let out = git(repo)
        .args(["rev-parse", "--verify", "HEAD^{commit}"])
        .output()?;
    let commit = std::str::from_utf8(&out.stdout).map_err(invalid)?.trim();
    if !out.status.success() || !hex(commit, 40) {
        return Err(invalid(format!("Cannot read HEAD in {}", repo.display())));
    }
    Ok(commit.to_owned())
}

pub(super) fn fingerprint(repo: &Path) -> io::Result<SourceTree> {
    let prefix = git(repo).args(["rev-parse", "--show-prefix"]).output()?;
    if !prefix.status.success() || prefix.stdout != b"\n" {
        return Err(invalid(
            "Run the fingerprint tool at the Git repository root",
        ));
    }
    let commit = head(repo)?;
    walk(repo, &commit, true)
}

fn walk(repo: &Path, commit: &str, expand_links: bool) -> io::Result<SourceTree> {
    let tree = git(repo)
        .args(["ls-tree", "-rz", "--full-tree", commit])
        .output()?;
    if !tree.status.success() {
        return Err(invalid(format!(
            "Cannot read tree {commit} in {}",
            repo.display()
        )));
    }
    // Use one process for all blobs in a repository, including large Linux trees.
    let mut batch = git(repo)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let result = records(
        repo,
        commit,
        expand_links,
        &tree.stdout,
        batch.stdin.take().unwrap(),
        BufReader::new(batch.stdout.take().unwrap()),
    );
    let status = batch.wait()?;
    let tree = result?;
    if !status.success() {
        return Err(invalid("git cat-file failed"));
    }
    Ok(tree)
}

fn records(
    repo: &Path,
    commit: &str,
    expand_links: bool,
    listing: &[u8],
    mut input: impl Write,
    mut output: impl BufRead,
) -> io::Result<SourceTree> {
    let mut hash = Sha256::new();
    let mut submodules = Vec::new();
    let mut header = String::new();
    for entry in listing.split_inclusive(|&b| b == 0) {
        let record = entry
            .strip_suffix(&[0])
            .ok_or_else(|| invalid("Unterminated Git record"))?;
        let tab = record
            .iter()
            .position(|&b| b == b'\t')
            .ok_or_else(|| invalid("Missing Git path"))?;
        let mut fields = std::str::from_utf8(&record[..tab])
            .map_err(invalid)?
            .split(' ');
        let (Some(mode), Some(kind), Some(id), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(invalid("Invalid Git tree record"));
        };
        let path = &record[tab + 1..];
        if path.is_empty() || !hex(id, 40) {
            return Err(invalid("Invalid Git path or object ID"));
        }
        let digest = match (mode, kind) {
            ("100644" | "100755" | "120000", "blob") => {
                writeln!(input, "{id}")?;
                header.clear();
                output.read_line(&mut header)?;
                let size = header
                    .strip_prefix(id)
                    .and_then(|s| s.strip_prefix(" blob "))
                    .and_then(|s| s.strip_suffix('\n'))
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or_else(|| invalid(format!("Missing or invalid Git blob {id}")))?;
                let mut blob = Sha256::new();
                let copied = io::copy(&mut output.by_ref().take(size), &mut blob)?;
                let mut delimiter = [0];
                output.read_exact(&mut delimiter)?;
                if copied != size || delimiter != [b'\n'] {
                    return Err(invalid(format!("Truncated Git blob {id}")));
                }
                format!("{:x}", blob.finalize())
            }
            // Kakuji does not fetch or build dependencies of submodules.
            // Bind their pinned object IDs without consulting local checkouts.
            ("160000", "commit") if !expand_links => crate::digest(id),
            ("160000", "commit") => {
                let path = PathBuf::from(OsStr::from_bytes(path));
                let dir = repo.join(&path);
                // CI populates a bare object store for Linux. A checkout must
                // actually be at the gitlink revision, even if it has the object.
                if dir.is_symlink() || !dir.is_dir() {
                    return Err(invalid(format!("Missing submodule {}", dir.display())));
                }
                let matches = if dir.join(".git").exists() {
                    head(&dir)? == id
                } else {
                    let bare = git(&dir)
                        .args(["rev-parse", "--is-bare-repository"])
                        .output()?;
                    bare.status.success() && bare.stdout == b"true\n"
                };
                if !matches {
                    return Err(invalid(format!(
                        "Missing or mismatched submodule {}",
                        dir.display()
                    )));
                }
                let nested = walk(&dir, id, false)?;
                submodules.push(Submodule {
                    path,
                    commit: id.to_owned(),
                    tree_sha256: nested.sha256.clone(),
                });
                nested.sha256
            }
            _ => return Err(invalid(format!("Unknown Git mode {mode} or type {kind}"))),
        };
        for part in [mode.as_bytes(), path, digest.as_bytes()] {
            hash.update(part);
            hash.update([0]);
        }
    }
    Ok(SourceTree {
        commit: commit.to_owned(),
        sha256: format!("{:x}", hash.finalize()),
        submodules,
    })
}
