use crate::{Guest, Run, Upload, digest};
use std::io;

// Dynamic scalars are always quoted. A branch name must never add YAML keys
// or change the verification commands, even on a fork.
fn quoted(s: &str) -> io::Result<String> {
    Ok(serde_json::to_string(s)?
        .replace('\u{85}', "\\u0085")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029"))
}

pub(super) fn render(
    run: &Run,
    guest: &Guest,
    uploads: &[Upload],
    sums: &str,
) -> io::Result<String> {
    let tag = run
        .git_ref
        .strip_prefix("refs/tags/")
        .map(quoted)
        .transpose()?;
    let mut yaml = format!(
        r#"schema_version: 1
kind: kakuji_release_integrity
version: {}
release_tag: {}
source:
  repository: {}
  ref: {}
  commit: "{}"
  wland_commit: "{}"
  tree_fingerprint:
    algorithm: sha256
    scheme: kakuji-git-tree-sha256-v1
    value: "{}"
    reproduce: |
      # Run from a reviewed checkout of the expected commit with submodules.
      cargo run --release --locked --manifest-path tools/release-integrity/Cargo.toml -- fingerprint
  submodules:
"#,
        quoted(&guest.version)?,
        tag.as_deref().unwrap_or("null"),
        quoted(&format!("https://github.com/{}", run.repo))?,
        quoted(&run.git_ref)?,
        run.commit,
        guest.wland,
        guest.tree.sha256
    );
    for module in &guest.tree.submodules {
        yaml.push_str(&format!(
            r#"    - path: {}
      commit: "{}"
      tree_sha256: "{}"
"#,
            module.path.display(),
            module.commit,
            module.tree_sha256
        ));
    }
    yaml.push_str(&format!(
        r#"build:
  workflow: .github/workflows/build.yml
  run_id: {}
  attempt: {}
  toolchain:
    rust: {}
    mingw_w64_commit: "{}"
guest:
  architecture: aarch64
  format: {}
  linux:
    release: {}
    source: kernel/linux
    config_path: kakuji/kernel/.config
    config_sha256: "{}"
  inputs_sha256:
"#,
        quoted(&run.id)?,
        run.attempt,
        quoted(&run.rust)?,
        guest.mingw,
        quoted(&guest.format)?,
        quoted(&guest.release)?,
        guest.config
    ));
    for (name, hash) in &guest.inputs {
        yaml.push_str(&format!("    {name}: \"{hash}\"\n"));
    }
    yaml.push_str("artifacts:\n");
    for file in uploads {
        yaml.push_str(&format!("  - name: {}\n", file.name));
        if let Some(target) = &file.target {
            yaml.push_str(&format!("    target: {target}\n"));
        }
        yaml.push_str(&format!(
            "    size: {}\n    sha256: \"{}\"\n",
            file.size, file.sha256
        ));
        if let Some(exe) = &file.executable {
            yaml.push_str(&format!(
                r#"    corresponding_source: kakuji-source-with-linux.tar.gz
    executable:
      path: {}
      size: {}
      sha256: "{}"
"#,
                exe.path, exe.size, exe.sha256
            ));
        }
    }
    let checksum = digest(sums);
    yaml.push_str(&format!(
        r#"  - name: SHA256SUMS
    size: {}
    sha256: "{checksum}"
verification:
  attestation: |
    # For signed builds from nwtgck/kakuji only. Manual runs do not sign artifacts.
    gh attestation verify kakuji-release-integrity.yaml \
      --repo nwtgck/kakuji \
      --signer-workflow nwtgck/kakuji/.github/workflows/build.yml \
      --source-ref "${{EXPECTED_REF:?}}" --source-digest "${{EXPECTED_COMMIT:?}}" \
      --deny-self-hosted-runners
  artifacts: |
    # Only use the digest and commands from the authenticated manifest.
    printf '%s  SHA256SUMS\n' '{checksum}' | sha256sum --strict --check - &&
      sha256sum --strict --check SHA256SUMS
  linux_config: |
    # Require the exact config digest from the authenticated manifest.
    set -o pipefail
    tar -xOzf kakuji-source-with-linux.tar.gz kakuji/kernel/.config |
      sha256sum | grep -Fx '{}  -'
"#,
        sums.len(),
        guest.config
    ));
    Ok(yaml)
}
