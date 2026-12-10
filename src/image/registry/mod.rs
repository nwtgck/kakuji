mod client;
mod reference;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, ensure};
use sha2::{Digest as _, Sha256};

pub(crate) use reference::ImageReference;

pub(crate) struct ImageStore {
    directory: PathBuf,
}

impl ImageStore {
    pub(crate) fn open() -> anyhow::Result<Self> {
        Ok(Self {
            directory: crate::host::data_dir::persistent()?.join("images"),
        })
    }

    pub(crate) fn path(&self, reference: &ImageReference) -> PathBuf {
        let key = Sha256::digest(reference.to_string().as_bytes());
        self.directory.join(format!("{key:x}.kakuji"))
    }

    pub(crate) fn pull(
        &self,
        executable: &Path,
        reference: &ImageReference,
        progress: &mut dyn Write,
    ) -> anyhow::Result<String> {
        self.pull_from(
            executable,
            reference,
            &client::Registry::docker_hub(),
            progress,
        )
    }

    fn pull_from(
        &self,
        executable: &Path,
        reference: &ImageReference,
        registry: &client::Registry<'_>,
        progress: &mut dyn Write,
    ) -> anyhow::Result<String> {
        fs::create_dir_all(&self.directory)
            .with_context(|| format!("Creating {}", self.directory.display()))?;
        let mut staged = tempfile::NamedTempFile::new_in(&self.directory)
            .context("Creating a temporary image archive")?;
        let _ = writeln!(progress, "Pulling {reference}");
        let digest = registry.download(reference, staged.as_file_mut(), progress)?;
        // Prepare once on pull so later runs can read file ranges directly.
        let _ = writeln!(progress, "Preparing image {reference}");
        let status = crate::host::process::prepare_worker(
            executable,
            Some(staged.path()),
            Some(&self.path(reference)),
        )?;
        ensure!(status == 0, "Image preparation failed with status {status}");
        Ok(digest)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::io::Seek as _;
    use std::process::{Command, Stdio};

    use super::*;

    #[test]
    #[ignore = "set KAKUJI_TEST_REGISTRY and KAKUJI_TEST_CLI to exercise a local registry"]
    fn pulls_and_runs_a_local_registry_image() -> anyhow::Result<()> {
        let Some((endpoint, executable)) = crate::host::environment::test_registry() else {
            return Ok(());
        };
        let registry = client::Registry::local_test(&endpoint);
        let reference = "alpine:3".parse::<ImageReference>()?;
        let data = tempfile::tempdir()?;
        let directory = data.path().join("kakuji/images");
        let store = ImageStore {
            directory: directory.clone(),
        };
        let mut progress = Vec::new();
        store.pull_from(&executable, &reference, &registry, &mut progress)?;
        let progress = String::from_utf8(progress)?;
        assert!(progress.starts_with("Pulling docker.io/library/alpine:3\n"));
        assert!(progress.contains("Downloading layer 1/"));
        assert!(progress.ends_with("Preparing image docker.io/library/alpine:3\n"));
        assert_eq!(fs::read_dir(&directory)?.count(), 1);

        let run = |arguments: &[&str], input: Stdio| {
            let mut command = Command::new(&executable);
            crate::host::environment::set_test_data_home(&mut command, data.path());
            command.args(arguments).stdin(input).output()
        };
        let output = run(
            &[
                "cont",
                "run",
                "--pull=never",
                "alpine:3",
                "sh",
                "-c",
                "printf '%s\\n' prepared",
            ],
            Stdio::null(),
        )?;
        ensure!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"prepared\n");

        for (flags, expected) in [
            (vec!["--pull=never"], &b""[..]),
            (vec!["-i", "--pull=never"], &b"stdin\n"[..]),
        ] {
            let mut input = tempfile::tempfile()?;
            input.write_all(b"stdin\n")?;
            input.rewind()?;
            let args = ["cont", "run"]
                .into_iter()
                .chain(flags)
                .chain(["alpine:3", "cat"])
                .collect::<Vec<_>>();
            let output = run(&args, Stdio::from(input))?;
            ensure!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(output.stdout, expected);
        }

        let output = run(
            &[
                "container",
                "run",
                "--pull=never",
                "alpine:3",
                "test",
                "-t",
                "0",
            ],
            Stdio::null(),
        )?;
        assert_eq!(output.status.code(), Some(1));
        let output = run(
            &[
                "container",
                "run",
                "-t",
                "--pull=never",
                "alpine:3",
                "test",
                "-t",
                "0",
            ],
            Stdio::null(),
        )?;
        ensure!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }
}
