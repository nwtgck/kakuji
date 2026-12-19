use crate::image::{ImageError, ImageResult};
mod catalog;
mod challenge;
mod client;
mod reference;
mod transfer;
pub(crate) use catalog::LocalImage;
pub(crate) use transfer::Selection;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::sha256::Sha256;
use anyhow::Context as _;

pub(crate) use reference::ImageReference;

pub(crate) struct ImageStore {
    directory: PathBuf,
}

impl ImageStore {
    pub(crate) fn build_base(&self, name: &ImageReference) -> ImageResult<super::BuildImage> {
        let (source, manifest, prepared) = {
            // Snapshot both descriptors under the normal tag publication lock.
            let _lock = self.lock()?;
            let (source, manifest) = transfer::open_archive(&self.archive(name))?;
            (source, manifest, fs::File::open(self.path(name))?)
        };
        super::BuildImage::from_base(source, manifest, prepared)
    }

    pub(crate) fn open() -> ImageResult<Self> {
        Ok(Self {
            directory: crate::host::data_dir::persistent()
                .map_err(ImageError::Host)?
                .join("images"),
        })
    }

    pub(crate) fn path(&self, reference: &ImageReference) -> PathBuf {
        let key = Sha256::hex(reference.to_string().as_bytes());
        self.directory.join(format!("{key}.kakuji"))
    }

    pub(crate) fn pull(
        &self,
        executable: &Path,
        reference: &ImageReference,
        progress: &mut dyn Write,
    ) -> ImageResult<String> {
        self.pull_from(
            executable,
            reference,
            &client::Registry::new(reference)?,
            progress,
        )
    }

    fn pull_from(
        &self,
        executable: &Path,
        reference: &ImageReference,
        registry: &client::Registry,
        progress: &mut dyn Write,
    ) -> ImageResult<String> {
        fs::create_dir_all(&self.directory)
            .with_context(|| format!("Creating {}", self.directory.display()))
            .map_err(ImageError::Anyhow)?;
        let mut staged = crate::host::staged::StagedFile::new_in(&self.directory)
            .context("Creating a temporary image archive")
            .map_err(ImageError::Anyhow)?;
        let _ = writeln!(progress, "Pulling {reference}");
        let digest = registry.download(reference, staged.file(), progress)?;
        // Prepare once on pull so later runs can read file ranges directly.
        let _ = writeln!(progress, "Preparing image {reference}");
        self.install(executable, reference, staged)?;
        Ok(digest)
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    mod local;

    use crate::diagnostic::ensure;
    use std::io::Seek as _;
    use std::process::{Command, Stdio};

    use super::*;

    #[test]
    #[ignore = "requires alpine.tar and KAKUJI_TEST_CLI pointing to the built binary"]
    fn pulls_and_runs_a_local_registry_image() -> anyhow::Result<()> {
        let (image, executable) = crate::host::environment::registry_test_paths()?;
        local::with_registry(&image, |registry| check_image(registry, executable))
    }

    fn check_image(registry: client::Registry, executable: PathBuf) -> anyhow::Result<()> {
        let reference = "alpine:3".parse::<ImageReference>()?;
        let data = tempfile::tempdir()?;
        let directory = data.path().join("kakuji/images");
        let store = ImageStore {
            directory: directory.clone(),
        };
        // An explicit pull must replace a stale image without trying to load it.
        fs::create_dir_all(&directory)?;
        fs::write(store.path(&reference), b"KAKUJI\0\x01")?;
        let mut progress = Vec::new();
        let digest = store.pull_from(&executable, &reference, &registry, &mut progress)?;
        let progress = String::from_utf8(progress)?;
        assert!(progress.starts_with("Pulling docker.io/library/alpine:3\n"));
        assert!(progress.contains("Downloading layer 1/"));
        assert!(progress.ends_with("Preparing image docker.io/library/alpine:3\n"));
        assert!(store.archive(&reference).is_file());

        let run = |arguments: &[&str], input: Stdio| {
            let mut command = Command::new(&executable);
            crate::host::environment::set_test_data_home(&mut command, data.path());
            command.args(arguments).stdin(input).output()
        };
        let pinned = format!("alpine@{digest}");
        store.pull_from(
            &executable,
            &pinned.parse()?,
            &registry,
            &mut std::io::sink(),
        )?;
        let shown = run(
            &["container", "images", "--digests", "alpine"],
            Stdio::null(),
        )?;
        assert!(shown.status.success());
        assert_eq!(String::from_utf8(shown.stdout)?.matches(&digest).count(), 2);
        let removed = run(&["cont", "rmi", &pinned], Stdio::null())?;
        assert!(removed.status.success());
        assert_eq!(
            String::from_utf8(removed.stdout)?,
            format!("Untagged: {pinned}\n")
        );
        let transfer = run(&["cont", "save", "alpine:3"], Stdio::null())?;
        ensure!(
            transfer.status.success(),
            "{}",
            String::from_utf8_lossy(&transfer.stderr)
        );
        let mut exported_tar = tempfile::tempfile()?;
        exported_tar.write_all(&transfer.stdout)?;
        exported_tar.rewind()?;
        let restored = run(&["cont", "load", "-q"], Stdio::from(exported_tar))?;
        ensure!(
            restored.status.success(),
            "{}",
            String::from_utf8_lossy(&restored.stderr)
        );
        assert_eq!(restored.stdout, b"Loaded image: alpine:3\n");
        let loaded = run(
            &["container", "images", "--digests", "alpine"],
            Stdio::null(),
        )?;
        let listed = String::from_utf8(loaded.stdout)?;
        assert!(loaded.status.success() && !listed.contains(&digest) && listed.contains("<none>"));
        let stored = fs::read(store.path(&reference))?;
        let output = run(
            &["prepare", "--image", "alpine:3", "--pull=never"],
            Stdio::null(),
        )?;
        ensure!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        ensure!(
            output.stdout == stored,
            "Redirected image differs from the stored image"
        );

        let exported = data.path().join("export.kakuji");
        let filename = exported.to_str().context("Expected a UTF-8 test path")?;
        let output = run(
            &[
                "prepare",
                "--image",
                "docker.io/library/alpine:3",
                "--pull=never",
                "-o",
                filename,
            ],
            Stdio::null(),
        )?;
        ensure!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty());
        ensure!(
            fs::read(&exported)? == stored,
            "Exported image differs from the stored image"
        );
        let output = run(&["run", filename, "--", "echo", "exported"], Stdio::null())?;
        ensure!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"exported\n");

        let stale = "alpine:stale".parse::<ImageReference>()?;
        fs::write(store.path(&stale), b"KAKUJI\0\x01")?;
        let output = run(
            &[
                "prepare",
                "--image",
                "alpine:stale",
                "--pull=never",
                "-o",
                filename,
            ],
            Stdio::null(),
        )?;
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("Unsupported Kakuji image format")
        );
        ensure!(
            fs::read(&exported)? == stored,
            "Failed export replaced the output file"
        );
        fs::remove_file(store.path(&stale))?;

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

        // Kakuji's run command reads the same image with its own stdin and CPU settings.
        let mut input = tempfile::tempfile()?;
        input.write_all(b"shared\n")?;
        input.rewind()?;
        let output = run(
            &[
                "run",
                "--image",
                "--pull",
                "never",
                "--no-tty",
                "--memory",
                "256M",
                "docker.io/library/alpine:3",
                "--",
                "cat",
            ],
            Stdio::from(input),
        )?;
        ensure!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"shared\n");
        assert!(store.archive(&reference).is_file());

        let output = run(
            &["run", "--image", "--pull=never", "alpine:absent"],
            Stdio::null(),
        )?;
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("Image is not stored locally"));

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

        // A second registry can publish the same repository and tag. It must
        // have its own store entry, shared across both CLI surfaces.
        let other = "mirror.example:5000/library/alpine:3";
        let mirror = other.parse()?;
        let output = run(&["run", "--image", "--pull=never", other], Stdio::null())?;
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("Image is not stored locally"));
        let mut progress = Vec::new();
        store.pull_from(&executable, &mirror, &registry, &mut progress)?;
        assert!(String::from_utf8(progress)?.starts_with(&format!("Pulling {other}\n")));
        assert!(store.archive(&mirror).is_file());
        fs::remove_file(store.path(&reference))?;
        for command in [
            ["cont", "run", "--pull=never", other, "echo", "mirror"],
            ["run", "--image", "--pull=never", other, "echo", "mirror"],
        ] {
            let output = run(&command, Stdio::null())?;
            ensure!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(output.stdout, b"mirror\n");
        }
        let output = run(
            &["prepare", "--image", "--pull=never", other],
            Stdio::null(),
        )?;
        assert!(output.status.success());
        ensure!(
            output.stdout == fs::read(store.path(&mirror))?,
            "Exported the wrong registry image"
        );
        Ok(())
    }
}
