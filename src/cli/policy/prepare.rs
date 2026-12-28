use super::commands::{PrepareHostPolicy, PrepareSourceHostPolicy};
use crate::cli::policy::{DescribeHostPolicy, HostOperation, HostPolicyReport, display, path};
#[cfg(windows)]
use crate::host::policy::FileCreateHostPolicy;
#[cfg(unix)]
use crate::host::policy::FileReplaceHostPolicy;
use crate::host::policy::{ArchiveReadHostPolicy, ArchiveWriteHostPolicy, FileReadHostPolicy};
use serde_json::json;
use std::io::{self, Write};
use std::path::PathBuf;

impl PrepareSourceHostPolicy {
    pub(in crate::cli) fn local(source: Option<PathBuf>) -> Self {
        Self::Archive(match source {
            Some(path) if path.as_os_str() != "-" => {
                ArchiveReadHostPolicy::File(FileReadHostPolicy::new(path))
            }
            _ => ArchiveReadHostPolicy::Stdin,
        })
    }
}

impl PrepareHostPolicy {
    pub(in crate::cli) fn new(
        input: PrepareSourceHostPolicy,
        output: Option<PathBuf>,
    ) -> io::Result<Self> {
        // Unlike container save, -o - names an actual file.
        let output = match output {
            None => ArchiveWriteHostPolicy::Stdout,
            #[cfg(unix)]
            Some(path) => ArchiveWriteHostPolicy::Replace(FileReplaceHostPolicy::new(path)?),
            #[cfg(windows)]
            Some(path) => ArchiveWriteHostPolicy::CreateNew(FileCreateHostPolicy::new(path)),
        };
        Ok(Self { input, output })
    }
}

impl DescribeHostPolicy for PrepareHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        let Self { input, output } = self;
        match input {
            PrepareSourceHostPolicy::Archive(ArchiveReadHostPolicy::Stdin) => report.add(
                HostOperation::IMAGE_STDIN.at(
                    json!({"stream": "stdin", "staging": "temporary"}),
                    "tar input",
                    "prepare",
                ),
                format_args!("Read a tar archive from stdin into private temporary storage."),
            )?,
            PrepareSourceHostPolicy::Archive(ArchiveReadHostPolicy::File(input)) => {
                let file = input.path();
                report.add(
                    HostOperation::IMAGE_READ.at(json!({"path": path(file)}), "SOURCE", "prepare"),
                    format_args!("Read {} as a tar archive.", display(file)),
                )?;
                super::storage::unpack(report)?;
            }
            #[cfg(unix)]
            PrepareSourceHostPolicy::Stored(image) => {
                report.data_directory()?;
                image.describe(report)?;
            }
        }
        if matches!(input, PrepareSourceHostPolicy::Archive(_)) {
            report.add(
                HostOperation::IMAGE_PREPARE.at(
                    json!({"storage": "temporary"}),
                    "tar input",
                    "prepare",
                ),
                format_args!("Prepare the archive using a temporary file."),
            )?;
        }
        #[cfg(unix)]
        super::runtime::worker(report, "prepare")?;
        let file = match output {
            ArchiveWriteHostPolicy::Stdout => {
                #[cfg(unix)]
                report.exclusive_stdout("default output", "prepare")?;
                return report.add(
                    HostOperation::IMAGE_STDOUT.at(
                        json!({"stream": "stdout", "exclusive": true}),
                        "default output",
                        "prepare",
                    ),
                    format_args!("Reserve stdout for the prepared image."),
                );
            }
            #[cfg(unix)]
            ArchiveWriteHostPolicy::Replace(file) => file.path(),
            #[cfg(windows)]
            ArchiveWriteHostPolicy::CreateNew(file) => file.path(),
        };
        #[cfg(unix)]
        let rule = "replacing any existing output";
        #[cfg(windows)]
        let rule = "failing if the output exists";
        report.add(
            HostOperation::IMAGE_PUBLISH.at(
                json!({
                    "path": path(file), "staging": "same_directory", "replace": cfg!(unix),
                }),
                "--output",
                "prepare",
            ),
            format_args!(
                "Stage a file beside {} and publish it on success, {rule}.",
                display(file)
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ArchiveReadHostPolicy, ArchiveWriteHostPolicy, PrepareHostPolicy, PrepareSourceHostPolicy,
    };

    #[test]
    fn dash_selects_stdin_as_input_but_a_file_as_output() {
        let host_policy = PrepareHostPolicy::new(
            PrepareSourceHostPolicy::local(Some("-".into())),
            Some("-".into()),
        )
        .unwrap();
        assert!(matches!(
            host_policy.input,
            PrepareSourceHostPolicy::Archive(ArchiveReadHostPolicy::Stdin)
        ));
        #[cfg(unix)]
        assert!(
            matches!(host_policy.output, ArchiveWriteHostPolicy::Replace(file) if file.path().as_os_str() == "-")
        );
        #[cfg(windows)]
        assert!(
            matches!(host_policy.output, ArchiveWriteHostPolicy::CreateNew(file) if file.path().as_os_str() == "-")
        );
        let defaults = PrepareHostPolicy::new(PrepareSourceHostPolicy::local(None), None).unwrap();
        assert!(matches!(
            defaults.input,
            PrepareSourceHostPolicy::Archive(ArchiveReadHostPolicy::Stdin)
        ));
        assert!(matches!(defaults.output, ArchiveWriteHostPolicy::Stdout));
    }
}
