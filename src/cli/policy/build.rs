//! Keep literal build arguments out of the host access description. A
//! Dockerfile can select the base registry only once, when expanding FROM.
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde_json::json;

use super::commands::ImageBuildHostPolicy;
use super::images::ImageSource;
use super::runtime::ByteCapacity;
use super::{DescribeHostPolicy, HostOperation, HostPolicyReport, display, path, storage};
use crate::cli::CliResult;
use crate::diagnostic::ensure;
use crate::host::disk::{DEFAULT_DISK, DiskFs};
use crate::host::policy::FileReadHostPolicy;
use crate::host::policy::images::{
    BuildContextReadHostPolicy, BuildStepHostPolicy, DockerfileReadHostPolicy,
    ImageTagPublishHostPolicy, RegistryFetchHostPolicy,
};
use crate::image::registry::ImageReference;

impl BuildContextReadHostPolicy {
    fn describe(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        if let Self::Directory { root, dockerfile } = self {
            // Resolving an explicit -f path needs the filesystem. Describe
            // the exact rule here and leave resolution to the context reader.
            let (preferred, rule) = match dockerfile {
                DockerfileReadHostPolicy::InContext => (
                    json!({"name":"Dockerfile.dockerignore"}),
                    "Prefer Dockerfile.dockerignore over .dockerignore in that directory.",
                ),
                DockerfileReadHostPolicy::File(_) => (
                    json!({"suffix":".dockerignore", "when":"resolved_dockerfile_in_context"}),
                    "If the Dockerfile resolves inside the context, prefer a sibling <filename>.dockerignore when present. Fall back to the context's .dockerignore.",
                ),
                DockerfileReadHostPolicy::Stdin => {
                    (json!(null), "Use the context's .dockerignore if present.")
                }
            };
            report.add(
                HostOperation::BUILD_CONTEXT.at(
                    json!({
                        "path":path(root), "access":"read",
                        "ignore_files":{
                            "scope":"context", "preferred":preferred, "fallback":".dockerignore",
                        },
                    }),
                    "CONTEXT",
                    "build",
                ),
                format_args!(
                    "Read ignore rules and selected COPY sources under {}. {rule}",
                    display(root)
                ),
            )?;
            match dockerfile {
                DockerfileReadHostPolicy::InContext => {
                    return report.add(
                        HostOperation::BUILD_DOCKERFILE.at(
                            json!({"context":path(root),"name":"Dockerfile"}),
                            "CONTEXT",
                            "build",
                        ),
                        format_args!("Read Dockerfile in the selected context."),
                    );
                }
                DockerfileReadHostPolicy::File(file) => {
                    return report.add(
                        HostOperation::BUILD_DOCKERFILE.at(
                            json!({"path":path(file.path())}),
                            "--file",
                            "build",
                        ),
                        format_args!("Read {} as a Dockerfile.", display(file.path())),
                    );
                }
                DockerfileReadHostPolicy::Stdin => {}
            }
        }
        report.add(
            HostOperation::BUILD_DOCKERFILE.at(
                json!({"stream":"stdin"}),
                match self {
                    Self::Stdin => "CONTEXT",
                    Self::Directory { .. } => "--file",
                },
                "build",
            ),
            format_args!("Read the Dockerfile from stdin."),
        )
    }
}

impl ImageBuildHostPolicy {
    pub(in crate::cli) fn new(
        context: PathBuf,
        file: Option<PathBuf>,
        pull: bool,
        images: Vec<ImageReference>,
    ) -> CliResult<Self> {
        let mut tags = Vec::new();
        for image in images {
            let name = image.familiar();
            ensure!(!name.contains('@'), "Expected a tag, not a digest: {name}");
            if !tags.contains(&name) {
                tags.push(name);
            }
        }

        let context_host_policy = if context == Path::new("-") {
            ensure!(
                file.is_none(),
                "Use either -f FILE with a context directory or - for a Dockerfile on stdin"
            );
            BuildContextReadHostPolicy::Stdin
        } else {
            let dockerfile_host_policy = match file {
                Some(path) if path == Path::new("-") => DockerfileReadHostPolicy::Stdin,
                Some(path) => DockerfileReadHostPolicy::File(FileReadHostPolicy::new(path)),
                None => DockerfileReadHostPolicy::InContext,
            };
            BuildContextReadHostPolicy::Directory {
                root: context,
                dockerfile: dockerfile_host_policy,
            }
        };
        let base_host_policy = if pull {
            RegistryFetchHostPolicy::Refresh
        } else {
            RegistryFetchHostPolicy::IfMissing
        };
        Ok(Self {
            context: context_host_policy,
            base: base_host_policy,
            step: BuildStepHostPolicy::Isolated {
                disk_bytes: DEFAULT_DISK,
                disk_fs: DiskFs::default(),
                memory: None,
            },
            publication: ImageTagPublishHostPolicy { tags },
        })
    }
}

impl DescribeHostPolicy for BuildStepHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        // Preview cannot read or parse the Dockerfile to count its RUN steps.
        let Self::Isolated {
            disk_bytes,
            disk_fs,
            memory,
        } = *self;
        report.add(
            HostOperation::BUILD_RUN
                .at(
                    json!({"context_mounted":false, "temporary_files":["image","spool","layer"]}),
                    "RUN",
                    "build_step",
                )
                .when("dockerfile_run"),
            format_args!(
                "Use temporary image, spool and layer files for each RUN step. The build context stays unmounted."
            ),
        )?;
        report.add(
            HostOperation::DISK_TEMPORARY
                .at(
                    storage::temporary_disk_target(disk_bytes, disk_fs),
                    "RUN",
                    "build_step",
                )
                .when("dockerfile_run"),
            format_args!(
                "Use a fresh temporary sparse {} disk ({}) for each RUN step.",
                disk_fs.name(),
                ByteCapacity(disk_bytes)
            ),
        )?;
        report.build_runtime(memory)?;
        report.add(
            HostOperation::STDIO
                .at(
                    json!({"stdin":false, "stdout":"host_stderr", "stderr":"host_stderr", "terminal":"none"}),
                    "RUN",
                    "build_step",
                )
                .when("dockerfile_run"),
            format_args!(
                "Send both stdout and stderr from RUN steps to host stderr."
            ),
        )?;
        report.add(
            HostOperation::NETWORK_OUTBOUND
                .at(
                    json!({"default":"deny", "protocols":[]}),
                    "RUN",
                    "build_step",
                )
                .when("dockerfile_run"),
            format_args!("RUN steps have no outbound network access."),
        )
    }
}

impl DescribeHostPolicy for ImageBuildHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        report.data_directory()?;
        let Self {
            context,
            base,
            step,
            publication,
        } = self;
        context.describe(report)?;
        let reason = match base {
            RegistryFetchHostPolicy::Refresh => "--pull",
            RegistryFetchHostPolicy::IfMissing | RegistryFetchHostPolicy::LocalOnly => "FROM",
        };
        ImageSource::From.describe(report, base, reason)?;
        // registry::base pins both files from one publication,
        // including after an unconditional fetch with --pull.
        report.add(
            HostOperation::STORE_LOOKUP
                .at(
                    json!({
                        "source":"dockerfile_from", "exclude":"scratch",
                        "lock":"shared", "files":["archive","cache"],
                    }),
                    "FROM",
                    "build",
                )
                .when("named_base"),
            format_args!(
                "For a named base image, open its local archive and prepared cache together under a shared lock, even after a pull."
            ),
        )?;
        step.describe_host_policy(report)?;
        report.workers("build_output", "always", " to prepare the built image")?;
        report.add(
            HostOperation::IMAGE_PREPARE.at(
                json!({"workers":["unpack","prepare"],"scratch":true}),
                "container build",
                "prepare",
            ),
            format_args!("Prepare the resulting image using workers and temporary files."),
        )?;
        report.add(
            HostOperation::STORE_PUBLISH.at(
                json!({"tags":publication.tags,"platform":"linux/arm64", "lock":"exclusive"}),
                "--tag",
                "publish",
            ),
            format_args!(
                "Publish the built image under the store lock as {}.",
                publication.tags.join(", ")
            ),
        )
    }
}
