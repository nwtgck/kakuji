//! The image store is shared, but each command selects a specific operation.
//! Only the resolver can turn a missing lookup into a conditional download.
//! Keep the registry client and store handles behind that boundary.
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::commands::ImageExportHostPolicy;
use super::{DescribeHostPolicy, HostOperation, HostPolicyReport, display, path};
use crate::cli::CliResult;
use crate::host::environment::{CURL_ENV, CURL_SWITCH};
use crate::host::policy::images::{
    ImageCatalogReadHostPolicy, ImageImportHostPolicy, ImageRemovalHostPolicy,
    NamedImageHostPolicy, RegistryFetchHostPolicy, StoredArchivesReadHostPolicy,
};
use crate::host::policy::{
    ArchiveReadHostPolicy, ArchiveWriteHostPolicy, FileReadHostPolicy, FileReplaceHostPolicy,
};
use crate::image::registry::{ImageReference, ImageSelector, MAX_OPEN_ARCHIVES};

impl DescribeHostPolicy for NamedImageHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        report.data_directory()?;
        let reason = "image reference";
        ImageSource::Image(&self.reference).describe(report, &self.fetch, reason)?;
        report.add(
            HostOperation::STDOUT_WRITE.at(json!({"content":"image_reference"}), reason, "command"),
            format_args!("Print the image reference to stdout."),
        )
    }
}

impl NamedImageHostPolicy {
    // run and prepare consume the image. Only a standalone pull prints its name.
    pub(in crate::cli) fn describe(
        &self,
        report: &mut HostPolicyReport<impl Write>,
    ) -> io::Result<()> {
        ImageSource::Image(&self.reference).describe(report, &self.fetch, "--pull")
    }
}

impl ImageSelector {
    fn describe(&self) -> Value {
        match self {
            Self::Tag(reference) => json!({"reference": reference.to_string()}),
            Self::Repository(reference) => json!({"repository": reference.qualified_repository()}),
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Tag(reference) => reference.to_string(),
            Self::Repository(reference) => reference.qualified_repository(),
        }
    }
}

// Registry hosts for builds depend on the Dockerfile and ARG expansion.
// Do not read either the file or stdin just to display the policy.
pub(super) enum ImageSource<'a> {
    Image(&'a ImageReference),
    From,
}

impl ImageSource<'_> {
    pub(super) fn describe(
        &self,
        report: &mut HostPolicyReport<impl Write>,
        fetch: &RegistryFetchHostPolicy,
        reason: &'static str,
    ) -> io::Result<()> {
        let (image, label, lookup) = match self {
            Self::Image(image) => (
                json!({"reference": image.to_string()}),
                image.to_string(),
                "always",
            ),
            Self::From => (
                json!({"source": "dockerfile_from", "exclude": "scratch"}),
                "the Dockerfile's base image (except scratch)".into(),
                "named_base",
            ),
        };
        if matches!(
            fetch,
            RegistryFetchHostPolicy::IfMissing | RegistryFetchHostPolicy::LocalOnly
        ) {
            report.add(
                HostOperation::STORE_LOOKUP
                    .at(image.clone(), reason, "command")
                    .when(lookup),
                format_args!("Look up {label} in the local image store."),
            )?;
            report.add(
                HostOperation::STORE_REBUILD_CACHE
                    .at(image.clone(), reason, "prepare")
                    .when("local_archive_needs_preparation"),
                format_args!(
                    "If needed, lock the store and rebuild the cache from its local archive."
                ),
            )?;
            report.add(
                HostOperation::STORE_RECOVER
                    .at(image.clone(), reason, "lookup")
                    .when("interrupted_first_publication"),
                format_args!(
                    "Clear an interrupted first publication marker only if the archive and cache are both absent under lock."
                ),
            )?;
        }
        let (condition, suffix, preparation, purpose) = match fetch {
            RegistryFetchHostPolicy::LocalOnly => {
                let condition = "local_archive_needs_preparation";
                report.workers(
                    "image_prepare",
                    condition,
                    " only for a local cache rebuild",
                )?;
                return report.add(
                    HostOperation::IMAGE_PREPARE
                        .at(json!({"worker": true, "scratch": true}), reason, "prepare")
                        .when(condition),
                    format_args!(
                        "Cache repair can use a worker and temporary files. No registry access."
                    ),
                );
            }
            RegistryFetchHostPolicy::IfMissing => {
                let missing = match self {
                    Self::Image(_) => "image_missing",
                    Self::From => "named_base_missing",
                };
                (
                    missing,
                    " only if missing locally",
                    "fetch_or_cache_rebuild",
                    " only for a download or a local cache rebuild",
                )
            }
            RegistryFetchHostPolicy::Refresh => {
                let purpose = match self {
                    Self::Image(_) => " to prepare the downloaded image",
                    Self::From => " to prepare a named base image (except scratch)",
                };
                (lookup, "", lookup, purpose)
            }
        };
        let mut destination = image.clone();
        let request = match self {
            Self::Image(name) => {
                destination["registry"] = json!(name.endpoint());
                destination["repository"] = json!(name.repository());
                let key = if name.selector().starts_with("sha256:") {
                    "digest"
                } else {
                    "tag"
                };
                destination[key] = json!(name.selector());
                format!("Fetch {label} from https://{}{suffix}.", name.endpoint())
            }
            Self::From => format!(
                "Fetch the base image from the HTTPS registry chosen by FROM{suffix}. FROM scratch skips this step."
            ),
        };
        report.add(
            HostOperation::REGISTRY_PULL
                .at(destination, reason, "fetch")
                .when(condition),
            format_args!("{request}"),
        )?;
        // ureq 3.6 reads these names while constructing its default proxy.
        // The curl child has a separate, explicitly selected environment.
        const UREQ_PROXY_ENV: [&str; 8] = [
            "ALL_PROXY",
            "all_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "NO_PROXY",
            "no_proxy",
        ];
        report.add(
            HostOperation::REGISTRY_DELIVERY
                .at(
                    json!({
                        "protocol": "https", "token": "anonymous_repository_pull",
                        "redirects": "registry_or_token_service", "proxy": "host_settings",
                        "proxy_environment": UREQ_PROXY_ENV, "dns": "host",
                        "transport_environment": CURL_SWITCH,
                    }),
                    reason, "fetch",
                )
                .when(condition),
            format_args!(
                "A fetch may use host DNS, an anonymous token service, HTTPS redirects and a proxy ({}).",
                UREQ_PROXY_ENV.join(", "),
            ),
        )?;
        report.add(
            HostOperation::REGISTRY_CURL
                .at(
                    json!({
                        "program": "curl", "selection": format!("{CURL_SWITCH}=1"), "search": "PATH",
                        "environment": CURL_ENV, "fetch_condition": condition,
                    }),
                    CURL_SWITCH,
                    "fetch",
                )
                .when("fetch_uses_host_curl"),
            format_args!(
                "With {CURL_SWITCH}=1, use the host curl from PATH. It can inherit {}.",
                CURL_ENV.join(", "),
            ),
        )?;
        report.add(
            HostOperation::STORE_PUBLISH.at(image, reason, "publish").when(condition),
            format_args!(
                "On a fetch, stage the archive and prepared image and publish them under the store lock."
            ),
        )?;
        report.workers("image_prepare", preparation, purpose)?;
        report.add(
            HostOperation::IMAGE_PREPARE
                .at(json!({"worker": true, "scratch": true}), reason, "prepare")
                .when(preparation),
            format_args!("Prepare images using a worker and temporary files when needed."),
        )
    }
}

impl ImageImportHostPolicy {
    pub(in crate::cli) fn new(input: Option<PathBuf>) -> Self {
        let source_host_policy = match input {
            Some(path) if path != Path::new("-") => {
                ArchiveReadHostPolicy::File(FileReadHostPolicy::new(path))
            }
            _ => ArchiveReadHostPolicy::Stdin,
        };
        Self {
            source: source_host_policy,
        }
    }
}

impl DescribeHostPolicy for ImageImportHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        report.data_directory()?;
        match &self.source {
            ArchiveReadHostPolicy::File(file) => report.add(
                HostOperation::ARCHIVE_READ.at(
                    json!({"path":path(file.path())}),
                    "--input",
                    "load",
                ),
                format_args!("Read a Docker archive from {}.", display(file.path())),
            )?,
            ArchiveReadHostPolicy::Stdin => report.add(
                HostOperation::ARCHIVE_STDIN.at(
                    json!({"stream":"stdin"}),
                    "standard input",
                    "load",
                ),
                format_args!("Read a Docker archive from stdin."),
            )?,
        }
        report.workers("load", "always", " to load the archive")?;
        report.add(
            HostOperation::IMAGE_PREPARE.at(
                json!({"workers":["unpack","prepare"],"scratch":true}),
                "container load",
                "prepare",
            ),
            format_args!("Unpack and prepare images using workers and temporary files."),
        )?;
        report.add(
            HostOperation::STORE_IMPORT.at(
                json!({"source":"archive_tags","platform":"linux/arm64","lock":"exclusive"}),
                "container load",
                "publish",
            ),
            format_args!(
                "Publish the archive's linux/arm64 tags under the store lock. No registry access."
            ),
        )?;
        report.add(
            HostOperation::STDOUT_WRITE.at(
                json!({"content":"loaded_tags"}),
                "container load",
                "command",
            ),
            format_args!("Print the loaded tags to stdout."),
        )
    }
}

impl ImageExportHostPolicy {
    pub(in crate::cli) fn new(
        images: Vec<ImageSelector>,
        output: Option<PathBuf>,
    ) -> CliResult<Self> {
        let output_host_policy = match output {
            Some(path) if path != Path::new("-") => {
                ArchiveWriteHostPolicy::Replace(FileReplaceHostPolicy::new(path)?)
            }
            _ => ArchiveWriteHostPolicy::Stdout,
        };
        Ok(Self {
            source: StoredArchivesReadHostPolicy { images },
            output: output_host_policy,
        })
    }
}

impl DescribeHostPolicy for ImageExportHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        report.data_directory()?;
        let Self { source, output } = self;
        for image in &source.images {
            let scope = match image {
                ImageSelector::Tag(_) => "the archive for",
                ImageSelector::Repository(_) => "all tagged archives of",
            };
            report.add(
                HostOperation::STORE_EXPORT.at(image.describe(), "IMAGE", "save"),
                format_args!("Open {scope} {} under a shared store lock.", image.label()),
            )?;
        }
        match output {
            ArchiveWriteHostPolicy::Replace(name) => report.add(
                HostOperation::ARCHIVE_PUBLISH.at(
                    json!({"path":path(name.path()),"replace":true,"staging":"same_directory"}),
                    "--output",
                    "save",
                ),
                format_args!(
                    "Stage the tar next to {} and replace the destination on success.",
                    display(name.path())
                ),
            ),
            ArchiveWriteHostPolicy::Stdout => {
                if !matches!(source.images.as_slice(), [ImageSelector::Tag(_)]) {
                    report.add(
                        HostOperation::IMAGE_SPOOL
                            .at(json!({"storage":"temporary", "max_open_archives":MAX_OPEN_ARCHIVES}), "standard output", "save")
                            .when("archives_exceed_open_file_budget"),
                        format_args!(
                            "If more than {MAX_OPEN_ARCHIVES} distinct archives are selected or file descriptors run short, assemble the tar in a temporary file before streaming it."
                        ),
                    )?;
                }
                report.add(
                    HostOperation::STDOUT_WRITE.at(
                        json!({"content":"docker_tar","exclusive":true}),
                        "standard output",
                        "save",
                    ),
                    format_args!("Reserve stdout for the Docker image tar."),
                )?;
                report.exclusive_stdout("standard output", "save")
            }
        }
    }
}

impl DescribeHostPolicy for ImageCatalogReadHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        report.data_directory()?;
        // Filtering applies after the local catalog has been read.
        report.add(
            HostOperation::STORE_LIST.at(
                json!({"catalog":"all", "lock":"shared"}),
                "container images",
                "lookup",
            ),
            format_args!("Read the local image catalog under a shared lock. No registry access."),
        )?;
        report.add(
            HostOperation::STDOUT_WRITE.at(
                json!({"content":"image_list"}),
                "container images",
                "command",
            ),
            format_args!("Print the image list to stdout."),
        )
    }
}

impl DescribeHostPolicy for ImageRemovalHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        report.data_directory()?;
        let Self {
            images,
            all_references,
        } = self;
        report.add(
            HostOperation::STORE_LIST.at(
                json!({"catalog":"all", "lock":"exclusive"}),
                "container rmi",
                "remove",
            ),
            format_args!("Read and lock the local catalog before removing any image references."),
        )?;
        for image in images {
            let request = image.request();
            let multiple = *all_references && image.id_prefix().is_some();
            let scope = if multiple {
                " (all references if this is an image ID)"
            } else {
                ""
            };
            report.add(
                HostOperation::STORE_REMOVE.at(
                    json!({
                        "request": request, "possible_id":image.id_prefix(), "all_references":multiple,
                        "files":["archive","cache","update_marker","empty_repository"],
                    }),
                    if multiple { "--force" } else { "IMAGE" },
                    "remove",
                ),
                format_args!(
                    "Remove {request}{scope}, its local files and any resulting empty repository directory."
                ),
            )?;
        }
        report.add(
            HostOperation::STDOUT_WRITE.at(
                json!({"content":"removed_references"}),
                "container rmi",
                "command",
            ),
            format_args!("Print the changes to stdout."),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ArchiveReadHostPolicy, ArchiveWriteHostPolicy, ImageExportHostPolicy,
        ImageImportHostPolicy, Path, PathBuf,
    };

    #[test]
    fn archive_paths_select_streams_or_one_explicit_file() -> anyhow::Result<()> {
        for path in [None, Some(PathBuf::from("-"))] {
            let import = ImageImportHostPolicy::new(path.clone());
            assert!(matches!(import.source, ArchiveReadHostPolicy::Stdin));
            let export = ImageExportHostPolicy::new(vec!["demo".parse()?], path)?;
            assert!(matches!(export.output, ArchiveWriteHostPolicy::Stdout));
        }

        let name = Path::new("missing-directory/image.tar");
        let import = ImageImportHostPolicy::new(Some(name.to_owned()));
        assert!(matches!(import.source, ArchiveReadHostPolicy::File(file) if file.path() == name));
        let export = ImageExportHostPolicy::new(vec!["demo".parse()?], Some(name.to_owned()))?;
        assert!(
            matches!(export.output, ArchiveWriteHostPolicy::Replace(file) if file.path() == name)
        );

        // Reject an ambiguous final component during selection, before a
        // preview or an execution could treat the preceding name as a file.
        let invalid = Some(PathBuf::from("image.tar/."));
        assert!(ImageExportHostPolicy::new(vec!["demo".parse()?], invalid).is_err());
        Ok(())
    }
}
