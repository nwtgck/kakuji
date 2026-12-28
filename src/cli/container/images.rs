use std::io::{self, Write};
use std::process::ExitCode;

use clap::Args;

use crate::cli::CliResult;
use crate::cli::policy::{CliCommand, CommandRequest, ExecutionPermit};
use crate::host::policy::images::ImageCatalogReadHostPolicy;
use crate::image::registry::{self, ImageSelector, LocalImage};

#[derive(Args)]
pub(super) struct ImagesArgs {
    /// Filter by repository or a single tag.
    #[arg(value_name = "REPOSITORY[:TAG]")]
    reference: Option<ImageSelector>,
    /// Only show image IDs.
    #[arg(short, long)]
    quiet: bool,
    /// Show full image IDs.
    #[arg(long)]
    no_trunc: bool,
    /// Show registry digests when available.
    #[arg(long)]
    digests: bool,
}

fn image_id(image: &LocalImage, full: bool) -> String {
    if full {
        format!("sha256:{}", image.id)
    } else {
        image.id[..12].to_owned()
    }
}

fn date(created: Option<&str>) -> &str {
    // The config is untrusted. Only print the date portion of a timestamp.
    created
        .and_then(|s| s.get(..10))
        .filter(|s| {
            s.bytes().enumerate().all(|(i, b)| match i {
                4 | 7 => b == b'-',
                _ => b.is_ascii_digit(),
            })
        })
        .unwrap_or("<unknown>")
}

fn size(bytes: u64) -> String {
    for (unit, multiple) in [("GB", 1_000_000_000), ("MB", 1_000_000), ("kB", 1_000)] {
        if bytes >= multiple {
            return format!("{:.2}{unit}", bytes as f64 / multiple as f64);
        }
    }
    format!("{bytes}B")
}

impl CliCommand for ImagesArgs {
    const NAME: &'static str = "container images";
    type HostPolicy = ImageCatalogReadHostPolicy;
    type Input = Self;

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        // Filters and formatting only affect the output of a full catalog read.
        let host_policy = ImageCatalogReadHostPolicy;
        Ok(CommandRequest {
            host_policy,
            input: self,
        })
    }

    fn execute(
        _execution: ExecutionPermit,
        host_policy: Self::HostPolicy,
        args: Self::Input,
    ) -> CliResult<ExitCode> {
        let ImagesArgs {
            reference,
            quiet,
            no_trunc,
            digests,
        } = args;
        let (images, unknown) = registry::list(host_policy, reference.as_ref())?;
        if unknown > 0 && !quiet {
            eprintln!(
                "{unknown} prepared-only image(s) have no stored name or ID. Pull or load them again to list them."
            );
        }
        let mut out = io::stdout().lock();
        if quiet {
            for image in images {
                writeln!(out, "{}", image_id(&image, no_trunc))?;
            }
            return Ok(ExitCode::SUCCESS);
        }
        let repository = images
            .iter()
            .map(|m| m.repository.len())
            .max()
            .unwrap_or(0)
            .max("REPOSITORY".len());
        let tag = images
            .iter()
            .filter_map(|m| m.tag.as_ref().map(String::len))
            .max()
            .unwrap_or(0)
            .max(6);
        let id = if no_trunc { 71 } else { 12 };
        let mut row = |name: &str,
                       label: &str,
                       digest: &str,
                       hash: &str,
                       created: &str,
                       size: &str|
         -> io::Result<()> {
            write!(out, "{name:<repository$}   {label:<tag$}   ")?;
            if digests {
                write!(out, "{digest:<71}   ")?;
            }
            writeln!(out, "{hash:<id$}   {created:<10}   {size}")
        };
        row("REPOSITORY", "TAG", "DIGEST", "IMAGE ID", "CREATED", "SIZE")?;
        for image in images {
            row(
                &image.repository,
                image.tag.as_deref().unwrap_or("<none>"),
                image.digest.as_deref().unwrap_or("<none>"),
                &image_id(&image, no_trunc),
                date(image.created.as_deref()),
                &size(image.size),
            )?;
        }
        Ok(ExitCode::SUCCESS)
    }
}
