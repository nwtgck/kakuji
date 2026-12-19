use crate::cli::CliResult;
use std::io;

use clap::Args;

use super::named_image;
use crate::image::registry::ImageReference;

#[derive(Args)]
pub(super) struct PullArgs {
    /// Public image name with an optional registry, tag or digest.
    #[arg(long, value_name = "NAME")]
    image: ImageReference,
}

pub(super) fn pull(args: PullArgs) -> CliResult<u8> {
    named_image::pull(&args.image, &mut io::stderr())?;
    println!("{}", args.image);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::super::{Cli, Command};

    #[test]
    fn pull_takes_an_explicit_image_name() -> anyhow::Result<()> {
        for (name, canonical) in [
            ("ubuntu", "docker.io/library/ubuntu:latest"),
            ("GHCR.IO/org/image", "ghcr.io/org/image:latest"),
        ] {
            let cli = Cli::try_parse_from(["kakuji", "pull", "--image", name])?;
            let Command::Pull(args) = cli.command else {
                panic!("Expected pull");
            };
            assert_eq!(args.image.to_string(), canonical);
        }
        for args in [
            vec!["pull"],
            vec!["pull", "ubuntu"],
            vec!["pull", "--image"],
            vec!["pull", "--image", "./file.tar"],
            vec!["pull", "--image", "ubuntu", "bash"],
        ] {
            assert!(Cli::try_parse_from(["kakuji"].into_iter().chain(args)).is_err());
        }
        Ok(())
    }
}
