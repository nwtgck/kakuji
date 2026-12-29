use clap::Parser as _;

use super::*;
use crate::cli::{Cli, Command};

#[test]
fn registry_paths_are_local_unless_image_is_set() -> anyhow::Result<()> {
    let source = "mcr.microsoft.com/devcontainers/base:trixie";
    for (argv, named) in [
        (vec!["kakuji", "prepare", source], false),
        (vec!["kakuji", "prepare", "--image", source], true),
    ] {
        let Command::Prepare(args) = Cli::try_parse_from(argv)?.command else {
            panic!("Expected prepare");
        };
        assert_eq!(args.use_named_image, named);
        assert_eq!(args.image_source, Some(PathBuf::from(source)));
    }
    Ok(())
}

#[test]
fn prepare_selects_a_named_image_explicitly() -> anyhow::Result<()> {
    for args in [
        vec!["--image", "ubuntu", "--pull=never", "-o", "app.kakuji"],
        vec![
            "--image",
            "--pull",
            "never",
            "ubuntu",
            "--output",
            "app.kakuji",
        ],
    ] {
        let cli = Cli::try_parse_from(["kakuji", "prepare"].into_iter().chain(args))?;
        let Command::Prepare(args) = cli.command else {
            panic!("Expected prepare");
        };
        assert!(args.use_named_image);
        assert_eq!(args.image_source, Some(PathBuf::from("ubuntu")));
        assert_eq!(args.pull_policy, PullPolicy::Never);
        assert_eq!(args.output_path, Some(PathBuf::from("app.kakuji")));
    }
    for args in [
        vec!["--image"],
        vec!["--image", "-o", "app.kakuji"],
        vec!["--image", "ubuntu", "file.tar"],
        vec!["--pull=always", "file.tar"],
    ] {
        assert!(Cli::try_parse_from(["kakuji", "prepare"].into_iter().chain(args)).is_err());
    }
    Ok(())
}
