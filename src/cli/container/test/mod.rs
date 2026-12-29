use clap::{Parser as _, error::ErrorKind};

use super::*;
use crate::cli::policy::CliCommand;
use crate::cli::{Cli, Command as TopCommand};

#[test]
fn container_and_cont_accept_pull_and_run() -> anyhow::Result<()> {
    for name in ["container", "cont"] {
        let cli = Cli::try_parse_from(["kakuji", name, "pull", "alpine:3"])?;
        let TopCommand::Container(args) = cli.command else {
            panic!("Expected container");
        };
        assert!(matches!(args.command, Command::Pull(_)));

        let cli = Cli::try_parse_from([
            "kakuji",
            name,
            "run",
            "-it",
            "--pull=never",
            "alpine:3",
            "ls",
            "-l",
        ])?;
        let TopCommand::Container(args) = cli.command else {
            panic!("Expected container");
        };
        let Command::Run(args) = args.command else {
            panic!("Expected container run");
        };
        let request = args.build_host_policy_and_input()?;
        assert_eq!(
            request.host_policy.image.reference.to_string(),
            "docker.io/library/alpine:3"
        );
        assert_eq!(request.input.as_slice(), ["ls", "-l"]);
    }
    Ok(())
}

#[test]
fn container_commands_accept_a_registry_with_a_port() -> anyhow::Result<()> {
    let name = "localhost:5000/alpine";
    Cli::try_parse_from(["kakuji", "container", "pull", name])?;
    let cli = Cli::try_parse_from(["kakuji", "cont", "run", name, "echo", "-n"])?;
    let TopCommand::Container(args) = cli.command else {
        panic!("Expected container");
    };
    let Command::Run(args) = args.command else {
        panic!("Expected container run");
    };
    let request = args.build_host_policy_and_input()?;
    assert_eq!(
        request.host_policy.image.reference.to_string(),
        "localhost:5000/alpine:latest"
    );
    assert_eq!(request.input.as_slice(), ["echo", "-n"]);
    Ok(())
}

#[test]
fn image_ends_container_run_options() -> anyhow::Result<()> {
    for name in ["container", "cont"] {
        for (tail, expected) in [
            (vec![], vec![]),
            (vec!["--help"], vec!["--help"]),
            (vec!["--tty"], vec!["--tty"]),
            (vec!["--opt=val"], vec!["--opt=val"]),
            (vec!["--", "--help"], vec!["--help"]),
            (vec!["-v", "--", "x"], vec!["-v", "--", "x"]),
            (vec!["-e", "1+2"], vec!["-e", "1+2"]),
            (vec!["--pull=always"], vec!["--pull=always"]),
            (vec!["--", "--", "-h"], vec!["--", "-h"]),
        ] {
            let cli = Cli::try_parse_from(
                ["kakuji", name, "run", "--pull=never", "alpine:3"]
                    .into_iter()
                    .chain(tail),
            )?;
            let TopCommand::Container(args) = cli.command else {
                panic!("Expected container");
            };
            let Command::Run(args) = args.command else {
                panic!("Expected container run");
            };
            let request = args.build_host_policy_and_input()?;
            assert_eq!(request.input.as_slice(), expected);
        }
    }
    Ok(())
}

#[test]
fn container_run_reports_invalid_images_as_cli_errors() -> anyhow::Result<()> {
    let cli = Cli::try_parse_from(["kakuji", "cont", "run", "./invalid", "--help"])?;
    let TopCommand::Container(ContainerArgs {
        command: Command::Run(args),
    }) = cli.command
    else {
        panic!("Expected container run");
    };
    let Err(crate::cli::CliError::InvalidContainerImage(error)) =
        args.build_host_policy_and_input()
    else {
        panic!("Expected invalid image");
    };
    assert_eq!(error.kind(), ErrorKind::ValueValidation);
    assert_eq!(error.exit_code(), 2);
    assert!(error.to_string().contains("<IMAGE>"));
    Ok(())
}

#[test]
fn container_rejects_every_other_prefix() {
    for name in ["c", "co", "con", "conta", "contai", "contain", "containe"] {
        for command in [
            "build", "pull", "run", "ps", "exec", "cp", "stop", "save", "load", "images", "rmi",
        ] {
            let Err(error) = Cli::try_parse_from(["kakuji", name, command, "alpine:3"]) else {
                panic!("Unexpectedly accepted {name} {command}");
            };
            assert_eq!(error.kind(), ErrorKind::InvalidSubcommand);
        }
    }
}
