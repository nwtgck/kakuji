use crate::cli::policy::{CommandLauncher, CommandOutcome, HostOperation, HostPolicyReport};
mod build;
mod cp;
mod env_file;
mod exec;
mod images;
mod load;
mod ps;
mod pull;
mod rmi;
mod run;
mod save;
mod sessions;
mod stop;

use clap::{Args, Subcommand};
use serde_json::json;
use std::io::{self, Write};

#[derive(Args)]
pub(super) struct ContainerArgs {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Build and tag a local image from a Dockerfile.
    #[command(name = "build")]
    Build(build::BuildArgs),
    /// Download a public image from a registry.
    #[command(name = "pull")]
    Pull(pull::PullArgs),
    /// Run a command from a named image.
    #[command(name = "run")]
    Run(run::RunArgs),
    /// List running containers.
    #[command(name = "ps")]
    Ps(ps::PsArgs),
    /// Run a command in a running container.
    #[command(name = "exec")]
    Exec(exec::ExecArgs),
    /// Copy files or directories between a container and the host.
    #[command(name = "cp")]
    Cp(cp::CpArgs),
    /// Stop one or more running containers.
    #[command(name = "stop")]
    Stop(stop::StopArgs),
    /// Save one or more local images to a Docker tar archive.
    #[command(name = "save")]
    Save(save::SaveArgs),
    /// Load images and tags from a Docker tar archive.
    #[command(name = "load")]
    Load(load::LoadArgs),
    /// List local images.
    #[command(name = "images")]
    Images(images::ImagesArgs),
    /// Remove local image references.
    #[command(name = "rmi")]
    Rmi(rmi::RmiArgs),
}

pub(super) fn dispatch(args: ContainerArgs, launcher: CommandLauncher) -> CommandOutcome {
    match args.command {
        Command::Build(args) => launcher.dispatch(args),
        Command::Pull(args) => launcher.dispatch(args),
        Command::Run(args) => launcher.dispatch(args),
        Command::Ps(args) => launcher.dispatch(args),
        Command::Exec(args) => launcher.dispatch(args),
        Command::Cp(args) => launcher.dispatch(&args),
        Command::Stop(args) => launcher.dispatch(args),
        Command::Save(args) => launcher.dispatch(args),
        Command::Load(args) => launcher.dispatch(args),
        Command::Images(args) => launcher.dispatch(args),
        Command::Rmi(args) => launcher.dispatch(args),
    }
}

pub(super) fn closed_input(report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
    report.add(
        HostOperation::STDIN_CLOSED.at(
            json!({"path":"/dev/null","access":"read"}),
            "noninteractive input",
            "command",
        ),
        format_args!("Use /dev/null for the command's input."),
    )
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Platform {
    #[value(name = "linux/arm64")]
    LinuxArm64,
}

#[cfg(test)]
mod tests {
    use clap::{Parser as _, error::ErrorKind};

    use super::super::{Cli, Command as TopCommand};
    use super::*;
    use crate::cli::policy::CliCommand;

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
}
