use crate::cli::CliResult;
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

#[derive(Args)]
pub(super) struct ContainerArgs {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Build and tag a local image from a Dockerfile.
    Build(build::BuildArgs),
    /// Download a public image from a registry.
    Pull(pull::PullArgs),
    /// Run a command from a named image.
    Run(run::RunArgs),
    /// List running containers.
    Ps(ps::PsArgs),
    /// Run a command in a running container.
    Exec(exec::ExecArgs),
    /// Copy files or directories between a container and the host.
    Cp(cp::CpArgs),
    /// Stop one or more running containers.
    Stop(stop::StopArgs),
    /// Save one or more local images to a Docker tar archive.
    Save(save::SaveArgs),
    /// Load images and tags from a Docker tar archive.
    Load(load::LoadArgs),
    /// List local images.
    Images(images::ImagesArgs),
    /// Remove local image references.
    Rmi(rmi::RmiArgs),
}

pub(super) fn dispatch(args: ContainerArgs) -> CliResult<u8> {
    match args.command {
        Command::Build(args) => build::build(args),
        Command::Pull(args) => pull::pull(args),
        Command::Run(args) => run::run(args),
        Command::Ps(args) => ps::ps(args),
        Command::Exec(args) => exec::exec(args),
        Command::Cp(args) => cp::cp(args),
        Command::Stop(args) => stop::stop(args),
        Command::Save(args) => save::save(args),
        Command::Load(args) => load::load(args),
        Command::Images(args) => images::images(args),
        Command::Rmi(args) => rmi::rmi(args),
    }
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
            let (image, command) = run::split_command(&args.image_and_command)?;
            assert_eq!(image.to_string(), "docker.io/library/alpine:3");
            assert_eq!(command, ["ls", "-l"]);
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
        let (image, command) = run::split_command(&args.image_and_command)?;
        assert_eq!(image.to_string(), "localhost:5000/alpine:latest");
        assert_eq!(command, ["echo", "-n"]);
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
                let (_, command) = run::split_command(&args.image_and_command)?;
                assert_eq!(command, expected);
            }
        }
        Ok(())
    }

    #[test]
    fn container_run_reports_invalid_images_as_cli_errors() {
        let Err(error) = run::split_command(&["./invalid".into(), "--help".into()]) else {
            panic!("Expected invalid image");
        };
        assert_eq!(error.kind(), ErrorKind::ValueValidation);
        assert_eq!(error.exit_code(), 2);
        assert!(error.to_string().contains("<IMAGE>"));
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
