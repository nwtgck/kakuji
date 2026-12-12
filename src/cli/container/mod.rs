mod env_file;
mod pull;
mod run;

use clap::{Args, Subcommand};

#[derive(Args)]
pub(super) struct ContainerArgs {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Download a public Docker Hub image.
    Pull(pull::PullArgs),
    /// Run a command from a named image.
    Run(run::RunArgs),
}

pub(super) fn dispatch(args: ContainerArgs) -> anyhow::Result<u8> {
    match args.command {
        Command::Pull(args) => pull::pull(args),
        Command::Run(args) => run::run(args),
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
            assert_eq!(args.command, ["ls", "-l"]);
        }
        Ok(())
    }

    #[test]
    fn container_rejects_every_other_prefix() {
        for name in ["c", "co", "con", "conta", "contai", "contain", "containe"] {
            for command in ["pull", "run"] {
                let Err(error) = Cli::try_parse_from(["kakuji", name, command, "alpine:3"]) else {
                    panic!("Unexpectedly accepted {name} {command}");
                };
                assert_eq!(error.kind(), ErrorKind::InvalidSubcommand);
            }
        }
    }
}
