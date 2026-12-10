mod container;
mod prepare;
mod run;

use clap::{ArgAction, Args, Parser, Subcommand};

use self::prepare::PrepareArgs;
use self::run::{RunArgs, WorkerArgs};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Parser)]
#[command(
    name = "kakuji",
    version = VERSION,
    about = "Run Linux environments from container images",
    disable_version_flag = true,
    disable_help_subcommand = true,
    infer_subcommands = false
)]
struct Cli {
    #[command(flatten)]
    global_args: GlobalArgs,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct GlobalArgs {
    #[arg(long, action = ArgAction::Version, help = "Print version")]
    version: Option<bool>,
}

#[derive(Subcommand)]
enum Command {
    /// Run a command from a local image.
    Run(RunArgs),
    /// Pull and run named container images.
    #[command(visible_alias = "cont")]
    Container(container::ContainerArgs),
    /// Prepare a local Docker image tar for faster startup.
    Prepare(PrepareArgs),
    #[command(name = crate::host::process::RUN_WORKER_COMMAND, hide = true)]
    RunWorker(WorkerArgs),
    #[command(name = crate::host::process::PREPARE_WORKER_COMMAND, hide = true)]
    PrepareWorker,
}

pub fn run_cli() -> anyhow::Result<u8> {
    let Cli {
        global_args: _global_args,
        command,
    } = Cli::parse();
    match command {
        Command::Run(args) => run::run(args),
        Command::Container(args) => container::dispatch(args),
        Command::Prepare(args) => prepare::prepare(args),
        Command::RunWorker(args) => run::worker(args),
        Command::PrepareWorker => prepare::worker(),
    }
}

#[cfg(test)]
mod tests {
    use clap::error::ErrorKind;

    use super::*;

    #[test]
    fn version_has_a_long_flag_only() {
        let Err(version) = Cli::try_parse_from(["kakuji", "--version"]) else {
            panic!("Expected version output");
        };
        assert_eq!(version.kind(), ErrorKind::DisplayVersion);
        assert_eq!(version.to_string(), format!("kakuji {VERSION}\n"));
        for flag in ["-v", "-V"] {
            let Err(error) = Cli::try_parse_from(["kakuji", flag]) else {
                panic!("Unexpectedly accepted {flag}");
            };
            assert_eq!(error.kind(), ErrorKind::UnknownArgument);
        }
    }

    #[test]
    fn help_flags_work_at_both_levels() {
        for flag in ["-h", "--help"] {
            for args in [vec!["kakuji", flag], vec!["kakuji", "run", flag]] {
                let Err(help) = Cli::try_parse_from(args) else {
                    panic!("Expected help output");
                };
                assert_eq!(help.kind(), ErrorKind::DisplayHelp);
                assert!(
                    !help
                        .to_string()
                        .contains(crate::host::process::RUN_WORKER_COMMAND)
                );
            }
        }
    }

    #[test]
    fn run_accepts_a_command_with_or_without_the_separator() -> anyhow::Result<()> {
        for suffix in [vec!["ls", "-la"], vec!["--", "ls", "-la"]] {
            let cli =
                Cli::try_parse_from(["kakuji", "run", "./hoge.tar"].into_iter().chain(suffix))?;
            let Command::Run(args) = cli.command else {
                panic!("Expected run");
            };
            assert_eq!(args.command, ["ls", "-la"]);
        }
        Ok(())
    }
}
