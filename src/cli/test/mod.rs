mod boundary;
#[cfg(unix)]
mod help;
#[cfg(unix)]
mod spec;
#[cfg(windows)]
mod windows;

use clap::{Parser as _, error::ErrorKind};

use super::{Cli, Command, VERSION};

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
fn run_accepts_a_command_with_or_without_the_separator() -> anyhow::Result<()> {
    for suffix in [vec!["ls", "-la"], vec!["--", "ls", "-la"]] {
        let cli = Cli::try_parse_from(["kakuji", "run", "./hoge.tar"].into_iter().chain(suffix))?;
        let Command::Run(args) = cli.command else {
            panic!("Expected run");
        };
        assert_eq!(args.guest_argv, ["ls", "-la"]);
    }
    Ok(())
}

#[test]
fn run_keeps_environment_options_scoped_to_the_launcher() -> anyhow::Result<()> {
    for flag in ["--env-file", "--en", "-E"] {
        let Err(error) = Cli::try_parse_from(["kakuji", "run", flag, "X=1", "app.tar"]) else {
            panic!("Unexpectedly accepted {flag}");
        };
        assert_eq!(error.kind(), ErrorKind::UnknownArgument);
    }
    let cli = Cli::try_parse_from([
        "kakuji",
        "run",
        "-e",
        "X=1",
        "app.tar",
        "node",
        "-e",
        "1+2",
        "--env-file",
        "app.env",
    ])?;
    let Command::Run(args) = cli.command else {
        panic!("Expected run");
    };
    assert_eq!(
        args.guest_argv,
        ["node", "-e", "1+2", "--env-file", "app.env"]
    );
    Ok(())
}
