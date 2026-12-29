use clap::Parser as _;

use crate::cli::{Cli, Command};

#[test]
fn guest_options_stay_in_the_command() -> anyhow::Result<()> {
    for separator in [None, Some("--")] {
        let cli = Cli::try_parse_from(
            ["kakuji", "exec", "--no-tty", "./guest.sock"]
                .into_iter()
                .chain(separator)
                .chain(["sh", "-c", "echo ok", "--tty"]),
        )?;
        let Command::Exec(args) = cli.command else {
            panic!("Expected exec");
        };
        assert!(args.disable_tty && !args.force_tty);
        assert_eq!(args.guest_argv, ["sh", "-c", "echo ok", "--tty"]);
    }
    assert!(Cli::try_parse_from(["kakuji", "exec", "8080"]).is_err());
    assert!(Cli::try_parse_from(["kakuji", "exec", "--tty", "--no-tty", "8080", "sh"]).is_err());
    Ok(())
}
