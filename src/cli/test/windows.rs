use super::{Cli, ErrorKind};
use clap::Parser as _;

fn help(args: &[&str]) -> String {
    let Err(output) = Cli::try_parse_from(args.iter().copied()) else {
        panic!("Expected help for {args:?}");
    };
    assert_eq!(output.kind(), ErrorKind::DisplayHelp);
    output.to_string()
}

#[test]
fn kakuji() {
    let expected = include_str!("resources/windows/help_kakuji.txt");
    assert_eq!(help(&["kakuji", "--help"]), expected);
    assert_eq!(help(&["kakuji", "-h"]), expected);
}

#[test]
fn kakuji_run() {
    let expected = include_str!("resources/windows/help_kakuji_run.txt");
    assert_eq!(help(&["kakuji", "run", "--help"]), expected);
    assert_eq!(help(&["kakuji", "run", "-h"]), expected);
}

#[test]
fn kakuji_prepare() {
    let expected = include_str!("resources/windows/help_kakuji_prepare.txt");
    assert_eq!(help(&["kakuji", "prepare", "--help"]), expected);
    assert_eq!(help(&["kakuji", "prepare", "-h"]), expected);
}

#[test]
fn unavailable_host_services_are_rejected() {
    for option in [
        "--mount",
        "--mount-rw",
        "--tty",
        "--allow-net",
        "--allow-tcp",
        "--allow-udp",
        "--allow-net-all",
        "--control",
        "--image",
    ] {
        let Err(error) = Cli::try_parse_from(["kakuji", "run", option, "app.tar"]) else {
            panic!("Unexpectedly accepted {option}");
        };
        assert_eq!(error.kind(), ErrorKind::UnknownArgument);
    }
}
