use clap::{Parser as _, error::ErrorKind};

use super::super::Cli;

fn help(args: &[&str]) -> String {
    let Err(output) = Cli::try_parse_from(args.iter().copied()) else {
        panic!("Expected help for {args:?}");
    };
    assert_eq!(output.kind(), ErrorKind::DisplayHelp);
    output.to_string()
}

#[test]
fn kakuji() {
    let expected = include_str!("resources/help_kakuji.txt");
    assert_eq!(help(&["kakuji", "--help"]), expected);
    assert_eq!(help(&["kakuji", "-h"]), expected);
}

#[test]
fn kakuji_run() {
    #[cfg(kakuji_kwemu)]
    let expected = include_str!("resources/help_kakuji_run.txt");
    #[cfg(not(kakuji_kwemu))]
    let expected = include_str!("resources/help_kakuji_run_without_kwemu.txt");
    assert_eq!(help(&["kakuji", "run", "--help"]), expected);
    assert_eq!(help(&["kakuji", "run", "-h"]), expected);
}

#[test]
fn kakuji_pull() {
    let expected = include_str!("resources/help_kakuji_pull.txt");
    assert_eq!(help(&["kakuji", "pull", "--help"]), expected);
    assert_eq!(help(&["kakuji", "pull", "-h"]), expected);
}

#[test]
fn kakuji_prepare() {
    let expected = include_str!("resources/help_kakuji_prepare.txt");
    assert_eq!(help(&["kakuji", "prepare", "--help"]), expected);
    assert_eq!(help(&["kakuji", "prepare", "-h"]), expected);
}

#[test]
fn kakuji_container() {
    let expected = include_str!("resources/help_kakuji_container.txt");
    assert_eq!(help(&["kakuji", "container", "--help"]), expected);
    assert_eq!(help(&["kakuji", "container", "-h"]), expected);
}

#[test]
fn kakuji_container_run() {
    let expected = include_str!("resources/help_kakuji_container_run.txt");
    assert_eq!(help(&["kakuji", "container", "run", "--help"]), expected);
    assert_eq!(help(&["kakuji", "container", "run", "-h"]), expected);
}

#[test]
fn kakuji_container_pull() {
    let expected = include_str!("resources/help_kakuji_container_pull.txt");
    assert_eq!(help(&["kakuji", "container", "pull", "--help"]), expected);
    assert_eq!(help(&["kakuji", "container", "pull", "-h"]), expected);
}

#[test]
fn kakuji_cont() {
    let expected = include_str!("resources/help_kakuji_container.txt");
    assert_eq!(help(&["kakuji", "cont", "--help"]), expected);
    assert_eq!(help(&["kakuji", "cont", "-h"]), expected);
}

#[test]
fn kakuji_cont_run() {
    let expected = include_str!("resources/help_kakuji_container_run.txt");
    assert_eq!(help(&["kakuji", "cont", "run", "--help"]), expected);
    assert_eq!(help(&["kakuji", "cont", "run", "-h"]), expected);
}

#[test]
fn kakuji_cont_pull() {
    let expected = include_str!("resources/help_kakuji_container_pull.txt");
    assert_eq!(help(&["kakuji", "cont", "pull", "--help"]), expected);
    assert_eq!(help(&["kakuji", "cont", "pull", "-h"]), expected);
}

#[test]
fn kakuji_exec() {
    let expected = include_str!("resources/help_kakuji_exec.txt");
    assert_eq!(help(&["kakuji", "exec", "--help"]), expected);
    assert_eq!(help(&["kakuji", "exec", "-h"]), expected);
}

#[test]
fn kakuji_control() {
    let expected = include_str!("resources/help_kakuji_control.txt");
    assert_eq!(help(&["kakuji", "control", "--help"]), expected);
    assert_eq!(help(&["kakuji", "control", "-h"]), expected);
}

#[test]
fn kakuji_control_spec() {
    let expected = include_str!("resources/help_kakuji_control_spec.txt");
    assert_eq!(help(&["kakuji", "control", "spec", "--help"]), expected);
    assert_eq!(help(&["kakuji", "control", "spec", "-h"]), expected);
}
