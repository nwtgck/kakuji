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
    let expected = include_str!("resources/help_kakuji_run.txt");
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

#[test]
fn kakuji_container_save() {
    let expected = include_str!("resources/help_kakuji_container_save.txt");
    assert_eq!(help(&["kakuji", "container", "save", "--help"]), expected);
    assert_eq!(help(&["kakuji", "container", "save", "-h"]), expected);
}

#[test]
fn kakuji_container_load() {
    let expected = include_str!("resources/help_kakuji_container_load.txt");
    assert_eq!(help(&["kakuji", "container", "load", "--help"]), expected);
    assert_eq!(help(&["kakuji", "container", "load", "-h"]), expected);
}

#[test]
fn kakuji_cont_save() {
    let expected = include_str!("resources/help_kakuji_container_save.txt");
    assert_eq!(help(&["kakuji", "cont", "save", "--help"]), expected);
    assert_eq!(help(&["kakuji", "cont", "save", "-h"]), expected);
}

#[test]
fn kakuji_cont_load() {
    let expected = include_str!("resources/help_kakuji_container_load.txt");
    assert_eq!(help(&["kakuji", "cont", "load", "--help"]), expected);
    assert_eq!(help(&["kakuji", "cont", "load", "-h"]), expected);
}

#[test]
fn kakuji_container_images() {
    let expected = include_str!("resources/help_kakuji_container_images.txt");
    assert_eq!(help(&["kakuji", "container", "images", "--help"]), expected);
    assert_eq!(help(&["kakuji", "container", "images", "-h"]), expected);
}

#[test]
fn kakuji_container_rmi() {
    let expected = include_str!("resources/help_kakuji_container_rmi.txt");
    assert_eq!(help(&["kakuji", "container", "rmi", "--help"]), expected);
    assert_eq!(help(&["kakuji", "container", "rmi", "-h"]), expected);
}

#[test]
fn kakuji_cont_images() {
    let expected = include_str!("resources/help_kakuji_container_images.txt");
    assert_eq!(help(&["kakuji", "cont", "images", "--help"]), expected);
    assert_eq!(help(&["kakuji", "cont", "images", "-h"]), expected);
}

#[test]
fn kakuji_cont_rmi() {
    let expected = include_str!("resources/help_kakuji_container_rmi.txt");
    assert_eq!(help(&["kakuji", "cont", "rmi", "--help"]), expected);
    assert_eq!(help(&["kakuji", "cont", "rmi", "-h"]), expected);
}

#[test]
fn kakuji_container_ps() {
    let expected = include_str!("resources/help_kakuji_container_ps.txt");
    assert_eq!(help(&["kakuji", "container", "ps", "--help"]), expected);
    assert_eq!(help(&["kakuji", "container", "ps", "-h"]), expected);
}

#[test]
fn kakuji_cont_ps() {
    let expected = include_str!("resources/help_kakuji_container_ps.txt");
    assert_eq!(help(&["kakuji", "cont", "ps", "--help"]), expected);
    assert_eq!(help(&["kakuji", "cont", "ps", "-h"]), expected);
}

#[test]
fn kakuji_container_exec() {
    let expected = include_str!("resources/help_kakuji_container_exec.txt");
    assert_eq!(help(&["kakuji", "container", "exec", "--help"]), expected);
    assert_eq!(help(&["kakuji", "container", "exec", "-h"]), expected);
}

#[test]
fn kakuji_cont_exec() {
    let expected = include_str!("resources/help_kakuji_container_exec.txt");
    assert_eq!(help(&["kakuji", "cont", "exec", "--help"]), expected);
    assert_eq!(help(&["kakuji", "cont", "exec", "-h"]), expected);
}

#[test]
fn kakuji_container_cp() {
    let expected = include_str!("resources/help_kakuji_container_cp.txt");
    assert_eq!(help(&["kakuji", "container", "cp", "--help"]), expected);
    assert_eq!(help(&["kakuji", "container", "cp", "-h"]), expected);
}

#[test]
fn kakuji_cont_cp() {
    let expected = include_str!("resources/help_kakuji_container_cp.txt");
    assert_eq!(help(&["kakuji", "cont", "cp", "--help"]), expected);
    assert_eq!(help(&["kakuji", "cont", "cp", "-h"]), expected);
}

#[test]
fn kakuji_container_stop() {
    let expected = include_str!("resources/help_kakuji_container_stop.txt");
    assert_eq!(help(&["kakuji", "container", "stop", "--help"]), expected);
    assert_eq!(help(&["kakuji", "container", "stop", "-h"]), expected);
}

#[test]
fn kakuji_cont_stop() {
    let expected = include_str!("resources/help_kakuji_container_stop.txt");
    assert_eq!(help(&["kakuji", "cont", "stop", "--help"]), expected);
    assert_eq!(help(&["kakuji", "cont", "stop", "-h"]), expected);
}

#[test]
fn kakuji_container_build() {
    let expected = include_str!("resources/help_kakuji_container_build.txt");
    assert_eq!(help(&["kakuji", "container", "build", "--help"]), expected);
    assert_eq!(help(&["kakuji", "container", "build", "-h"]), expected);
}

#[test]
fn kakuji_cont_build() {
    let expected = include_str!("resources/help_kakuji_container_build.txt");
    assert_eq!(help(&["kakuji", "cont", "build", "--help"]), expected);
    assert_eq!(help(&["kakuji", "cont", "build", "-h"]), expected);
}
