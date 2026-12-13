use clap::Parser as _;

use super::super::{Cli, Command, control};

fn spec(topic: &[&str]) -> anyhow::Result<String> {
    let cli = Cli::try_parse_from(
        ["kakuji", "control", "spec"]
            .into_iter()
            .chain(topic.iter().copied()),
    )?;
    let Command::Control(args) = cli.command else {
        panic!("Expected control spec");
    };
    Ok(control::render(args)?)
}

#[test]
fn overview() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/overview.txt");
    assert_eq!(spec(&[])?, expected);
    Ok(())
}

#[test]
fn all() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/all.txt");
    assert_eq!(spec(&["--all"])?, expected);
    Ok(())
}

#[test]
fn hello() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/hello.txt");
    assert_eq!(spec(&["hello"])?, expected);
    Ok(())
}

#[test]
fn exec() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/exec.txt");
    assert_eq!(spec(&["exec"])?, expected);
    Ok(())
}

#[test]
fn data() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/data.txt");
    assert_eq!(spec(&["data"])?, expected);
    Ok(())
}

#[test]
fn eof() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/eof.txt");
    assert_eq!(spec(&["eof"])?, expected);
    Ok(())
}

#[test]
fn resize() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/resize.txt");
    assert_eq!(spec(&["resize"])?, expected);
    Ok(())
}

#[test]
fn cancel() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/cancel.txt");
    assert_eq!(spec(&["cancel"])?, expected);
    Ok(())
}

#[test]
fn exit() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/exit.txt");
    assert_eq!(spec(&["exit"])?, expected);
    Ok(())
}

#[test]
fn failed() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/failed.txt");
    assert_eq!(spec(&["failed"])?, expected);
    Ok(())
}

#[test]
fn inspect() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/inspect.txt");
    assert_eq!(spec(&["inspect"])?, expected);
    Ok(())
}

#[test]
fn events() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/events/overview.txt");
    assert_eq!(spec(&["events"])?, expected);
    Ok(())
}

#[test]
fn events_subscribe() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/events/subscribe.txt");
    assert_eq!(spec(&["events", "subscribe"])?, expected);
    Ok(())
}

#[test]
fn events_unsubscribe() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/events/unsubscribe.txt");
    assert_eq!(spec(&["events", "unsubscribe"])?, expected);
    Ok(())
}

#[test]
fn events_record() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/events/record.txt");
    assert_eq!(spec(&["events", "record"])?, expected);
    Ok(())
}

#[test]
fn events_dropped() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/events/dropped.txt");
    assert_eq!(spec(&["events", "dropped"])?, expected);
    Ok(())
}

#[test]
fn http() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/http.txt");
    assert_eq!(spec(&["http"])?, expected);
    Ok(())
}
