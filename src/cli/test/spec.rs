use clap::Parser as _;

use super::super::{Cli, Command, control, policy::CliCommand};

fn spec(topic: &[&str]) -> anyhow::Result<String> {
    let cli = Cli::try_parse_from(
        ["kakuji", "control", "spec"]
            .into_iter()
            .chain(topic.iter().copied()),
    )?;
    let Command::Control(args) = cli.command else {
        panic!("Expected control spec");
    };
    let control::Command::Spec(spec) = args.command;
    Ok(spec.build_host_policy_and_input()?.input)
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
fn net() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/net/overview.txt");
    assert_eq!(spec(&["net"])?, expected);
    Ok(())
}

#[test]
fn net_interface() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/net/interface/overview.txt");
    assert_eq!(spec(&["net", "interface"])?, expected);
    Ok(())
}

#[test]
fn net_interface_list() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/net/interface/list.txt");
    assert_eq!(spec(&["net", "interface", "list"])?, expected);
    Ok(())
}

#[test]
fn net_route() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/net/route/overview.txt");
    assert_eq!(spec(&["net", "route"])?, expected);
    Ok(())
}

#[test]
fn net_route_get() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/net/route/get.txt");
    assert_eq!(spec(&["net", "route", "get"])?, expected);
    Ok(())
}

#[test]
fn net_route_list() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/net/route/list.txt");
    assert_eq!(spec(&["net", "route", "list"])?, expected);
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

#[test]
fn fs() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/overview.txt");
    assert_eq!(spec(&["fs"])?, expected);
    Ok(())
}

#[test]
fn fs_read() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/read.txt");
    assert_eq!(spec(&["fs", "read"])?, expected);
    Ok(())
}

#[test]
fn fs_write() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/write.txt");
    assert_eq!(spec(&["fs", "write"])?, expected);
    Ok(())
}

#[test]
fn fs_chmod() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/chmod.txt");
    assert_eq!(spec(&["fs", "chmod"])?, expected);
    Ok(())
}

#[test]
fn fs_done() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/done.txt");
    assert_eq!(spec(&["fs", "done"])?, expected);
    Ok(())
}

#[test]
fn machine_shutdown() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/machine/shutdown.txt");
    assert_eq!(spec(&["machine", "shutdown"])?, expected);
    Ok(())
}

#[test]
fn fs_stat() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/stat.txt");
    assert_eq!(spec(&["fs", "stat"])?, expected);
    Ok(())
}

#[test]
fn fs_list() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/list.txt");
    assert_eq!(spec(&["fs", "list"])?, expected);
    Ok(())
}

#[test]
fn fs_mkdir() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/mkdir.txt");
    assert_eq!(spec(&["fs", "mkdir"])?, expected);
    Ok(())
}

#[test]
fn fs_rename() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/rename.txt");
    assert_eq!(spec(&["fs", "rename"])?, expected);
    Ok(())
}

#[test]
fn fs_unlink() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/unlink.txt");
    assert_eq!(spec(&["fs", "unlink"])?, expected);
    Ok(())
}

#[test]
fn fs_rmdir() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/rmdir.txt");
    assert_eq!(spec(&["fs", "rmdir"])?, expected);
    Ok(())
}

#[test]
fn fs_chown() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/chown.txt");
    assert_eq!(spec(&["fs", "chown"])?, expected);
    Ok(())
}

#[test]
fn fs_link() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/link.txt");
    assert_eq!(spec(&["fs", "link"])?, expected);
    Ok(())
}

#[test]
fn fs_symlink() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/symlink.txt");
    assert_eq!(spec(&["fs", "symlink"])?, expected);
    Ok(())
}

#[test]
fn fs_readlink() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/readlink.txt");
    assert_eq!(spec(&["fs", "readlink"])?, expected);
    Ok(())
}

#[test]
fn fs_truncate() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/truncate.txt");
    assert_eq!(spec(&["fs", "truncate"])?, expected);
    Ok(())
}

#[test]
fn fs_open() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/open.txt");
    assert_eq!(spec(&["fs", "open"])?, expected);
    Ok(())
}

#[test]
fn fs_close() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/close.txt");
    assert_eq!(spec(&["fs", "close"])?, expected);
    Ok(())
}

#[test]
fn fs_seek() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/seek.txt");
    assert_eq!(spec(&["fs", "seek"])?, expected);
    Ok(())
}

#[test]
fn fs_fsync() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/fsync.txt");
    assert_eq!(spec(&["fs", "fsync"])?, expected);
    Ok(())
}

#[test]
fn fs_sync() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/fs/sync.txt");
    assert_eq!(spec(&["fs", "sync"])?, expected);
    Ok(())
}

#[test]
fn process() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/process/overview.txt");
    assert_eq!(spec(&["process"])?, expected);
    Ok(())
}

#[test]
fn process_list() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/process/list.txt");
    assert_eq!(spec(&["process", "list"])?, expected);
    Ok(())
}

#[test]
fn process_inspect() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/process/inspect.txt");
    assert_eq!(spec(&["process", "inspect"])?, expected);
    Ok(())
}

#[test]
fn process_signal() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/process/signal.txt");
    assert_eq!(spec(&["process", "signal"])?, expected);
    Ok(())
}

#[test]
fn socket_overview() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/socket/overview.txt");
    assert_eq!(spec(&["socket"])?, expected);
    Ok(())
}

#[test]
fn socket_connect() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/socket/connect.txt");
    assert_eq!(spec(&["socket", "connect"])?, expected);
    Ok(())
}

#[test]
fn socket_listen() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/socket/listen.txt");
    assert_eq!(spec(&["socket", "listen"])?, expected);
    Ok(())
}

#[test]
fn socket_accepted() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/socket/accepted.txt");
    assert_eq!(spec(&["socket", "accepted"])?, expected);
    Ok(())
}

#[test]
fn socket_bind() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/socket/bind.txt");
    assert_eq!(spec(&["socket", "bind"])?, expected);
    Ok(())
}

#[test]
fn socket_datagram() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/socket/datagram.txt");
    assert_eq!(spec(&["socket", "datagram"])?, expected);
    Ok(())
}

#[test]
fn socket_shutdown() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/socket/shutdown.txt");
    assert_eq!(spec(&["socket", "shutdown"])?, expected);
    Ok(())
}

#[test]
fn socket_close() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/socket/close.txt");
    assert_eq!(spec(&["socket", "close"])?, expected);
    Ok(())
}

#[test]
fn socket_closed() -> anyhow::Result<()> {
    let expected = include_str!("resources/spec/socket/closed.txt");
    assert_eq!(spec(&["socket", "closed"])?, expected);
    Ok(())
}
