use super::*;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

#[test]
fn losing_the_launcher_while_waiting_for_stdio_closes_the_stream() -> anyhow::Result<()> {
    use std::io::Read as _;

    let (mut peer, socket) = UnixStream::pair()?;
    peer.set_read_timeout(Some(Duration::from_secs(2)))?;
    let input = File::from(OwnedFd::from(socket));
    let Running { tx, thread } = Config::Stdio {
        output: input.try_clone()?,
        input,
    }
    .bind(false)?
    .start()?;
    // A launch failure can drop the exit sender before the first request.
    drop(tx);
    assert_eq!(peer.read(&mut [0; 1])?, 0);
    thread.join().expect("control service stopped")?;
    Ok(())
}

#[test]
fn bad_stream_transition_only_cancels_the_affected_connection() -> anyhow::Result<()> {
    let Setup {
        mut server,
        mut worker,
        ..
    } = Config::Socket(Endpoint::Tcp((std::net::Ipv4Addr::LOCALHOST, 0).into())).bind(false)?;
    let mut peers = Vec::new();
    for _ in 0..2 {
        let (mut peer, socket) = UnixStream::pair()?;
        peer.set_read_timeout(Some(Duration::from_secs(2)))?;
        let file = File::from(OwnedFd::from(socket));
        let mut client = Client::new(file.try_clone()?, file, false);
        writeln!(
            peer,
            r#"{{"jsonrpc":"2.0","id":5,"method":"exec","params":{{"argv":["cat"]}}}}"#
        )?;
        client.read()?;
        client.process(&mut server.next_token)?;
        peers.push(peer);
        server.clients.push(client);
    }
    server.to_worker()?;
    for _ in 0..2 {
        assert!(matches!(worker.try_recv()?, Some(Command::Exec { .. })));
    }
    // A duplicate start cannot be associated with a pending request.
    for stream in [1, 1, 2] {
        assert!(worker.try_send(&Event::Started {
            stream: WorkerToken::from_raw(stream)
        })?);
    }
    assert!(worker.flush()?);
    server.from_worker()?;
    assert_eq!(server.clients.len(), 1);
    assert!(server.clients[0].owns(WorkerToken::from_raw(2)));
    server.to_worker()?;
    assert!(matches!(
        worker.try_recv()?,
        Some(Command::Cancel { stream }) if stream == WorkerToken::from_raw(1)
    ));
    assert!(worker.try_recv()?.is_none());
    server.clients[0].write()?;
    let mut line = String::new();
    BufReader::new(&peers[1]).read_line(&mut line)?;
    let reply: serde_json::Value = serde_json::from_str(&line)?;
    assert_eq!(reply["id"], 5);
    assert_eq!(reply["result"]["stream"], 1);
    Ok(())
}

#[test]
fn subscription_replies_wait_for_the_guest_filter() -> anyhow::Result<()> {
    let (mut peer, socket) = UnixStream::pair()?;
    peer.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut replies = BufReader::new(peer.try_clone()?);
    let input = File::from(OwnedFd::from(socket));
    let mut setup = Config::Stdio {
        output: input.try_clone()?,
        input,
    }
    .bind(false)?;

    let network = setup.network_subscription();
    let Setup {
        mut server, events, ..
    } = setup;
    use std::os::fd::AsFd as _;
    let mut channel = bridge::EventChannel::new(File::from(events.as_fd().try_clone_to_owned()?));
    for (id, method, enabled) in [
        (1, "events.subscribe", true),
        (2, "events.unsubscribe", false),
    ] {
        writeln!(peer, r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}"}}"#)?;
        server.clients[0].read()?;
        server.clients[0].process(&mut server.next_token)?;
        server.prune();
        server.pump_observations()?;
        // The launcher has sent the change, but the worker has not run yet.
        assert_ne!(channel.observer.enabled(), enabled);
        assert!(!server.clients[0].writable());

        channel.service()?;
        assert_eq!(channel.observer.enabled(), enabled);
        assert_eq!(
            network.upgrade().unwrap().load(Ordering::Acquire) != 0,
            enabled
        );
        server.pump_observations()?;
        assert!(server.clients[0].writable());
        server.clients[0].write()?;
        let mut line = String::new();
        replies.read_line(&mut line)?;
        let reply: serde_json::Value = serde_json::from_str(&line)?;
        assert_eq!(reply["id"], id);
        assert_eq!(reply["result"]["subscribed"], enabled);
    }
    Ok(())
}

#[test]
fn only_a_ready_primary_can_be_stopped_and_a_second_request_can_shorten_the_grace_period()
-> anyhow::Result<()> {
    let (sender, stop) = std::os::unix::net::UnixDatagram::pair()?;
    let (tx, rx) = std::sync::mpsc::channel();
    let mut lifecycle = Lifecycle::new(
        stop,
        Box::new(move |identity| {
            tx.send(identity).unwrap();
            Ok(())
        }),
        (13, 17),
    );
    let (mut link, mut worker) = bridge::pair()?;
    sender.send(&0u32.to_le_bytes())?;
    lifecycle.request()?;
    lifecycle.flush(&mut link)?;
    assert!(worker.try_recv()?.is_none());
    lifecycle.started()?;
    assert_eq!(rx.try_recv()?, (13, 17));
    sender.send(&10u32.to_le_bytes())?;
    lifecycle.request()?;
    lifecycle.flush(&mut link)?;
    assert_eq!(
        worker.try_recv()?,
        Some(Command::StopPrimary { force: false })
    );
    assert!(lifecycle.timeout().is_some());
    sender.send(&0u32.to_le_bytes())?;
    lifecycle.request()?;
    drop(sender);
    lifecycle.flush(&mut link)?;
    assert_eq!(
        worker.try_recv()?,
        Some(Command::StopPrimary { force: true })
    );
    assert!(lifecycle.timeout().is_none());
    Ok(())
}

#[test]
fn launcher_escalates_after_the_stop_client_exits() -> anyhow::Result<()> {
    // No filesystem sockets or external clients are needed. Exercise the
    // real poll loop with the same private messages guest init exchanges.
    let Setup {
        mut server,
        mut worker,
        events: _events,
    } = Config::Socket(Endpoint::Tcp((std::net::Ipv4Addr::LOCALHOST, 0).into())).bind(false)?;
    let (sender, stop) = std::os::unix::net::UnixDatagram::pair()?;
    stop.set_nonblocking(true)?;
    let (tx, ready) = mpsc::channel();
    server.lifecycle = Some(Lifecycle::new(
        stop,
        Box::new(move |identity| {
            tx.send(identity).unwrap();
            Ok(())
        }),
        (13, 17),
    ));
    let (exit, rx) = mpsc::channel();
    let server = thread::spawn(move || server.run(rx));
    assert!(worker.try_send(&Event::Started {
        stream: WorkerToken::PRIMARY
    })?);
    assert!(worker.flush()?);
    assert_eq!(ready.recv_timeout(Duration::from_secs(5))?, (13, 17));

    let start = Instant::now();
    sender.send(&1u32.to_le_bytes())?;
    drop(sender);
    let timeout = Timespec::try_from(Duration::from_secs(5))?;
    for force in [false, true] {
        let mut fds = [PollFd::new(&worker, PollFlags::IN)];
        assert!(poll(&mut fds, Some(&timeout))? > 0);
        assert_eq!(worker.try_recv()?, Some(Command::StopPrimary { force }));
    }
    assert!(start.elapsed() >= Duration::from_secs(1));
    drop(worker);
    exit.send(137)?;
    server.join().expect("Control server stopped")?;
    Ok(())
}
