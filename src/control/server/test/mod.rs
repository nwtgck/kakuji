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
    .bind()?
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
    } = Config::Socket(Endpoint::Tcp((std::net::Ipv4Addr::LOCALHOST, 0).into())).bind()?;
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
        assert!(worker.try_send(&Event::Started { stream })?);
    }
    assert!(worker.flush()?);
    server.from_worker()?;
    assert_eq!(server.clients.len(), 1);
    assert!(server.clients[0].owns(2));
    server.to_worker()?;
    assert!(matches!(
        worker.try_recv()?,
        Some(Command::Cancel { stream: 1 })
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
    let Setup {
        mut server,
        mut worker,
    } = Config::Stdio {
        output: input.try_clone()?,
        input,
    }
    .bind()?;

    for (id, method, enabled) in [
        (1, "events.subscribe", true),
        (2, "events.unsubscribe", false),
    ] {
        writeln!(peer, r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}"}}"#)?;
        server.clients[0].read()?;
        server.clients[0].process(&mut server.next_token)?;
        server.prune();
        server.to_worker()?;
        // The launcher has sent the change, but the worker has not run yet.
        assert_ne!(worker.observer().enabled(), enabled);
        assert!(!server.clients[0].writable());

        assert!(worker.try_recv()?.is_none());
        assert_eq!(worker.observer().enabled(), enabled);
        assert!(worker.flush()?);
        server.from_worker()?;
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
