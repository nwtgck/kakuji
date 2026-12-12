use super::*;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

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
