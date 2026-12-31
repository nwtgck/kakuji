use super::*;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

fn client() -> anyhow::Result<Client> {
    let (socket, _peer) = UnixStream::pair()?;
    Ok(Client::new(
        File::from(OwnedFd::from(socket.try_clone()?)),
        File::from(OwnedFd::from(socket)),
        false,
    ))
}

fn started() -> anyhow::Result<Client> {
    let mut c = client()?;
    let mut token = 20;
    c.request(
        Message::Exec {
            options: Default::default(),
            id: 1,
            argv: vec![b"cat".to_vec()],
            tty: None,
        },
        &mut token,
    )?;
    assert!(matches!(
        c.pending.pop_front(),
        Some(Command::Exec { stream: 20, .. })
    ));
    c.event(20, Event::Started { stream: 20 })?;
    Ok(c)
}

#[test]
fn malformed_complete_frame_does_not_discard_the_next_request() -> anyhow::Result<()> {
    let mut c = client()?;
    c.input
        .extend(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"stream\":0}}\n");
    c.input
        .extend(wire::encode(Format::Json, Message::Inspect { id: 8 })?);
    let mut next = 12;
    assert!(!c.process(&mut next)?);
    assert!(!c.closing && c.input.is_empty());
    assert!(matches!(
        wire::decode(Format::Json, &c.output[0].bytes)?,
        Some((
            Message::Error {
                id: Some(7),
                code: -32600,
                ..
            },
            _
        ))
    ));
    assert!(matches!(
        c.pending.pop_front(),
        Some(Command::Inspect { stream: 12 })
    ));
    assert_eq!(c.requests.get(&12).map(|v| v.0), Some(8));
    Ok(())
}

#[test]
fn only_the_client_that_opened_a_file_can_use_its_handle() -> anyhow::Result<()> {
    use wire::{HandleOp, Resource};

    let mut owner = client()?;
    let mut other = client()?;
    let mut next = 41;
    owner.resource(
        7,
        Resource::Open {
            path: b"/tmp/file".to_vec(),
            mode: 0o600,
            flags: vec!["read".into()],
        },
        &mut next,
    )?;
    let Some(Command::Exec { stream, .. }) = owner.pending.pop_front() else {
        panic!("Expected a file helper");
    };
    owner.event(
        stream,
        Event::Data {
            stream,
            stderr: false,
            bytes: vec![0; 5], // Successful open, no payload.
        },
    )?;
    let Some((
        Message::Outcome {
            id: 7,
            value: Outcome::Opened(handle),
        },
        _,
    )) = wire::decode(Format::Json, &owner.output[0].bytes)?
    else {
        panic!("Expected a file handle");
    };
    assert_eq!(handle.as_raw(), 41);
    let close = Resource::Handle {
        handle,
        op: HandleOp::Close,
    };
    other.resource(8, close.clone(), &mut next)?;
    assert!(other.pending.is_empty());
    assert!(matches!(
        wire::decode(Format::Json, &other.output[0].bytes)?,
        Some((
            Message::Error {
                id: Some(8),
                code: -32001,
                ..
            },
            _
        ))
    ));
    owner.resource(8, close, &mut next)?;
    assert!(matches!(
        owner.pending.back(),
        Some(Command::Eof { stream: 41 })
    ));
    Ok(())
}

#[test]
fn exhausted_stream_numbers_leave_inspection_available() -> anyhow::Result<()> {
    let mut c = client()?;
    c.next = wire::MAX_ID + 1;
    let mut next = 1;
    c.request(
        Message::Exec {
            options: Default::default(),
            id: 5,
            argv: vec![b"cat".to_vec()],
            tty: None,
        },
        &mut next,
    )?;
    assert!(matches!(
        wire::decode(Format::Json, &c.output[0].bytes)?,
        Some((
            Message::Error {
                id: Some(5),
                code: -32000,
                ..
            },
            _
        ))
    ));
    assert!(c.sessions.is_empty() && !c.closing);
    c.request(Message::Inspect { id: 6 }, &mut next)?;
    assert!(matches!(
        c.pending.pop_front(),
        Some(Command::Inspect { stream: 1 })
    ));
    Ok(())
}

#[test]
fn exhausted_tokens_reject_one_request_without_wrapping() -> anyhow::Result<()> {
    let mut c = client()?;
    let mut next = u64::MAX;
    c.request(Message::Inspect { id: 9 }, &mut next)?;
    assert_eq!(next, u64::MAX);
    assert!(c.pending.is_empty() && !c.closing);
    assert!(matches!(
        wire::decode(Format::Json, &c.output[0].bytes)?,
        Some((
            Message::Error {
                id: Some(9),
                code: -32000,
                ..
            },
            _
        ))
    ));
    c.request(
        Message::Subscribe {
            id: 10,
            events: vec![],
        },
        &mut next,
    )?;
    assert_eq!(c.subscription_request.map(|r| r.0), Some(10));
    Ok(())
}

#[test]
fn pipelined_filter_changes_wait_for_their_own_confirmation() -> anyhow::Result<()> {
    let mut c = client()?;
    for message in [
        Message::Subscribe {
            id: 1,
            events: vec![],
        },
        Message::Unsubscribe { id: 2 },
    ] {
        c.input.extend(wire::encode(Format::Json, message)?);
    }
    let mut next = 1;
    c.process(&mut next)?;
    let initial = SubscriptionGeneration::from_raw(4);
    c.generation = initial;
    assert_ne!(c.filter, 0);
    assert!(!c.input.is_empty());
    c.filter_applied(SubscriptionGeneration::from_raw(3))?;
    assert!(!c.writable());
    c.filter_applied(initial)?;
    assert_eq!(c.output.len(), 1);
    c.process(&mut next)?;
    c.generation = initial.next();
    assert_eq!(c.filter, 0);
    assert!(c.input.is_empty());
    c.filter_applied(initial)?;
    assert_eq!(c.output.len(), 1);
    // A later change on a second connection can be sent in the same filter.
    c.filter_applied(SubscriptionGeneration::from_raw(6))?;
    c.filter_applied(SubscriptionGeneration::from_raw(7))?;
    assert_eq!(c.output.len(), 2);
    Ok(())
}

#[test]
fn dropped_event_counts_belong_to_their_subscription_generation() -> anyhow::Result<()> {
    let mut c = client()?;
    let old = SubscriptionGeneration::from_raw(7);
    c.filter = 1;
    c.generation = old.next();
    c.missed(old, 31)?;
    assert!(c.output.is_empty());
    c.missed(c.generation, 42)?;
    assert!(matches!(
        wire::decode(Format::Json, &c.output[0].bytes)?,
        Some((Message::Dropped { count: 42 }, _))
    ));
    Ok(())
}

#[test]
fn full_worker_window_still_allows_inspection_and_cancel() -> anyhow::Result<()> {
    let mut c = started()?;
    let mut next = 21;
    for _ in 0..(4 * WINDOW / bridge::CHUNK) {
        c.input.extend(wire::encode(
            Format::Json,
            Message::Data {
                stream: 1,
                fd: Fd::Stdin,
                bytes: vec![b'x'; bridge::CHUNK],
            },
        )?);
        c.process(&mut next)?;
        c.pump_input();
    }
    assert_eq!(c.sessions[&20].input, WINDOW);
    assert!(c.readable());
    for msg in [Message::Inspect { id: 2 }, Message::Cancel { stream: 1 }] {
        c.input.extend(wire::encode(Format::Json, msg)?);
    }
    c.process(&mut next)?;
    assert!(matches!(
        c.pending.pop_back(),
        Some(Command::Cancel { stream: 20 })
    ));
    assert!(matches!(
        c.pending.pop_back(),
        Some(Command::Inspect { stream: 21 })
    ));
    assert!(c.sessions[&20].buffered.is_empty());
    Ok(())
}

#[test]
fn end_of_input_follows_the_last_buffered_byte() -> anyhow::Result<()> {
    let mut c = started()?;
    let mut next = 21;
    for _ in 0..(WINDOW / bridge::CHUNK) {
        c.request(
            Message::Data {
                stream: 1,
                fd: Fd::Stdin,
                bytes: vec![0; bridge::CHUNK],
            },
            &mut next,
        )?;
    }
    c.pump_input();
    c.pending.clear();
    c.request(
        Message::Data {
            stream: 1,
            fd: Fd::Stdin,
            bytes: b"end".to_vec(),
        },
        &mut next,
    )?;
    c.request(
        Message::Eof {
            stream: 1,
            fd: Fd::Stdin,
        },
        &mut next,
    )?;
    c.pump_input();
    assert!(c.pending.is_empty());
    c.event(
        20,
        Event::Consumed {
            stream: 20,
            bytes: 3,
        },
    )?;
    c.pump_input();
    c.pump_input();
    assert_eq!(
        c.pending.pop_front(),
        Some(Command::Data {
            stream: 20,
            bytes: b"end".to_vec()
        })
    );
    assert_eq!(c.pending.pop_front(), Some(Command::Eof { stream: 20 }));
    assert!(c.pending.is_empty());
    Ok(())
}

#[test]
fn http_body_is_never_accepted_as_a_direct_command() -> anyhow::Result<()> {
    let mut c = client()?;
    c.input
        .extend_from_slice(b"POST / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    c.input.extend(wire::encode(
        Format::Json,
        Message::Exec {
            options: Default::default(),
            id: 1,
            argv: vec![b"true".to_vec()],
            tty: None,
        },
    )?);
    let mut next = 1;
    c.process(&mut next)?;
    assert!(c.closing && c.pending.is_empty() && c.sessions.is_empty());
    assert_eq!(next, 1);
    Ok(())
}

#[test]
fn expired_inspection_does_not_block_execution() -> anyhow::Result<()> {
    use anyhow::Context as _;
    let mut c = client()?;
    let mut token = 10;
    c.request(Message::Inspect { id: 1 }, &mut token)?;
    c.requests.get_mut(&10).context("missing timer")?.1 -= std::time::Duration::from_secs(3);
    c.expire_observations()?;
    let reply = c.output.pop_front().context("missing error reply")?;
    assert!(matches!(
        wire::decode(Format::Json, &reply.bytes)?,
        Some((Message::Error { code: -32002, .. }, _))
    ));
    assert!(c.pending.is_empty() && !c.owns(10) && !c.awaiting_observation());
    c.request(
        Message::Exec {
            options: Default::default(),
            id: 4,
            argv: vec![b"cat".to_vec()],
            tty: None,
        },
        &mut token,
    )?;
    assert!(matches!(
        c.pending.pop_front(),
        Some(Command::Exec { stream: 11, .. })
    ));
    Ok(())
}

#[test]
fn primary_acknowledges_delivered_eof_and_finishes_missing_output() -> anyhow::Result<()> {
    let (socket, _peer) = UnixStream::pair()?;
    let writer = File::from(OwnedFd::from(socket));
    let mut client = Client::new(writer.try_clone()?, writer, true);
    client.first = false;
    client.event(
        0,
        Event::Eof {
            stream: 0,
            stderr: true,
        },
    )?;
    assert!(client.pending.is_empty());
    client.write()?;
    assert_eq!(
        client.pending.pop_front(),
        Some(Command::Credit {
            stream: 0,
            bytes: 0
        })
    );
    client.finish(125)?;
    assert_eq!(client.output.len(), 2);
    assert!(matches!(
        wire::decode(Format::Json, &client.output[0].bytes)?,
        Some((
            Message::Eof {
                stream: 0,
                fd: Fd::Stdout
            },
            _
        ))
    ));
    assert!(matches!(
        wire::decode(Format::Json, &client.output[1].bytes)?,
        Some((
            Message::Exit {
                stream: 0,
                code: 125,
                ..
            },
            _
        ))
    ));
    Ok(())
}

#[test]
fn subscription_timeout_removes_the_filter_and_discards_late_confirmations() -> anyhow::Result<()> {
    use anyhow::Context as _;
    let mut c = client()?;
    c.request(
        Message::Subscribe {
            id: 4,
            events: vec![],
        },
        &mut 1,
    )?;
    c.subscription_request
        .as_mut()
        .context("missing pending subscription")?
        .1 -= std::time::Duration::from_secs(3);
    c.changed = false;
    c.expire_observations()?;
    assert!(!c.awaiting_observation() && c.changed && c.filter == 0);
    c.filter_applied(SubscriptionGeneration::from_raw(2))?;
    assert_eq!(c.output.len(), 1);
    let reply = c.output.pop_front().context("missing timeout")?;
    assert!(matches!(
        wire::decode(Format::Json, &reply.bytes)?,
        Some((Message::Error { code: -32002, .. }, _))
    ));
    Ok(())
}

#[test]
fn shutdown_cannot_stop_a_guest_with_a_main_command() -> anyhow::Result<()> {
    let mut c = client()?;
    let mut next = 1;
    c.request(Message::Shutdown { id: 1 }, &mut next)?;
    assert!(!c.shutdown_requested());
    assert!(matches!(
        wire::decode(Format::Json, &c.output[0].bytes)?,
        Some((
            Message::Error {
                id: Some(1),
                code: -32001,
                ..
            },
            _
        ))
    ));
    c.request(Message::Inspect { id: 2 }, &mut next)?;
    assert_eq!(c.pending.pop_front(), Some(Command::Inspect { stream: 1 }));
    Ok(())
}

#[test]
fn unfinished_connect_cannot_keep_an_idle_guest_alive_after_stdin_closes() -> anyhow::Result<()> {
    let mut c = client()?.with_idle(true);
    c.primary = true;
    let mut token = 10;
    c.request(
        Message::SocketOpen {
            id: 1,
            action: wire::SocketAction::Connect,
            kind: "tcp".into(),
            address: "127.0.0.1:8080".into(),
        },
        &mut token,
    )?;
    assert!(!c.shutdown_requested());
    c.read_done = true;
    assert!(c.shutdown_requested());
    Ok(())
}

#[test]
fn socket_reply_error_preserves_the_token_for_disconnect_cleanup() -> anyhow::Result<()> {
    let mut c = client()?;
    let mut token = 20;
    c.request(
        Message::SocketOpen {
            id: 1,
            action: wire::SocketAction::Bind,
            kind: "udp".into(),
            address: "127.0.0.1:0".into(),
        },
        &mut token,
    )?;
    c.event(20, Event::Started { stream: 20 })?;
    assert!(
        c.event(
            20,
            Event::Data {
                stream: 20,
                stderr: false,
                bytes: vec![0; 4]
            }
        )
        .is_err()
    );
    assert_eq!(c.tokens().collect::<Vec<_>>(), [20]);
    Ok(())
}

#[test]
fn mismatched_network_reports_fail_only_the_requested_inspection() -> anyhow::Result<()> {
    use crate::control::bridge::{NetworkQuery, network::NetworkReport};
    let mut c = client()?;
    let mut token = 12;
    assert!(!c.awaiting_observation() && c.pending.is_empty());
    for id in [1, 2] {
        c.request(
            Message::Resource {
                id,
                op: wire::Resource::Network(NetworkQuery::Interfaces),
            },
            &mut token,
        )?;
    }
    c.event(
        12,
        Event::Network {
            stream: 12,
            report: Ok(NetworkReport::Routes(vec![])),
        },
    )?;
    c.event(
        13,
        Event::Network {
            stream: 13,
            report: Err(75),
        },
    )?;
    assert!(matches!(
        wire::decode(Format::Json, &c.output[0].bytes)?,
        Some((
            Message::Error {
                id: Some(1),
                code: -32001,
                ..
            },
            _
        ))
    ));
    assert!(matches!(
        wire::decode(Format::Json, &c.output[1].bytes)?,
        Some((
            Message::Outcome {
                id: 2,
                value: Outcome::Status(75)
            },
            _
        ))
    ));
    assert!(!c.awaiting_observation() && !c.closing);
    Ok(())
}
