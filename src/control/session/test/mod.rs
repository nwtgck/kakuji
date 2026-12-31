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
    let mut token = WorkerToken::from_raw(20);
    c.request(
        Message::Exec {
            options: Default::default(),
            id: ControlRequestId::from_raw(1),
            argv: vec![b"cat".to_vec()],
            tty: None,
        },
        &mut token,
    )?;
    assert!(matches!(
        c.pending.pop_front(),
        Some(Command::Exec { stream, .. }) if stream == WorkerToken::from_raw(20)
    ));
    c.event(
        WorkerToken::from_raw(20),
        Event::Started {
            stream: WorkerToken::from_raw(20),
        },
    )?;
    Ok(c)
}

#[test]
fn reverse_starts_return_the_request_and_stream_assigned_before_dispatch() -> anyhow::Result<()> {
    let mut c = client()?;
    let mut next = WorkerToken::from_raw(40);
    // Use the same numbers in the opposite order for request IDs and streams.
    for id in [2, 1] {
        c.request(
            Message::Exec {
                id: ControlRequestId::from_raw(id),
                argv: vec![b"cat".to_vec()],
                tty: None,
                options: Default::default(),
            },
            &mut next,
        )?;
    }
    for (token, id, number) in [(41, 1, 2), (40, 2, 1)] {
        let token = WorkerToken::from_raw(token);
        let stream = ClientStreamId::from_raw(number);
        assert!(
            matches!(c.pending.pop_back(), Some(Command::Exec { stream, .. }) if stream == token)
        );
        c.event(token, Event::Started { stream: token })?;
        let reply = c.output.pop_front().expect("start reply");
        assert_eq!(
            wire::decode(Format::Json, &reply.bytes)?,
            Some((
                Message::Started {
                    id: ControlRequestId::from_raw(id),
                    stream
                },
                reply.bytes.len()
            ))
        );
    }
    c.request(
        Message::Cancel {
            stream: ClientStreamId::FIRST,
        },
        &mut next,
    )?;
    assert_eq!(
        c.pending.pop_front(),
        Some(Command::Cancel {
            stream: WorkerToken::from_raw(40)
        })
    );
    Ok(())
}

#[test]
fn malformed_complete_frame_does_not_discard_the_next_request() -> anyhow::Result<()> {
    let mut c = client()?;
    c.input
        .extend(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"stream\":0}}\n");
    c.input.extend(wire::encode(
        Format::Json,
        Message::Inspect {
            id: ControlRequestId::from_raw(8),
        },
    )?);
    let mut next = WorkerToken::from_raw(12);
    assert!(!c.process(&mut next)?);
    assert!(!c.closing && c.input.is_empty());
    assert!(matches!(
        wire::decode(Format::Json, &c.output[0].bytes)?,
        Some((
            Message::Error {
                id: Some(id),
                code: -32600,
                ..
            },
            _
        )) if id == ControlRequestId::from_raw(7)
    ));
    assert!(matches!(
        c.pending.pop_front(),
        Some(Command::Inspect { stream }) if stream == WorkerToken::from_raw(12)
    ));
    assert_eq!(
        c.requests
            .get(&WorkerToken::from_raw(12))
            .map(|(id, _, _)| *id),
        Some(ControlRequestId::from_raw(8))
    );
    Ok(())
}

#[test]
fn only_the_client_that_opened_a_file_can_use_its_handle() -> anyhow::Result<()> {
    use wire::{HandleOp, Resource};

    let mut owner = client()?;
    let mut other = client()?;
    let mut next = WorkerToken::from_raw(41);
    owner.resource(
        ControlRequestId::from_raw(7),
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
            id,
            value: Outcome::Opened(handle),
        },
        _,
    )) = wire::decode(Format::Json, &owner.output[0].bytes)?
    else {
        panic!("Expected a file handle");
    };
    assert_eq!(id, ControlRequestId::from_raw(7));
    assert_eq!(handle.as_raw(), 41);
    let close = Resource::Handle {
        handle,
        op: HandleOp::Close,
    };
    other.resource(ControlRequestId::from_raw(8), close.clone(), &mut next)?;
    assert!(other.pending.is_empty());
    assert!(matches!(
        wire::decode(Format::Json, &other.output[0].bytes)?,
        Some((
            Message::Error {
                id: Some(id),
                code: -32001,
                ..
            },
            _
        )) if id == ControlRequestId::from_raw(8)
    ));
    owner.resource(ControlRequestId::from_raw(8), close, &mut next)?;
    assert!(matches!(
        owner.pending.back(),
        Some(Command::Eof { stream }) if *stream == WorkerToken::from_raw(41)
    ));
    Ok(())
}

#[test]
fn exhausted_stream_numbers_leave_inspection_available() -> anyhow::Result<()> {
    let mut c = client()?;
    c.next_stream = ClientStreamId::from_raw(wire::MAX_ID);
    assert_eq!(
        c.next_stream.issue(),
        Some(ClientStreamId::from_raw(wire::MAX_ID))
    );
    let mut next = WorkerToken::from_raw(1);
    c.request(
        Message::Exec {
            options: Default::default(),
            id: ControlRequestId::from_raw(5),
            argv: vec![b"cat".to_vec()],
            tty: None,
        },
        &mut next,
    )?;
    assert!(matches!(
        wire::decode(Format::Json, &c.output[0].bytes)?,
        Some((
            Message::Error {
                id: Some(id),
                code: -32000,
                ..
            },
            _
        )) if id == ControlRequestId::from_raw(5)
    ));
    assert!(c.sessions.is_empty() && !c.closing);
    c.request(
        Message::Inspect {
            id: ControlRequestId::from_raw(6),
        },
        &mut next,
    )?;
    assert!(matches!(
        c.pending.pop_front(),
        Some(Command::Inspect { stream }) if stream == WorkerToken::from_raw(1)
    ));
    Ok(())
}

#[test]
fn handle_limit_does_not_exhaust_private_tokens() -> anyhow::Result<()> {
    let mut c = client()?;
    let mut next = WorkerToken::from_raw(wire::MAX_ID);
    let id = ControlRequestId::from_raw(1);
    c.resource(id, wire::Resource::Sync, &mut next)?;
    assert!(
        matches!(c.pending.pop_front(), Some(Command::Exec { stream, .. }) if stream == WorkerToken::from_raw(wire::MAX_ID))
    );
    let private = WorkerToken::from_raw(wire::MAX_ID + 1);
    assert_eq!(next, private);
    c.resource(
        ControlRequestId::from_raw(2),
        wire::Resource::Sync,
        &mut next,
    )?;
    assert_eq!(next, private);
    assert!(c.pending.is_empty());
    assert!(
        matches!(wire::decode(Format::Json, &c.output[0].bytes)?, Some((Message::Error { id: Some(id), code: -32000, .. }, _)) if id == ControlRequestId::from_raw(2))
    );
    c.request(
        Message::Inspect {
            id: ControlRequestId::from_raw(3),
        },
        &mut next,
    )?;
    assert_eq!(
        c.pending.pop_front(),
        Some(Command::Inspect { stream: private })
    );
    Ok(())
}

#[test]
fn exhausted_tokens_reject_one_request_without_wrapping() -> anyhow::Result<()> {
    let mut c = client()?;
    let mut next = WorkerToken::from_raw(u64::MAX);
    c.request(
        Message::Inspect {
            id: ControlRequestId::from_raw(9),
        },
        &mut next,
    )?;
    assert_eq!(next, WorkerToken::from_raw(u64::MAX));
    assert!(c.pending.is_empty() && !c.closing);
    assert!(matches!(
        wire::decode(Format::Json, &c.output[0].bytes)?,
        Some((
            Message::Error {
                id: Some(id),
                code: -32000,
                ..
            },
            _
        )) if id == ControlRequestId::from_raw(9)
    ));
    c.request(
        Message::Subscribe {
            id: ControlRequestId::from_raw(10),
            events: vec![],
        },
        &mut next,
    )?;
    assert_eq!(
        c.subscription_request.map(|(id, _)| id),
        Some(ControlRequestId::from_raw(10))
    );
    Ok(())
}

#[test]
fn pipelined_filter_changes_wait_for_their_own_confirmation() -> anyhow::Result<()> {
    let mut c = client()?;
    for message in [
        Message::Subscribe {
            id: ControlRequestId::from_raw(1),
            events: vec![],
        },
        Message::Unsubscribe {
            id: ControlRequestId::from_raw(2),
        },
    ] {
        c.input.extend(wire::encode(Format::Json, message)?);
    }
    let mut next = WorkerToken::from_raw(1);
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
    let mut next = WorkerToken::from_raw(21);
    for _ in 0..(4 * WINDOW / bridge::CHUNK) {
        c.input.extend(wire::encode(
            Format::Json,
            Message::Data {
                stream: ClientStreamId::FIRST,
                fd: Fd::Stdin,
                bytes: vec![b'x'; bridge::CHUNK],
            },
        )?);
        c.process(&mut next)?;
        c.pump_input();
    }
    assert_eq!(c.sessions[&WorkerToken::from_raw(20)].input, WINDOW);
    assert!(c.readable());
    for msg in [
        Message::Inspect {
            id: ControlRequestId::from_raw(2),
        },
        Message::Cancel {
            stream: ClientStreamId::FIRST,
        },
    ] {
        c.input.extend(wire::encode(Format::Json, msg)?);
    }
    c.process(&mut next)?;
    assert!(matches!(
        c.pending.pop_back(),
        Some(Command::Cancel { stream }) if stream == WorkerToken::from_raw(20)
    ));
    assert!(matches!(
        c.pending.pop_back(),
        Some(Command::Inspect { stream }) if stream == WorkerToken::from_raw(21)
    ));
    assert!(c.sessions[&WorkerToken::from_raw(20)].buffered.is_empty());
    Ok(())
}

#[test]
fn end_of_input_follows_the_last_buffered_byte() -> anyhow::Result<()> {
    let mut c = started()?;
    let mut next = WorkerToken::from_raw(21);
    for _ in 0..(WINDOW / bridge::CHUNK) {
        c.request(
            Message::Data {
                stream: ClientStreamId::FIRST,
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
            stream: ClientStreamId::FIRST,
            fd: Fd::Stdin,
            bytes: b"end".to_vec(),
        },
        &mut next,
    )?;
    c.request(
        Message::Eof {
            stream: ClientStreamId::FIRST,
            fd: Fd::Stdin,
        },
        &mut next,
    )?;
    c.pump_input();
    assert!(c.pending.is_empty());
    c.event(
        WorkerToken::from_raw(20),
        Event::Consumed {
            stream: WorkerToken::from_raw(20),
            bytes: 3,
        },
    )?;
    c.pump_input();
    c.pump_input();
    assert_eq!(
        c.pending.pop_front(),
        Some(Command::Data {
            stream: WorkerToken::from_raw(20),
            bytes: b"end".to_vec()
        })
    );
    assert_eq!(
        c.pending.pop_front(),
        Some(Command::Eof {
            stream: WorkerToken::from_raw(20)
        })
    );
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
            id: ControlRequestId::from_raw(1),
            argv: vec![b"true".to_vec()],
            tty: None,
        },
    )?);
    let mut next = WorkerToken::from_raw(1);
    c.process(&mut next)?;
    assert!(c.closing && c.pending.is_empty() && c.sessions.is_empty());
    assert_eq!(next, WorkerToken::from_raw(1));
    Ok(())
}

#[test]
fn expired_inspection_does_not_block_execution() -> anyhow::Result<()> {
    use anyhow::Context as _;
    let mut c = client()?;
    let mut token = WorkerToken::from_raw(10);
    c.request(
        Message::Inspect {
            id: ControlRequestId::from_raw(1),
        },
        &mut token,
    )?;
    c.requests
        .get_mut(&WorkerToken::from_raw(10))
        .context("missing timer")?
        .1 -= std::time::Duration::from_secs(3);
    c.expire_observations()?;
    let reply = c.output.pop_front().context("missing error reply")?;
    assert!(matches!(
        wire::decode(Format::Json, &reply.bytes)?,
        Some((Message::Error { code: -32002, .. }, _))
    ));
    assert!(
        c.pending.is_empty() && !c.owns(WorkerToken::from_raw(10)) && !c.awaiting_observation()
    );
    c.request(
        Message::Exec {
            options: Default::default(),
            id: ControlRequestId::from_raw(4),
            argv: vec![b"cat".to_vec()],
            tty: None,
        },
        &mut token,
    )?;
    assert!(matches!(
        c.pending.pop_front(),
        Some(Command::Exec { stream, .. }) if stream == WorkerToken::from_raw(11)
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
        WorkerToken::PRIMARY,
        Event::Eof {
            stream: WorkerToken::PRIMARY,
            stderr: true,
        },
    )?;
    assert!(client.pending.is_empty());
    client.write()?;
    assert_eq!(
        client.pending.pop_front(),
        Some(Command::Credit {
            stream: WorkerToken::PRIMARY,
            bytes: 0
        })
    );
    client.finish(125)?;
    assert_eq!(client.output.len(), 2);
    assert!(matches!(
        wire::decode(Format::Json, &client.output[0].bytes)?,
        Some((
            Message::Eof {
                stream: ClientStreamId::PRIMARY,
                fd: Fd::Stdout
            },
            _
        ))
    ));
    assert!(matches!(
        wire::decode(Format::Json, &client.output[1].bytes)?,
        Some((
            Message::Exit {
                stream: ClientStreamId::PRIMARY,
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
            id: ControlRequestId::from_raw(4),
            events: vec![],
        },
        &mut WorkerToken::from_raw(1),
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
    let mut next = WorkerToken::from_raw(1);
    c.request(
        Message::Shutdown {
            id: ControlRequestId::from_raw(1),
        },
        &mut next,
    )?;
    assert!(!c.shutdown_requested());
    assert!(matches!(
        wire::decode(Format::Json, &c.output[0].bytes)?,
        Some((
            Message::Error {
                id: Some(id),
                code: -32001,
                ..
            },
            _
        )) if id == ControlRequestId::from_raw(1)
    ));
    c.request(
        Message::Inspect {
            id: ControlRequestId::from_raw(2),
        },
        &mut next,
    )?;
    assert_eq!(
        c.pending.pop_front(),
        Some(Command::Inspect {
            stream: WorkerToken::from_raw(1)
        })
    );
    Ok(())
}

#[test]
fn unfinished_connect_cannot_keep_an_idle_guest_alive_after_stdin_closes() -> anyhow::Result<()> {
    let mut c = client()?.with_idle(true);
    c.primary = true;
    let mut token = WorkerToken::from_raw(10);
    c.request(
        Message::SocketOpen {
            id: ControlRequestId::from_raw(1),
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
    let mut token = WorkerToken::from_raw(20);
    c.request(
        Message::SocketOpen {
            id: ControlRequestId::from_raw(1),
            action: wire::SocketAction::Bind,
            kind: "udp".into(),
            address: "127.0.0.1:0".into(),
        },
        &mut token,
    )?;
    c.event(
        WorkerToken::from_raw(20),
        Event::Started {
            stream: WorkerToken::from_raw(20),
        },
    )?;
    assert!(
        c.event(
            WorkerToken::from_raw(20),
            Event::Data {
                stream: WorkerToken::from_raw(20),
                stderr: false,
                bytes: vec![0; 4]
            }
        )
        .is_err()
    );
    assert_eq!(c.tokens().collect::<Vec<_>>(), [WorkerToken::from_raw(20)]);
    Ok(())
}

#[test]
fn mismatched_network_reports_fail_only_the_requested_inspection() -> anyhow::Result<()> {
    use crate::control::bridge::{NetworkQuery, network::NetworkReport};
    let mut c = client()?;
    let mut token = WorkerToken::from_raw(12);
    assert!(!c.awaiting_observation() && c.pending.is_empty());
    for id in [1, 2] {
        let id = ControlRequestId::from_raw(id);
        c.request(
            Message::Resource {
                id,
                op: wire::Resource::Network(NetworkQuery::Interfaces),
            },
            &mut token,
        )?;
    }
    c.event(
        WorkerToken::from_raw(12),
        Event::Network {
            stream: WorkerToken::from_raw(12),
            report: Ok(NetworkReport::Routes(vec![])),
        },
    )?;
    c.event(
        WorkerToken::from_raw(13),
        Event::Network {
            stream: WorkerToken::from_raw(13),
            report: Err(75),
        },
    )?;
    assert!(matches!(
        wire::decode(Format::Json, &c.output[0].bytes)?,
        Some((
            Message::Error {
                id: Some(id),
                code: -32001,
                ..
            },
            _
        )) if id == ControlRequestId::from_raw(1)
    ));
    assert!(matches!(
        wire::decode(Format::Json, &c.output[1].bytes)?,
        Some((
            Message::Outcome {
                id,
                value: Outcome::Status(75)
            },
            _
        )) if id == ControlRequestId::from_raw(2)
    ));
    assert!(!c.awaiting_observation() && !c.closing);
    Ok(())
}
