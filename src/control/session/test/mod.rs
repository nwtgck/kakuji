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
    c.generation = 4;
    assert_ne!(c.filter, 0);
    assert!(!c.input.is_empty());
    c.filter_applied(3)?;
    assert!(!c.writable());
    c.filter_applied(4)?;
    assert_eq!(c.output.len(), 1);
    c.process(&mut next)?;
    c.generation = 5;
    assert_eq!(c.filter, 0);
    assert!(c.input.is_empty());
    c.filter_applied(4)?;
    assert_eq!(c.output.len(), 1);
    // A later change on a second connection can be sent in the same filter.
    c.filter_applied(6)?;
    c.filter_applied(7)?;
    assert_eq!(c.output.len(), 2);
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
