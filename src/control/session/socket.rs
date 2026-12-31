//! Translate a guest socket helper's private IDs to connection-local stream
//! numbers. Only the helper opens sockets. It cannot select a client-side
//! destination or pass a host descriptor through this protocol.
use super::super::bridge::socket::{HELPER, Packet};
use super::super::wire::{ClientStreamId, ControlRequestId, Half, SocketAction};
use super::{Client, Command, ControlResult, Event, Execution, Fd, Message, WorkerToken, bridge};
use crate::diagnostic::{Required as _, ensure};
use std::collections::BTreeMap;

pub(super) struct Sockets {
    action: SocketAction,
    incoming: Vec<u8>,
    accepted: BTreeMap<u32, ClientStreamId>,
    closed: bool,
}

impl Sockets {
    pub(super) fn start(
        action: SocketAction,
        kind: String,
        address: String,
    ) -> (Box<Self>, Vec<Vec<u8>>) {
        let argv = vec![
            b"/proc/self/exe".to_vec(),
            HELPER.as_bytes().to_vec(),
            action.name().as_bytes().to_vec(),
            kind.into_bytes(),
            address.into_bytes(),
        ];
        (
            Box::new(Self {
                action,
                incoming: Vec::new(),
                accepted: BTreeMap::new(),
                closed: false,
            }),
            argv,
        )
    }

    fn id(&self, root: ClientStreamId, stream: ClientStreamId) -> Option<u32> {
        if stream == root {
            Some(0)
        } else {
            self.accepted
                .iter()
                .find_map(|(&id, &number)| (number == stream).then_some(id))
        }
    }

    fn stream(&self, root: ClientStreamId, id: u32) -> ControlResult<ClientStreamId> {
        if id == 0 {
            return Ok(root);
        }
        Ok(*self
            .accepted
            .get(&id)
            .or_invariant("Unknown accepted socket")?)
    }

    fn notify(
        &mut self,
        client: &mut Client,
        stream: ClientStreamId,
        request: &mut Option<ControlRequestId>,
        packet: Packet,
    ) -> ControlResult<()> {
        if let Some(id) = request.take() {
            match packet {
                Packet::Ready(local) => {
                    return client.queue(Message::SocketReady { id, stream, local });
                }
                Packet::Closed(0, errno) => {
                    self.closed = true;
                    return client.error(
                        Some(id),
                        -32001,
                        &format!("Guest socket failed (errno {errno})"),
                    );
                }
                _ => crate::diagnostic::bail!("Expected guest socket setup"),
            }
        }
        match packet {
            Packet::Accepted(id, peer) => {
                ensure!(
                    self.action == SocketAction::Listen
                        && !self.accepted.contains_key(&id)
                        && self.accepted.len() < bridge::MAX_CHILDREN,
                    "Invalid socket acceptance"
                );
                let Some(number) = client.next_stream.issue() else {
                    crate::diagnostic::bail!("Invalid socket acceptance");
                };
                self.accepted.insert(id, number);
                client.queue(Message::SocketAccepted {
                    listener: stream,
                    stream: number,
                    peer,
                })
            }
            Packet::Data(id, bytes) => {
                ensure!(
                    bytes.len() <= bridge::CHUNK,
                    "Guest socket output too large"
                );
                client.queue(Message::Data {
                    stream: self.stream(stream, id)?,
                    fd: Fd::Stdout,
                    bytes,
                })
            }
            Packet::Eof(id) => client.queue(Message::Eof {
                stream: self.stream(stream, id)?,
                fd: Fd::Stdout,
            }),
            Packet::Closed(0, errno) => {
                self.closed = true;
                for number in std::mem::take(&mut self.accepted).into_values() {
                    client.queue(Message::SocketClosed {
                        stream: number,
                        errno,
                    })?;
                }
                client.queue(Message::SocketClosed { stream, errno })
            }
            Packet::Closed(id, errno) => {
                let stream = self
                    .accepted
                    .remove(&id)
                    .or_invariant("Unknown closed socket")?;
                client.queue(Message::SocketClosed { stream, errno })
            }
            Packet::Datagram(peer, bytes) => client.queue(Message::SocketDatagram {
                stream,
                peer,
                bytes,
            }),
            Packet::Shutdown(..) | Packet::Close(..) | Packet::Ready(_) => {
                crate::diagnostic::bail!("Unexpected guest socket packet")
            }
        }
    }

    pub(super) fn failed(
        &mut self,
        client: &mut Client,
        stream: ClientStreamId,
    ) -> ControlResult<()> {
        if !self.closed {
            for stream in std::mem::take(&mut self.accepted)
                .into_values()
                .chain([stream])
            {
                client.queue(Message::Failed {
                    stream,
                    message: "Guest socket stopped".into(),
                })?;
            }
        }
        Ok(())
    }
}

impl Client {
    // The helper reads a sequence of frames from its stdin. Never deliver
    // client bytes directly to that descriptor, including on an invalid fd.
    pub(super) fn socket_input(&mut self, message: Message) -> ControlResult<Option<Message>> {
        let stream = match &message {
            Message::Data {
                stream,
                fd: Fd::Stdin,
                ..
            }
            | Message::Eof {
                stream,
                fd: Fd::Stdin,
            }
            | Message::Cancel { stream }
            | Message::SocketClose { stream }
            | Message::SocketShutdown { stream, .. }
            | Message::SocketDatagram { stream, .. } => *stream,
            _ => return Ok(Some(message)),
        };
        for (&token, exec) in &mut self.sessions {
            let Some(sockets) = exec.sockets.as_ref() else {
                continue;
            };
            let Some(id) = sockets.id(exec.number, stream) else {
                continue;
            };
            if exec.request.is_some() || sockets.closed || exec.eof {
                return Ok(None);
            }
            let connected = id != 0 || sockets.action == SocketAction::Connect;
            let packet = match message {
                Message::Data { bytes, .. } if connected && !bytes.is_empty() => {
                    Packet::Data(id, bytes)
                }
                Message::Eof { .. } if connected => Packet::Eof(id),
                Message::SocketShutdown { how, .. } if connected => Packet::Shutdown(
                    id,
                    match how {
                        Half::Read => 0,
                        Half::Write => 1,
                        Half::Both => 2,
                    },
                ),
                Message::SocketDatagram { peer, bytes, .. }
                    if sockets.action == SocketAction::Bind =>
                {
                    Packet::Datagram(peer, bytes)
                }
                Message::Cancel { .. } if id == 0 => {
                    exec.buffered.clear();
                    exec.eof = true;
                    exec.end_sent = true;
                    self.pending.push_back(Command::Cancel { stream: token });
                    return Ok(None);
                }
                Message::SocketClose { .. } | Message::Cancel { .. } => Packet::Close(id),
                _ => return Ok(None),
            };
            exec.buffered.extend(packet.encode()?);
            return Ok(None);
        }
        // Late notifications for closed streams are harmless.
        match message {
            Message::SocketDatagram { .. }
            | Message::SocketShutdown { .. }
            | Message::SocketClose { .. } => Ok(None),
            other => Ok(Some(other)),
        }
    }

    pub(super) fn socket_event(&mut self, token: WorkerToken, event: Event) -> ControlResult<()> {
        let mut exec = self
            .sessions
            .remove(&token)
            .or_invariant("Missing socket helper")?;
        let finished = matches!(event, Event::Rejected { .. } | Event::Exit { .. });
        let reply = self.socket_reply(token, &mut exec, event);
        // The server cancels a disconnected client's live tokens. Keep the
        // token even when decoding or forwarding an event failed.
        if !finished {
            self.sessions.insert(token, exec);
        }
        reply
    }

    fn socket_reply(
        &mut self,
        token: WorkerToken,
        exec: &mut Execution,
        event: Event,
    ) -> ControlResult<()> {
        let Execution {
            number,
            request,
            sockets,
            ..
        } = exec;
        let state = sockets.as_mut().or_invariant("Missing socket state")?;
        match event {
            Event::Started { .. } => {} // Wait for successful bind or connect.
            Event::Rejected { message, .. } => {
                return self.error(request.take(), -32001, &message);
            }
            Event::Data { stderr, bytes, .. } => {
                let len = bytes.len() as u32;
                let prior = self.output.len();
                if !stderr {
                    state.incoming.extend_from_slice(&bytes);
                    while let Some(packet) = Packet::take(&mut state.incoming)? {
                        ensure!(!state.closed, "Socket data after close");
                        state.notify(self, *number, request, packet)?;
                    }
                }
                // Tie credit to delivery of the last public frame produced
                // by this chunk. A partial frame is bounded by the decoder.
                if self.output.len() == prior {
                    self.pending.push_back(Command::Credit {
                        stream: token,
                        bytes: len,
                    });
                } else if let Some(frame) = self.output.back_mut() {
                    frame.credit = Some((token, len));
                }
            }
            Event::Eof { .. } => {}
            Event::Exit { .. } => {
                if let Some(id) = request.take() {
                    return self.error(Some(id), -32001, "Guest socket stopped before setup");
                }
                return state.failed(self, *number);
            }
            Event::Consumed { bytes, .. } => {
                exec.input = exec
                    .input
                    .checked_sub(bytes as usize)
                    .or_invariant("Unexpected socket credit")?;
            }
            Event::Snapshot { .. } | Event::Network { .. } => {
                crate::diagnostic::bail!("Unexpected socket inspection")
            }
        }
        Ok(())
    }
}
