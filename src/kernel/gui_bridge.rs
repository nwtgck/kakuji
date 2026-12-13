use crate::kernel::{KernelError, KernelResult};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsFd, BorrowedFd};
use std::time::{Duration, Instant};

use crate::host::gui::bridge::{GuiChannel, MAX_PAYLOAD, PACKET_CAPACITY, Packet};
use rustix::event::PollFlags;

use super::tcp_loopback::{SharedNetwork, TcpSocket, WOULD_BLOCK};

const GUEST_GUI_PORT: u16 = 8080;
const CONNECT_RETRY: Duration = Duration::from_millis(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const PUMP_BUDGET: usize = 8;

pub(super) struct GuiBridge {
    channel: GuiChannel,
    network: SharedNetwork,
    connection: Option<Connection>,
}

struct Connection {
    id: u32,
    socket: TcpSocket,
    connecting: Option<(Instant, Instant)>,
    input: Vec<u8>,
    output: Output,
    output_buffer: [u8; MAX_PAYLOAD],
    host_ended: bool,
    write_closed: bool,
    read_closed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Output {
    Empty,
    Bytes(usize),
    End,
    Close,
}

impl GuiBridge {
    pub(super) fn new(channel: GuiChannel, network: SharedNetwork) -> Self {
        Self {
            channel,
            network,
            connection: None,
        }
    }

    pub(super) fn pump(&mut self) -> KernelResult<bool> {
        // A viewer disconnect arrives as a Close packet. An I/O error here
        // means the worker has lost its only channel to the GUI service.
        let channel_error =
            |e| KernelError::Io(e).context("Exchanging GUI packets with the launcher");
        let mut progress =
            self.channel.has_pending() && self.channel.flush_pending().map_err(channel_error)?;
        let mut packet_buffer = [0; PACKET_CAPACITY];
        for _ in 0..PUMP_BUDGET {
            let mut moved = false;
            if self
                .connection
                .as_ref()
                .is_none_or(|active| active.input.is_empty())
                && let Some(packet) = self
                    .channel
                    .try_receive(&mut packet_buffer)
                    .map_err(channel_error)?
            {
                self.receive(packet);
                moved = true;
            }
            if let Some(active) = &mut self.connection {
                moved |= active.service();
                let reply = match active.output {
                    Output::Empty => None,
                    Output::Bytes(length) => {
                        Some(Packet::Bytes(active.id, &active.output_buffer[..length]))
                    }
                    Output::End => Some(Packet::End(active.id)),
                    Output::Close => Some(Packet::Close(active.id)),
                };
                if let Some(reply) = reply
                    && self.channel.try_send(reply).map_err(channel_error)?
                {
                    if active.output == Output::Close {
                        self.connection = None;
                    } else {
                        active.output = Output::Empty;
                    }
                    moved = true;
                }
            }
            if self.connection.as_ref().is_some_and(|connection| {
                connection.output == Output::Empty
                    && connection.write_closed
                    && connection.read_closed
            }) {
                self.connection = None;
            }
            progress |= moved;
            if !moved {
                break;
            }
        }
        Ok(progress)
    }

    fn receive(&mut self, packet: Packet<'_>) {
        if let Packet::Open(id) = packet {
            let now = Instant::now();
            self.connection = Some(Connection {
                id,
                socket: TcpSocket::new(self.network.clone(), true),
                connecting: Some((now, now + CONNECT_TIMEOUT)),
                input: Vec::new(),
                output: Output::Empty,
                output_buffer: [0; MAX_PAYLOAD],
                host_ended: false,
                write_closed: false,
                read_closed: false,
            });
        } else if let Some(active) = &mut self.connection {
            match packet {
                Packet::Bytes(id, bytes)
                    if id == active.id && !active.host_ended && active.output != Output::Close =>
                {
                    active.input.extend_from_slice(bytes);
                }
                Packet::End(id) if id == active.id => active.host_ended = true,
                Packet::Close(id) if id == active.id => self.connection = None,
                _ => {}
            }
        }
    }

    pub(super) fn poll_fd(&self) -> (BorrowedFd<'_>, PollFlags) {
        let mut interest = PollFlags::empty();
        if self
            .connection
            .as_ref()
            .is_none_or(|active| active.input.is_empty())
        {
            interest |= PollFlags::IN;
        }
        if self.channel.has_pending()
            || self
                .connection
                .as_ref()
                .is_some_and(|active| active.output != Output::Empty)
        {
            interest |= PollFlags::OUT;
        }
        (self.channel.as_fd(), interest)
    }

    pub(super) fn needs_polling(&self) -> bool {
        self.connection
            .as_ref()
            .is_some_and(|active| active.connecting.is_some() || !active.input.is_empty())
    }
}

impl Connection {
    fn service(&mut self) -> bool {
        if let Some((retry, deadline)) = self.connecting {
            let now = Instant::now();
            if now < retry {
                return false;
            }
            let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, GUEST_GUI_PORT);
            match self.socket.connect_local(target) {
                Ok(()) => self.connecting = None,
                Err(111 | 114 | 115) if now < deadline => {
                    self.connecting = Some((now + CONNECT_RETRY, deadline));
                    return false;
                }
                Err(_) => {
                    self.fail();
                    return true;
                }
            }
        }
        if self.output == Output::Close {
            return false;
        }
        let mut progress = false;
        if !self.input.is_empty() {
            match self.socket.send(&self.input) {
                Ok(count) => {
                    self.input.drain(..count);
                    progress |= count != 0;
                }
                Err(WOULD_BLOCK) => {}
                Err(_) => {
                    self.fail();
                    return true;
                }
            }
        }
        if self.host_ended && self.input.is_empty() && !self.write_closed {
            self.socket.shutdown_write();
            self.write_closed = true;
            progress = true;
        }
        if !self.read_closed && self.output == Output::Empty {
            let Ok(received) = self.socket.receive(MAX_PAYLOAD, false, |bytes| {
                self.output_buffer[..bytes.len()].copy_from_slice(bytes);
                Ok::<_, std::convert::Infallible>(bytes.len())
            });
            match received {
                Ok(0) => {
                    self.read_closed = true;
                    self.output = Output::End;
                    progress = true;
                }
                Ok(count) => {
                    self.output = Output::Bytes(count);
                    progress = true;
                }
                Err(WOULD_BLOCK) => {}
                Err(_) => {
                    self.fail();
                    return true;
                }
            }
        }
        progress
    }

    fn fail(&mut self) {
        self.connecting = None;
        self.input.clear();
        self.output = Output::Close;
    }
}
