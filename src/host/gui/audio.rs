//! Optional playback for the active display. A slow or disconnected audio
//! client must never hold up either the guest device or the display socket.
use super::websocket::{self, BrowserOutput, ClientAction, ClientDecoder};
use super::{Viewer, retry};
use rustix::event::{PollFd, PollFlags};
use std::io::{self, Read as _};
use std::net::TcpStream;
use std::os::unix::net::UnixDatagram;

// Each datagram is a little-endian u64 frame position followed by up to
// 10 ms of 48 kHz stereo s16le. Do not queue a backlog in the browser's TCP
// receive buffer when its JavaScript event loop is stalled.
const POSITION: usize = 8;
const FRAME: usize = 4;
const MAX_PACKET: usize = POSITION + 480 * FRAME;
const MAX_UNACKED: u8 = 8;

pub(super) struct Playback {
    stream: TcpStream,
    decoder: ClientDecoder,
    acknowledgements: Vec<u8>,
    pending: BrowserOutput,
    written: usize,
    unacked: u8,
}

impl Playback {
    pub(super) fn new(stream: TcpStream, response: Vec<u8>) -> Self {
        Self {
            stream,
            decoder: ClientDecoder::default(),
            acknowledgements: Vec::new(),
            pending: BrowserOutput::from_upgrade(response),
            written: 0,
            unacked: 0,
        }
    }

    pub(super) fn poll_fd(&self) -> PollFd<'_> {
        let events = if self.pending.is_empty() {
            PollFlags::IN
        } else {
            PollFlags::OUT
        };
        PollFd::new(&self.stream, events)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.pending
            .write_pending(&mut self.stream, &mut self.written)
    }

    fn ready(&mut self) -> io::Result<()> {
        if !self.pending.is_empty() {
            return self.flush();
        }
        let mut bytes = [0; 256];
        let len = match self.stream.read(&mut bytes) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => n,
            Err(e) if retry(&e) => return Ok(()),
            Err(e) => return Err(e),
        };
        // A client may acknowledge a packet, but never send samples.
        let action = self.decoder.decode_limited(
            &mut bytes[..len],
            &mut self.acknowledgements,
            &mut self.pending,
            1,
        );
        match action {
            Ok(ClientAction::Close) => {
                let _ = self.flush();
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            Ok(ClientAction::Continue) => {}
            Err(_) => return Err(io::ErrorKind::InvalidData.into()),
        }
        // ClientDecoder prefixes every message with a four-byte length.
        // The last record can be split between reads.
        let mut consumed = 0;
        for ack in self.acknowledgements.chunks_exact(5) {
            if ack != [1, 0, 0, 0, 1] || self.unacked == 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.unacked -= 1;
            consumed += 5;
        }
        self.acknowledgements.drain(..consumed);
        self.flush()
    }

    fn play(&mut self, packet: &[u8]) -> io::Result<()> {
        const { assert!(MAX_PACKET <= u16::MAX as usize) };
        if !self.pending.is_empty() || self.unacked == MAX_UNACKED {
            return Ok(());
        }
        websocket::binary(&mut self.pending, packet);
        self.unacked += 1;
        self.flush()
    }
}

pub(super) fn service(
    source: &mut Option<UnixDatagram>,
    viewer: Option<&mut Viewer>,
    incoming: bool,
    browser: bool,
) {
    let Some(socket) = source else { return };
    let mut detached = None;
    let playback = viewer.map_or(&mut detached, |v| &mut v.playback);
    if browser
        && let Some(client) = playback
        && client.ready().is_err()
    {
        *playback = None;
    }
    if !incoming {
        return;
    }
    // Drain even while muted. A new viewer should not hear old samples.
    // Keep one extra byte to detect truncated datagrams.
    let mut packet = [0; MAX_PACKET + 1];
    for _ in 0..32 {
        let len = match socket.recv(&mut packet) {
            Ok(n) => n,
            Err(error) if retry(&error) => break,
            Err(_) => {
                *source = None;
                *playback = None;
                break;
            }
        };
        if len > POSITION
            && len <= MAX_PACKET
            && len.is_multiple_of(FRAME)
            && let Some(client) = playback
            && client.play(&packet[..len]).is_err()
        {
            *playback = None;
        }
    }
}

#[cfg(test)]
mod test;
