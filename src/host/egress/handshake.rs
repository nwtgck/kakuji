//! Do not acknowledge the application's SYN until the launcher has established
//! the intended connection. The two TCP streams retain independent buffers.
use super::{BATCH, Channel, MAX_DIALS, Packet, Stream};
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::BorrowedFd;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) struct Flow {
    pub(crate) source: u16,
    pub(crate) target: SocketAddrV4,
}

mod packet_id {
    /// Linux assigns an ID to each queued packet. A retransmitted SYN has
    /// its own ID even when it belongs to an existing relay connection.
    #[derive(Debug, Clone, Copy, Eq, PartialEq)]
    #[repr(transparent)]
    pub(crate) struct NfQueuePacketId(u32);

    #[allow(dead_code)] // Only guest init exchanges raw IDs with NFQUEUE.
    impl NfQueuePacketId {
        pub(crate) fn from_raw(value: u32) -> Self {
            Self(value)
        }

        pub(crate) fn as_raw(self) -> u32 {
            let Self(raw) = self;
            raw
        }
    }
}
pub(crate) use packet_id::NfQueuePacketId;

pub(crate) trait Redirect: Send {
    fn listener(&self) -> &TcpListener;
    fn queue(&self) -> BorrowedFd<'_>;
    fn next(&self) -> io::Result<Option<(NfQueuePacketId, Flow)>>;
    fn accept(&self, token: NfQueuePacketId) -> io::Result<()>;
    fn deny(&self, token: NfQueuePacketId) -> io::Result<()>;
    fn discard(&self, token: NfQueuePacketId) -> io::Result<()>;
    fn original(&self, socket: &TcpStream) -> Option<Flow>;
}

enum Phase {
    Submit(NfQueuePacketId),
    Dialing(NfQueuePacketId),
    Connecting,
}

struct Request {
    flow: Flow,
    phase: Phase,
    deadline: Instant,
}

pub(crate) struct Handshake {
    pub(super) redirect: Box<dyn Redirect>,
    requests: BTreeMap<u32, Request>,
}

impl From<Box<dyn Redirect>> for Handshake {
    fn from(redirect: Box<dyn Redirect>) -> Self {
        Self {
            redirect,
            requests: BTreeMap::new(),
        }
    }
}

impl Handshake {
    pub(super) fn len(&self) -> usize {
        self.requests.len()
    }

    pub(super) fn dial_slots(&self) -> usize {
        // A granted connection still occupies a stream until guest
        // accept or timeout, but its host dialer has already finished.
        // An application closing during connect must not stall new dials.
        let busy = self
            .requests
            .values()
            .filter(|r| matches!(r.phase, Phase::Submit(_) | Phase::Dialing(_)))
            .count();
        MAX_DIALS.saturating_sub(busy)
    }

    pub(super) fn has_output(&self) -> bool {
        self.requests
            .values()
            .any(|r| matches!(r.phase, Phase::Submit(_)))
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.requests.values().map(|r| r.deadline).min()
    }

    pub(super) fn answer(&mut self, id: u32, packet: &Packet<'_>) -> io::Result<bool> {
        // UDP and TCP have separate ID spaces.
        let Some(request) = self.requests.get_mut(&id) else {
            return Ok(false);
        };
        match (&request.phase, packet) {
            (Phase::Dialing(token), Packet::Connected) => {
                self.redirect.accept(*token)?;
                request.phase = Phase::Connecting;
                request.deadline = Instant::now() + Duration::from_secs(10);
            }
            (Phase::Dialing(token), Packet::Close) => {
                self.redirect.deny(*token)?;
                self.requests.remove(&id);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    pub(super) fn service(
        &mut self,
        channel: &mut Channel,
        streams: &mut BTreeMap<u32, Stream>,
        next: &mut u32,
        capacity: usize,
        close: &mut VecDeque<u32>,
        acceptor: &mut super::Acceptor,
    ) -> io::Result<()> {
        let now = Instant::now();
        for _ in 0..BATCH {
            let Some(peer) = acceptor.accept(self.redirect.listener())? else {
                break;
            };
            let Some(flow) = self.redirect.original(&peer) else {
                continue;
            };
            let Some((&id, _)) = self
                .requests
                .iter()
                .find(|(_, r)| r.flow == flow && matches!(r.phase, Phase::Connecting))
            else {
                continue;
            };
            self.requests.remove(&id);
            streams.insert(id, Stream::connected(peer));
        }
        // Leave excess SYNs in Linux's bounded NFQUEUE. Submitting more
        // simultaneous requests than the launcher can dial would cause
        // spurious connection refusals during bursts of parallel downloads.
        let slots = if acceptor.retry.is_some() {
            0
        } else {
            capacity.min(self.dial_slots())
        };
        for _ in 0..slots {
            if !super::Side::Guest.owns(*next) {
                break;
            }
            let Some((token, flow)) = self.redirect.next()? else {
                break;
            };
            if self.requests.values().any(|r| r.flow == flow) {
                // A SYN retransmission belongs to the original in-flight dial.
                self.redirect.discard(token)?;
                continue;
            }
            self.requests.insert(
                *next,
                Request {
                    flow,
                    phase: Phase::Submit(token),
                    deadline: now + Duration::from_secs(15),
                },
            );
            *next = next.wrapping_add(1);
        }
        let mut expired = Vec::new();
        for (&id, request) in &mut self.requests {
            if request.deadline <= now {
                if let Phase::Submit(token) | Phase::Dialing(token) = request.phase {
                    self.redirect.deny(token)?;
                }
                if !matches!(request.phase, Phase::Submit(_)) {
                    close.push_back(id);
                }
                expired.push(id);
            } else if let Phase::Submit(token) = request.phase
                && Packet::Connect(request.flow.target).send(channel, id)?
            {
                request.phase = Phase::Dialing(token);
            }
        }
        for id in expired {
            self.requests.remove(&id);
        }
        Ok(())
    }
}
