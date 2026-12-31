//! One display connection ([MS-RDPBCGR] 2.2.1, 2.2.8 and 3.3.5).
//! The transport switches to TLS on Event::Tls. No plaintext session,
//! NLA or host login is provided. Never retain or log client-supplied strings.
mod activation;
mod capabilities;
mod connect;
#[cfg(test)]
mod test;
mod wire;

use std::io;
use wire::{Reader, check, invalid};

pub(super) const MAX_FRAME: usize = u16::MAX as usize;
// Leave room for both MCS and Share Data headers within a single 14-bit
// PER length ([MS-RDPBCGR] 2.2). Each update is sent without segmentation.
pub(super) const MAX_PAYLOAD: usize = 16_000;
const MAX_MCS_DATA: usize = 16_383;

#[derive(Clone, Copy)]
pub(super) enum Disconnect {
    UserRequested,
    ProviderInitiated,
}

// A UserId is encoded relative to 1001 in T.125 PER, but as a full
// channel ID in Share Control and Channel Join PDUs.
#[repr(transparent)]
#[derive(Clone, Copy)]
struct McsUserId(u16);

impl McsUserId {
    fn per_offset(self) -> u16 {
        self.0 - 1001
    }
}

const SERVER: McsUserId = McsUserId(1002);
const GLOBAL: u16 = 1003;
const SHARE: u32 = 0x10000 | SERVER.0 as u32;
const TLS: u32 = 1;

// The caller owns the receive buffer. Input and refresh data are borrowed
// only while handling the current frame.
pub(super) struct RefreshAreas<'a> {
    remaining: Reader<'a>,
}

pub(super) enum Event<'a> {
    Tls,
    Continue,
    Ready,
    Input {
        fast: bool,
        count: u16,
        events: &'a [u8],
    },
    Refresh(RefreshAreas<'a>),
    Suppress(bool),
    Closed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Negotiation,
    Connect,
    Erect,
    Attach,
    Join,
    Info,
    Confirm,
    Synchronize,
    Cooperate,
    RequestControl,
    Fonts,
    Active,
    Closed,
}

impl Phase {
    // [MS-RDPBCGR] 2.2.1.13.2 permits input as soon as Confirm Active
    // arrives. The candidate connection can extract lock state, but must
    // not get access to the current viewer before Ready.
    fn accepts_input(self) -> bool {
        matches!(
            self,
            Self::Synchronize | Self::Cooperate | Self::RequestControl | Self::Fonts | Self::Active
        )
    }
}

pub(super) struct Protocol {
    phase: Phase,
    requested: u32,
    user: McsUserId,
    pending_joins: u64,
    width: u16,
    height: u16,
    depth: u16,
    bitmap_compression: bool,
}

impl Protocol {
    pub(super) fn new(width: u16, height: u16) -> Self {
        Self {
            phase: Phase::Negotiation,
            requested: 0,
            user: McsUserId(1001),
            pending_joins: 0,
            width,
            height,
            depth: 24,
            bitmap_compression: false,
        }
    }

    pub(super) fn depth(&self) -> u16 {
        self.depth
    }

    pub(super) fn bitmap_compression(&self) -> bool {
        self.bitmap_compression
    }

    pub(super) fn receive<'a>(
        &mut self,
        bytes: &'a [u8],
        out: &mut Vec<u8>,
    ) -> io::Result<Option<(usize, Event<'a>)>> {
        check(self.phase != Phase::Closed)?;
        let Some(&first) = bytes.first() else {
            return Ok(None);
        };
        if first != 3 {
            check(self.phase.accepts_input())?;
            return wire::fast_input(bytes);
        }
        if bytes.len() < 4 {
            return Ok(None);
        }
        let length = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        check(bytes[1] == 0 && (7..=MAX_FRAME).contains(&length))?;
        if self.phase == Phase::Negotiation {
            check((11..=260).contains(&length))?;
        }
        let Some(packet) = bytes.get(4..length) else {
            return Ok(None);
        };
        let event = if self.phase == Phase::Negotiation {
            let requested = connect::negotiate(packet, out)?;
            if let Some(protocols) = requested {
                self.requested = protocols;
                self.phase = Phase::Connect;
                Event::Tls
            } else {
                Event::Closed
            }
        } else {
            let mcs = packet.strip_prefix(&[2, 0xf0, 0x80]).ok_or_else(invalid)?;
            self.mcs(mcs, out)?
        };
        if matches!(event, Event::Closed) {
            self.phase = Phase::Closed;
        }
        Ok(Some((length, event)))
    }

    fn mcs<'a>(&mut self, packet: &'a [u8], out: &mut Vec<u8>) -> io::Result<Event<'a>> {
        // T.125 application choices, including optional initiators in the confirmations.
        const ERECT_DOMAIN: u8 = 0x04;
        const ATTACH_USER: u8 = 0x28;
        const ATTACH_CONFIRM: u8 = 0x2e;
        const CHANNEL_JOIN: u8 = 0x38;
        const JOIN_CONFIRM: u8 = 0x3e;
        const SEND_DATA: u8 = 0x64;
        const BEGIN_AND_END: u8 = 0x30;

        // Disconnect Provider Ultimatum. Never let a disconnect act as a
        // new plaintext negotiation on this connection.
        if matches!(packet, [0x20 | 0x21, _]) {
            return Ok(Event::Closed);
        }
        match self.phase {
            Phase::Connect => {
                let settings = connect::initial(packet)?;
                self.depth = settings.depth;
                // Consecutive IDs from the I/O channel to our client's user
                // channel inclusive. Static channels occupy the gap.
                self.user = McsUserId(GLOBAL + settings.channels + 1);
                self.pending_joins = (1 << (settings.channels + 2)) - 1;
                connect::response(self.requested, settings, out)?;
                self.phase = Phase::Erect;
            }
            Phase::Erect => {
                let mut r = Reader(packet);
                check(r.byte()? == ERECT_DOMAIN)?;
                for _ in 0..2 {
                    let value = r.per_block()?;
                    check((1..=4).contains(&value.len()))?;
                }
                r.finish()?;
                self.phase = Phase::Attach;
            }
            Phase::Attach => {
                check(packet == [ATTACH_USER])?;
                let [a, b] = self.user.per_offset().to_be_bytes();
                wire::tpkt(out, &[ATTACH_CONFIRM, 0, a, b])?;
                self.phase = Phase::Join;
            }
            Phase::Join => {
                let mut r = Reader(packet);
                check(r.byte()? == CHANNEL_JOIN && r.be16()? == self.user.per_offset())?;
                let channel = r.be16()?;
                r.finish()?;
                check((GLOBAL..=self.user.0).contains(&channel))?;
                let bit = 1 << (channel - GLOBAL);
                check(self.pending_joins & bit != 0)?;
                self.pending_joins &= !bit;
                let [a, b] = self.user.per_offset().to_be_bytes();
                let [c, d] = channel.to_be_bytes();
                wire::tpkt(out, &[JOIN_CONFIRM, 0, a, b, c, d, c, d])?;
                if self.pending_joins == 0 {
                    self.phase = Phase::Info;
                }
            }
            _ => {
                let mut r = Reader(packet);
                check(packet.len() <= MAX_MCS_DATA)?;
                check(r.byte()? == SEND_DATA && r.be16()? == self.user.per_offset())?;
                let channel = r.be16()?;
                // Unsegmented MCS SendDataRequest only.
                check(r.byte()? & BEGIN_AND_END == BEGIN_AND_END)?;
                let data = r.per_block()?;
                r.finish()?;
                if channel != GLOBAL {
                    // Do not interpret, decompress, reassemble or forward
                    // clipboard, file, device, audio or dynamic channels.
                    check(channel > GLOBAL && channel < self.user.0 && data.len() >= 8)?;
                    return Ok(Event::Continue);
                }
                return self.share(data, out);
            }
        }
        Ok(Event::Continue)
    }

    pub(super) fn send_data(&self, kind: u8, payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        check(self.phase == Phase::Active)?;
        wire::send_data(kind, payload, out)
    }

    pub(super) fn disconnect(&self, reason: Disconnect, out: &mut Vec<u8>) -> io::Result<()> {
        if self.phase != Phase::Active {
            return Ok(()); // The client already sent its disconnect.
        }
        // [MS-RDPBCGR] 3.1.5.1.1 and 4.2.3. T.125 PER choice 8 followed
        // by the three-bit reason split across the two octets.
        let ultimatum = match reason {
            Disconnect::UserRequested => [0x21, 0x80],     // 3
            Disconnect::ProviderInitiated => [0x20, 0x80], // 1
        };
        wire::tpkt(out, &ultimatum)
    }
}

#[cfg(test)]
pub(super) fn connection_frames() -> Vec<Vec<u8>> {
    test::frames(0)
}

#[cfg(test)]
pub(super) fn suppress_frame(suppressed: bool) -> Vec<u8> {
    // Suppress Output contains the desktop rectangle only on resume.
    let mut body = vec![u8::from(!suppressed), 0, 0, 0];
    if !suppressed {
        for value in [0_u16, 0, 1279, 719] {
            body.extend(value.to_le_bytes());
        }
    }
    test::share(1004, 35, &body)
}

#[cfg(test)]
pub(super) fn refresh_frame(areas: &[[u16; 4]]) -> Vec<u8> {
    let mut body = vec![areas.len() as u8, 0, 0, 0];
    body.extend(areas.iter().flatten().flat_map(|v| v.to_le_bytes()));
    test::share(1004, 33, &body)
}
