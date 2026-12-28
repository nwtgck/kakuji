//! The guest display outlives its clients. Each owner gets a distinct link.

use std::io;

use super::bridge::{GuiChannel, MAX_PAYLOAD, Packet};

#[derive(Default)]
pub(super) struct DisplaySession {
    generation: u32,
    closing: Option<u32>,
    phase: LinkPhase,
    input: Vec<u8>,
    sent: usize,
}

#[derive(Default, PartialEq, Eq)]
enum LinkPhase {
    #[default]
    Detached,
    Opening,
    Open,
    Ended,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum DisplayEvent<'a> {
    Bytes(&'a [u8]),
    End,
    Close,
}

impl DisplaySession {
    pub(super) fn attach(&mut self) {
        self.detach();
        self.generation = self.generation.wrapping_add(1).max(1);
        self.phase = LinkPhase::Opening;
    }

    pub(super) fn detach(&mut self) {
        match self.phase {
            LinkPhase::Open | LinkPhase::Ended => self.closing = Some(self.generation),
            // Rapid replacements before Open must preserve the previous Close.
            LinkPhase::Opening | LinkPhase::Detached => {}
        }
        self.phase = LinkPhase::Detached;
        // A partial write accepted by the bridge keeps its original generation.
        // Anything still queued here belongs only to the departing owner.
        self.input = Vec::new();
        self.sent = 0;
    }

    pub(super) fn event<'a>(&self, packet: Packet<'a>) -> Option<DisplayEvent<'a>> {
        if self.phase != LinkPhase::Open {
            return None;
        }
        let (id, event) = match packet {
            Packet::Bytes(id, data) => (id, DisplayEvent::Bytes(data)),
            Packet::End(id) => (id, DisplayEvent::End),
            Packet::Close(id) => (id, DisplayEvent::Close),
            Packet::Open(_) => return None,
        };
        (id == self.generation).then_some(event)
    }

    pub(super) fn input_pending(&self) -> bool {
        !self.input.is_empty()
    }

    pub(super) fn input_buffer(&mut self) -> &mut Vec<u8> {
        debug_assert!(self.phase == LinkPhase::Open && self.input.is_empty());
        &mut self.input
    }

    pub(super) fn has_pending(&self, input_closed: bool) -> bool {
        self.closing.is_some()
            || self.phase == LinkPhase::Opening
            || self.input_pending()
            || self.phase == LinkPhase::Open && input_closed
    }

    pub(super) fn flush(&mut self, channel: &mut GuiChannel, input_closed: bool) -> io::Result<()> {
        if let Some(id) = self.closing {
            if !channel.try_send(Packet::Close(id))? {
                return Ok(());
            }
            self.closing = None;
        }
        if self.phase == LinkPhase::Opening {
            if !channel.try_send(Packet::Open(self.generation))? {
                return Ok(());
            }
            self.phase = LinkPhase::Open;
        }
        if self.phase != LinkPhase::Open {
            return Ok(());
        }
        if self.input_pending() {
            let end = self.input.len().min(self.sent + MAX_PAYLOAD);
            if channel.try_send(Packet::Bytes(self.generation, &self.input[self.sent..end]))? {
                self.sent = end;
                if self.sent == self.input.len() {
                    self.sent = 0;
                    self.input.clear();
                    if self.input.capacity() > MAX_PAYLOAD * 2 {
                        self.input = Vec::new();
                    }
                }
            }
        }
        if input_closed
            && !self.input_pending()
            && channel.try_send(Packet::End(self.generation))?
        {
            self.phase = LinkPhase::Ended;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{DisplayEvent, DisplaySession};
    use crate::framed::FramedChannel;
    use crate::host::gui::bridge::{GuiChannel, MAX_PAYLOAD, PACKET_CAPACITY, Packet};

    #[test]
    fn takeover_drops_unsent_input_and_skips_an_unopened_owner() -> anyhow::Result<()> {
        let (host, guest) = FramedChannel::pair()?;
        let (mut host, mut guest) = (GuiChannel(host), GuiChannel(guest));
        let mut buffer = [0; PACKET_CAPACITY];
        let mut display = DisplaySession::default();
        display.attach();
        display.flush(&mut host, false)?;
        assert_eq!(guest.try_receive(&mut buffer)?, Some(Packet::Open(1)));
        display.input_buffer().resize(MAX_PAYLOAD + 1, 1);
        display.flush(&mut host, false)?;
        assert_eq!(
            guest.try_receive(&mut buffer)?,
            Some(Packet::Bytes(1, &[1; MAX_PAYLOAD]))
        );
        assert!(display.input_pending());

        display.attach();
        display.attach();
        assert!(!display.input_pending());
        assert!(display.has_pending(false));
        assert_eq!(display.event(Packet::Bytes(3, b"early")), None);
        display.flush(&mut host, false)?;
        assert_eq!(guest.try_receive(&mut buffer)?, Some(Packet::Close(1)));
        assert_eq!(guest.try_receive(&mut buffer)?, Some(Packet::Open(3)));
        assert_eq!(display.event(Packet::End(1)), None);
        assert_eq!(display.event(Packet::Close(2)), None);
        assert_eq!(
            display.event(Packet::Bytes(3, b"new")),
            Some(DisplayEvent::Bytes(b"new"))
        );

        display.input_buffer().extend_from_slice(b"keys");
        display.flush(&mut host, true)?;
        assert_eq!(
            guest.try_receive(&mut buffer)?,
            Some(Packet::Bytes(3, b"keys"))
        );
        assert_eq!(guest.try_receive(&mut buffer)?, Some(Packet::End(3)));
        assert!(!display.has_pending(true));
        assert_eq!(display.event(Packet::Bytes(3, b"late")), None);
        display.detach();
        display.flush(&mut host, false)?;
        assert_eq!(guest.try_receive(&mut buffer)?, Some(Packet::Close(3)));
        assert_eq!(guest.try_receive(&mut buffer)?, None);
        Ok(())
    }
}
