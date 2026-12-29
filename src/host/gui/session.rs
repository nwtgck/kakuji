//! The guest display outlives its clients. Each owner gets a distinct link.

mod pressed;

use std::io;
use std::time::{Duration, Instant};

use super::bridge::{GuiChannel, MAX_PAYLOAD, Packet};
use pressed::Pressed;

#[derive(Default)]
pub(super) struct DisplaySession {
    generation: u32,
    closing: Option<Closing>,
    phase: LinkPhase,
    input: Vec<u8>,
    sent: usize,
    pressed: Pressed,
}

#[derive(Clone, Copy)]
enum Closing {
    Release(u32),
    Drain(u32, Instant),
    Close(u32),
}

#[derive(Default, PartialEq, Eq)]
enum LinkPhase {
    #[default]
    Detached,
    Opening,
    Open,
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
            LinkPhase::Open => {
                // Drop unsent events. Release only presses already accepted by
                // the bridge, on the same link and before its Close.
                self.input = Vec::new();
                self.sent = 0;
                self.pressed.release(&mut self.input);
                self.pressed = Pressed::default();
                self.closing = Some(if self.input.is_empty() {
                    Closing::Close(self.generation)
                } else {
                    Closing::Release(self.generation)
                });
            }
            // Rapid replacements before Open must preserve the previous close
            // and any pending input releases for that generation.
            LinkPhase::Opening | LinkPhase::Detached => {}
        }
        self.phase = LinkPhase::Detached;
    }

    pub(super) fn event<'a>(&mut self, packet: Packet<'a>) -> Option<DisplayEvent<'a>> {
        if let Some(Closing::Drain(id, _)) = self.closing
            && matches!(packet, Packet::End(e) | Packet::Close(e) if e == id)
        {
            self.closing = Some(Closing::Close(id));
        }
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
        self.phase == LinkPhase::Open && !self.input.is_empty()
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

    pub(super) fn draining(&self) -> bool {
        matches!(self.closing, Some(Closing::Drain(..)))
    }

    pub(super) fn flush(&mut self, channel: &mut GuiChannel, input_closed: bool) -> io::Result<()> {
        if let Some(closing) = self.closing {
            let id = match closing {
                Closing::Release(id) => {
                    // If we fully close while the compositor is writing a frame,
                    // it can discard the releases. Send EOF first, then drain
                    // the old link until the compositor finishes or times out.
                    if self.flush_input(channel, id)? && channel.try_send(Packet::End(id))? {
                        self.closing = Some(Closing::Drain(
                            id,
                            Instant::now() + Duration::from_millis(250),
                        ));
                    }
                    return Ok(());
                }
                Closing::Drain(_, deadline) if Instant::now() < deadline => return Ok(()),
                Closing::Drain(id, _) | Closing::Close(id) => id,
            };
            if !channel.try_send(Packet::Close(id))? {
                self.closing = Some(Closing::Close(id));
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
        if self.flush_input(channel, self.generation)? && input_closed {
            // WebSocket Close ends the entire display link, just as a
            // takeover does. Close after releasing the viewer's input.
            self.detach();
        }
        Ok(())
    }

    fn flush_input(&mut self, channel: &mut GuiChannel, id: u32) -> io::Result<bool> {
        if self.input.is_empty() {
            return Ok(true);
        }
        let end = self.sent + self.pressed.packet_len(&self.input[self.sent..]);
        if !channel.try_send(Packet::Bytes(id, &self.input[self.sent..end]))? {
            return Ok(false);
        }
        if self.phase == LinkPhase::Open {
            self.pressed.observe(&self.input[self.sent..end]);
        }
        self.sent = end;
        if self.sent < self.input.len() {
            return Ok(false);
        }
        self.sent = 0;
        self.input.clear();
        if self.input.capacity() > MAX_PAYLOAD * 2 {
            self.input = Vec::new();
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::{Closing, DisplayEvent, DisplaySession, Instant};
    use crate::framed::FramedChannel;
    use crate::host::gui::bridge::{GuiChannel, MAX_PAYLOAD, PACKET_CAPACITY, Packet};
    use crate::host::gui::viewer_call::{Call, call};

    #[test]
    fn release_only_accepted_input_before_takeover_or_close() -> anyhow::Result<()> {
        let (host, guest) = FramedChannel::pair()?;
        let (mut host, mut guest) = (GuiChannel(host), GuiChannel(guest));
        let mut buffer = [0; PACKET_CAPACITY];
        let mut display = DisplaySession::default();
        display.attach();
        display.flush(&mut host, false)?;
        assert_eq!(guest.try_receive(&mut buffer)?, Some(Packet::Open(1)));

        let mut down = Vec::new();
        call(&mut down, Call::PointerButton, &[2, 34, 272, 1]);
        let mut up = Vec::new();
        call(&mut up, Call::PointerButton, &[2, 34, 272, 0]);
        display.input_buffer().extend_from_slice(&down);
        display.flush(&mut host, false)?;
        assert_eq!(
            guest.try_receive(&mut buffer)?,
            Some(Packet::Bytes(1, &down))
        );

        // This batch never reached the bridge. Its release and new key
        // press must not change what the previous link receives.
        let batch = display.input_buffer();
        batch.extend_from_slice(&up);
        call(batch, Call::Key, &[2, 55, 42, 1]);
        display.attach();
        display.attach();
        display.flush(&mut host, false)?;
        assert_eq!(guest.try_receive(&mut buffer)?, Some(Packet::Bytes(1, &up)));
        assert_eq!(guest.try_receive(&mut buffer)?, Some(Packet::End(1)));
        assert!(display.draining());
        assert_eq!(display.event(Packet::Bytes(1, b"obsolete")), None);
        assert_eq!(display.event(Packet::End(2)), None);
        assert!(display.draining());
        assert_eq!(guest.try_receive(&mut buffer)?, None);
        assert_eq!(display.event(Packet::End(1)), None);
        assert!(!display.draining());
        display.flush(&mut host, false)?;
        assert_eq!(guest.try_receive(&mut buffer)?, Some(Packet::Close(1)));
        assert_eq!(guest.try_receive(&mut buffer)?, Some(Packet::Open(3)));

        display.input_buffer().extend_from_slice(&down);
        display.flush(&mut host, true)?;
        display.flush(&mut host, true)?;
        assert_eq!(
            guest.try_receive(&mut buffer)?,
            Some(Packet::Bytes(3, &down))
        );
        assert_eq!(guest.try_receive(&mut buffer)?, Some(Packet::Bytes(3, &up)));
        assert_eq!(guest.try_receive(&mut buffer)?, Some(Packet::End(3)));
        assert!(display.draining());
        assert_eq!(display.event(Packet::Close(1)), None);
        assert!(display.draining());
        // A silent compositor cannot hold the display indefinitely.
        display.closing = Some(Closing::Drain(3, Instant::now()));
        display.detach();
        display.flush(&mut host, false)?;
        assert_eq!(guest.try_receive(&mut buffer)?, Some(Packet::Close(3)));
        assert_eq!(guest.try_receive(&mut buffer)?, None);
        Ok(())
    }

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
        display.flush(&mut host, true)?;
        assert!(!display.has_pending(true));
        assert_eq!(display.event(Packet::Bytes(3, b"late")), None);
        display.detach();
        display.flush(&mut host, false)?;
        assert_eq!(guest.try_receive(&mut buffer)?, Some(Packet::Close(3)));
        assert_eq!(guest.try_receive(&mut buffer)?, None);
        Ok(())
    }
}
