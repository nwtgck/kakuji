//! Enhanced RDP Security (TLS): the Info and License PDUs still carry a
//! basic security header, but subsequent Share PDUs do not.
use super::wire::{self, Reader, ShareType, check, invalid, send_data};
use super::{Event, Phase, Protocol, RefreshAreas, SERVER, SHARE, capabilities};
use std::io;

// Parse lengths in place. Neither login fields, a redirected password,
// a shell command nor a reconnect cookie is used to configure the guest.
fn client_info(mut info: Reader<'_>) -> io::Result<()> {
    const SEC_INFO_PKT: u16 = 0x0040;
    const INFO_UNICODE: u32 = 0x10;
    // 3.3.5.3.11: under TLS the Standard RDP encryption level is NONE.
    // Even if SEC_ENCRYPT is set the Info PDU is protected by TLS alone.
    check(info.le16()? & SEC_INFO_PKT != 0)?;
    info.take(6)?; // flagsHi, code page
    let terminator = if info.le32()? & INFO_UNICODE != 0 {
        2
    } else {
        1
    };
    let mut lengths = [0; 5];
    for n in &mut lengths {
        *n = info.le16()? as usize;
        check(*n % terminator == 0 && *n + terminator <= 512)?;
    }
    for len in lengths {
        info.take(len)?;
        check(info.take(terminator)?.iter().all(|&v| v == 0))?;
    }
    if info.0.is_empty() {
        return Ok(());
    }
    // Extended Info address and client path lengths include their terminators.
    info.take(2)?;
    for max in [80, 512] {
        let len = usize::from(info.le16()?);
        check(len <= max && len % 2 == 0)?;
        info.take(len)?;
    }
    for size in [172, 4, 4] {
        if info.0.is_empty() {
            return Ok(());
        }
        info.take(size)?;
    }
    if !info.0.is_empty() {
        let len = info.le16()?;
        check(matches!(len, 0 | 28))?;
        info.take(len as usize)?;
    }
    if !info.0.is_empty() {
        info.take(4)?;
    }
    if !info.0.is_empty() {
        let len = info.le16()?;
        check(len <= 254 && len % 2 == 0)?;
        info.take(len as usize)?;
        // The final dynamicDaylightTimeDisabled word is optional.
        if !info.0.is_empty() {
            info.take(2)?;
        }
    }
    info.finish()
}

const CONTROL: u8 = 20;
const POINTER: u8 = 27;
const INPUT: u8 = 28;
const SYNCHRONIZE: u8 = 31;
const REFRESH_RECT: u8 = 33;
const SUPPRESS_OUTPUT: u8 = 35;
const SHUTDOWN_REQUEST: u8 = 36;
const FONT_LIST: u8 = 39;
const FONT_MAP: u8 = 40;

const REQUEST_CONTROL: u16 = 1;
const GRANTED_CONTROL: u8 = 2;
const COOPERATE: u8 = 4;
const SYSTEM_POINTER_DEFAULT: [u8; 8] = [1, 0, 0, 0, 0, 0x7f, 0, 0];

impl Protocol {
    pub(super) fn share<'a>(&mut self, data: &'a [u8], out: &mut Vec<u8>) -> io::Result<Event<'a>> {
        let mut r = Reader(data);
        if self.phase == Phase::Info {
            client_info(r)?;
            wire::license(out)?;
            capabilities::demand(self, out)?;
            self.phase = Phase::Confirm;
            return Ok(Event::Continue);
        }
        check(r.le16()? as usize == data.len())?;
        let pdu = ShareType(r.le16()?);
        check(r.le16()? == self.user.0 && r.le32()? == SHARE)?;
        if self.phase == Phase::Confirm {
            check(pdu == ShareType::CONFIRM_ACTIVE)?;
            self.bitmap_compression = capabilities::confirm(r)?;
            send_data(SYNCHRONIZE, &[1, 0, 0, 0], out)?;
            self.phase = Phase::Synchronize;
            return Ok(Event::Continue);
        }
        check(pdu == ShareType::DATA)?;
        // Ignore uncompressedLength: clients disagree on whether it
        // counts headers (4.1.14, 4.1.18). Use the checked outer lengths.
        r.take(4)?;
        let kind = r.byte()?;
        check(r.byte()? == 0)?;
        r.take(2)?;
        if kind == INPUT {
            check(self.phase.accepts_input())?;
            let count = r.le16()?;
            r.take(2)?;
            check(count > 0 && r.0.len() == count as usize * 12)?;
            return Ok(Event::Input {
                fast: false,
                count,
                events: r.0,
            });
        }
        match self.phase {
            Phase::Synchronize => {
                check(kind == SYNCHRONIZE && r.0.len() == 4 && r.le16()? == 1)?;
                self.phase = Phase::Cooperate;
            }
            Phase::Cooperate => {
                check(kind == CONTROL && r.0.len() == 8 && r.le16()? == u16::from(COOPERATE))?;
                send_data(CONTROL, &[COOPERATE, 0, 0, 0, 0, 0, 0, 0], out)?;
                self.phase = Phase::RequestControl;
            }
            Phase::RequestControl => {
                check(kind == CONTROL && r.0.len() == 8 && r.le16()? == REQUEST_CONTROL)?;
                let [lo, hi] = self.user.0.to_le_bytes();
                let [slo, shi] = SERVER.0.to_le_bytes();
                send_data(CONTROL, &[GRANTED_CONTROL, 0, lo, hi, slo, shi, 0, 0], out)?;
                self.phase = Phase::Fonts;
            }
            Phase::Fonts => {
                check(kind == FONT_LIST && r.0.len() == 8)?;
                send_data(FONT_MAP, &[0, 0, 0, 0, 3, 0, 4, 0], out)?;
                // The framebuffer doesn't include a cursor. Use the client's.
                send_data(POINTER, &SYSTEM_POINTER_DEFAULT, out)?;
                self.phase = Phase::Active;
                return Ok(Event::Ready);
            }
            Phase::Active => return active(kind, r),
            _ => return Err(invalid()),
        }
        Ok(Event::Continue)
    }
}

// TS_RECTANGLE16 has inclusive endpoints. Leave them inclusive until
// clipping so a right or bottom coordinate of 65535 cannot wrap.
fn rectangle(r: &mut Reader<'_>) -> io::Result<[u16; 4]> {
    let [left, top, right, bottom] = [r.le16()?, r.le16()?, r.le16()?, r.le16()?];
    check(left <= right && top <= bottom)?;
    Ok([left, top, right, bottom])
}

impl Iterator for RefreshAreas<'_> {
    type Item = io::Result<[u16; 4]>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.0.is_empty() {
            return None;
        }
        Some(rectangle(&mut self.remaining))
    }
}

fn active(kind: u8, mut r: Reader<'_>) -> io::Result<Event<'_>> {
    match kind {
        REFRESH_RECT => {
            let count = r.byte()?;
            r.take(3)?;
            check(count > 0 && r.0.len() == usize::from(count) * 8)?;
            Ok(Event::Refresh(RefreshAreas { remaining: r }))
        }
        SUPPRESS_OUTPUT => {
            let allow = r.byte()?;
            r.take(3)?;
            check(allow <= 1)?;
            if allow == 1 {
                rectangle(&mut r)?;
            }
            r.finish()?;
            Ok(Event::Suppress(allow == 0))
        }
        SHUTDOWN_REQUEST => {
            r.finish()?;
            // [MS-RDPBCGR] 3.3.5.4.1. There is no logged-on RDP account.
            // Only close this connection. The guest continues to run.
            Ok(Event::Closed)
        }
        _ => Ok(Event::Continue),
    }
}
