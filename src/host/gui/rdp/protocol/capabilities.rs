//! [MS-RDPBCGR] 2.2.1.13 and 2.2.7.1. Each capability begins with its
//! type and length in bytes, including that four-byte header.
use super::wire::{self, Reader, ShareType, check, invalid};
use super::{Protocol, SERVER};
use std::io;

const CAP_GENERAL: u16 = 1;
const CAP_BITMAP: u16 = 2;
const CAP_ORDER: u16 = 3;
const CAP_POINTER: u16 = 8;
const CAP_SHARE: u16 = 9;
const CAP_INPUT: u16 = 13;
const CAP_FONT: u16 = 14;
const CAP_VIRTUAL_CHANNEL: u16 = 20;

const INPUT_FLAGS: u16 = 0x0001 // scancodes
    | 0x0004 // extended mouse
    | 0x0010 // Unicode
    | 0x0020 // fast-path input v2
    | 0x0100; // horizontal wheel

fn words(buf: &mut Vec<u8>, fields: &[u16]) {
    for word in fields {
        buf.extend(word.to_le_bytes());
    }
}

pub(super) fn demand(protocol: &Protocol, out: &mut Vec<u8>) -> io::Result<()> {
    // The eight capability sets are fixed. Only the negotiated color depth
    // and the configured display dimensions vary across connections.
    const COUNT: u16 = 8;
    const LENGTH: u16 = 4 + 8 + 24 + 28 + 88 + 10 + 88 + 4 + 8;
    let name = b"RDP\0";
    let size = 14 + name.len() + usize::from(LENGTH) + 4;
    wire::share_header(out, ShareType::DEMAND_ACTIVE, size)?;
    words(out, &[name.len() as u16, LENGTH]);
    out.extend(name);
    let start = out.len();
    words(out, &[COUNT, 0]); // numberCapabilities, pad
    words(out, &[CAP_SHARE, 8, SERVER.0, 0]); // nodeID, pad

    words(out, &[CAP_GENERAL, 24, 4, 0, 0x0200]); // UNIX, unspecified minor, protocol version
    out.extend([0; 12]); // no general compression or fast-path output
    out.extend([1, 1]); // Refresh Rect and Suppress Output

    words(out, &[CAP_BITMAP, 28, protocol.depth, 1, 1, 1]); // legacy 1/4/8 bpp flags
    // Let the client resize its desktop to our dimensions at activation.
    // Only the server can initiate a new capability exchange (1.3.1.3).
    // We keep this size for the connection and expose no Display Control channel.
    const DESKTOP_RESIZE: u16 = 1;
    words(out, &[protocol.width, protocol.height, 0, DESKTOP_RESIZE]);
    // bitmapCompressionFlag and multipleRectangleSupport must both be set
    // even though each update contains one rectangle, compressed or raw.
    words(out, &[1, 0, 1, 0]);

    words(out, &[CAP_ORDER, 88]);
    out.extend([0; 20]); // terminalDescriptor and pad
    words(out, &[1, 20, 0, 1, 0, 2]); // granularity, pad, level, fonts, NEGOTIATEORDERSUPPORT
    out.extend([0; 52]); // empty order support mask, no drawing extensions

    words(out, &[CAP_POINTER, 10, 1, 0, 0]); // system pointer, no pointer cache
    words(out, &[CAP_INPUT, 88, INPUT_FLAGS, 0]);
    out.extend([0; 80]); // keyboard details and IME filename are client-side fields
    words(out, &[CAP_FONT, 4]);
    words(out, &[CAP_VIRTUAL_CHANNEL, 8, 0, 0]); // no channel compression
    debug_assert_eq!(out.len() - start, usize::from(LENGTH));
    out.extend([0; 4]); // sessionId
    Ok(())
}

pub(super) fn confirm(mut r: Reader<'_>) -> io::Result<bool> {
    check(r.le16()? == SERVER.0)?;
    let source = r.le16()?;
    let combined = r.le16()?;
    r.take(source as usize)?;
    check(r.0.len() == combined as usize)?;
    let count = r.le16()?;
    check(count <= 128)?;
    r.take(2)?;
    // We use the basic bitmap and general capabilities only. Do not select
    // any of the optional codecs, caches or output formats offered here.
    let mut general = false;
    let mut compression = None;
    for _ in 0..count {
        let kind = r.le16()?;
        let size = r.le16()?.checked_sub(4).ok_or_else(invalid)?;
        let body = r.take(usize::from(size))?;
        match kind {
            CAP_GENERAL => {
                check(!general && body.len() >= 20)?;
                general = true;
            }
            CAP_BITMAP => {
                check(compression.is_none() && body.len() >= 24)?;
                // 2.2.7.1.2 requires bitmapCompressionFlag to be TRUE.
                // Tolerate clients that omit support by sending raw pixels.
                compression = Some(u16::from_le_bytes([body[16], body[17]]) == 1);
            }
            _ => {}
        }
    }
    r.finish()?;
    check(general)?;
    compression.ok_or_else(invalid)
}
