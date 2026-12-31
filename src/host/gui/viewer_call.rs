//! Encode STREAM calls using the operations shared with the guest display server.

#[path = "../../guest/display_call.rs"]
mod display_call;

use super::evdev::EvdevKeyCode;
pub(super) use display_call::{CALL, Call, DisplayConnectionId, POPUP_GRABBED};

pub(super) fn call(out: &mut Vec<u8>, op: Call, words: &[u32]) {
    header(out, op, words.len() as u32 * 4);
    write_words(out, words);
}

pub(super) fn call_for_connection(
    out: &mut Vec<u8>,
    op: Call,
    conn: DisplayConnectionId,
    words: &[u32],
) {
    header(out, op, 4 + words.len() as u32 * 4);
    out.extend_from_slice(&conn.as_raw().to_le_bytes());
    write_words(out, words);
}

fn write_words(out: &mut Vec<u8>, words: &[u32]) {
    for word in words {
        out.extend_from_slice(&word.to_le_bytes());
    }
}

pub(super) fn key(
    out: &mut Vec<u8>,
    conn: DisplayConnectionId,
    time: u32,
    code: EvdevKeyCode,
    down: bool,
) {
    call_for_connection(
        out,
        Call::Key,
        conn,
        &[time, code.as_raw(), u32::from(down)],
    );
}

pub(super) fn commit(out: &mut Vec<u8>, conn: DisplayConnectionId, ch: char) {
    let mut buffer = [0; 4];
    let text = ch.encode_utf8(&mut buffer);
    let len = text.len() as u32;
    header(out, Call::CommitString, 8 + len);
    out.extend_from_slice(&conn.as_raw().to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(text.as_bytes());
}

fn header(out: &mut Vec<u8>, op: Call, bytes: u32) {
    out.extend_from_slice(&(bytes + 7).to_le_bytes());
    out.push(CALL);
    out.extend_from_slice(&(op as u16).to_le_bytes());
    out.extend_from_slice(&bytes.to_le_bytes());
}
