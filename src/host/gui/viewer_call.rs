//! Encode STREAM calls using the operations shared with the guest display server.

#[path = "../../guest/display_call.rs"]
mod display_call;

pub(super) use display_call::{CALL, Call, POPUP_GRABBED};

pub(super) fn call(out: &mut Vec<u8>, op: Call, words: &[u32]) {
    let bytes = words.len() as u32 * 4;
    header(out, op, bytes);
    for word in words {
        out.extend_from_slice(&word.to_le_bytes());
    }
}

pub(super) fn commit(out: &mut Vec<u8>, conn: u32, ch: char) {
    let mut buffer = [0; 4];
    let text = ch.encode_utf8(&mut buffer);
    let len = text.len() as u32;
    header(out, Call::CommitString, 8 + len);
    out.extend_from_slice(&conn.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(text.as_bytes());
}

fn header(out: &mut Vec<u8>, op: Call, bytes: u32) {
    out.extend_from_slice(&(bytes + 7).to_le_bytes());
    out.push(CALL);
    out.extend_from_slice(&(op as u16).to_le_bytes());
    out.extend_from_slice(&bytes.to_le_bytes());
}
