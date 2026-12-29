//! Per-link input state, discarded when the viewer goes away. Only outbound
//! viewer calls pass here, never pixels or audio.

use super::MAX_PAYLOAD;
use crate::host::gui::viewer_call::{CALL, Call, call};

const INPUT_BYTES: usize = 7 + 4 * 4;
const MAX_HELD: usize = 64;
const _: () = assert!(MAX_HELD * (4 + INPUT_BYTES) <= MAX_PAYLOAD);

struct Held {
    button: bool,
    connection: u32,
    time: u32,
    code: u32,
}

#[derive(Default)]
pub(super) struct Pressed {
    held: Vec<Held>,
    prefix: [u8; 4],
    data: [u8; INPUT_BYTES],
    received: usize,
}

impl Pressed {
    // Keep small, complete calls together when splitting a locally generated
    // batch. Large pastes and partial browser records still stream through.
    pub(super) fn packet_len(&self, bytes: &[u8]) -> usize {
        if bytes.len() <= MAX_PAYLOAD || self.received != 0 {
            return bytes.len().min(MAX_PAYLOAD);
        }
        let mut end = 0;
        while end + 4 <= MAX_PAYLOAD {
            let len = word(&bytes[end..]) as usize;
            if len > MAX_PAYLOAD - end - 4 {
                break;
            }
            end += 4 + len;
        }
        if end == 0 { MAX_PAYLOAD } else { end }
    }

    pub(super) fn observe(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.received < 4 {
                let n = (4 - self.received).min(bytes.len());
                self.prefix[self.received..self.received + n].copy_from_slice(&bytes[..n]);
                self.received += n;
                if self.received < 4 {
                    return;
                }
                bytes = &bytes[n..];
            }
            let len = u32::from_le_bytes(self.prefix) as usize;
            let offset = self.received - 4;
            let n = (len - offset).min(bytes.len());
            // Both the browser and Scene emit one call per record. Skip
            // everything except the fixed-size input records without copying.
            if len == INPUT_BYTES {
                self.data[offset..offset + n].copy_from_slice(&bytes[..n]);
            }
            bytes = &bytes[n..];
            self.received += n;
            if offset + n == len {
                if len == INPUT_BYTES {
                    self.record();
                    self.data.fill(0);
                }
                self.received = 0;
            }
        }
    }

    fn record(&mut self) {
        let bytes = &self.data;
        if bytes[0] != CALL || word(&bytes[3..]) != 16 {
            return;
        }
        let op = u16::from_le_bytes([bytes[1], bytes[2]]);
        let button = op == Call::PointerButton as u16;
        if !button && op != Call::Key as u16 {
            return;
        }
        let connection = word(&bytes[7..]);
        let code = word(&bytes[15..]);
        let existing = self
            .held
            .iter()
            .position(|h| h.connection == connection && h.button == button && h.code == code);
        match (word(&bytes[19..]), existing) {
            (1, None) if self.held.len() < MAX_HELD => {
                self.held.push(Held {
                    button,
                    connection,
                    time: word(&bytes[11..]),
                    code,
                });
            }
            (0, Some(i)) => {
                self.held.remove(i);
            }
            _ => {}
        }
    }

    pub(super) fn release(&self, out: &mut Vec<u8>) {
        // Never finish a truncated record with synthetic input bytes.
        if self.received == 0 {
            for h in self.held.iter().rev() {
                let op = if h.button {
                    Call::PointerButton
                } else {
                    Call::Key
                };
                call(out, op, &[h.connection, h.time, h.code, 0]);
            }
        }
    }
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[cfg(test)]
mod tests {
    use super::{Call, INPUT_BYTES, MAX_HELD, MAX_PAYLOAD, Pressed, call};

    #[test]
    fn split_stream_skips_paste_and_remembers_only_held_inputs() {
        let mut records = Vec::new();
        call(&mut records, Call::Key, &[2, 12, 42, 1]);
        call(&mut records, Call::Key, &[2, 12, 42, 1]);
        call(&mut records, Call::Key, &[5, 13, 42, 1]);
        call(&mut records, Call::Key, &[2, 14, 42, 0]);
        let mut paste = Vec::new();
        call(&mut paste, Call::Key, &[8, 14, 33, 1]);
        paste.resize(8 * MAX_PAYLOAD, 0);
        records.extend_from_slice(&(paste.len() as u32).to_le_bytes());
        records.extend_from_slice(&paste);
        call(&mut records, Call::PointerButton, &[8, 15, 272, 1]);

        let mut expected = Vec::new();
        call(&mut expected, Call::PointerButton, &[8, 15, 272, 0]);
        call(&mut expected, Call::Key, &[5, 13, 42, 0]);
        for n in [1, 3, 7, 26, 27, 28, MAX_PAYLOAD, records.len()] {
            let mut state = Pressed::default();
            for chunk in records.chunks(n) {
                state.observe(chunk);
            }
            let mut release = Vec::new();
            state.release(&mut release);
            assert_eq!(release, expected);
            state.observe(&release);
            assert!(state.held.is_empty());
        }
    }

    #[test]
    fn bounded_release_batch_never_follows_an_incomplete_record() {
        let mut records = Vec::new();
        for code in 0..400 {
            call(&mut records, Call::Key, &[2, 12, code, 1]);
        }
        let mut state = Pressed::default();
        let n = state.packet_len(&records);
        assert_eq!(n, MAX_PAYLOAD - MAX_PAYLOAD % (4 + INPUT_BYTES));
        state.observe(&records[..n]);
        let mut release = Vec::new();
        state.release(&mut release);
        assert_eq!(release.len(), MAX_HELD * (4 + INPUT_BYTES));

        release.clear();
        for byte in &records[n..n + 3 + INPUT_BYTES] {
            state.observe(&[*byte]);
            state.release(&mut release);
            assert!(release.is_empty());
        }
    }
}
