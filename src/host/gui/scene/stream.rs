//! Compose a desktop from length-prefixed display records. The HTTP relay
//! can forward fragments directly through its WebSocket RecordEncoder.
//! Only clients needing a local scene buffer complete records here.

use super::{MAX_COMMAND_BATCH, MAX_RECORD, MAX_RETAINED_BUFFER, Scene};
use std::io;

impl Scene {
    // Display records cross serial packet boundaries. Keep only the incomplete
    // record, checking its length before allocating any payload storage.
    pub(in crate::host::gui) fn feed_bytes(
        &mut self,
        mut data: &[u8],
        commands: &mut Vec<u8>,
    ) -> io::Result<()> {
        let mut record = std::mem::take(&mut self.record);
        while !data.is_empty() {
            if record.len() < 4 {
                let n = data.len().min(4 - record.len());
                record.extend_from_slice(&data[..n]);
                data = &data[n..];
            }
            let Some(&prefix) = record.first_chunk::<4>() else {
                break;
            };
            let len = u32::from_le_bytes(prefix) as usize;
            if !(1..=MAX_RECORD).contains(&len) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let left = 4 + len - record.len();
            let n = data.len().min(left);
            if record.len() + n > record.capacity() {
                // A valid length prefix alone must not allocate tens of MiB.
                let target = (record.capacity() * 2).max(record.len() + n).min(4 + len);
                record
                    .try_reserve_exact(target - record.len())
                    .map_err(io::Error::other)?;
            }
            record.extend_from_slice(&data[..n]);
            data = &data[n..];
            if n == left {
                self.feed(&record[4..], commands)?;
                if commands.len() > MAX_COMMAND_BATCH {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if record.capacity() > MAX_RETAINED_BUFFER {
                    record = Vec::new();
                } else {
                    record.clear();
                }
            }
        }
        self.record = record;
        Ok(())
    }
}
#[cfg(test)]
mod test;
