// The boot implementation supplies actual guest printk records. No host
// messages, launcher diagnostics or guest stdout enter this buffer.
use std::cell::Cell;

const CAPACITY: usize = 1 << 17;
const CLOSE: i32 = 0;
const OPEN: i32 = 1;
const READ: i32 = 2;
const READ_ALL: i32 = 3;
const READ_CLEAR: i32 = 4;
const CLEAR: i32 = 5;
const SIZE_UNREAD: i32 = 9;
const SIZE_BUFFER: i32 = 10;

#[derive(Default)]
pub(super) struct KernelLog {
    bytes: Vec<u8>,
    // READ and READ_ALL have independent positions shared by guest processes.
    read: Cell<usize>,
    cleared: Cell<usize>,
}

impl KernelLog {
    pub(super) fn from_boot(mut bytes: Vec<u8>) -> Self {
        let skip = tail_start(&bytes, CAPACITY);
        bytes.drain(..skip);
        Self {
            bytes,
            ..Self::default()
        }
    }

    // None requests an interruptible wait for the next message.
    pub(super) fn syslog<E>(
        &self,
        action: i32,
        address: u64,
        length: i32,
        privileged: bool,
        copy: impl FnOnce(&[u8]) -> Result<bool, E>,
    ) -> Result<Option<i64>, E> {
        if !privileged && !matches!(action, READ_ALL | SIZE_BUFFER) {
            return Ok(Some(-1)); // EPERM
        }
        let count = match action {
            OPEN | CLOSE => 0,
            SIZE_BUFFER => CAPACITY as i64,
            SIZE_UNREAD => (self.bytes.len() - self.read.get()) as i64,
            CLEAR => {
                self.cleared.set(self.bytes.len());
                0
            }
            READ | READ_ALL | READ_CLEAR => {
                if address == 0 || length < 0 {
                    return Ok(Some(-22)); // EINVAL
                }
                if length == 0 {
                    return Ok(Some(0));
                }
                let length = length as usize;
                let data = if action == READ {
                    let unread = &self.bytes[self.read.get()..];
                    if unread.is_empty() {
                        return Ok(None);
                    }
                    // A partial record is allowed only for the first record.
                    let prefix = &unread[..unread.len().min(length)];
                    let end = prefix
                        .iter()
                        .rposition(|&b| b == b'\n')
                        .map_or(prefix.len(), |i| i + 1);
                    &prefix[..end]
                } else {
                    let records = &self.bytes[self.cleared.get()..];
                    &records[tail_start(records, length)..]
                };
                if !data.is_empty() && !copy(data)? {
                    return Ok(Some(-14)); // EFAULT
                }
                if action == READ {
                    self.read.set(self.read.get() + data.len());
                } else if action == READ_CLEAR {
                    self.cleared.set(self.bytes.len());
                }
                data.len() as i64
            }
            6..=8 => -95, // No guest printk console to configure.
            _ => -22,
        };
        Ok(Some(count))
    }
}

// READ_ALL returns the newest complete records that fit.
fn tail_start(bytes: &[u8], limit: usize) -> usize {
    if bytes.len() <= limit {
        return 0;
    }
    let first = bytes.len() - limit - 1;
    bytes[first..]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(bytes.len(), |i| first + i + 1)
}

#[cfg(test)]
mod test {
    use super::*;
    use std::convert::Infallible;

    #[test]
    fn read_all_preserves_whole_records_and_the_independent_read_cursor() -> anyhow::Result<()> {
        let bytes = b"<6>first\n<3>last\n";
        let log = KernelLog::from_boot(bytes.to_vec());
        let mut out = Vec::new();
        let mut copy = |data: &[u8]| {
            out.extend_from_slice(data);
            Ok::<_, Infallible>(true)
        };
        assert_eq!(log.syslog(READ_ALL, 1, 7, false, &mut copy)?, Some(0));
        assert_eq!(log.syslog(READ_ALL, 1, 8, false, &mut copy)?, Some(8));
        assert_eq!(log.syslog(READ_CLEAR, 1, 16, false, &mut copy)?, Some(-1));
        assert_eq!(
            log.syslog(READ_CLEAR, 1, 16, true, |_| Ok::<_, Infallible>(false))?,
            Some(-14)
        );
        assert_eq!(
            log.syslog(READ_CLEAR, 1, 16, true, |_| Err("copy failed")),
            Err("copy failed")
        );
        assert_eq!(log.syslog(READ_CLEAR, 1, 16, true, &mut copy)?, Some(8));
        assert_eq!(log.syslog(READ_ALL, 1, 32, true, &mut copy)?, Some(0));
        assert_eq!(log.syslog(READ, 1, 5, true, &mut copy)?, Some(5));
        assert_eq!(log.syslog(SIZE_UNREAD, 0, 0, true, &mut copy)?, Some(12));
        assert_eq!(log.syslog(READ, 1, 32, true, &mut copy)?, Some(12));
        assert_eq!(log.syslog(READ, 1, 1, true, &mut copy)?, None);
        assert_eq!(&out, b"<3>last\n<3>last\n<6>first\n<3>last\n");
        Ok(())
    }
}
