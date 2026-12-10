use crate::guest::memory::{read_u32, read_u64};
use anyhow::{bail, ensure};

use super::{POLL_GUEST_STREAM, SyscallContext, poll};

const POLLOUT: u64 = 0x0004;
const POLLHUP: u64 = 0x0010;
const POLLWRNORM: u64 = 0x0100;

impl SyscallContext<'_, '_> {
    pub(super) fn poll_call(
        &mut self,
        memory: &mut [u8],
        call: &str,
        args: &[u64],
    ) -> anyhow::Result<u64> {
        match (call, args) {
            ("poll_select_set_timeout", &[_, seconds, nanos])
                if (seconds as i64) < 0 || nanos >= 1_000_000_000 =>
            {
                Ok(-22i64 as u64)
            }
            // The generated ppoll entry has already initialized the deadline to zero.
            ("poll_select_set_timeout", &[_, 0, 0]) | ("set_user_sigmask", &[0, _]) => Ok(0),
            ("poll_select_finish", &[deadline, _, 2, result]) => {
                ensure!(
                    read_u64(memory, deadline)? == 0
                        && read_u64(memory, deadline + poll::TIMESPEC64_FIELD_1 as u64)? == 0,
                    "The poll probe only supports an immediate deadline"
                );
                Ok(result)
            }
            ("poll_freewait", &[table]) => {
                ensure!(
                    read_u64(memory, table + poll::POLL_WQUEUES_FIELD_1 as u64)? == 0
                        && read_u32(memory, table + poll::POLL_WQUEUES_FIELD_5 as u64)? == 0,
                    "The poll probe did not register wait queues"
                );
                Ok(0)
            }
            ("__kmalloc_noprof" | "kfree", _) => self.task.call(memory, call, args),
            _ => bail!("Unsupported guest poll operation {call}({args:?})"),
        }
    }

    pub(super) fn poll_file(
        &self,
        memory: &[u8],
        target: u64,
        file: u64,
        table: u64,
    ) -> anyhow::Result<u64> {
        ensure!(
            target == POLL_GUEST_STREAM && read_u64(memory, table)? == 0,
            "The poll probe expects immediate polling of a guest stream"
        );
        self.task.file(file)?;
        if self.stream_files[0] == Some(file) {
            return match &self.stdin {
                Some(stdin) => stdin.poll(),
                None => Ok(POLLHUP),
            };
        }
        ensure!(
            self.stream_files[1..].contains(&Some(file)),
            "Guest poll referenced an unknown stream"
        );
        Ok(POLLOUT | POLLWRNORM)
    }
}
