use crate::diagnostic::{bail, ensure};
use crate::kernel::KernelResult;
use std::time::{Duration, Instant};

use crate::guest::io::{
    Output, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLPRI, POLLRDBAND, POLLRDNORM, POLLWRNORM,
    stdin_poll_flags,
};
use crate::guest::memory::{read_u32, read_u64};
use rustix::event::{PollFlags, Timespec};

use super::{FILE_TABLE_SIZE, POLL_GUEST_STREAM, Socket, Stream, SyscallContext, entry, poll};

const POLLWRBAND: u64 = 0x0200;
const SELECT_EVENTS: [u64; 3] = [
    POLLIN | POLLRDNORM | POLLRDBAND | POLLHUP | POLLERR,
    POLLOUT | POLLWRNORM | POLLWRBAND | POLLERR,
    POLLPRI,
];

#[derive(Clone, Copy)]
pub(in super::super) struct PollWait {
    pub deadline: Option<Instant>,
    // A descriptor wakeup can change on each scan. It must not replace the
    // caller's timeout when another reader drains or rearms a timer.
    pub timer: Option<Instant>,
    pub stdin: PollFlags,
    pub stdout: bool,
    pub stderr: bool,
    // A standalone listener or IPC call can legitimately have no other
    // source of wakeups. In that case, sleep until the launcher exits.
    pub allow_idle: bool,
    // A partial transfer may have woken another guest task. Give it a
    // turn before putting the host worker to sleep.
    pub progressed: bool,
    pub pty_bytes: usize,
    pub restore_signal_mask: Option<u64>,
}

impl Default for PollWait {
    fn default() -> Self {
        Self {
            deadline: None,
            timer: None,
            stdin: PollFlags::empty(),
            stdout: false,
            stderr: false,
            allow_idle: false,
            progressed: false,
            pty_bytes: 0,
            restore_signal_mask: None,
        }
    }
}

impl PollWait {
    pub(super) fn watch_output(&mut self, output: Output) {
        match output {
            Output::Stdout => self.stdout = true,
            Output::Stderr => self.stderr = true,
        }
    }

    pub(super) fn watch_socket(&mut self, socket: &Socket<'_>, events: u64) {
        if events & (POLLIN | POLLRDNORM) != 0
            && matches!(socket, Socket::Tcp(tcp) if tcp.listening())
        {
            self.allow_idle = true;
        }
    }

    pub(super) fn watch_timer(&mut self, deadline: Option<Instant>) {
        self.timer = self.timer.into_iter().chain(deadline).min();
    }

    pub(in super::super) fn include(&mut self, other: Self) {
        self.deadline = self
            .deadline
            .into_iter()
            .chain(other.deadline)
            .chain(other.timer)
            .min();
        self.stdin |= other.stdin;
        self.stdout |= other.stdout;
        self.stderr |= other.stderr;
        self.allow_idle |= other.allow_idle;
    }
}

impl SyscallContext<'_, '_> {
    // Raw ppoll and pselect6 update the caller's timespec, including on
    // EINTR. As in poll_select_finish, a read-only timeout cannot turn a
    // completed descriptor scan into EFAULT.
    pub(super) fn finish_poll_timeout(
        &mut self,
        pointer: u64,
        deadline: Option<Instant>,
    ) -> KernelResult<()> {
        if let Some(deadline) = deadline {
            let mut bytes = [0; 16];
            super::clock_syscalls::write_timespec(
                &mut bytes,
                0,
                deadline.saturating_duration_since(Instant::now()),
            )?;
            let _uncopied = self.store_user(pointer, &bytes)?;
        }
        Ok(())
    }

    pub(super) fn ppoll(
        &mut self,
        memory: &mut [u8],
        symbols: &super::Symbols,
        regs: u64,
    ) -> KernelResult<u64> {
        let fds = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)?;
        let nfds = read_u32(memory, regs + 8)?;
        let timeout = read_u64(memory, regs + 16)?;
        let mask = read_u64(memory, regs + 24)?;
        if mask != 0 {
            let size = read_u64(memory, regs + 32)?;
            let result = self.install_wait_mask(memory, mask, size)?;
            if result != 0 {
                return Ok(result);
            }
        }
        if timeout != 0 && self.poll_wait.deadline.is_none() {
            let Some(bytes) = self.cpu.user_read(&self.task.user, timeout, 16)? else {
                return Ok(-14i64 as u64);
            };
            let seconds = read_u64(&bytes, 0)? as i64;
            let nanos = read_u64(&bytes, 8)?;
            if seconds < 0 || nanos >= 1_000_000_000 {
                return Ok(-22i64 as u64);
            }
            let duration = Duration::new(seconds as u64, nanos as u32)
                .min(Duration::from_nanos(i64::MAX as u64));
            if duration.is_zero() {
                return poll::do_sys_poll(memory, symbols, self, fds, nfds, self.immediate_poll);
            }
            self.poll_wait.deadline = Instant::now().checked_add(duration);
        }

        // Run the translated descriptor scan with an immediate deadline.
        // The worker can retry the scan while other guest tasks run.
        self.poll_wait.stdin = PollFlags::empty();
        let result = poll::do_sys_poll(memory, symbols, self, fds, nfds, self.immediate_poll)?;
        let deadline = self.poll_wait.deadline;
        self.waiting = result == 0 && deadline.is_none_or(|end| Instant::now() < end);
        if !self.waiting {
            self.finish_poll_timeout(timeout, deadline)?;
        }
        Ok(result)
    }

    pub(super) fn pselect(&mut self, memory: &mut [u8], regs: u64) -> KernelResult<u64> {
        let nfds = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        if nfds > FILE_TABLE_SIZE {
            return Ok(-22i64 as u64);
        }
        let sigmask = read_u64(memory, regs + 40)?;
        if sigmask != 0 && self.poll_wait.restore_signal_mask.is_none() {
            let Some(mask) = self.cpu.user_read(&self.task.user, sigmask, 16)? else {
                return Ok(-14i64 as u64);
            };
            let address = read_u64(&mask, 0)?;
            if address != 0 {
                let result = self.install_wait_mask(memory, address, read_u64(&mask, 8)?)?;
                if result != 0 {
                    return Ok(result);
                }
            }
        }
        let timeout_pointer = read_u64(memory, regs + 32)?;
        if timeout_pointer != 0 && self.poll_wait.deadline.is_none() {
            let Some(bytes) = self.cpu.user_read(&self.task.user, timeout_pointer, 16)? else {
                return Ok(-14i64 as u64);
            };
            let tv_sec = read_u64(&bytes, 0)? as i64;
            let tv_nsec = read_u64(&bytes, 8)? as i64;
            if tv_sec < 0 || !(0..1_000_000_000).contains(&tv_nsec) {
                return Ok(-22i64 as u64);
            }
            let timeout = Duration::new(tv_sec as u64, tv_nsec as u32)
                .min(Duration::from_nanos(i64::MAX as u64));
            self.poll_wait.deadline = Instant::now().checked_add(timeout);
            if timeout.is_zero() {
                return self.scan_select(memory, regs, nfds);
            }
        }

        let result = self.scan_select(memory, regs, nfds)?;
        if !self.waiting {
            self.finish_poll_timeout(timeout_pointer, self.poll_wait.deadline)?;
        }
        Ok(result)
    }

    fn scan_select(&mut self, memory: &[u8], regs: u64, nfds: u32) -> KernelResult<u64> {
        let addresses = [
            read_u64(memory, regs + 8)?,
            read_u64(memory, regs + 16)?,
            read_u64(memory, regs + 24)?,
        ];
        let len = nfds.div_ceil(64) as usize * 8;
        let mut sets = [None, None, None];
        for (address, set) in addresses.into_iter().zip(&mut sets) {
            if address != 0 && len != 0 {
                let Some(bytes) = self.cpu.user_read(&self.task.user, address, len)? else {
                    return Ok(-14i64 as u64);
                };
                *set = Some(bytes);
            }
        }

        let mut interest = PollFlags::empty();
        let mut ready = 0;
        let immediate_input = self
            .stdin_ready(PollFlags::IN | PollFlags::PRI | PollFlags::RDNORM | PollFlags::RDBAND);
        for fd in 0..nfds {
            let byte = fd as usize / 8;
            let bit = 1u8 << (fd % 8);
            for (index, set) in sets.iter_mut().enumerate() {
                let Some(set) = set else { continue };
                if set[byte] & bit == 0 {
                    continue;
                }
                let Some(file) = self.descriptor_file(fd) else {
                    return Ok(-9i64 as u64);
                };
                let events = self.descriptor_events(file, immediate_input, SELECT_EVENTS[index]);
                if events & SELECT_EVENTS[index] != 0 {
                    ready += 1;
                } else {
                    set[byte] &= !bit;
                    if index == 0
                        && let Some(socket) = self.sockets.get(&file)
                    {
                        self.poll_wait.watch_socket(socket, POLLIN);
                    }
                    let waits_for_input =
                        if matches!(self.stream(file), Some(Stream::Input | Stream::Terminal))
                            && index != 1
                        {
                            if index == 0 {
                                PollFlags::IN
                            } else {
                                PollFlags::PRI
                            }
                        } else if index == 0 {
                            self.event_files
                                .get(&file)
                                .map_or(PollFlags::empty(), |event| {
                                    event.input_interest(&mut self.poll_wait)
                                })
                        } else {
                            PollFlags::empty()
                        };
                    interest |= waits_for_input;
                }
            }
        }
        if ready == 0
            && self
                .poll_wait
                .deadline
                .is_none_or(|deadline| Instant::now() < deadline)
        {
            // Keep the original fd sets for the next scan while other guest tasks run.
            self.poll_wait.stdin = interest;
            self.waiting = true;
            return Ok(0);
        }

        for (address, set) in addresses.into_iter().zip(sets) {
            if let Some(mut set) = set {
                let whole_bytes = nfds as usize / 8;
                let rest = nfds % 8;
                if rest != 0 {
                    set[whole_bytes] &= (1 << rest) - 1;
                }
                set[nfds.div_ceil(8) as usize..].fill(0);
                if self.store_user(address, &set)? != 0 {
                    return Ok(-14i64 as u64);
                }
            }
        }
        Ok(ready)
    }

    pub(super) fn stdin_ready(&self, interest: PollFlags) -> u64 {
        if interest.is_empty() {
            return 0;
        }
        let Some(input) = &self.stdin else {
            return POLLHUP;
        };
        // A host probe failure affects this stream only. Wake readers so
        // read(2) can report the error without disrupting other guest tasks.
        input
            .poll_for(interest, Some(&Timespec::default()))
            .unwrap_or(POLLERR)
    }

    fn descriptor_events(&mut self, file: u64, stdin: u64, interest: u64) -> u64 {
        if let Some(pipe) = self.pipes.get(&file) {
            pipe.poll()
        } else if let Some(socket) = self.sockets.get(&file) {
            socket.poll_events()
        } else if let Some(event) = self.event_files.get(&file) {
            u64::from(
                event.poll(
                    self.task
                        .rootfs
                        .jobs
                        .borrow()
                        .signals(self.task.pid, self.threads.tid()),
                    stdin as u32,
                ),
            )
        } else {
            match self.stream(file) {
                Some(Stream::Input) => stdin,
                Some(Stream::Terminal) => stdin | self.output_events(Output::Stdout, interest),
                Some(Stream::Output) => self.output_events(Output::Stdout, interest),
                Some(Stream::Error) => self.output_events(Output::Stderr, interest),
                None => POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM,
            }
        }
    }

    fn output_events(&mut self, output: Output, interest: u64) -> u64 {
        if interest & (POLLOUT | POLLWRNORM) != 0 {
            self.poll_wait.watch_output(output);
        }
        output.events()
    }

    pub(super) fn poll_call(
        &mut self,
        memory: &mut [u8],
        call: &str,
        args: &[u64],
    ) -> KernelResult<u64> {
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
        &mut self,
        memory: &[u8],
        target: u64,
        file: u64,
        table: u64,
    ) -> KernelResult<u64> {
        ensure!(
            target == POLL_GUEST_STREAM && read_u64(memory, table)? == 0,
            "The poll probe expects immediate polling of a guest stream"
        );
        let handle = self.task.file(file)?;
        if matches!(handle.data, crate::image::FileData::Device(_))
            && self.stream(file).is_none()
            && !self.event_files.contains_key(&file)
        {
            return Ok(POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM);
        }
        if let Some(pipe) = self.pipes.get(&file) {
            return Ok(pipe.poll());
        }
        let key = read_u32(memory, table + poll::POLL_TABLE_STRUCT_FIELD_1 as u64)?;
        if let Some(socket) = self.sockets.get(&file) {
            self.poll_wait.watch_socket(socket, key);
            return Ok(socket.poll_events());
        }
        if let Some(event) = self.event_files.get(&file) {
            let interest = if key & (POLLIN | POLLRDNORM) != 0 {
                event.input_interest(&mut self.poll_wait)
            } else {
                PollFlags::empty()
            };
            self.poll_wait.stdin |= interest;
            let input_ready = self.stdin_ready(interest);
            return Ok(u64::from(
                event.poll(
                    self.task
                        .rootfs
                        .jobs
                        .borrow()
                        .signals(self.task.pid, self.threads.tid()),
                    input_ready as u32,
                ),
            ));
        }
        if matches!(self.stream(file), Some(Stream::Input | Stream::Terminal)) {
            let interest = stdin_poll_flags(key);
            self.poll_wait.stdin |= interest;
            return Ok(self.descriptor_events(file, self.stdin_ready(interest), key));
        }
        ensure!(
            matches!(self.stream(file), Some(Stream::Output | Stream::Error)),
            "Guest poll referenced an unknown stream"
        );
        Ok(self.descriptor_events(file, 0, key))
    }
}
