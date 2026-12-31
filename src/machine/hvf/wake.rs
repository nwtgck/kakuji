//! Interrupt a running HVF vCPU when relay input arrives. The wake
//! thread only checks readiness. All DMA stays with the vCPU thread.
use crate::machine::{Stop, console::NetworkInput, net::Link};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::fs::File;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError};
use std::time::Duration;

// A CPU-bound guest can spend an unbounded time in hv_vcpu_run without
// touching any virtual device. Check input, control and host notifications
// on this cadence even then. VM exits can be much more frequent during I/O.
pub(super) const IO_INTERVAL: Duration = Duration::from_millis(4);

#[derive(Default)]
pub(super) struct Wake {
    running: AtomicBool,
    network: AtomicBool,
    interests: AtomicU32,
}

impl Wake {
    // Bit 0 watches the console relay. Each Ethernet slot gets three bits
    // (open, read, write). The helper sees only readiness and never RAM.
    pub(super) fn update(&self, relay: bool, links: &[Link]) {
        let mut mask = u32::from(relay);
        for (i, link) in links.iter().enumerate() {
            if let Some((_, flags)) = link.interest() {
                let bits = 1
                    | u32::from(flags.contains(PollFlags::IN)) << 1
                    | u32::from(flags.contains(PollFlags::OUT)) << 2;
                mask |= bits << (1 + 3 * i);
            }
        }
        self.interests.store(mask, Ordering::Release);
    }

    pub(super) fn input<'a>(
        &'a self,
        relay: Option<&'a NetworkInput>,
        links: &'a [Option<File>],
    ) -> Option<impl FnMut() -> io::Result<bool> + 'a> {
        if relay.is_none() && links.is_empty() {
            return None;
        }
        let mut fds = Vec::new();
        Some(move || {
            if links.is_empty() {
                return relay.expect("relay only").wait(IO_INTERVAL);
            }
            let mask = self.interests.load(Ordering::Acquire);
            fds.clear();
            if mask & 1 != 0
                && let Some(relay) = relay
            {
                fds.push(relay.poll_fd());
            }
            for (i, file) in links.iter().enumerate() {
                let bits = mask >> (1 + 3 * i);
                if bits & 1 != 0
                    && let Some(file) = file
                {
                    let mut flags = PollFlags::empty();
                    if bits & 2 != 0 {
                        flags |= PollFlags::IN;
                    }
                    if bits & 4 != 0 {
                        flags |= PollFlags::OUT;
                    }
                    fds.push(PollFd::new(file, flags));
                }
            }
            let wait = Timespec {
                tv_sec: 0,
                tv_nsec: IO_INTERVAL.subsec_nanos().into(),
            };
            match poll(&mut fds, Some(&wait)) {
                Ok(0) | Err(rustix::io::Errno::INTR) => Ok(false),
                Ok(_) => Ok(true),
                Err(e) => Err(e.into()),
            }
        })
    }

    pub(super) fn begin_run(
        &self,
        can_receive: impl FnOnce() -> Result<bool, Stop>,
    ) -> Result<bool, Stop> {
        // Pair with watch() publishing network before checking running.
        // Input arriving during an unrelated MMIO exit must not be lost.
        self.running.store(true, Ordering::SeqCst);
        if self.network.load(Ordering::SeqCst) {
            self.end_run();
            if can_receive()? {
                return Ok(false);
            }
            self.running.store(true, Ordering::Release);
        }
        Ok(true)
    }

    pub(super) fn end_run(&self) {
        self.running.store(false, Ordering::Release);
    }

    pub(super) fn rearm(
        &self,
        resume: &SyncSender<()>,
        can_receive: impl FnOnce() -> Result<bool, Stop>,
    ) -> Result<(), Stop> {
        if self.network.load(Ordering::Acquire) && can_receive()? {
            self.network.store(false, Ordering::Release);
            // One outstanding notification. The owner joins the helper
            // and reports its error if it has already exited.
            let _ = resume.try_send(());
        }
        Ok(())
    }

    pub(super) fn watch(
        &self,
        mut input: Option<impl FnMut() -> io::Result<bool>>,
        resume: Receiver<()>,
        mut interrupt: impl FnMut() -> Result<(), Stop>,
    ) -> Result<(), Stop> {
        let mut armed = input.as_mut();
        loop {
            if let Some(stream) = &mut armed {
                if let Err(TryRecvError::Disconnected) = resume.try_recv() {
                    return Ok(());
                }
                match stream() {
                    // The vCPU will rearm the watch after servicing the port,
                    // and only when Linux has supplied another RX buffer.
                    Ok(true) => {
                        armed = None;
                        self.network.store(true, Ordering::SeqCst);
                    }
                    Ok(false) => {}
                    Err(_) => armed = None, // Fall back to the periodic check.
                }
            } else {
                match resume.recv_timeout(IO_INTERVAL) {
                    Ok(()) => {
                        armed = input.as_mut();
                        continue;
                    }
                    Err(RecvTimeoutError::Disconnected) => return Ok(()),
                    Err(RecvTimeoutError::Timeout) => {}
                }
            }
            if self.running.load(Ordering::SeqCst) {
                interrupt()?;
            }
        }
    }
}
