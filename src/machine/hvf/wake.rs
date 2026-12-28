//! Interrupt a running HVF vCPU when relay input arrives. The wake
//! thread only checks readiness. All DMA stays with the vCPU thread.
use crate::machine::Stop;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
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
}

impl Wake {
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
