// Batch only processes that exhausted an instruction slice. No guest kernel
// operations run between taking the snapshots and committing the results.
use crate::diagnostic::bail;
use crate::kernel::{KernelError, KernelResult};
use std::fs::File;
use std::time::Instant;

use super::{Controller, Observer, Process, ThreadStop};
use crate::kernel::cpu::parallel::{ReceiveError, SendError, Slice, Window};

pub(super) struct Pool {
    workers: Vec<File>,
    windows: Vec<Window>,
    completed: Vec<bool>,
}

impl Pool {
    pub(super) fn new(workers: Vec<File>, slots: usize) -> Option<Self> {
        (!workers.is_empty()).then(|| Self {
            workers,
            windows: (0..slots).map(|_| Window::default()).collect(),
            completed: vec![false; slots],
        })
    }

    pub(super) fn completed(&self, index: usize) -> bool {
        self.completed[index]
    }

    pub(super) fn run(
        &mut self,
        active: &mut [Option<Process<'_, '_>>],
        control: Option<&Controller<'_>>,
        observer: &mut impl Observer,
    ) -> KernelResult<()> {
        self.completed.fill(false);
        let mut ready = active
            .iter_mut()
            .enumerate()
            .filter_map(|(index, slot)| {
                let process = slot.as_mut()?;
                (!process.stopped
                    && process.snapshot_vfork.is_none()
                    && !process.kernel.shares_vm()
                    && matches!(process.stop, ThreadStop::Ready { preempted: true })
                    && !control.is_some_and(|c| c.stopping(index)))
                .then_some((index, process))
            })
            .peekable();
        let mut batch = Vec::new();
        while let Some(first) = ready.next() {
            if ready.peek().is_none() {
                break;
            }
            for (index, process) in
                std::iter::once(first).chain(ready.by_ref().take(self.workers.len()))
            {
                if let Some(slice) =
                    self.windows[index].snapshot(process.kernel.cpu, &process.kernel.task.user)?
                {
                    batch.push((index, process, slice));
                }
            }
            if batch.len() >= 2 {
                self.execute(&mut batch, observer)?;
            }
            batch.clear();
        }
        Ok(())
    }

    fn execute(
        &mut self,
        batch: &mut [(usize, &mut Process<'_, '_>, Slice)],
        observer: &mut impl Observer,
    ) -> KernelResult<()> {
        // The scheduling worker runs the last slice itself. Each additional
        // worker has one outstanding request and no access to guest state.
        let start = observer.profile().map(|_| Instant::now());
        let mut instructions = 0;
        let mut committed = 0;
        for ((_, _, slice), worker) in batch.iter().zip(&mut self.workers).take(batch.len() - 1) {
            match slice.send(worker) {
                Ok(()) => {}
                Err(SendError::Encode(error)) => return Err(KernelError::Encode(error)),
                Err(SendError::Write(error)) => {
                    return Err(KernelError::Io(error).context("Sending a parallel CPU slice"));
                }
            }
        }
        let last = batch.len() - 1;
        for (i, (index, process, slice)) in batch.iter_mut().enumerate().rev() {
            let result = if i == last {
                slice.execute()?
            } else {
                match slice.receive(&mut self.workers[i]) {
                    Ok(completion) => completion,
                    Err(ReceiveError::Decode(error)) => return Err(KernelError::Decode(error)),
                    Err(ReceiveError::PageMask) => bail!("Invalid parallel page mask"),
                    Err(ReceiveError::Page(error)) => {
                        return Err(KernelError::Io(error).context("Receiving a modified page"));
                    }
                }
            };
            if let Some((elapsed, retired)) =
                self.windows[*index].finish(process.kernel.cpu, slice, result)?
            {
                self.completed[*index] = true;
                process.account_cpu(elapsed);
                instructions += retired;
                committed += 1;
            }
        }
        if let Some(start) = start
            && let Some(profile) = observer.profile()
        {
            profile.parallel(start.elapsed(), instructions, batch.len() as u64, committed);
        }
        Ok(())
    }
}
