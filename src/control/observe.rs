// Diagnostic delivery is best effort. A slow subscriber must never suspend a
// guest syscall, or prevent the independent event log file from being written.
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

use super::wire::EVENT_NAMES;

const MAX_RECORDS: usize = 64;
const MAX_BYTES: usize = 64 * 1024;

/// The launcher's revision of the combined event filter. Zero also marks
/// network events recorded for the file log alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SubscriptionGeneration(u64);

impl SubscriptionGeneration {
    pub(crate) const INACTIVE: Self = Self(0);

    pub(super) fn next(self) -> Self {
        Self(self.as_raw() + 1)
    }

    pub(crate) fn from_raw(value: u64) -> Self {
        Self(value)
    }

    pub(crate) fn as_raw(self) -> u64 {
        let Self(raw) = self;
        raw
    }
}

pub(crate) struct Observer {
    generation: Cell<SubscriptionGeneration>,
    filter: Cell<u8>,
    confirming: Cell<bool>,
    pending: RefCell<VecDeque<(SubscriptionGeneration, Vec<u8>)>>,
    bytes: Cell<usize>,
    dropped: Cell<u64>,
}

impl Default for Observer {
    fn default() -> Self {
        Self {
            generation: Cell::new(SubscriptionGeneration::INACTIVE),
            filter: Cell::new(0),
            confirming: Cell::new(false),
            pending: RefCell::new(VecDeque::new()),
            bytes: Cell::new(0),
            dropped: Cell::new(0),
        }
    }
}

pub(super) fn bit(name: &str) -> Option<u8> {
    EVENT_NAMES
        .iter()
        .position(|&known| known == name)
        .map(|i| 1 << i)
}

impl Observer {
    pub(super) fn subscribe(&self, generation: SubscriptionGeneration, filter: u8) {
        self.generation.set(generation);
        self.filter.set(filter);
        self.confirming.set(true);
    }

    pub(crate) fn disconnect(&self) {
        self.filter.set(0);
        self.confirming.set(false);
        self.pending.borrow_mut().clear();
        self.bytes.set(0);
        self.dropped.set(0);
    }

    pub(super) fn confirming(&self) -> bool {
        self.confirming.get()
    }

    pub(crate) fn enabled(&self) -> bool {
        self.filter.get() != 0
    }

    pub(crate) fn enabled_for(&self, name: &str) -> bool {
        self.enabled() && bit(name).is_some_and(|mask| self.filter.get() & mask != 0)
    }

    pub(crate) fn record(&self, bytes: &[u8], generation: Option<SubscriptionGeneration>) {
        let generation = generation.unwrap_or_else(|| self.generation.get());
        if generation == SubscriptionGeneration::INACTIVE || !self.enabled() {
            return;
        }
        // Match the aggregate subscription before using any queue space.
        #[derive(serde::Deserialize)]
        struct Kind<'a> {
            event: &'a str,
        }
        let Some(bit) = serde_json::from_slice::<Kind<'_>>(bytes)
            .ok()
            .and_then(|kind| bit(kind.event))
        else {
            return;
        };
        if self.filter.get() & bit == 0 {
            return;
        }
        let mut pending = self.pending.borrow_mut();
        let total = self.bytes.get() + bytes.len();
        if bytes.len() > super::bridge::CHUNK || pending.len() >= MAX_RECORDS || total > MAX_BYTES {
            self.dropped.set(self.dropped.get().saturating_add(1));
            return;
        }
        pending.push_back((generation, bytes.to_vec()));
        self.bytes.set(total);
    }

    pub(super) fn flush(
        &self,
        mut send: impl FnMut(u8, SubscriptionGeneration, &[u8]) -> std::io::Result<bool>,
    ) -> std::io::Result<()> {
        // A confirmation is reliable and precedes observations for this filter.
        if self.confirming() {
            if !send(12, self.generation.get(), &[])? {
                return Ok(());
            }
            self.confirming.set(false);
        }
        let mut pending = self.pending.borrow_mut();
        while let Some((generation, bytes)) = pending.front() {
            if !send(10, *generation, bytes)? {
                return Ok(());
            }
            self.bytes.set(self.bytes.get() - bytes.len());
            pending.pop_front();
        }
        let dropped = self.dropped.get();
        if dropped > 0 && send(11, self.generation.get(), &dropped.to_le_bytes())? {
            self.dropped.set(0);
        }
        Ok(())
    }
}

#[cfg(test)]
mod test;
