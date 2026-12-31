use std::cell::Cell;
use std::fs::File;
use std::io::Write as _;
use std::time::Instant;

use serde::Serialize;

#[cfg(unix)]
use crate::control::observe::SubscriptionGeneration;

// The launcher supplies a new file or a duplicate of its stderr, outside
// the guest descriptor table. One scheduler writes events across fork/exec.
pub(crate) struct JsonLines {
    file: Option<File>,
    #[cfg(unix)]
    observer: Option<std::rc::Rc<crate::control::observe::Observer>>,
    kind: &'static str,
    pub(crate) start: Instant,
    failed: Cell<bool>,
}

impl JsonLines {
    pub(crate) fn new(file: File, kind: &'static str, start: Instant) -> Self {
        Self {
            file: Some(file),
            #[cfg(unix)]
            observer: None,
            kind,
            start,
            failed: Cell::new(false),
        }
    }

    #[cfg(unix)]
    pub(crate) fn events(
        events: Option<(File, crate::host::process::WorkerReady)>,
        observer: Option<std::rc::Rc<crate::control::observe::Observer>>,
        start: Instant,
    ) -> Self {
        let (file, ready) = events.unzip();
        let mut log = Self {
            file,
            observer: None,
            start,
            kind: "event log",
            failed: Cell::new(false),
        };
        // Host details belong only in the local log. Attach the control
        // observer after writing the startup record.
        if let Some(ready) = ready {
            ready.log_sandbox(&log);
        }
        log.observer = observer;
        log
    }

    pub(crate) fn enabled(&self) -> bool {
        #[cfg(unix)]
        if self.observer.as_ref().is_some_and(|sink| sink.enabled()) {
            return true;
        }
        self.file.is_some() && !self.failed.get()
    }

    pub(crate) fn enabled_for(&self, event: &str) -> bool {
        #[cfg(unix)]
        if self
            .observer
            .as_ref()
            .is_some_and(|sink| sink.enabled_for(event))
        {
            return true;
        }
        #[cfg(windows)]
        let _ = event;
        self.file.is_some() && !self.failed.get()
    }

    pub(crate) fn record(&self, record: impl Serialize) {
        #[cfg(unix)]
        self.record_at(record, None);
        #[cfg(windows)]
        if self.enabled() {
            self.record_with(record, |_| {});
        }
    }

    #[cfg(unix)]
    pub(crate) fn record_at(
        &self,
        record: impl Serialize,
        generation: Option<SubscriptionGeneration>,
    ) {
        if !self.enabled() {
            return;
        }
        self.record_with(record, |line| {
            if let Some(observer) = &self.observer {
                observer.record(line, generation);
            }
        });
    }

    // Host information must never enter the Control observer, even when
    // a client subscribes to all events.
    #[cfg(host_hvf)]
    pub(crate) fn record_local<T: Serialize>(&self, record: impl FnOnce() -> T) {
        if self.file.is_some() && !self.failed.get() {
            self.record_with(record(), |_| {});
        }
    }

    fn record_with(&self, record: impl Serialize, observe: impl FnOnce(&[u8])) {
        // A full log volume must not change the guest's syscall results.
        if let Err(error) = self.write(record, observe) {
            self.failed.set(true);
            let _ = writeln!(
                std::io::stderr(),
                "kakuji: Stopped writing guest {}: {error}",
                self.kind
            );
        }
    }

    fn write(&self, record: impl Serialize, observe: impl FnOnce(&[u8])) -> std::io::Result<()> {
        let mut line = serde_json::to_vec(&record)?;
        observe(&line);
        if let Some(mut file) = self.file.as_ref()
            && !self.failed.get()
        {
            line.push(b'\n');
            file.write_all(&line)?;
        }
        Ok(())
    }
}
