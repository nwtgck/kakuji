use std::cell::Cell;
use std::fs::File;
use std::io::Write as _;
use std::time::Instant;

use serde::Serialize;

// The launcher creates one append-only file per output, outside the guest
// descriptor table. A single scheduler writes complete lines across fork/exec.
pub(crate) struct JsonLines {
    file: Option<File>,
    observer: Option<std::rc::Rc<crate::control::observe::Observer>>,
    kind: &'static str,
    pub(crate) start: Instant,
    failed: Cell<bool>,
}

impl JsonLines {
    pub(crate) fn new(file: File, kind: &'static str, start: Instant) -> Self {
        Self {
            file: Some(file),
            observer: None,
            kind,
            start,
            failed: Cell::new(false),
        }
    }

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
        // Host details belong only in the local file. Attach the control
        // observer after writing the startup record.
        if let Some(ready) = ready {
            ready.log_sandbox(&log);
        }
        log.observer = observer;
        log
    }

    pub(crate) fn enabled(&self) -> bool {
        (self.file.is_some() && !self.failed.get())
            || self.observer.as_ref().is_some_and(|sink| sink.enabled())
    }

    pub(crate) fn enabled_for(&self, event: &str) -> bool {
        (self.file.is_some() && !self.failed.get())
            || self
                .observer
                .as_ref()
                .is_some_and(|sink| sink.enabled_for(event))
    }

    pub(crate) fn record(&self, record: impl Serialize) {
        self.record_at(record, None);
    }

    pub(crate) fn record_at(&self, record: impl Serialize, generation: Option<u64>) {
        if !self.enabled() {
            return;
        }
        // A full log volume must not change the guest's syscall results.
        if let Err(error) = self.write(record, generation) {
            self.failed.set(true);
            let _ = writeln!(
                std::io::stderr(),
                "kakuji: Stopped writing guest {}: {error}",
                self.kind
            );
        }
    }

    fn write(&self, record: impl Serialize, generation: Option<u64>) -> std::io::Result<()> {
        let mut line = serde_json::to_vec(&record)?;
        if let Some(observer) = &self.observer {
            observer.record(&line, generation);
        }
        if let Some(mut file) = self.file.as_ref()
            && !self.failed.get()
        {
            line.push(b'\n');
            file.write_all(&line)?;
        }
        Ok(())
    }
}
