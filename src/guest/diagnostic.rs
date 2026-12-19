use std::cell::Cell;
use std::fs::File;
use std::io::Write as _;
use std::time::Instant;

use serde::Serialize;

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
        #[cfg(windows)]
        let _ = generation;
        #[cfg(unix)]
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
