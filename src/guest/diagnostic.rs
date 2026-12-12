use std::cell::Cell;
use std::fs::File;
use std::io::Write as _;
use std::time::Instant;

use serde::Serialize;

// The launcher creates one append-only file per output, outside the guest
// descriptor table. A single scheduler writes complete lines across fork/exec.
pub(crate) struct JsonLines {
    file: File,
    kind: &'static str,
    pub(crate) start: Instant,
    failed: Cell<bool>,
}

impl JsonLines {
    pub(crate) fn new(file: File, kind: &'static str, start: Instant) -> Self {
        Self {
            file,
            kind,
            start,
            failed: Cell::new(false),
        }
    }

    pub(crate) fn record(&self, record: impl Serialize) {
        if self.failed.get() {
            return;
        }
        // A full log volume must not change the guest's syscall results.
        if let Err(error) = self.write(record) {
            self.failed.set(true);
            let _ = writeln!(
                std::io::stderr(),
                "kakuji: Stopped writing guest {}: {error}",
                self.kind
            );
        }
    }

    fn write(&self, record: impl Serialize) -> std::io::Result<()> {
        let mut line = serde_json::to_vec(&record)?;
        line.push(b'\n');
        (&self.file).write_all(&line)
    }
}
