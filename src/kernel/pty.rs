//! Guest-owned Unix98 pseudo-terminal pairs. A master and any open slaves
//! pin the pair. Only the master publishes its slave in this guest's devpts.
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::rc::{Rc, Weak};

use super::job_control::{JobControl, SIGINT, SIGQUIT, SIGTSTP};

const MAX_PAIRS: u32 = 256;
pub(super) const CAPACITY: usize = 16 * 1024;
const MAX_CANON: usize = 4096;
const POLLIN: u32 = 0x41;
const POLLOUT: u32 = 0x104;
const POLLHUP: u32 = 0x10;
const POLLERR: u32 = 0x08;
const EAGAIN: i32 = 11;
const EIO: i32 = 5;
const ICANON: u32 = 2;
const ECHO: u32 = 8;

// Native Linux arm64 struct termios. Keep these bytes independent of host
// libc, including on hosts with a different order or number of controls.
pub(super) const TERMIOS_SIZE: usize = 36;
const DEFAULT: [u8; TERMIOS_SIZE] = [
    0, 5, 0, 0, 5, 0, 0, 0, 191, 0, 0, 0, 59, 138, 0, 0, 0, 3, 28, 127, 21, 4, 0, 1, 0, 17, 19, 26,
    0, 18, 15, 23, 22, 0, 0, 0,
];

#[derive(Default)]
pub(super) struct Terminals(BTreeMap<u32, Weak<Pty>>);

impl Terminals {
    pub(super) fn allocate(
        &mut self,
        jobs: Weak<RefCell<JobControl>>,
        uid: u32,
        nonblocking: bool,
    ) -> Result<Rc<Endpoint>, i32> {
        let id = (0..MAX_PAIRS)
            .find(|id| self.0.get(id).is_none_or(|p| p.strong_count() == 0))
            .ok_or(28)?; // ENOSPC
        let pty = Rc::new(Pty {
            id,
            uid,
            jobs,
            locked: Cell::new(true),
            master: Cell::new(true),
            slaves: Cell::new(0),
            opened: Cell::new(false),
            control: Cell::new(None),
            size: Cell::default(),
            line: RefCell::default(),
        });
        self.0.insert(id, Rc::downgrade(&pty));
        Ok(Rc::new(Endpoint {
            pty,
            master: true,
            nonblocking: Cell::new(nonblocking),
        }))
    }

    pub(super) fn get(&self, id: u32) -> Option<Rc<Pty>> {
        self.0.get(&id)?.upgrade().filter(|p| p.master.get())
    }

    pub(super) fn entries(&self) -> impl Iterator<Item = Rc<Pty>> + '_ {
        self.0.keys().filter_map(|&id| self.get(id))
    }

    pub(super) fn controlling(&self, session: u64) -> Option<Rc<Pty>> {
        self.entries()
            .find(|p| p.control.get().is_some_and(|c| c.session == session))
    }
}

#[derive(Clone, Copy)]
pub(super) struct Control {
    pub(super) session: u64,
    pub(super) group: u64,
}

pub(super) struct Pty {
    pub(super) id: u32,
    pub(super) uid: u32,
    pub(super) locked: Cell<bool>,
    pub(super) control: Cell<Option<Control>>,
    pub(super) size: Cell<[u8; 8]>,
    jobs: Weak<RefCell<JobControl>>,
    master: Cell<bool>,
    slaves: Cell<usize>,
    opened: Cell<bool>,
    line: RefCell<Line>,
}

impl Pty {
    pub(super) fn open(self: &Rc<Self>, nonblocking: bool) -> Result<Rc<Endpoint>, i32> {
        if !self.master.get() || self.locked.get() {
            return Err(EIO);
        }
        self.opened.set(true);
        self.slaves.set(self.slaves.get() + 1);
        Ok(Rc::new(Endpoint {
            pty: self.clone(),
            master: false,
            nonblocking: Cell::new(nonblocking),
        }))
    }

    pub(super) fn attrs(&self) -> [u8; TERMIOS_SIZE] {
        self.line.borrow().attrs
    }

    pub(super) fn eof_input(&self) -> (u8, usize) {
        let line = self.line.borrow();
        let eof = line.cc(4); // VEOF
        // With an unfinished canonical line the first VEOF flushes that line.
        // Only VEOF on an empty line produces a zero-length read.
        let count = match eof {
            0 => 0,
            _ if line.canonical() && !line.editing.is_empty() => 2,
            _ => 1,
        };
        (eof, count)
    }

    pub(super) fn set_attrs(&self, bytes: [u8; TERMIOS_SIZE], flush: bool) {
        let mut line = self.line.borrow_mut();
        let before = line.canonical();
        line.attrs = bytes;
        if flush {
            line.clear_input();
        } else if before != line.canonical() {
            if before {
                line.complete();
                line.records.clear();
            } else if !line.input.is_empty() {
                let n = line.input.len();
                line.records.push_back(n);
            }
        }
    }
}

pub(super) struct Endpoint {
    pub(super) pty: Rc<Pty>,
    pub(super) master: bool,
    pub(super) nonblocking: Cell<bool>,
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        if self.master {
            self.pty.master.set(false);
            if let Some(control) = self.pty.control.take()
                && let Some(jobs) = self.pty.jobs.upgrade()
                && let Ok(mut jobs) = jobs.try_borrow_mut()
            {
                jobs.signal_group(control.session, 1); // SIGHUP
                jobs.signal_group(control.session, 18); // SIGCONT
            }
            self.pty.line.borrow_mut().clear_input();
        } else {
            self.pty.slaves.set(self.pty.slaves.get() - 1);
        }
    }
}

impl Endpoint {
    pub(super) fn path(&self) -> Vec<u8> {
        if self.master {
            b"/dev/pts/ptmx".to_vec()
        } else {
            format!("/dev/pts/{}", self.pty.id).into_bytes()
        }
    }

    pub(super) fn hung_up(&self) -> bool {
        if self.master {
            self.pty.opened.get() && self.pty.slaves.get() == 0
        } else {
            !self.pty.master.get()
        }
    }

    pub(super) fn available(&self) -> usize {
        let line = self.pty.line.borrow();
        if self.master {
            line.output.len()
        } else {
            line.input.len()
        }
    }

    pub(super) fn timer(&self) -> Option<(u8, usize)> {
        let line = self.pty.line.borrow();
        if self.master || self.nonblocking.get() || line.canonical() || line.cc(5) == 0 {
            return None;
        }
        // VTIME is an initial deadline when VMIN is zero, and an
        // inter-byte deadline starting with the first byte otherwise.
        (line.cc(6) == 0 || !line.input.is_empty()).then_some((line.cc(5), line.input.len()))
    }

    pub(super) fn revisions(&self) -> [u64; 2] {
        self.pty.line.borrow().revisions[usize::from(self.master)]
    }

    pub(super) fn poll(&self) -> u32 {
        let line = self.pty.line.borrow();
        let (readable, writable) = if self.master {
            (!line.output.is_empty(), line.room())
        } else {
            (
                line.readable(if line.cc(5) == 0 { usize::MAX } else { 1 }),
                line.output.len() + 1 < CAPACITY,
            )
        };
        let mut events = u32::from(readable) * POLLIN | u32::from(writable) * POLLOUT;
        if self.hung_up() {
            events |= POLLHUP;
            if !self.master {
                events |= POLLERR | POLLIN | POLLOUT;
            }
        }
        events
    }

    pub(super) fn flush(&self, input: bool, output: bool) {
        let mut line = self.pty.line.borrow_mut();
        let (input, output) = if self.master {
            (output, input)
        } else {
            (input, output)
        };
        if input {
            line.clear_input();
        }
        if output {
            line.output.clear();
        }
    }

    pub(super) fn read(
        &self,
        count: usize,
        expired: bool,
        copy: impl FnOnce(&[u8]) -> anyhow::Result<usize>,
    ) -> anyhow::Result<Result<usize, i32>> {
        if count == 0 {
            return Ok(Ok(0));
        }
        let mut line = self.pty.line.borrow_mut();
        let canonical = !self.master && line.canonical();
        let ready = if self.master {
            !line.output.is_empty()
        } else {
            line.readable(if expired || self.nonblocking.get() {
                1
            } else {
                count
            })
        };
        if !ready {
            if self.hung_up() {
                return Ok(if self.master { Err(EIO) } else { Ok(0) });
            }
            if expired || (!self.master && !canonical && line.cc(6) == 0 && line.cc(5) == 0) {
                return Ok(Ok(0));
            }
            return Ok(Err(EAGAIN));
        }
        let size = if canonical {
            count.min(line.records[0])
        } else {
            count
        };
        let queue = if self.master {
            &mut line.output
        } else {
            &mut line.input
        };
        let size = size.min(queue.len());
        let copied = if size == 0 {
            0
        } else {
            copy(&queue.make_contiguous()[..size])?
        };
        if size != 0 && copied == 0 {
            return Ok(Err(14));
        }
        queue.drain(..copied);
        if canonical {
            line.records[0] -= copied;
            if line.records[0] == 0 {
                line.records.pop_front();
            }
        }
        // The peer can become writable and full again between epoll scans.
        let revision = &mut line.revisions[usize::from(!self.master)][1];
        *revision = revision.wrapping_add(1);
        Ok(Ok(copied))
    }

    pub(super) fn write(
        &self,
        bytes: &[u8],
        mut signal: impl FnMut(u64, u8),
    ) -> Result<usize, i32> {
        if !self.master && self.hung_up() {
            return Err(EIO);
        }
        let mut line = self.pty.line.borrow_mut();
        let before = [line.input.len() + line.records.len(), line.output.len()];
        let mut written = 0;
        for &byte in bytes {
            if self.master {
                if !line.room() {
                    break;
                }
                if let Some(number) = line.input_byte(byte)
                    && let Some(control) = self.pty.control.get()
                {
                    signal(control.group, number);
                }
            } else if !line.emit(byte) {
                break;
            }
            written += 1;
        }
        let after = [line.input.len() + line.records.len(), line.output.len()];
        for i in 0..2 {
            if before[i] != after[i] {
                let revision = &mut line.revisions[i][0];
                *revision = revision.wrapping_add(1);
            }
        }
        if written == 0 && !bytes.is_empty() {
            Err(EAGAIN)
        } else {
            Ok(written)
        }
    }
}

struct Line {
    // Per-endpoint edge notifications, indexed by slave/master and read/write.
    revisions: [[u64; 2]; 2],
    attrs: [u8; TERMIOS_SIZE],
    // In canonical mode only complete lines enter input. A zero length
    // record delivers a single EOF without closing the terminal.
    input: VecDeque<u8>,
    records: VecDeque<usize>,
    editing: Vec<u8>,
    output: VecDeque<u8>,
}

impl Default for Line {
    fn default() -> Self {
        Self {
            attrs: DEFAULT,
            revisions: [[0; 2]; 2],
            input: VecDeque::new(),
            records: VecDeque::new(),
            editing: Vec::new(),
            output: VecDeque::new(),
        }
    }
}

impl Line {
    fn flag(&self, index: usize) -> u32 {
        let [a, b, c, d] = self.attrs[index..index + 4] else {
            unreachable!()
        };
        u32::from_le_bytes([a, b, c, d])
    }
    fn cc(&self, index: usize) -> u8 {
        self.attrs[17 + index]
    }
    fn canonical(&self) -> bool {
        self.flag(12) & ICANON != 0
    }
    fn clear_input(&mut self) {
        self.input.clear();
        self.records.clear();
        self.editing.clear();
    }
    fn room(&self) -> bool {
        self.input.len() + self.editing.len() < CAPACITY && self.records.len() < MAX_CANON
    }
    fn readable(&self, count: usize) -> bool {
        if self.canonical() {
            !self.records.is_empty()
        } else {
            self.input.len() >= count.min(usize::from(self.cc(6)).max(1))
        }
    }
    fn complete(&mut self) {
        self.records.push_back(self.editing.len());
        self.input.extend(self.editing.drain(..));
    }

    fn emit(&mut self, byte: u8) -> bool {
        let cr = byte == b'\n' && self.flag(4) & 5 == 5; // OPOST | ONLCR
        if self.output.len() + usize::from(cr) >= CAPACITY {
            return false;
        }
        if cr {
            self.output.push_back(b'\r');
        }
        self.output.push_back(byte);
        true
    }

    fn echo(&mut self, byte: u8) {
        if self.flag(12) & 0x200 != 0
            && (byte < 32 || byte == 127)
            && !matches!(byte, b'\n' | b'\t')
        {
            self.emit(b'^');
            self.emit(byte ^ 64);
        } else {
            self.emit(byte);
        }
    }

    fn input_byte(&mut self, mut byte: u8) -> Option<u8> {
        let local = self.flag(12);
        let input = self.flag(0);
        let echo = local & ECHO != 0;
        if local & 1 != 0 && byte != 0 {
            // ISIG
            for (index, signal) in [(0, SIGINT), (1, SIGQUIT), (10, SIGTSTP)] {
                if byte == self.cc(index) {
                    if local & 0x80 == 0 {
                        self.clear_input();
                        self.output.clear();
                    }
                    if echo {
                        self.echo(byte);
                    }
                    return Some(signal);
                }
            }
        }
        if byte == b'\r' {
            if input & 0x80 != 0 {
                return None;
            }
            if input & 0x100 != 0 {
                byte = b'\n';
            }
        } else if byte == b'\n' && input & 0x40 != 0 {
            byte = b'\r';
        }
        if self.canonical() {
            if byte != 0 && byte == self.cc(4) {
                self.complete();
                return None;
            }
            if byte != 0 && (byte == self.cc(2) || byte == self.cc(3)) {
                let count = if byte == self.cc(2) {
                    1
                } else {
                    self.editing.len()
                };
                for _ in 0..count {
                    if self.editing.pop().is_some() && echo {
                        if local & 16 != 0 {
                            for b in b"\x08 \x08" {
                                self.emit(*b);
                            }
                        } else {
                            self.echo(byte);
                        }
                    }
                }
                return None;
            }
            let end = byte == b'\n' || byte != 0 && (byte == self.cc(11) || byte == self.cc(16));
            if !end && self.editing.len() >= MAX_CANON - 1 {
                return None;
            }
            self.editing.push(byte);
            if end {
                self.complete();
            }
        } else {
            self.input.push_back(byte);
        }
        if echo || (byte == b'\n' && local & 64 != 0) {
            self.echo(byte);
        }
        None
    }
}

pub(super) fn metadata(id: u32, uid: u32) -> super::initramfs::FileMetadata {
    super::initramfs::FileMetadata {
        filesystem: super::initramfs::Filesystem::DevPts,
        inode: (1 << 56) + u64::from(id),
        owner: (uid, 5),
        mode: 0o020620,
        links: 1,
        device: crate::image::Device::Pts(id).number(),
        ..Default::default()
    }
}
