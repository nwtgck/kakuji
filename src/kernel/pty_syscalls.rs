//! Guest Unix98 PTY devices never open a host terminal.
use std::rc::Rc;
use std::time::{Duration, Instant};

use anyhow::Context as _;

use super::{
    Descriptor, Device, EventFile, FMODE_CAN_READ, FMODE_CAN_WRITE, FMODE_READ, FMODE_STREAM,
    FMODE_WRITE, FileData, O_CLOEXEC, O_NONBLOCK, SyscallContext, io, read_u32,
    socket_syscalls::errno, write_u16, write_u32, write_u64,
};
use crate::kernel::pty::{self, Endpoint, TERMIOS_SIZE};

const O_NOCTTY: u64 = 0x100;
const TCGETS: u32 = 0x5401;
const TCSETS: u32 = 0x5402;
const TCSETSW: u32 = 0x5403;
const TCSETSF: u32 = 0x5404;
const TCFLSH: u32 = 0x540b;
const TIOCSCTTY: u32 = 0x540e;
const TIOCGPGRP: u32 = 0x540f;
const TIOCSPGRP: u32 = 0x5410;
const TIOCOUTQ: u32 = 0x5411;
const TIOCGWINSZ: u32 = 0x5413;
const TIOCSWINSZ: u32 = 0x5414;
const FIONREAD: u32 = 0x541b;
const TIOCNOTTY: u32 = 0x5422;
const TIOCGSID: u32 = 0x5429;
const TIOCGPTN: u32 = 0x80045430;
const TIOCSPTLCK: u32 = 0x40045431;
const TIOCGPTLCK: u32 = 0x80045439;
const TIOCGPTPEER: u32 = 0x5441;

impl SyscallContext<'_, '_> {
    pub(super) fn open_pty(&self, device: Device, flags: u64) -> Result<Option<Rc<Endpoint>>, i32> {
        let nonblocking = flags & u64::from(O_NONBLOCK) != 0;
        let pid = self.task.pid;
        let jobs = &self.task.rootfs.jobs;
        let pair = match device {
            Device::Ptmx => {
                return jobs
                    .borrow_mut()
                    .ptys
                    .allocate(
                        Rc::downgrade(jobs),
                        self.task.credentials.user.effective,
                        nonblocking,
                    )
                    .map(Some);
            }
            Device::Pts(slot) => jobs.borrow().ptys.get(slot).ok_or(2)?,
            Device::Tty => {
                let Some(pair) = jobs.borrow().controlling_pty(pid) else {
                    return Ok(None);
                };
                pair
            }
            _ => return Ok(None),
        };
        let end = pair.open(nonblocking)?;
        if flags & O_NOCTTY == 0 {
            // Only an eligible session leader acquires a controlling
            // terminal implicitly. Other callers can still open the file.
            let _ = jobs.borrow().attach_pty(pid, &pair);
        }
        Ok(Some(end))
    }

    fn open_peer(
        &mut self,
        memory: &mut [u8],
        master: &Endpoint,
        flags: u64,
    ) -> anyhow::Result<u64> {
        if flags & 3 == 3 || flags & !(3 | O_CLOEXEC | O_NOCTTY | u64::from(O_NONBLOCK)) != 0 {
            return Ok(errno(22));
        }
        let Some(fd) = self.free_fd(memory)? else {
            return Ok(errno(24));
        };
        let pair = &master.pty;
        let device = Device::Pts(pair.id);
        let metadata = pty::metadata(pair.id, pair.uid);
        let permissions = match flags & 3 {
            0 => 4,
            1 => 2,
            _ => 6,
        };
        if !self.task.credentials.file_identity(false).permits(
            metadata.mode,
            metadata.owner,
            permissions,
        ) {
            return Ok(errno(13));
        }
        let end = match self.open_pty(device, flags) {
            Ok(Some(end)) => end,
            Ok(None) => return Ok(errno(6)),
            Err(error) => return Ok(errno(error)),
        };
        let file = self.task.open(memory, FileData::Device(device))?;
        let handle = self
            .task
            .files
            .get_mut(&file)
            .context("Missing guest PTY slave")?;
        write_u16(memory, handle.inode, metadata.mode)?;
        handle.metadata = Some(metadata);
        let mut mode = FMODE_STREAM;
        if flags & 3 != 1 {
            mode |= FMODE_READ | FMODE_CAN_READ;
        }
        if flags & 3 != 0 {
            mode |= FMODE_WRITE | FMODE_CAN_WRITE;
        }
        write_u32(memory, file + io::FILE_FIELD_1 as u64, mode)?;
        write_u64(
            memory,
            file + io::FILE_FIELD_2 as u64,
            self.stream_operations,
        )?;
        write_u32(
            memory,
            file + io::FILE_FIELD_6 as u64,
            (flags & !(O_CLOEXEC | O_NOCTTY)) as u32,
        )?;
        self.files.insert(
            fd,
            Descriptor {
                file: Some(file),
                close_on_exec: flags & O_CLOEXEC != 0,
            },
        );
        self.event_files.insert(file, EventFile::Pty(end));
        Ok(u64::from(fd))
    }

    fn pty_result(&mut self, end: &Endpoint, status: Result<usize, i32>) -> u64 {
        match status {
            Ok(n) => n as u64,
            Err(code) => {
                self.waiting = code == 11 && !end.nonblocking.get();
                errno(code)
            }
        }
    }

    pub(super) fn read_pty(
        &mut self,
        end: &Endpoint,
        address: u64,
        count: u64,
    ) -> anyhow::Result<u64> {
        self.read_pty_into(end, count as usize, |this, bytes| {
            Ok(bytes.len() - this.store_user(address, bytes)?)
        })
    }

    pub(super) fn read_pty_into(
        &mut self,
        end: &Endpoint,
        count: usize,
        copy: impl FnOnce(&mut Self, &[u8]) -> anyhow::Result<usize>,
    ) -> anyhow::Result<u64> {
        let mut expired = false;
        if let Some((tenths, bytes)) = end.timer() {
            let now = Instant::now();
            if self.poll_wait.deadline.is_none() || usize::from(self.poll_wait.pty_bytes) != bytes {
                self.poll_wait.deadline =
                    now.checked_add(Duration::from_millis(u64::from(tenths) * 100));
                self.poll_wait.pty_bytes = u16::try_from(bytes)?;
            }
            expired = self
                .poll_wait
                .deadline
                .is_some_and(|deadline| now >= deadline);
        } else {
            self.poll_wait.deadline = None;
        }
        let result = end.read(count, expired, |bytes| copy(self, bytes))?;
        Ok(self.pty_result(end, result))
    }

    pub(super) fn write_pty(
        &mut self,
        end: &Endpoint,
        address: u64,
        count: u64,
    ) -> anyhow::Result<u64> {
        let limit = (count as usize).min(pty::CAPACITY);
        let Some(bytes) = self.cpu.user_read(&self.task.user, address, limit)? else {
            return Ok(errno(14));
        };
        Ok(self.write_pty_bytes(end, &bytes))
    }

    pub(super) fn write_pty_bytes(&mut self, end: &Endpoint, bytes: &[u8]) -> u64 {
        let result = end.write(bytes, |group, number| {
            self.task
                .rootfs
                .jobs
                .borrow_mut()
                .signal_group(group, number);
        });
        self.pty_result(end, result)
    }

    pub(super) fn pty_ioctl(
        &mut self,
        memory: &mut [u8],
        end: &Endpoint,
        cmd: u32,
        arg: u64,
    ) -> anyhow::Result<u64> {
        if !end.master && end.hung_up() {
            // Linux hung_up_tty_ioctl returns ENOTTY for TIOCSPGRP, EIO otherwise.
            return Ok(errno(if cmd == TIOCSPGRP { 25 } else { 5 }));
        }
        let pair = &end.pty;
        let pid = self.task.pid;
        let jobs = &self.task.rootfs.jobs;
        match cmd {
            TIOCGPTN if end.master => self.write_ioctl_result(arg, &pair.id.to_le_bytes()),
            TIOCGPTLCK if end.master => {
                self.write_ioctl_result(arg, &u32::from(pair.locked.get()).to_le_bytes())
            }
            TIOCSPTLCK if end.master => {
                let Some(bytes) = self.cpu.user_read(&self.task.user, arg, 4)? else {
                    return Ok(errno(14));
                };
                pair.locked.set(read_u32(&bytes, 0)? != 0);
                Ok(0)
            }
            TIOCGPTPEER if end.master => self.open_peer(memory, end, arg),
            FIONREAD => self.write_ioctl_result(arg, &(end.available() as u32).to_le_bytes()),
            TIOCOUTQ => self.write_ioctl_result(arg, &0u32.to_le_bytes()),
            TCGETS => self.write_ioctl_result(arg, &pair.attrs()),
            TCSETS | TCSETSW | TCSETSF => {
                let Some(bytes) = self.cpu.user_read(&self.task.user, arg, TERMIOS_SIZE)? else {
                    return Ok(errno(14));
                };
                let mut attrs = [0u8; TERMIOS_SIZE];
                attrs.copy_from_slice(&bytes);
                pair.set_attrs(attrs, cmd == TCSETSF);
                Ok(0)
            }
            TCFLSH if arg <= 2 => {
                end.flush(arg != 1, arg != 0);
                Ok(0)
            }
            TIOCGWINSZ => self.write_ioctl_result(arg, &pair.size.get()),
            TIOCSWINSZ => {
                let Some(bytes) = self.cpu.user_read(&self.task.user, arg, 8)? else {
                    return Ok(errno(14));
                };
                let mut size = [0u8; 8];
                size.copy_from_slice(&bytes);
                if pair.size.replace(size) != size
                    && let Some(c) = pair.control.get()
                {
                    jobs.borrow_mut().signal_group(c.group, 28); // SIGWINCH
                }
                Ok(0)
            }
            TIOCSCTTY if !end.master => Ok(jobs
                .borrow()
                .attach_pty(pid, pair)
                .map_or_else(errno, |_| 0)),
            TIOCNOTTY if !end.master => {
                let Some(control) = pair.control.get() else {
                    return Ok(errno(25));
                };
                if control.session != pid {
                    return Ok(errno(25));
                }
                pair.control.set(None);
                jobs.borrow_mut().signal_group(control.group, 1);
                jobs.borrow_mut().signal_group(control.group, 18);
                Ok(0)
            }
            TIOCGPGRP | TIOCGSID => {
                let Some(c) = pair.control.get() else {
                    if end.master && cmd == TIOCGPGRP {
                        return self.write_ioctl_result(arg, &0u32.to_le_bytes());
                    }
                    return Ok(errno(25));
                };
                if !end.master && jobs.borrow().session(pid) != Ok(c.session) {
                    return Ok(errno(25));
                }
                let value = if cmd == TIOCGSID { c.session } else { c.group };
                self.write_ioctl_result(arg, &(value as u32).to_le_bytes())
            }
            TIOCSPGRP => {
                let Some(bytes) = self.cpu.user_read(&self.task.user, arg, 4)? else {
                    return Ok(errno(14));
                };
                let group = read_u32(&bytes, 0)?;
                if (group as i32) < 0 {
                    return Ok(errno(22));
                }
                Ok(jobs
                    .borrow()
                    .set_pty_group(pid, pair, group)
                    .map_or_else(errno, |_| 0))
            }
            _ => Ok(errno(25)),
        }
    }
}
