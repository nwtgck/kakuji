use crate::diagnostic::Required as _;
use crate::kernel::KernelResult;
use std::io;
use std::rc::Rc;

use rustix::termios::{self, OptionalActions, SpecialCodeIndex};

use super::{
    FMODE_ATOMIC_POS, FMODE_CAN_READ, FMODE_CAN_WRITE, FMODE_LSEEK, FMODE_PREAD, FMODE_READ,
    FMODE_STREAM, FMODE_WRITE, FileData, GuestInput, O_NONBLOCK, S_IFCHR, S_IFREG, Stream,
    SyscallContext, entry, io as kernel_io, read_u32, read_u64, stream_errno, write_u16, write_u32,
    write_u64,
};

#[cfg(any(target_os = "macos", test))]
#[path = "terminal_macos.rs"]
mod macos;

const TCGETS: u32 = 0x5401;
const TCSETS: u32 = 0x5402;
const TCSETSW: u32 = 0x5403;
const TCSETSF: u32 = 0x5404;
const TIOCGPGRP: u32 = 0x540f;
const TIOCSPGRP: u32 = 0x5410;
const TIOCGWINSZ: u32 = 0x5413;
const FIONREAD: u32 = 0x541b;
const FIONBIO: u32 = 0x5421;
const FIOASYNC: u32 = 0x5452;
const TIOCGSID: u32 = 0x5429;

impl SyscallContext<'_, '_> {
    pub(in super::super) fn attach_input(
        &mut self,
        memory: &mut [u8],
        stdin: GuestInput,
    ) -> KernelResult<()> {
        if stdin.tty || stdin.character_device() {
            for (&file, stream) in &mut self.stream_files {
                if stdin.tty {
                    // All three descriptors refer to the same isolated PTY slave.
                    *stream = Rc::new(Stream::Terminal);
                    write_u32(
                        memory,
                        file + kernel_io::FILE_FIELD_1 as u64,
                        FMODE_STREAM | FMODE_READ | FMODE_CAN_READ | FMODE_WRITE | FMODE_CAN_WRITE,
                    )?;
                    write_u32(memory, file + kernel_io::FILE_FIELD_6 as u64, 2)?; // O_RDWR
                } else if **stream != Stream::Input {
                    continue;
                }
                let handle = self
                    .task
                    .files
                    .get_mut(&file)
                    .or_invariant("Missing guest character device")?;
                let metadata = handle
                    .metadata
                    .as_mut()
                    .or_invariant("Missing guest character device metadata")?;
                metadata.filesystem = crate::kernel::initramfs::Filesystem::DevPts;
                metadata.mode = S_IFCHR | 0o600;
                write_u16(memory, handle.inode, metadata.mode)?;
            }
        } else if let Some(input) = stdin.regular_file() {
            // Adopt the existing open file description, including a nonzero
            // starting position. Pipes and PTYs retain their buffered reads.
            let file = self
                .descriptor_file(0)
                .or_invariant("Missing guest stdin")?;
            self.stream_files.remove(&file);
            let handle = self
                .task
                .files
                .get_mut(&file)
                .or_invariant("Missing guest input file")?;
            let metadata = handle
                .metadata
                .as_mut()
                .or_invariant("Missing guest input metadata")?;
            handle.data = FileData::Input(input.file);
            metadata.filesystem = crate::kernel::initramfs::Filesystem::Image;
            metadata.mode = S_IFREG | if input.readable { 0o400 } else { 0 };
            // The descriptor's live size is queried on fstat and seek.
            write_u16(memory, handle.inode, metadata.mode)?;
            // Positioned I/O is supported even when the access check will
            // return EBADF. Never grant write access through host stdin.
            let mut mode = FMODE_PREAD | FMODE_LSEEK | FMODE_ATOMIC_POS;
            if input.readable {
                mode |= FMODE_READ | FMODE_CAN_READ;
            } else {
                write_u32(memory, file + kernel_io::FILE_FIELD_6 as u64, 1)?; // O_WRONLY
            }
            write_u32(memory, file + kernel_io::FILE_FIELD_1 as u64, mode)?;
            write_u64(
                memory,
                file + kernel_io::FILE_FIELD_2 as u64,
                self.task.file_ops,
            )?;
            write_u64(
                memory,
                file + kernel_io::FILE_FIELD_12 as u64,
                input.position,
            )?;
            self.file_state(memory, file)?.sync_input.set(true);
        }
        self.stdin = Some(stdin);
        Ok(())
    }

    pub(super) fn ioctl(&mut self, memory: &mut [u8], regs: u64) -> KernelResult<u64> {
        let fd = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        let command = read_u64(memory, regs + 8)? as u32;
        let Some(file) = self.descriptor_file(fd) else {
            return Ok(-9i64 as u64);
        };
        let address = read_u64(memory, regs + 16)?;
        if (matches!(self.event_files.get(&file), Some(super::EventFile::Tun(_)))
            && !matches!(command, FIONBIO | FIOASYNC))
            || (self.sockets.contains_key(&file) && super::tun_syscalls::interface_command(command))
        {
            return self.interface_ioctl(file, command, address);
        }
        if command != FIONBIO
            && let Some(super::EventFile::Pty(end)) = self.event_files.get(&file).cloned()
        {
            return self.pty_ioctl(memory, &end, command, address);
        }
        if command == FIONREAD
            && let Some(pipe) = self.pipes.get(&file)
        {
            return self.write_ioctl_result(address, &pipe.available().to_le_bytes());
        }
        if command == FIONREAD
            && let Some(super::EventFile::Inotify(instance)) = self.event_files.get(&file)
        {
            let bytes = instance.bytes() as u32;
            return self.write_ioctl_result(address, &bytes.to_le_bytes());
        }
        if matches!(command, FIONBIO | FIOASYNC) {
            let Some(bytes) = self.cpu.user_read(&self.task.user, address, 4)? else {
                return Ok(-14i64 as u64);
            };
            let enabled = read_u32(&bytes, 0)? != 0;
            if command == FIOASYNC {
                return Ok(self.set_async(file, enabled));
            }
            if let Some(nonblocking) = self.nonblocking_state(file) {
                nonblocking.set(enabled);
            } else {
                let offset = file + kernel_io::FILE_FIELD_6 as u64;
                let flags = read_u32(memory, offset)? as u32;
                let flags = (flags & !O_NONBLOCK) | (u32::from(enabled) * O_NONBLOCK);
                write_u32(memory, offset, flags)?;
            }
            return Ok(0);
        }
        if matches!(
            self.event_files.get(&file),
            Some(super::EventFile::Process(_))
        ) {
            return self.pidfd_info(fd, command, address);
        }
        let Some(stdin) = self.stdin.as_ref().filter(|input| input.tty) else {
            return Ok(-25i64 as u64);
        };
        if !self.stream_files.contains_key(&file) {
            return Ok(-25i64 as u64);
        }
        match command {
            FIONREAD => {
                // All three streams use the same PTY slave. Include bytes
                // already read from it but not yet consumed by the guest.
                let pending = match rustix::io::ioctl_fionread(io::stdout()) {
                    Ok(pending) => pending,
                    Err(error) => return Ok(stream_errno(error)),
                };
                let count = pending.saturating_add(stdin.buffered_len() as u64);
                let count = i32::try_from(count).unwrap_or(i32::MAX);
                self.write_ioctl_result(address, &count.to_le_bytes())
            }
            TIOCGPGRP | TIOCGSID => {
                let pid = self.task.pid;
                let value = {
                    let jobs = self.task.rootfs.jobs.borrow();
                    jobs.foreground(pid).and_then(|group| {
                        if command == TIOCGSID {
                            jobs.session(pid)
                        } else {
                            Ok(group)
                        }
                    })
                };
                match value {
                    Ok(value) => self.write_ioctl_result(address, &(value as u32).to_le_bytes()),
                    Err(error) => Ok((-i64::from(error)) as u64),
                }
            }
            TIOCSPGRP => {
                let pid = self.task.pid;
                if let Err(error) = self.task.rootfs.jobs.borrow().foreground(pid) {
                    return Ok((-i64::from(error)) as u64);
                }
                let Some(bytes) = self.cpu.user_read(&self.task.user, address, 4)? else {
                    return Ok(-14i64 as u64);
                };
                let group = read_u32(&bytes, 0)?;
                if (group as i32) < 0 {
                    return Ok(-22i64 as u64);
                }
                let result = self
                    .task
                    .rootfs
                    .jobs
                    .borrow_mut()
                    .set_foreground(pid, group);
                Ok(result.map_or_else(|error| (-i64::from(error)) as u64, |()| 0))
            }
            TCGETS => match guest_termios() {
                Ok(bytes) => self.write_ioctl_result(address, &bytes),
                Err(error) => Ok(stream_errno(error)),
            },
            TIOCGWINSZ => match guest_winsize() {
                Ok(bytes) => self.write_ioctl_result(address, &bytes),
                Err(error) => Ok(stream_errno(error)),
            },
            TCSETS | TCSETSW | TCSETSF => {
                let Some(bytes) = self.cpu.user_read(&self.task.user, address, TERMIOS_SIZE)?
                else {
                    return Ok(-14i64 as u64);
                };
                let actions = match command {
                    TCSETS => OptionalActions::Now,
                    TCSETSW => OptionalActions::Drain,
                    _ => OptionalActions::Flush,
                };
                Ok(set_guest_termios(&bytes, actions).map_or_else(stream_errno, |()| 0))
            }
            _ => Ok(-25i64 as u64),
        }
    }

    pub(super) fn write_ioctl_result(&mut self, address: u64, bytes: &[u8]) -> KernelResult<u64> {
        Ok(if self.store_user(address, bytes)? == 0 {
            0
        } else {
            -14i64 as u64
        })
    }
}

// Linux AArch64 uses the asm-generic termios layout for TCGETS and TCSETS.
const TERMIOS_SIZE: usize = 36;
const SPECIAL_CODES: [Option<SpecialCodeIndex>; 17] = [
    Some(SpecialCodeIndex::VINTR),
    Some(SpecialCodeIndex::VQUIT),
    Some(SpecialCodeIndex::VERASE),
    Some(SpecialCodeIndex::VKILL),
    Some(SpecialCodeIndex::VEOF),
    Some(SpecialCodeIndex::VTIME),
    Some(SpecialCodeIndex::VMIN),
    #[cfg(target_os = "linux")]
    Some(SpecialCodeIndex::VSWTC),
    #[cfg(target_os = "macos")]
    None,
    Some(SpecialCodeIndex::VSTART),
    Some(SpecialCodeIndex::VSTOP),
    Some(SpecialCodeIndex::VSUSP),
    Some(SpecialCodeIndex::VEOL),
    Some(SpecialCodeIndex::VREPRINT),
    Some(SpecialCodeIndex::VDISCARD),
    Some(SpecialCodeIndex::VWERASE),
    Some(SpecialCodeIndex::VLNEXT),
    Some(SpecialCodeIndex::VEOL2),
];

fn guest_winsize() -> rustix::io::Result<[u8; 8]> {
    let size = termios::tcgetwinsize(io::stdout())?;
    let mut bytes = [0; 8];
    for (slot, value) in
        bytes
            .chunks_exact_mut(2)
            .zip([size.ws_row, size.ws_col, size.ws_xpixel, size.ws_ypixel])
    {
        slot.copy_from_slice(&value.to_le_bytes());
    }
    Ok(bytes)
}

fn guest_termios() -> rustix::io::Result<[u8; TERMIOS_SIZE]> {
    let termios = termios::tcgetattr(io::stdout())?;
    let mut bytes = [0; TERMIOS_SIZE];
    #[cfg(target_os = "linux")]
    let flags = [
        termios.input_modes.bits(),
        termios.output_modes.bits(),
        termios.control_modes.bits(),
        termios.local_modes.bits(),
    ];
    #[cfg(target_os = "macos")]
    let flags = macos::linux_flags(&termios);
    for (slot, value) in bytes[..16].chunks_exact_mut(4).zip(flags) {
        slot.copy_from_slice(&value.to_le_bytes());
    }
    #[cfg(target_os = "linux")]
    {
        bytes[16] = termios.line_discipline;
    }
    for (byte, code) in bytes[17..].iter_mut().zip(SPECIAL_CODES) {
        if let Some(code) = code {
            *byte = termios.special_codes[code];
        }
    }
    Ok(bytes)
}

fn set_guest_termios(bytes: &[u8], actions: OptionalActions) -> rustix::io::Result<()> {
    let Ok(bytes) = <&[u8; TERMIOS_SIZE]>::try_from(bytes) else {
        return Err(rustix::io::Errno::FAULT);
    };
    let stdout = io::stdout();
    let mut termios = termios::tcgetattr(&stdout)?;
    let (words, _) = bytes.as_chunks::<4>();
    let flags: [u32; 4] = std::array::from_fn(|i| u32::from_le_bytes(words[i]));
    #[cfg(target_os = "linux")]
    {
        termios.input_modes = termios::InputModes::from_bits_retain(flags[0]);
        termios.output_modes = termios::OutputModes::from_bits_retain(flags[1]);
        termios.control_modes = termios::ControlModes::from_bits_retain(flags[2]);
        termios.local_modes = termios::LocalModes::from_bits_retain(flags[3]);
    }
    #[cfg(target_os = "macos")]
    macos::apply_linux_flags(&mut termios, flags)?;
    // The worker retains the host PTY's line discipline.
    for (&byte, code) in bytes[17..].iter().zip(SPECIAL_CODES) {
        if let Some(code) = code {
            termios.special_codes[code] = byte;
        }
    }
    termios::tcsetattr(stdout, actions, &termios)
}

#[test]
fn a_short_termios_copy_is_a_guest_fault() {
    let result = set_guest_termios(&[0; TERMIOS_SIZE - 1], OptionalActions::Now);
    assert_eq!(result, Err(rustix::io::Errno::FAULT));
    assert_eq!(result.map_or_else(stream_errno, |()| 0), -14i64 as u64);
    assert_eq!(stream_errno(rustix::io::Errno::NOTTY), -25i64 as u64);
}
