use crate::diagnostic::DiagnosticError;
use crate::kernel::KernelResult;
use std::ops::Range;

use crate::diagnostic::Required as _;
use crate::kernel::record_locks::{EOF, LockKind, Owner, Record};

use super::{
    F_GETLK, F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW, F_SETLKW, FMODE_READ, FMODE_WRITE,
    SyscallContext, io, read_u32, read_u64, write_u32, write_u64,
};

const F_RDLCK: i16 = 0;
const F_WRLCK: i16 = 1;
const F_UNLCK: i16 = 2;
const FLOCK_SIZE: usize = 32;
const EINVAL: i32 = 22;
const EOVERFLOW: i32 = 75;

fn errno(error: i32) -> u64 {
    (-i64::from(error)) as u64
}

// Convert the signed Linux flock coordinates to a half-open byte interval.
// A zero length extends through future changes to the end of the file.
fn lock_range(origin: u64, offset: i64, length: i64) -> Result<Range<u64>, i32> {
    let start = i128::from(origin) + i128::from(offset);
    if start >= i128::from(EOF) {
        return Err(EOVERFLOW);
    }
    let length = i128::from(length);
    let (start, end) = if length < 0 {
        (start + length, start)
    } else if length == 0 {
        (start, i128::from(EOF))
    } else {
        (start, start + length)
    };
    if start < 0 {
        return Err(EINVAL);
    }
    if end > i128::from(EOF) {
        return Err(EOVERFLOW);
    }
    Ok(start as u64..end as u64)
}

impl SyscallContext<'_, '_> {
    // Linux resolves the flock once, before sleeping. Neither a shared
    // seek, a truncate nor a write to the caller's buffer moves the lock.
    pub(super) fn resume_record_lock(
        &mut self,
        fd: u32,
        file: u64,
        request: Record,
    ) -> Result<u64, DiagnosticError> {
        let handle = self.task.file(file)?;
        let key = handle
            .lock_key()
            .or_invariant("Missing blocked lock identity")?;
        let locks = &self.task.rootfs.record_locks;
        let Record { owner, range, kind } = request;
        if locks.query(key, &owner, &range, Some(kind)).is_some() {
            self.waiting = true;
            return Ok(errno(11));
        }
        // A close racing with a POSIX lock cancels that process's locks
        // on the old inode. OFD locks stay with the retained description.
        if matches!(owner, Owner::Process(..))
            && self.files.get(&fd).and_then(|slot| slot.file) != Some(file)
        {
            locks.close(handle, &self.files.owner.key);
            return Ok(errno(9));
        }
        Ok(locks
            .replace(key, owner, range, Some(kind))
            .map_or_else(errno, |()| 0))
    }

    pub(super) fn record_lock(
        &mut self,
        memory: &[u8],
        fd: u32,
        file: u64,
        command: u64,
        address: u64,
    ) -> KernelResult<u64> {
        let ofd = matches!(command, F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW);
        let query = matches!(command, F_GETLK | F_OFD_GETLK);
        let Some(lock) = self.cpu.user_read(&self.task.user, address, FLOCK_SIZE)? else {
            return Ok(errno(14)); // EFAULT
        };
        let kind = match i16::from_le_bytes([lock[0], lock[1]]) {
            F_RDLCK => Some(LockKind::Read),
            F_WRLCK => Some(LockKind::Write),
            F_UNLCK if command != F_GETLK => None,
            _ => return Ok(errno(EINVAL)),
        };
        let Some(key) = self.task.file(file)?.lock_key() else {
            return Ok(errno(EINVAL));
        };
        let origin = match i16::from_le_bytes([lock[2], lock[3]]) {
            0 => 0,
            1 => read_u64(memory, file + io::FILE_FIELD_12 as u64)?,
            2 => match self
                .task
                .file(file)?
                .live_metadata(self.file_metadata(file)?)
            {
                Ok(metadata) => metadata.size,
                Err(error) => return Ok(errno(error)),
            },
            _ => return Ok(errno(EINVAL)),
        };
        let range = match lock_range(
            origin,
            read_u64(&lock, 8)? as i64,
            read_u64(&lock, 16)? as i64,
        ) {
            Ok(range) => range,
            Err(error) => return Ok(errno(error)),
        };
        let mode = read_u32(memory, file + io::FILE_FIELD_1 as u64)? as u32;
        if !query
            && match kind {
                Some(LockKind::Read) => mode & FMODE_READ == 0,
                Some(LockKind::Write) => mode & FMODE_WRITE == 0,
                None => false,
            }
        {
            return Ok(errno(9)); // EBADF
        }
        if ofd && read_u32(&lock, 24)? != 0 {
            return Ok(errno(EINVAL));
        }
        let locks = &self.task.rootfs.record_locks;
        let owner = if ofd {
            locks.description(key, &self.file_state(memory, file)?)
        } else {
            let source = if query || kind.is_none() {
                std::rc::Weak::new()
            } else {
                std::rc::Rc::downgrade(&self.file_state(memory, file)?)
            };
            Owner::Process(
                self.task.pid,
                std::rc::Rc::downgrade(&self.files.owner.key),
                source,
            )
        };
        if query {
            let mut output = lock;
            if let Some(found) = locks.query(key, &owner, &range, kind) {
                let kind = match found.kind {
                    LockKind::Read => F_RDLCK,
                    LockKind::Write => F_WRLCK,
                };
                output[..2].copy_from_slice(&kind.to_le_bytes());
                output[2..4].fill(0); // SEEK_SET
                write_u64(&mut output, 8, found.range.start)?;
                let length = if found.range.end == EOF {
                    0
                } else {
                    found.range.end - found.range.start
                };
                write_u64(&mut output, 16, length)?;
                let pid = match found.owner {
                    Owner::Process(pid, _, _) => pid as u32, // Guest PIDs are bounded by PID_MAX.
                    Owner::Description(_) => u32::MAX, // Linux reports l_pid = -1 for OFD locks.
                };
                write_u32(&mut output, 24, pid)?;
            } else {
                output[..2].copy_from_slice(&F_UNLCK.to_le_bytes());
            }
            return Ok(if self.store_user(address, &output)? == 0 {
                0
            } else {
                errno(14)
            });
        }
        if let Some(kind) = kind
            && locks.query(key, &owner, &range, Some(kind)).is_some()
        {
            if matches!(command, F_SETLKW | F_OFD_SETLKW) {
                self.hold_record_lock(fd, file, Record { owner, range, kind })?;
                self.waiting = true;
            }
            return Ok(errno(11)); // EAGAIN
        }
        Ok(locks
            .replace(key, owner, range, kind)
            .map_or_else(errno, |()| 0))
    }
}

#[test]
fn byte_ranges_use_an_exclusive_end_and_checked_signed_offsets() {
    assert_eq!(lock_range(10, -2, -3), Ok(5..8));
    assert_eq!(lock_range(10, 1, 0), Ok(11..EOF));
    assert_eq!(lock_range(0, i64::MAX, 1), Ok(EOF - 1..EOF));
    assert_eq!(lock_range(0, 1, -2), Err(EINVAL));
    assert_eq!(lock_range(0, i64::MAX, 2), Err(EOVERFLOW));
    assert_eq!(lock_range(1, i64::MAX, -1), Err(EOVERFLOW));
}
