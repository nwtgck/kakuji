//! File and process operations run in guest children. A FIFO or FUSE
//! access may block, including during open, independently of the supervisor.
use super::protocol::{CHUNK, invalid};
use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::process::ExitCode;

mod handle;

fn number<T: std::str::FromStr>(args: &mut impl Iterator<Item = OsString>) -> io::Result<T> {
    args.next()
        .and_then(|s| s.to_str()?.parse().ok())
        .ok_or_else(invalid)
}

fn mode(args: &mut impl Iterator<Item = OsString>) -> io::Result<u32> {
    let mode = number(args)?;
    if mode > 0o7777 {
        return Err(invalid());
    }
    Ok(mode)
}

fn run(mut args: impl Iterator<Item = OsString>) -> io::Result<()> {
    let action = args.next().ok_or_else(invalid)?;
    let path = args.next().ok_or_else(invalid)?;
    match action.to_str() {
        Some("read") => {
            let mut file = File::open(path)?;
            io::copy(&mut file, &mut io::stdout().lock())?;
        }
        Some("write") => {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(path)?;
            io::copy(&mut io::stdin().lock(), &mut file)?;
        }
        Some("chmod") => fs::set_permissions(path, Permissions::from_mode(mode(&mut args)?))?,
        Some("stat") => {
            let metadata = if number::<u8>(&mut args)? == 0 {
                fs::symlink_metadata(path)?
            } else {
                fs::metadata(path)?
            };
            // A single JSON line with numeric values only.
            writeln!(
                io::stdout().lock(),
                "{{\"dev\":{},\"ino\":{},\"mode\":{},\"nlink\":{},\"uid\":{},\"gid\":{},\"size\":{},\"mtime\":{},\"mtime_nsec\":{}}}",
                metadata.dev(),
                metadata.ino(),
                metadata.mode(),
                metadata.nlink(),
                metadata.uid(),
                metadata.gid(),
                metadata.size(),
                metadata.mtime(),
                metadata.mtime_nsec()
            )?;
        }
        Some("list") => {
            let mut output = io::stdout().lock();
            for entry in fs::read_dir(path)? {
                output.write_all(entry?.file_name().as_bytes())?;
                output.write_all(&[0])?;
            }
            output.flush()?;
        }
        Some("mkdir") => DirBuilder::new().mode(mode(&mut args)?).create(path)?,
        Some("unlink") => fs::remove_file(path)?,
        Some("rmdir") => fs::remove_dir(path)?,
        Some("rename") => fs::rename(path, args.next().ok_or_else(invalid)?)?,
        Some("link") => fs::hard_link(path, args.next().ok_or_else(invalid)?)?,
        Some("symlink") => std::os::unix::fs::symlink(args.next().ok_or_else(invalid)?, path)?,
        Some("readlink") => io::stdout()
            .lock()
            .write_all(fs::read_link(path)?.as_os_str().as_bytes())?,
        Some("chown") => {
            let uid: u32 = number(&mut args)?;
            let gid: u32 = number(&mut args)?;
            std::os::unix::fs::chown(
                path,
                (uid != u32::MAX).then_some(uid),
                (gid != u32::MAX).then_some(gid),
            )?;
        }
        Some("truncate") => {
            OpenOptions::new()
                .write(true)
                .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
                .open(path)?
                .set_len(number::<u64>(&mut args)?)?;
        }
        Some("open") => {
            let flags: u8 = number(&mut args)?;
            let file = OpenOptions::new()
                .read(flags & 1 != 0)
                .write(flags & 2 != 0)
                .append(flags & 4 != 0)
                .create(flags & 8 != 0)
                .create_new(flags & 16 != 0)
                .truncate(flags & 32 != 0)
                .custom_flags(if flags & 64 != 0 {
                    rustix::fs::OFlags::NONBLOCK.bits() as i32
                } else {
                    0
                })
                .mode(mode(&mut args)?)
                .open(path)?;
            handle::serve(file)?;
        }
        Some("status") => {
            let pid = path
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
                .ok_or_else(invalid)?;
            let file = File::open(format!("/proc/{pid}/status"))?;
            let mut bytes = Vec::new();
            file.take(CHUNK as u64 + 1).read_to_end(&mut bytes)?;
            if bytes.len() > CHUNK {
                return Err(rustix::io::Errno::OVERFLOW.into());
            }
            io::stdout().lock().write_all(&bytes)?;
        }
        Some("signal") => {
            use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
            let pid = path
                .to_str()
                .and_then(|s| s.parse::<i32>().ok())
                .filter(|&pid| pid > 0)
                .and_then(Pid::from_raw)
                .ok_or_else(invalid)?;
            let sig = Signal::from_named_raw(number(&mut args)?).ok_or(rustix::io::Errno::INVAL)?;
            let target = pidfd_open(pid, PidfdFlags::empty())?;
            pidfd_send_signal(target, sig)?;
        }
        Some("sync") => rustix::fs::sync(),
        _ => return Err(invalid()),
    }
    Ok(())
}

fn errno(error: &io::Error) -> u8 {
    error
        .raw_os_error()
        .and_then(|n| u8::try_from(n).ok())
        .unwrap_or(255)
}

pub(crate) fn enter(args: impl Iterator<Item = OsString>) -> ExitCode {
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        // Linux file errors fit in an exit status. Reserve 255 for failures
        // without an errno, including a failure in the helper itself.
        Err(error) => ExitCode::from(errno(&error)),
    }
}
