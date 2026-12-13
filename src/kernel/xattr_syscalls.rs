use super::generated::numbers::*;
use super::tmpfs_syscalls::DirectoryError;
use super::{
    AT_FDCWD, ActivePath, O_PATH, PAGE, S_IFDIR, S_IFMT, S_IFREG, SyscallContext, UserString, io,
    read_u32, read_u64,
};
use crate::kernel::credentials::{FileIdentity, READ, WRITE};
use crate::kernel::tmpfs::{XATTR_CREATE, XATTR_REPLACE};
use crate::kernel::{KernelError, KernelResult};

const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_EMPTY_PATH: u64 = 0x1000;
const S_IFSOCK: u16 = 0o140000;
const XATTR_NAME_MAX: usize = 255;
const XATTR_SIZE_MAX: u64 = 65536;

const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const E2BIG: i32 = 7;
const EBADF: i32 = 9;
const EACCES: i32 = 13;
const EFAULT: i32 = 14;
const EINVAL: i32 = 22;
const EROFS: i32 = 30;
const ERANGE: i32 = 34;
const ENAMETOOLONG: i32 = 36;
const ENODATA: i32 = 61;
const EOPNOTSUPP: i32 = 95;

fn errno(error: i32) -> u64 {
    (-i64::from(error)) as u64
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Get,
    Set,
    List,
    Remove,
}

fn check_access(
    path: &ActivePath,
    identity: FileIdentity<'_>,
    name: &[u8],
    write: bool,
) -> Result<(), i32> {
    // Images expose no stored xattrs. Guest calls must never reach host metadata.
    if write && path.temporary.is_none() {
        return Err(EROFS);
    }
    let Some(key) = name.strip_prefix(b"user.") else {
        if !write
            && (name.starts_with(b"security.")
                || name.starts_with(b"trusted.")
                || matches!(
                    name,
                    b"system.posix_acl_access" | b"system.posix_acl_default"
                ))
        {
            return Err(ENODATA);
        }
        if write && name.starts_with(b"trusted.") && identity.uid != 0 {
            return Err(EPERM);
        }
        return Err(EOPNOTSUPP);
    };
    if key.is_empty() {
        return Err(EINVAL);
    }
    let metadata = path.metadata;
    let owner = identity.uid == 0 || identity.uid == metadata.owner.0;
    match metadata.mode & S_IFMT {
        S_IFREG => {}
        S_IFDIR if metadata.mode & 0o1000 == 0 => {}
        S_IFDIR | S_IFSOCK if !write || owner => {}
        _ => return Err(if write { EPERM } else { ENODATA }),
    }
    if !identity.permits(
        metadata.mode,
        metadata.owner,
        if write { WRITE } else { READ },
    ) {
        return Err(EACCES);
    }
    Ok(())
}

impl<'a, 'image> SyscallContext<'a, 'image> {
    pub(super) fn xattr_call(
        &mut self,
        peers: super::Peers<'_, 'a, 'image>,
        memory: &[u8],
        call: u64,
        regs: u64,
    ) -> KernelResult<u64> {
        use Operation::*;
        let op = match call {
            SYS_SETXATTR | SYS_LSETXATTR | SYS_FSETXATTR | SYS_SETXATTRAT => Set,
            SYS_GETXATTR | SYS_LGETXATTR | SYS_FGETXATTR | SYS_GETXATTRAT => Get,
            SYS_LISTXATTR | SYS_LLISTXATTR | SYS_FLISTXATTR | SYS_LISTXATTRAT => List,
            SYS_REMOVEXATTR | SYS_LREMOVEXATTR | SYS_FREMOVEXATTR | SYS_REMOVEXATTRAT => Remove,
            _ => crate::diagnostic::bail!("Unexpected extended attribute syscall"),
        };
        let first = read_u64(memory, regs)?;
        let at = matches!(
            call,
            SYS_SETXATTRAT | SYS_GETXATTRAT | SYS_LISTXATTRAT | SYS_REMOVEXATTRAT
        );
        let (dfd, pathname, at_flags) = match call {
            SYS_FSETXATTR | SYS_FGETXATTR | SYS_FLISTXATTR | SYS_FREMOVEXATTR => {
                if (first as i32) < 0 {
                    return Ok(errno(EBADF));
                }
                (first as i32, 0, AT_EMPTY_PATH)
            }
            SYS_LSETXATTR | SYS_LGETXATTR | SYS_LLISTXATTR | SYS_LREMOVEXATTR => {
                (AT_FDCWD, first, AT_SYMLINK_NOFOLLOW)
            }
            _ if at => (
                first as i32,
                read_u64(memory, regs + 8)?,
                read_u32(memory, regs + 16)?,
            ),
            _ => (AT_FDCWD, first, 0),
        };
        if at_flags & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) != 0 {
            return Ok(errno(EINVAL));
        }
        let args = regs + if at { 24 } else { 8 };
        let (address, size, flags) = match op {
            List => (read_u64(memory, args)?, read_u64(memory, args + 8)?, 0),
            Remove => (0, 0, 0),
            Get | Set if at => {
                // Linux xattr_args v0. Later fields must be zero until supported.
                let ptr = read_u64(memory, args + 8)?;
                let len = read_u64(memory, args + 16)?;
                if len < 16 {
                    return Ok(errno(EINVAL));
                }
                if len > PAGE as u64 {
                    return Ok(errno(E2BIG));
                }
                let Some(input) = self.cpu.user_read(&self.task.user, ptr, len as usize)? else {
                    return Ok(errno(EFAULT));
                };
                if input[16..].iter().any(|&b| b != 0) {
                    return Ok(errno(E2BIG));
                }
                (
                    read_u64(&input, 0)?,
                    read_u32(&input, 8)?,
                    read_u32(&input, 12)?,
                )
            }
            Get | Set => (
                read_u64(memory, args + 8)?,
                read_u64(memory, args + 16)?,
                if op == Set {
                    read_u32(memory, args + 24)?
                } else {
                    0
                },
            ),
        };
        if flags & !(XATTR_CREATE | XATTR_REPLACE) != 0 || (op == Get && flags != 0) {
            return Ok(errno(EINVAL));
        }
        let name = if op == List {
            Vec::new()
        } else {
            let addr = read_u64(memory, args)?;
            match self
                .cpu
                .user_string(&self.task.user, addr, XATTR_NAME_MAX + 1)?
            {
                UserString::Value(name) if !name.is_empty() => name,
                UserString::Fault => return Ok(errno(EFAULT)),
                _ => return Ok(errno(ERANGE)),
            }
        };
        let value = if op == Set {
            if size > XATTR_SIZE_MAX {
                return Ok(errno(E2BIG));
            }
            let Some(value) = self
                .cpu
                .user_read(&self.task.user, address, size as usize)?
            else {
                return Ok(errno(EFAULT));
            };
            Some(value)
        } else {
            None
        };
        let allow_empty = at_flags & AT_EMPTY_PATH != 0;
        let path = if pathname == 0 && allow_empty {
            Vec::new()
        } else {
            match self.cpu.user_c_string(&self.task.user, pathname)? {
                UserString::Value(path) if path.is_empty() && !allow_empty => {
                    return Ok(errno(ENOENT));
                }
                UserString::Value(path) => path,
                UserString::Fault => return Ok(errno(EFAULT)),
                UserString::TooLong => return Ok(errno(ENAMETOOLONG)),
            }
        };
        if path.is_empty()
            && let Some(file) = self.descriptor_file(dfd as u32)
            && read_u32(memory, file + io::FILE_FIELD_6 as u64)? & O_PATH != 0
        {
            return Ok(errno(EBADF));
        }
        let follow = at_flags & AT_SYMLINK_NOFOLLOW == 0;
        let mut path = match self.lookup_guest_path(peers, memory, dfd, &path, follow) {
            Ok(path) => path,
            Err(DirectoryError::Guest(error)) => return Ok(errno(error)),
            Err(DirectoryError::InvalidState(error)) => return Err(KernelError::Diagnostic(error)),
        };
        if matches!(op, Set | Remove) {
            path.temporary = match path.writable_node(self.task.rootfs) {
                Ok(node) => node,
                Err(error) => return Ok(errno(error)),
            };
        }
        if op != List {
            let identity = self.task.credentials.file_identity(false);
            if let Err(error) = check_access(&path, identity, &name, op != Get) {
                return Ok(errno(error));
            }
        }
        let bytes = match op {
            List => path
                .temporary
                .filter(|_| path.link.is_none())
                .map_or_else(Vec::new, |node| node.list_xattrs()),
            Get => {
                let Some(node) = path.temporary else {
                    return Ok(errno(ENODATA));
                };
                match node.get_xattr(&name) {
                    Ok(bytes) => bytes,
                    Err(error) => return Ok(errno(error)),
                }
            }
            Set | Remove => {
                let Some(node) = path.temporary else {
                    return Ok(errno(EROFS));
                };
                return Ok(node
                    .change_xattr(name, value, flags)
                    .map_or_else(errno, |()| 0));
            }
        };
        let needed = bytes.len() as u64;
        if size != 0 {
            if size < needed {
                return Ok(errno(ERANGE));
            }
            if self.store_user(address, &bytes)? != 0 {
                return Ok(errno(EFAULT));
            }
        }
        Ok(needed)
    }
}
