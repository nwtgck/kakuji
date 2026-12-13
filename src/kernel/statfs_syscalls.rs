use crate::diagnostic::Required as _;
use crate::diagnostic::ensure;
use crate::kernel::KernelResult;

use crate::kernel::initramfs::Filesystem;

use super::{PAGE, SyscallContext, read_u64, statfs, write_u64};

impl SyscallContext<'_, '_> {
    // Linux resolves the user path or descriptor and copies the native result
    // back to userspace. Only the guest's filesystem supplies the statistics.
    pub(super) fn vfs_statfs(
        &self,
        memory: &mut [u8],
        path: u64,
        target: u64,
    ) -> KernelResult<u64> {
        let filesystem = if let Some(active) = &self.path {
            ensure!(
                read_u64(memory, path + statfs::PATH_FIELD_1 as u64)? == self.scratch.dentry,
                "Invalid guest statfs path"
            );
            active.metadata.filesystem
        } else {
            let file = path
                .checked_sub(statfs::FILE_FIELD_10 as u64)
                .or_invariant("Invalid guest statfs descriptor")?;
            self.file_metadata(file)?.filesystem
        };
        let (blocks, free, files, free_files) = match filesystem {
            Filesystem::Image => {
                let (blocks, files) = self.task.rootfs.image_usage();
                let (capacity, free, inodes, free_inodes) =
                    self.task.rootfs.temporary.borrow().space();
                (blocks + capacity, free, files + inodes, free_inodes)
            }
            Filesystem::Temporary | Filesystem::Shared => {
                self.task.rootfs.temporary.borrow().space()
            }
            _ => (0, 0, 0, 0),
        };
        const ST_VALID: u64 = 0x20;
        const ST_RDONLY: u64 = 1;
        let read_only = filesystem.read_only();
        let flags = ST_VALID | if read_only { ST_RDONLY } else { 0 };
        // Linux superblock magic numbers from include/uapi/linux/magic.h.
        let magic = match filesystem {
            Filesystem::Host | Filesystem::HostReadOnly => u32::from_be_bytes(*b"KAKU") as u64,
            Filesystem::Image => 0x8584_58f6, // ramfs
            Filesystem::Temporary | Filesystem::Shared => 0x0102_1994,
            Filesystem::Proc => 0x9fa0,
            Filesystem::Pipe => 0x5049_5045,
            Filesystem::Socket => 0x534f_434b,
            Filesystem::Anonymous => 0x0904_1934,
            Filesystem::DevPts => 0x1cd1,
        };
        for (field, value) in [
            (statfs::KSTATFS_FIELD_0, magic),
            (statfs::KSTATFS_FIELD_1, PAGE as u64),
            (statfs::KSTATFS_FIELD_2, blocks),
            (statfs::KSTATFS_FIELD_3, free),
            (statfs::KSTATFS_FIELD_4, free),
            (statfs::KSTATFS_FIELD_5, files),
            (statfs::KSTATFS_FIELD_6, free_files),
            (statfs::KSTATFS_FIELD_7, filesystem as u64),
            (statfs::KSTATFS_FIELD_8, 255),
            (statfs::KSTATFS_FIELD_9, PAGE as u64),
            (statfs::KSTATFS_FIELD_10, flags),
        ] {
            write_u64(memory, target + field as u64, value)?;
        }
        Ok(0)
    }
}
