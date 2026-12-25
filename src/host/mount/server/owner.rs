//! Guest ownership belongs to the share that created the object, for one
//! run. Never change the host's uid/gid or store metadata next to user files.
use super::{File, GuestOwner, Mode, ROOT_OWNER, fs};

#[cfg(target_os = "linux")]
mod linux;

#[derive(Default)]
pub(super) struct Owners {
    #[cfg(target_os = "linux")]
    records: linux::Records,
}

impl Owners {
    pub(super) fn lookup(&mut self, index: u8, st: &fs::Stat) -> GuestOwner {
        #[cfg(target_os = "linux")]
        return self.records.lookup(index, st);
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (index, st);
            ROOT_OWNER
        }
    }

    // Only an exclusive create returns a descriptor that proves who made
    // the file. Opening an existing path must never establish an owner.
    pub(super) fn created(&mut self, index: u8, file: &File, owner: GuestOwner) -> GuestOwner {
        #[cfg(target_os = "linux")]
        if owner != ROOT_OWNER && self.records.insert(index, file, owner) {
            return owner;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (index, file, owner);
        ROOT_OWNER
    }

    pub(super) fn mkdir(
        &mut self,
        index: u8,
        parent: &File,
        name: &[u8],
        mode: Mode,
        owner: GuestOwner,
    ) -> rustix::io::Result<()> {
        #[cfg(target_os = "linux")]
        let guard = (owner != ROOT_OWNER)
            .then(|| linux::Creation::begin(parent))
            .flatten();
        fs::mkdirat(parent, name, mode)?;
        #[cfg(target_os = "linux")]
        if let Some(guard) = guard
            && let Some(file) = guard.finish(parent, name)
        {
            self.records.insert(index, &file, owner);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (index, owner);
        Ok(())
    }
}
