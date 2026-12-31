//! Resolve image-local account names after entering the guest root.
use rustix::thread::{set_thread_gid, set_thread_groups, set_thread_uid};
use std::fs::File;
use std::io;

#[path = "../../../src/guest/account.rs"]
mod account;

impl account::GuestAccount {
    pub(super) fn apply(self) -> io::Result<Vec<u8>> {
        set_thread_groups(&[])?;
        set_thread_gid(self.ids.gid)?;
        set_thread_uid(self.ids.uid)?;
        Ok(self.home)
    }
}

pub(super) fn resolve(spec: &[u8]) -> io::Result<account::GuestAccount> {
    account::resolve(spec, |path| File::open(path))
}
