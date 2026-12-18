//! Resolve image-local account names after entering the guest root.
use rustix::process::{Gid, Uid};
use rustix::thread::{set_thread_gid, set_thread_groups, set_thread_uid};
use std::fs::File;
use std::io;

#[path = "../../../src/guest/account.rs"]
mod account;

pub(super) struct Account {
    uid: u32,
    gid: u32,
    home: Vec<u8>,
}

impl Account {
    pub(super) fn apply(self) -> io::Result<Vec<u8>> {
        set_thread_groups(&[])?;
        set_thread_gid(Gid::from_raw(self.gid))?;
        set_thread_uid(Uid::from_raw(self.uid))?;
        Ok(self.home)
    }
}

pub(super) fn resolve(spec: &[u8]) -> io::Result<Account> {
    let (uid, gid, home) = account::resolve(spec, |path| File::open(path))?;
    Ok(Account { uid, gid, home })
}
