use super::initramfs::ImageFileError;
use crate::diagnostic::DiagnosticError;
use crate::guest::memory::KernelMemoryError;
use crate::image::FileReadError;
use std::rc::Rc;

use crate::guest::memory::{read_u64, write_u32};

use super::{ElfLoader, Rootfs, translated};

pub(super) const EXECUTE: u16 = 1;
pub(super) const WRITE: u16 = 2;
pub(super) const READ: u16 = 4;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Ids {
    pub(super) real: u32,
    pub(super) effective: u32,
    pub(super) saved: u32,
}

impl Ids {
    pub(super) fn contains(self, id: u32) -> bool {
        [self.real, self.effective, self.saved].contains(&id)
    }

    pub(super) fn all(id: u32) -> Self {
        Self {
            real: id,
            effective: id,
            saved: id,
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct TaskCredentials {
    // Linux compares the open-time credentials by identity for linkat with
    // AT_EMPTY_PATH. Fork shares this identity until credentials are replaced.
    pub(super) instance: Rc<()>,
    pub(super) user: Ids,
    pub(super) group: Ids,
    pub(super) supplementary: Vec<u32>,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum ImageUserError {
    #[error("The image user is empty")]
    EmptyUser,
    #[error("Image user {0:?} is missing from /etc/passwd")]
    MissingUser(String),
    #[error("Image group {0:?} is missing from /etc/group")]
    MissingGroup(String),
    #[error("Invalid IDs for the image user")]
    InvalidIds,
    #[error("Expected a regular account file at {0}")]
    NotRegular(&'static str),
    #[error("Guest account table {0} exceeds 1 MiB")]
    TooLarge(&'static str),
    #[error("Reading guest account table {0}")]
    Read(&'static str, #[source] std::io::Error),
    #[error(transparent)]
    Internal(DiagnosticError),
}

impl TaskCredentials {
    pub(super) fn for_image(rootfs: &Rootfs, user: &str) -> Result<(Self, String), ImageUserError> {
        let default_root = matches!(user, "" | "0" | "0:0");
        let user = if user.is_empty() { "0" } else { user };
        let (user, explicit_group) = user
            .split_once(':')
            .map_or((user, None), |(user, group)| (user, Some(group)));
        if user.is_empty() {
            return Err(ImageUserError::EmptyUser);
        }
        let passwd = account_table(rootfs, "/etc/passwd")?;
        let numeric_user = user.parse::<u32>().ok();
        let record = passwd.lines().find_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            fields.next()?;
            let uid = fields.next()?.parse::<u32>().ok()?;
            let gid = fields.next()?.parse::<u32>().ok()?;
            let home = fields.nth(1).unwrap_or_default();
            numeric_user
                .map_or(name == user, |id| uid == id)
                .then_some((name, uid, gid, home))
        });
        // Images may specify a numeric UID without shipping a passwd entry.
        // Derive the default only from the guest account, never the launcher.
        let home = record
            .map(|(_, _, _, home)| home)
            .filter(|path| path.starts_with('/') && !path.contains('\0'))
            .unwrap_or("/")
            .to_owned();
        if default_root {
            return Ok((Self::default(), home));
        }
        let uid = numeric_user
            .or_else(|| record.map(|(_, uid, _, _)| uid))
            .ok_or_else(|| ImageUserError::MissingUser(user.to_owned()))?;
        let mut gid = record.map_or(0, |(_, _, gid, _)| gid);
        let groups = account_table(rootfs, "/etc/group")?;
        let entries = || {
            groups.lines().filter_map(|line| {
                let mut fields = line.split(':');
                let name = fields.next()?;
                fields.next()?;
                let id = fields.next()?.parse::<u32>().ok()?;
                Some((name, id, fields.next().unwrap_or_default()))
            })
        };
        let mut supplementary = Vec::new();
        if let Some(group) = explicit_group {
            gid = group
                .parse::<u32>()
                .ok()
                .or_else(|| entries().find_map(|(name, id, _)| (name == group).then_some(id)))
                .ok_or_else(|| ImageUserError::MissingGroup(group.to_owned()))?;
        } else if let Some((member, _, _, _)) = record {
            supplementary.extend(entries().filter_map(|(_, id, list)| {
                list.split(',').any(|name| name == member).then_some(id)
            }));
            supplementary.sort_unstable();
            supplementary.dedup();
        }
        if uid == u32::MAX || gid == u32::MAX || supplementary.contains(&u32::MAX) {
            return Err(ImageUserError::InvalidIds);
        }
        Ok((
            Self {
                user: Ids::all(uid),
                group: Ids::all(gid),
                supplementary,
                instance: Rc::default(),
            },
            home,
        ))
    }

    pub(super) fn root(&self) -> bool {
        self.user.effective == 0
    }

    pub(super) fn effective(&self) -> (u32, u32) {
        (self.user.effective, self.group.effective)
    }

    pub(super) fn file_identity(&self, real_ids: bool) -> FileIdentity<'_> {
        let (uid, gid) = if real_ids {
            (self.user.real, self.group.real)
        } else {
            self.effective()
        };
        FileIdentity {
            uid,
            gid,
            supplementary: &self.supplementary,
        }
    }
}

fn account_table(rootfs: &Rootfs, path: &'static str) -> Result<String, ImageUserError> {
    let data = match rootfs.file_data(path.as_bytes()) {
        Ok(data) => data,
        Err(ImageFileError::Missing) => return Ok(String::new()),
        Err(ImageFileError::Lookup(error)) => return Err(ImageUserError::Read(path, error)),
        Err(ImageFileError::NotRegular) => return Err(ImageUserError::NotRegular(path)),
        Err(ImageFileError::Internal(error)) => return Err(ImageUserError::Internal(error)),
    };
    let size = match data.len() {
        Ok(size) => size,
        Err(error) => return Err(ImageUserError::Read(path, error)),
    };
    if size > 1024 * 1024 {
        return Err(ImageUserError::TooLarge(path));
    }
    let mut bytes = vec![0; size as usize];
    // Account lookup is part of launch. Do not start with different credentials
    // when an image account table exists but cannot be read.
    match data.read_at(0, &mut bytes) {
        Ok(n) if n == bytes.len() => {}
        Ok(_) => {
            return Err(ImageUserError::Read(
                path,
                std::io::ErrorKind::UnexpectedEof.into(),
            ));
        }
        Err(FileReadError::Io(error)) => return Err(ImageUserError::Read(path, error)),
        Err(FileReadError::InvalidOffset) => {
            return Err(ImageUserError::Read(
                path,
                std::io::ErrorKind::InvalidData.into(),
            ));
        }
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[derive(Clone, Copy)]
pub(super) struct FileIdentity<'a> {
    pub(super) uid: u32,
    pub(super) gid: u32,
    supplementary: &'a [u32],
}

impl FileIdentity<'_> {
    pub(super) const ROOT: Self = Self {
        uid: 0,
        gid: 0,
        supplementary: &[],
    };

    pub(super) fn in_group(&self, gid: u32) -> bool {
        self.gid == gid || self.supplementary.binary_search(&gid).is_ok()
    }

    pub(super) fn permits(&self, mode: u16, owner: (u32, u32), requested: u16) -> bool {
        if self.uid == 0 {
            return requested & EXECUTE == 0 || mode & 0o170000 == 0o040000 || mode & 0o111 != 0;
        }
        let shift = if self.uid == owner.0 {
            6
        } else if self.in_group(owner.1) {
            3
        } else {
            0
        };
        requested & !((mode >> shift) & 7) == 0
    }
}

impl ElfLoader<'_> {
    pub(super) fn write_credentials(&self, memory: &mut [u8]) -> Result<(), KernelMemoryError> {
        let cred = read_u64(
            memory,
            self.current_task + translated::TASK_STRUCT_FIELD_86 as u64,
        )?;
        write_ids(memory, cred, self.credentials.user, self.credentials.group)
    }
}

pub(super) fn write_ids(
    memory: &mut [u8],
    cred: u64,
    user: Ids,
    group: Ids,
) -> Result<(), KernelMemoryError> {
    for (field, id) in [
        (translated::CRED_FIELD_1, user.real),
        (translated::CRED_FIELD_2, group.real),
        (translated::CRED_FIELD_3, user.saved),
        (translated::CRED_FIELD_4, group.saved),
        (translated::CRED_FIELD_5, user.effective),
        (translated::CRED_FIELD_6, group.effective),
        (translated::CRED_FIELD_7, user.effective),
        (translated::CRED_FIELD_8, group.effective),
    ] {
        write_u32(memory, cred + field as u64, id)?;
    }
    Ok(())
}
