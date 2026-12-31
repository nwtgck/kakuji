//! Resolve USER the same way in the guest and while building its image.
//! The caller opens files inside the guest root or reads image file ranges.
use rustix::process::{Gid, Uid};
use std::io::{self, Read};

pub(crate) struct GuestAccountIds {
    pub(crate) uid: Uid,
    pub(crate) gid: Gid,
}

pub(crate) struct GuestAccount {
    pub(crate) ids: GuestAccountIds,
    pub(crate) home: Vec<u8>,
}

fn number(bytes: &[u8]) -> Option<u32> {
    std::str::from_utf8(bytes)
        .ok()?
        .parse()
        .ok()
        .filter(|v| *v != u32::MAX)
}

fn lookup(input: io::Result<impl Read>, key: &[u8]) -> io::Result<Option<Vec<Vec<u8>>>> {
    let file = match input {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut data = Vec::new();
    file.take(4 * 1024 * 1024).read_to_end(&mut data)?;
    for row in data.split(|b| *b == b'\n') {
        let parts: Vec<_> = row.split(|b| *b == b':').collect();
        if parts.len() >= 3
            && number(parts[2]).is_some()
            && match number(key) {
                Some(id) => number(parts[2]) == Some(id),
                None => parts[0] == key,
            }
        {
            return Ok(Some(parts.iter().map(|v| v.to_vec()).collect()));
        }
    }
    Ok(None)
}

pub(crate) fn resolve<R: Read>(
    spec: &[u8],
    open: impl Fn(&str) -> io::Result<R>,
) -> io::Result<GuestAccount> {
    let mut parts = spec.splitn(2, |b| *b == b':');
    let key = parts.next().unwrap_or_default();
    let key = if key.is_empty() { b"0" } else { key };
    let entry = lookup(open("/etc/passwd"), key)?.unwrap_or_default();
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unknown guest account or group",
        )
    };
    let uid = number(key)
        .or_else(|| entry.get(2).and_then(|v| number(v)))
        .map(Uid::from_raw)
        .ok_or_else(bad)?;
    let gid = Gid::from_raw(match parts.next() {
        Some(group) if !group.is_empty() => match number(group) {
            Some(g) => g,
            None => lookup(open("/etc/group"), group)?
                .and_then(|v| number(&v[2]))
                .ok_or_else(bad)?,
        },
        _ => entry.get(3).and_then(|v| number(v)).unwrap_or(0),
    });
    let home = entry
        .get(5)
        .filter(|home| home.starts_with(b"/"))
        .cloned()
        .unwrap_or_else(|| {
            if uid.is_root() {
                b"/root".to_vec()
            } else {
                b"/".to_vec()
            }
        });
    Ok(GuestAccount {
        ids: GuestAccountIds { uid, gid },
        home,
    })
}

#[cfg(test)]
mod tests {
    use super::{GuestAccount, resolve};
    use rustix::process::{Gid, Uid};
    use std::io;

    #[test]
    fn named_and_numeric_users_keep_their_primary_group_unless_overridden() -> io::Result<()> {
        let open = |path: &str| -> io::Result<&[u8]> {
            match path {
                "/etc/passwd" => Ok(b"alice:x:101:202::/home/alice:/bin/sh\n"),
                "/etc/group" => Ok(b"team:x:303:\n"),
                _ => panic!("Unexpected account file {path}"),
            }
        };
        for (spec, gid) in [
            ("alice", 202),
            ("101", 202),
            ("alice:", 202),
            ("101:team", 303),
            ("alice:404", 404),
        ] {
            let GuestAccount { ids, home } = resolve(spec.as_bytes(), open)?;
            assert_eq!(ids.uid, Uid::from_raw(101), "{spec}");
            assert_eq!(ids.gid, Gid::from_raw(gid), "{spec}");
            assert_eq!(home, b"/home/alice", "{spec}");
        }
        Ok(())
    }

    #[test]
    fn numeric_users_without_passwd_entries_default_to_the_root_group() -> io::Result<()> {
        let missing = |_: &str| Err::<io::Empty, _>(io::ErrorKind::NotFound.into());
        let GuestAccount { ids, home } = resolve(b"123", missing)?;
        assert_eq!(ids.uid, Uid::from_raw(123));
        assert_eq!(ids.gid, Gid::ROOT);
        assert_eq!(home, b"/");
        let GuestAccount { ids, home } = resolve(b"", missing)?;
        assert_eq!(ids.uid, Uid::ROOT);
        assert_eq!(ids.gid, Gid::ROOT);
        assert_eq!(home, b"/root");
        Ok(())
    }
}
