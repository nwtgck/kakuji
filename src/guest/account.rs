//! Resolve USER the same way in the guest and while building its image.
//! The caller opens files inside the guest root or reads image file ranges.
use std::io::{self, Read};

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
) -> io::Result<(u32, u32, Vec<u8>)> {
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
        .ok_or_else(bad)?;
    let gid = match parts.next() {
        Some(group) if !group.is_empty() => match number(group) {
            Some(g) => g,
            None => lookup(open("/etc/group"), group)?
                .and_then(|v| number(&v[2]))
                .ok_or_else(bad)?,
        },
        _ => entry.get(3).and_then(|v| number(v)).unwrap_or(0),
    };
    let home = entry
        .get(5)
        .filter(|home| home.starts_with(b"/"))
        .cloned()
        .unwrap_or_else(|| {
            if uid == 0 {
                b"/root".to_vec()
            } else {
                b"/".to_vec()
            }
        });
    Ok((uid, gid, home))
}
