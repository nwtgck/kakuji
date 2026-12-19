use super::super::{FileAction, HandleOp, Outcome, Resource};
use super::*;

pub(super) fn path_call(format: Format, id: u64, path: Vec<u8>, action: FileAction) -> Outgoing {
    let id = Some(id);
    let path = encode_arg(format, path);
    match action {
        FileAction::Read => Frame::call(
            id,
            ReadFile {
                path: Some(path),
                handle: None,
                count: None,
            },
        ),
        FileAction::Write => Frame::call(
            id,
            WriteFile {
                path: Some(path),
                handle: None,
                data: None,
            },
        ),
        FileAction::Chmod(mode) => Frame::call(id, Chmod { path, mode }),
        FileAction::Mkdir(mode) => Frame::call(
            id,
            Mkdir {
                path,
                mode: Some(mode),
            },
        ),
        FileAction::Stat(follow) => Frame::call(
            id,
            Stat {
                path,
                follow: Some(follow),
            },
        ),
        FileAction::List => Frame::call(id, List { path }),
        FileAction::Unlink => Frame::call(id, Unlink { path }),
        FileAction::Rmdir => Frame::call(id, Rmdir { path }),
        FileAction::Readlink => Frame::call(id, Readlink { path }),
        FileAction::Rename(destination) => Frame::call(
            id,
            Rename {
                path,
                destination: encode_arg(format, destination),
            },
        ),
        FileAction::Link(destination) => Frame::call(
            id,
            Link {
                path,
                destination: encode_arg(format, destination),
            },
        ),
        FileAction::Symlink(target) => Frame::call(
            id,
            Symlink {
                path,
                target: encode_arg(format, target),
            },
        ),
        FileAction::Truncate(size) => Frame::call(id, Truncate { path, size }),
        FileAction::Chown(uid, gid) => Frame::call(id, Chown { path, uid, gid }),
    }
}

pub(super) fn call(format: Format, id: u64, op: Resource) -> Outgoing {
    let id = Some(id);
    match op {
        Resource::Open { path, flags, mode } => Frame::call(
            id,
            OpenFile {
                path: encode_arg(format, path),
                flags: Some(flags),
                mode: Some(mode),
            },
        ),
        Resource::Handle { handle, op } => match op {
            HandleOp::Read(count) => Frame::call(
                id,
                ReadFile {
                    handle: Some(handle),
                    path: None,
                    count: Some(count),
                },
            ),
            HandleOp::Write(data) => Frame::call(
                id,
                WriteFile {
                    handle: Some(handle),
                    path: None,
                    data: Some(encode_arg(format, data)),
                },
            ),
            HandleOp::Seek { offset, whence } => Frame::call(
                id,
                Seek {
                    handle,
                    offset,
                    whence: Some(whence),
                },
            ),
            HandleOp::Fsync => Frame::call(id, Fsync { handle }),
            HandleOp::Close => Frame::call(id, Close { handle }),
        },
        Resource::Sync => Frame::call(id, Sync {}),
        Resource::Signal { pid, signal } => Frame::call(id, ProcessSignal { pid, signal }),
        Resource::ProcessInspect(pid) => Frame::call(id, ProcessInspect { pid }),
        Resource::ProcessList => Frame::call(id, ProcessList {}),
    }
}

pub(super) fn reply(format: Format, id: u64, value: Outcome) -> Outgoing {
    match value {
        Outcome::Status(errno) => Frame::reply(id, Status { errno }),
        Outcome::Opened(handle) => Frame::reply(
            id,
            Opened {
                errno: 0,
                handle: Some(handle),
            },
        ),
        Outcome::Read(bytes) => Frame::reply(
            id,
            ReadResult {
                stream: None,
                errno: Some(0),
                data: Some(encode_arg(format, bytes)),
            },
        ),
        Outcome::Written(count) => Frame::reply(
            id,
            WriteResult {
                stream: None,
                errno: Some(0),
                count: Some(count),
            },
        ),
        Outcome::Position(offset) => Frame::reply(
            id,
            Position {
                errno: 0,
                offset: Some(offset),
            },
        ),
        Outcome::Process(status) => Frame::reply(
            id,
            ProcessDetails {
                errno: 0,
                status: Some(status),
            },
        ),
        Outcome::Processes(processes) => Frame::reply(
            id,
            ProcessTable {
                errno: 0,
                processes: Some(processes),
            },
        ),
    }
}

// A resource result always has errno. Successful values have one payload
// field. Decode that field only after rejecting any other combination.
pub(super) fn outcome(format: Format, value: Value) -> Option<Outcome> {
    let Value::Map(fields) = &value else {
        return None;
    };
    let payload = fields
        .iter()
        .find(|(key, _)| key.as_text() != Some("errno"));
    Some(match payload {
        None => {
            let Status { errno } = value.deserialized().ok()?;
            Outcome::Status(errno)
        }
        Some((key, _)) => match key.as_text()? {
            "handle" => {
                let Opened {
                    errno: 0,
                    handle: Some(handle),
                } = value.deserialized().ok()?
                else {
                    return None;
                };
                if !(1..=MAX_ID).contains(&handle) {
                    return None;
                }
                Outcome::Opened(handle)
            }
            "data" => {
                let ReadResult {
                    errno: Some(0),
                    stream: None,
                    data: Some(data),
                } = value.deserialized().ok()?
                else {
                    return None;
                };
                let bytes = arg(format, data).ok()?;
                if bytes.len() > CHUNK {
                    return None;
                }
                Outcome::Read(bytes)
            }
            "count" => {
                let WriteResult {
                    errno: Some(0),
                    stream: None,
                    count: Some(count),
                } = value.deserialized().ok()?
                else {
                    return None;
                };
                if count as usize > CHUNK {
                    return None;
                }
                Outcome::Written(count)
            }
            "offset" => {
                let Position {
                    errno: 0,
                    offset: Some(offset),
                } = value.deserialized().ok()?
                else {
                    return None;
                };
                Outcome::Position(offset)
            }
            "status" => {
                let ProcessDetails {
                    errno: 0,
                    status: Some(status),
                } = value.deserialized().ok()?
                else {
                    return None;
                };
                Outcome::Process(status)
            }
            "processes" => {
                let ProcessTable {
                    errno: 0,
                    processes: Some(processes),
                } = value.deserialized().ok()?
                else {
                    return None;
                };
                Outcome::Processes(processes)
            }
            _ => return None,
        },
    })
}

pub(super) fn path(format: Format, value: Value) -> Result<Vec<u8>, CallError> {
    let path = arg(format, value)?;
    ensure!(
        !path.is_empty() && path.len() <= 4095 && !path.contains(&0),
        "Invalid guest path"
    );
    Ok(path)
}
