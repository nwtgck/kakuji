use super::super::{FileAction, HandleOp, Outcome, Resource};
use super::*;
use crate::control::bridge::network::{InterfaceName, NetworkReport};

// Linux interface names can contain arbitrary non-NUL bytes. Use the same
// representation as exec arguments, including in nested result records.
impl Serialize for InterfaceName {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match std::str::from_utf8(&self.0) {
            Ok(name) => serializer.serialize_str(name),
            Err(_) if !serializer.is_human_readable() => serializer.serialize_bytes(&self.0),
            Err(_) => encode_arg(Format::Json, self.0.clone()).serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for InterfaceName {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let value = Value::deserialize(de)?;
        let format = if matches!(value, Value::Bytes(_)) {
            Format::Cbor
        } else {
            Format::Json
        };
        let name = arg(format, value).map_err(D::Error::custom)?;
        if !(1..=15).contains(&name.len()) || name.contains(&0) {
            return Err(D::Error::custom("Invalid interface name"));
        }
        Ok(Self(name))
    }
}

pub(super) fn path_call(
    format: Format,
    id: ControlRequestId,
    path: Vec<u8>,
    action: FileAction,
) -> Outgoing {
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

pub(super) fn call(format: Format, id: ControlRequestId, op: Resource) -> Outgoing {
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
                    handle: Some(handle.as_raw()),
                    path: None,
                    count: Some(count),
                },
            ),
            HandleOp::Write(data) => Frame::call(
                id,
                WriteFile {
                    handle: Some(handle.as_raw()),
                    path: None,
                    data: Some(encode_arg(format, data)),
                },
            ),
            HandleOp::Seek { offset, whence } => Frame::call(
                id,
                Seek {
                    handle: handle.as_raw(),
                    offset,
                    whence: Some(whence),
                },
            ),
            HandleOp::Fsync => Frame::call(
                id,
                Fsync {
                    handle: handle.as_raw(),
                },
            ),
            HandleOp::Close => Frame::call(
                id,
                Close {
                    handle: handle.as_raw(),
                },
            ),
        },
        Resource::Sync => Frame::call(id, Sync {}),
        Resource::Signal { pid, signal } => Frame::call(
            id,
            ProcessSignal {
                pid: pid.as_raw(),
                signal,
            },
        ),
        Resource::ProcessInspect(pid) => Frame::call(id, ProcessInspect { pid: pid.as_raw() }),
        Resource::ProcessList => Frame::call(id, ProcessList {}),
        Resource::Network(query) => match query {
            NetworkQuery::Interfaces => Frame::call(id, NetInterfaceList {}),
            NetworkQuery::Routes => Frame::call(id, NetRouteList {}),
            NetworkQuery::Route {
                destination,
                source,
                iif,
                ipproto,
            } => Frame::call(
                id,
                NetRouteGet {
                    destination: destination.to_string(),
                    source: source.map(|s| s.to_string()),
                    iif: iif.map(|name| encode_arg(format, name)),
                    ipproto,
                },
            ),
        },
    }
}

pub(super) fn reply(format: Format, id: ControlRequestId, value: Outcome) -> Outgoing {
    match value {
        Outcome::Network(report) => match report {
            NetworkReport::Interfaces(interfaces) => Frame::reply(
                id,
                NetInterfaces {
                    errno: 0,
                    interfaces: Some(interfaces),
                },
            ),
            NetworkReport::Routes(routes) => Frame::reply(
                id,
                NetRoutes {
                    errno: 0,
                    routes: Some(routes),
                },
            ),
            NetworkReport::Route(route) => Frame::reply(
                id,
                NetRoute {
                    errno: 0,
                    route: Some(route),
                },
            ),
        },
        Outcome::Status(errno) => Frame::reply(id, Status { errno }),
        Outcome::Opened(handle) => Frame::reply(
            id,
            Opened {
                errno: 0,
                handle: Some(handle.as_raw()),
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
            "interfaces" => {
                let NetInterfaces {
                    errno: 0,
                    interfaces: Some(interfaces),
                } = value.deserialized().ok()?
                else {
                    return None;
                };
                Outcome::Network(NetworkReport::Interfaces(interfaces))
            }
            "routes" => {
                let NetRoutes {
                    errno: 0,
                    routes: Some(routes),
                } = value.deserialized().ok()?
                else {
                    return None;
                };
                Outcome::Network(NetworkReport::Routes(routes))
            }
            "route" => {
                let NetRoute {
                    errno: 0,
                    route: Some(route),
                } = value.deserialized().ok()?
                else {
                    return None;
                };
                Outcome::Network(NetworkReport::Route(route))
            }
            "handle" => {
                let Opened {
                    errno: 0,
                    handle: Some(handle),
                } = value.deserialized().ok()?
                else {
                    return None;
                };
                Outcome::Opened(ControlFileHandle::from_wire(handle)?)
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
