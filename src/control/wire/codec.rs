mod resources;
use super::resources::GuestPid;
use super::{ClientStreamId, ControlFileHandle, ControlRequestId, FLAGS, HandleOp, Resource};
use crate::control::ControlResult;
use crate::diagnostic::{DiagnosticError, bail, ensure};
use std::borrow::Cow;

use super::cbor::{self, Decoder, Value};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use super::super::bridge::{CHUNK, MAX_ARGS, NetworkQuery, Snapshot};
use super::SocketAction;
use super::schema::*;
use super::{ExecOptions, FileAction, Format, MAX_FRAME, MAX_ID, Message, RequestError, Size};

#[cfg(test)]
mod test;

#[derive(Serialize, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "T: Deserialize<'de>, R: Deserialize<'de>, E: Deserialize<'de>")
)]
struct Frame<T = Value, R = Value, E = Value> {
    jsonrpc: Cow<'static, str>,
    // A null ID is reserved for errors whose request could not be identified.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    id: Option<Option<ControlRequestId>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    method: Option<Cow<'static, str>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    params: Option<T>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    result: Option<R>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    error: Option<E>,
}

fn safe(value: u64) -> Result<(), DiagnosticError> {
    ensure!(
        value <= MAX_ID,
        "IDs and stream numbers must be safe integers"
    );
    Ok(())
}

fn safe_stream(stream: ClientStreamId) -> Result<ClientStreamId, DiagnosticError> {
    safe(stream.as_raw())?;
    Ok(stream)
}

fn size(rows: u16, cols: u16) -> Result<Size, DiagnosticError> {
    ensure!(rows > 0 && cols > 0, "Terminal dimensions must be positive");
    Ok(Size { rows, cols })
}

// A missing ID here means the method schema and decoder disagree. The
// caller has already checked the client's ID or supplied one for HTTP.
#[derive(Debug, thiserror::Error)]
enum CallError {
    #[error("Missing request ID in the control decoder")]
    MissingId,
    #[error(transparent)]
    Invalid(#[from] DiagnosticError),
    #[error(transparent)]
    Field(#[from] serde::de::value::Error),
    #[error(transparent)]
    Base64(#[from] base64::DecodeError),
}

fn arg(format: Format, value: Value) -> Result<Vec<u8>, CallError> {
    match value {
        Value::Text(s) => Ok(s.into_bytes()),
        Value::Bytes(bytes) if format == Format::Cbor => Ok(bytes),
        Value::Map(entries) if format == Format::Json => {
            let [(Value::Text(key), Value::Text(value))] = entries.as_slice() else {
                bail!("Expected a base64 argument");
            };
            ensure!(key == "base64", "Expected a base64 argument");
            Ok(STANDARD.decode(value)?)
        }
        _ => bail!("Expected a string or binary argument"),
    }
}

fn encode_arg(format: Format, arg: Vec<u8>) -> Value {
    match String::from_utf8(arg) {
        Ok(text) => Value::Text(text),
        Err(e) if format == Format::Cbor => Value::Bytes(e.into_bytes()),
        Err(e) => Value::Map(vec![(
            "base64".into(),
            STANDARD.encode(e.as_bytes()).into(),
        )]),
    }
}

// Typed replies avoid a second in-memory copy of snapshots and file data.
macro_rules! replies {
    ($($ty:ident),+ $(,)?) => {
        #[derive(Serialize)]
        #[serde(untagged)]
        enum Reply { $($ty($ty),)+ }
        $(impl From<$ty> for Reply {
            fn from(value: $ty) -> Self { Self::$ty(value) }
        })+
    };
}

replies! {
    SocketReady, Started, ShuttingDown, Subscription, Snapshot, Selected,
    Status, Opened, ReadResult, WriteResult, Position, ProcessDetails, ProcessTable,
    NetInterfaces, NetRoutes, NetRoute,
}

type Outgoing = Frame<Params, Reply, Fault>;

impl Outgoing {
    fn new(id: Option<ControlRequestId>) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id: id.map(Some),
            method: None,
            params: None,
            result: None,
            error: None,
        }
    }

    fn call(id: Option<ControlRequestId>, params: impl Into<Params>) -> Self {
        let params = params.into();
        Self {
            method: Some(params.name().into()),
            params: Some(params),
            ..Self::new(id)
        }
    }

    fn reply(id: ControlRequestId, result: impl Into<Reply>) -> Self {
        Self {
            result: Some(result.into()),
            ..Self::new(Some(id))
        }
    }

    fn from_message(format: Format, message: Message) -> ControlResult<Self> {
        Ok(match message {
            Message::Resource { id, op } => resources::call(format, id, op),
            Message::Outcome { id, value } => resources::reply(format, id, value),
            Message::File { id, path, action } => resources::path_call(format, id, path, action),
            Message::SocketOpen {
                id,
                action,
                kind,
                address,
            } => match action {
                SocketAction::Connect => Self::call(Some(id), SocketConnect { kind, address }),
                SocketAction::Listen => Self::call(Some(id), SocketListen { kind, address }),
                SocketAction::Bind => Self::call(Some(id), SocketBind { kind, address }),
            },
            Message::SocketReady { id, stream, local } => {
                Self::reply(id, SocketReady { stream, local })
            }
            Message::SocketAccepted {
                listener,
                stream,
                peer,
            } => Self::call(
                None,
                SocketAccepted {
                    listener,
                    stream,
                    peer,
                },
            ),
            Message::SocketShutdown { stream, how } => {
                Self::call(None, SocketShutdown { stream, how })
            }
            Message::SocketClose { stream } => Self::call(None, SocketClose { stream }),
            Message::SocketClosed { stream, errno } => {
                Self::call(None, SocketClosed { stream, errno })
            }
            Message::SocketDatagram {
                stream,
                peer,
                bytes,
            } => {
                // Always encode as binary. Escaped JSON text could exceed MAX_FRAME.
                let data = match format {
                    Format::Cbor => Value::Bytes(bytes),
                    Format::Json => {
                        Value::Map(vec![("base64".into(), STANDARD.encode(&bytes).into())])
                    }
                };
                Self::call(None, SocketDatagram { stream, peer, data })
            }
            Message::FileDone { stream, errno } => Self::call(
                None,
                FileDone {
                    stream: safe_stream(stream)?,
                    errno,
                },
            ),
            Message::Shutdown { id } => Self::call(Some(id), Shutdown {}),
            Message::ShuttingDown { id } => Self::reply(id, ShuttingDown { stopping: true }),
            Message::Inspect { id } => Self::call(Some(id), Inspect {}),
            Message::Snapshot { id, snapshot } => Self::reply(id, snapshot),
            Message::Subscribe { id, events } => Self::call(
                Some(id),
                Subscribe {
                    events: (!events.is_empty()).then_some(events),
                },
            ),
            Message::Unsubscribe { id } => Self::call(Some(id), Unsubscribe {}),
            Message::Subscription { id, subscribed } => {
                Self::reply(id, Subscription { subscribed })
            }
            Message::Event { record } => {
                ensure!(record.is_object(), "Expected an event record object");
                Self::call(None, Event { record })
            }
            Message::Dropped { count } => Self::call(None, Dropped { count }),
            Message::Hello { id, accept } => Self::call(Some(id), Hello { accept }),
            Message::Selected { id, format } => Self::reply(id, Selected { format }),
            Message::Exec {
                id,
                argv,
                tty,
                options,
            } => {
                ensure!(
                    options.valid(&argv),
                    "Invalid command context or argument size"
                );
                if let Some(t) = tty {
                    size(t.rows, t.cols)?;
                }
                Self::call(
                    Some(id),
                    Exec {
                        argv: argv.into_iter().map(|a| encode_arg(format, a)).collect(),
                        cwd: options.cwd,
                        env: (!options.env.is_empty()).then_some(options.env),
                        tty: Some(tty.is_some()),
                        rows: tty.map(|s| s.rows),
                        cols: tty.map(|s| s.cols),
                    },
                )
            }
            Message::Started { id, stream } => {
                ensure!(
                    stream != ClientStreamId::PRIMARY,
                    "Stream 0 is reserved for the main command"
                );
                Self::reply(
                    id,
                    Started {
                        stream: safe_stream(stream)?,
                    },
                )
            }
            Message::Error { id, code, message } => Self {
                id: Some(id),
                error: Some(Fault { code, message }),
                ..Self::new(None)
            },
            Message::Data { stream, fd, bytes } => {
                ensure!(bytes.len() <= CHUNK, "Control data exceeds {CHUNK} bytes");
                let (encoding, data) = match format {
                    Format::Cbor => (None, Value::Bytes(bytes)),
                    Format::Json => match String::from_utf8(bytes) {
                        Ok(text) => (None, Value::Text(text)),
                        Err(e) => (
                            Some("base64".into()),
                            Value::Text(STANDARD.encode(e.as_bytes())),
                        ),
                    },
                };
                Self::call(
                    None,
                    Data {
                        stream: safe_stream(stream)?,
                        fd,
                        encoding,
                        data,
                    },
                )
            }
            Message::Eof { stream, fd } => Self::call(
                None,
                Eof {
                    stream: safe_stream(stream)?,
                    fd,
                },
            ),
            Message::Resize {
                stream,
                size: dimensions,
            } => {
                let Size { rows, cols } = size(dimensions.rows, dimensions.cols)?;
                Self::call(
                    None,
                    Resize {
                        stream: safe_stream(stream)?,
                        rows,
                        cols,
                    },
                )
            }
            Message::Cancel { stream } => Self::call(
                None,
                Cancel {
                    stream: safe_stream(stream)?,
                },
            ),
            Message::Exit {
                stream,
                code,
                signal,
            } => {
                ensure!(
                    signal.is_none_or(|s| (1..=64).contains(&s)),
                    "Invalid signal"
                );
                Self::call(
                    None,
                    Exit {
                        stream: safe_stream(stream)?,
                        code: signal.is_none().then_some(code),
                        signal,
                    },
                )
            }
            Message::Failed { stream, message } => Self::call(
                None,
                Failed {
                    stream: safe_stream(stream)?,
                    message,
                },
            ),
        })
    }
}

impl Frame {
    fn message(self, format: Format, consumed: usize) -> Result<Message, RequestError> {
        let id = self.id.flatten();
        let notification = self.id.is_none() && self.method.is_some() && self.jsonrpc == "2.0";
        let err = |code, description: &str| RequestError {
            consumed: Some(consumed),
            reply: !notification,
            id: id.filter(|v| v.as_raw() <= MAX_ID),
            code,
            message: description.chars().take(256).collect(),
        };
        if self.jsonrpc != "2.0" || id.is_some_and(|v| v.as_raw() > MAX_ID) {
            return Err(err(-32600, "Invalid control request"));
        }
        match (self.id, self.method, self.params, self.result, self.error) {
            (id, Some(name), params, None, None) => {
                let method =
                    Method::parse(&name).ok_or_else(|| err(-32601, "Unknown control method"))?;
                if method.spec().result.is_some() != id.is_some() || id == Some(None) {
                    return Err(err(
                        -32600,
                        "Requests require an integer ID and notifications omit it",
                    ));
                }
                let params = match (method, params) {
                    (_, Some(params)) => params,
                    (
                        Method::Subscribe
                        | Method::Unsubscribe
                        | Method::Inspect
                        | Method::Sync
                        | Method::ProcessList
                        | Method::NetInterfaceList
                        | Method::NetRouteList
                        | Method::Shutdown,
                        None,
                    ) => Value::Map(Vec::new()),
                    _ => return Err(err(-32602, "Missing control parameters")),
                };
                match decode_call(format, method, id.flatten(), params) {
                    Ok(message) => Ok(message),
                    Err(CallError::MissingId) => Err(err(-32603, "Control schema mismatch")),
                    Err(
                        e @ (CallError::Invalid(_) | CallError::Field(_) | CallError::Base64(_)),
                    ) => Err(err(-32602, &e.to_string())),
                }
            }
            (Some(Some(id)), None, None, Some(result), None) => decode_reply(format, id, result)
                .ok_or_else(|| err(-32600, "Invalid control result")),
            (Some(id), None, None, None, Some(error)) => {
                let Fault { code, message } = error
                    .deserialized()
                    .map_err(|_| err(-32600, "Invalid control error"))?;
                Ok(Message::Error { id, code, message })
            }
            _ => Err(err(-32600, "Invalid control message")),
        }
    }
}

// Select one result shape before consuming its fields. Serde still checks
// all keys, types and required fields, including contradictory combinations.
fn decode_reply(format: Format, id: ControlRequestId, result: Value) -> Option<Message> {
    let Value::Map(fields) = &result else {
        return None;
    };
    let has = |name| fields.iter().any(|(key, _)| key.as_text() == Some(name));
    Some(if has("errno") {
        Message::Outcome {
            id,
            value: resources::outcome(format, result)?,
        }
    } else if has("local") {
        let SocketReady { stream, local } = result.deserialized().ok()?;
        if !(1..=MAX_ID).contains(&stream.as_raw()) {
            return None;
        }
        Message::SocketReady { id, stream, local }
    } else if has("stream") {
        let Started { stream } = result.deserialized().ok()?;
        if !(1..=MAX_ID).contains(&stream.as_raw()) {
            return None;
        }
        Message::Started { id, stream }
    } else if has("stopping") {
        let ShuttingDown { stopping: true } = result.deserialized().ok()? else {
            return None;
        };
        Message::ShuttingDown { id }
    } else if has("subscribed") {
        let Subscription { subscribed } = result.deserialized().ok()?;
        Message::Subscription { id, subscribed }
    } else if has("processes") && fields.len() == Snapshot::FIELDS.len() {
        // Both counters are required even when their value is null.
        Message::Snapshot {
            id,
            snapshot: result.deserialized().ok()?,
        }
    } else {
        let Selected { format } = result.deserialized().ok()?;
        Message::Selected { id, format }
    })
}

#[derive(Debug, thiserror::Error)]
pub(in crate::control) enum HttpCallError {
    #[error("Invalid control parameters")]
    Invalid,
    #[error("Control schema mismatch")]
    Schema,
}

// HTTP specifies the method in the path. Reuse exactly the same argument
// validation as the direct protocol after extracting the upload option.
pub(in crate::control) fn http_call(
    path: &str,
    format: Format,
    bytes: &[u8],
) -> Result<(Message, bool), HttpCallError> {
    let method = match path {
        "/exec" => Method::Exec,
        "/inspect" => Method::Inspect,
        "/fs/read" => Method::ReadFile,
        "/fs/write" => Method::WriteFile,
        "/fs/chmod" => Method::Chmod,
        "/fs/stat" => Method::Stat,
        "/fs/list" => Method::List,
        "/fs/mkdir" => Method::Mkdir,
        "/fs/rename" => Method::Rename,
        "/fs/unlink" => Method::Unlink,
        "/fs/rmdir" => Method::Rmdir,
        "/fs/chown" => Method::Chown,
        "/fs/link" => Method::Link,
        "/fs/symlink" => Method::Symlink,
        "/fs/readlink" => Method::Readlink,
        "/fs/truncate" => Method::Truncate,
        "/fs/sync" => Method::Sync,
        "/process/list" => Method::ProcessList,
        "/net/interface/list" => Method::NetInterfaceList,
        "/net/route/list" => Method::NetRouteList,
        "/net/route/get" => Method::NetRouteGet,
        "/process/inspect" => Method::ProcessInspect,
        "/process/signal" => Method::ProcessSignal,
        "/machine/shutdown" => Method::Shutdown,
        "/events/subscribe" => Method::Subscribe,
        // The HTTP adapter only forwards supported paths.
        _ => return Err(HttpCallError::Schema),
    };
    let mut params: Value = match format {
        Format::Json => serde_json::from_slice(bytes).map_err(|_| HttpCallError::Invalid)?,
        Format::Cbor => {
            let Some((params, used)) = Decoder::default()
                .next(bytes)
                .map_err(|_| HttpCallError::Invalid)?
            else {
                return Err(HttpCallError::Invalid);
            };
            if used != bytes.len() {
                return Err(HttpCallError::Invalid);
            }
            params
        }
    };
    let Value::Map(fields) = &mut params else {
        return Err(HttpCallError::Invalid);
    };
    let mut upload = matches!(method, Method::WriteFile);
    if matches!(method, Method::Exec)
        && let Some(i) = fields
            .iter()
            .position(|(k, _)| k.as_text() == Some("stdin"))
    {
        let (_, flag) = fields.remove(i);
        let Value::Bool(enabled) = flag else {
            return Err(HttpCallError::Invalid);
        };
        upload = enabled;
    }
    match decode_call(format, method, Some(ControlRequestId::from_raw(1)), params) {
        Ok(Message::Resource {
            op: Resource::Handle { .. },
            ..
        }) => Err(HttpCallError::Invalid),
        Ok(message) => Ok((message, upload)),
        Err(CallError::Invalid(_) | CallError::Field(_) | CallError::Base64(_)) => {
            Err(HttpCallError::Invalid)
        }
        Err(CallError::MissingId) => Err(HttpCallError::Schema),
    }
}

// Frame::message checks ID presence against the method schema. HTTP
// adapters supply their own ID for requests before reaching this point.
fn decode_call(
    format: Format,
    method: Method,
    id: Option<ControlRequestId>,
    params: Value,
) -> Result<Message, CallError> {
    let path_bytes = |value| resources::path(format, value);
    let file = |path, action| {
        Ok::<_, CallError>(Message::File {
            id: id.ok_or(CallError::MissingId)?,
            path: path_bytes(path)?,
            action,
        })
    };
    let resource = |op| {
        Ok::<_, CallError>(Message::Resource {
            id: id.ok_or(CallError::MissingId)?,
            op,
        })
    };
    let by_handle = |handle, op| {
        let Some(handle) = ControlFileHandle::from_wire(handle) else {
            bail!("Invalid file handle");
        };
        resource(Resource::Handle { handle, op })
    };
    let socket_stream = |stream| {
        ensure!(
            stream != ClientStreamId::PRIMARY,
            "Socket streams are positive"
        );
        safe_stream(stream)
    };
    let open_socket = |action, kind: String, address: String| {
        ensure!(
            match action {
                SocketAction::Bind => matches!(kind.as_str(), "udp" | "unixgram"),
                SocketAction::Connect | SocketAction::Listen =>
                    matches!(kind.as_str(), "tcp" | "unix"),
            },
            "Invalid socket kind"
        );
        ensure!(
            !address.is_empty() && address.len() <= 255 && !address.contains('\0'),
            "Invalid socket address"
        );
        if matches!(kind.as_str(), "tcp" | "udp") {
            ensure!(
                address.parse::<std::net::SocketAddr>().is_ok(),
                "Expected numeric guest IP and port"
            );
        }
        Ok::<_, CallError>(Message::SocketOpen {
            id: id.ok_or(CallError::MissingId)?,
            action,
            kind,
            address,
        })
    };
    Ok(match method {
        Method::SocketConnect => {
            let SocketConnect { kind, address } = params.deserialized()?;
            open_socket(SocketAction::Connect, kind, address)?
        }
        Method::SocketListen => {
            let SocketListen { kind, address } = params.deserialized()?;
            open_socket(SocketAction::Listen, kind, address)?
        }
        Method::SocketBind => {
            let SocketBind { kind, address } = params.deserialized()?;
            open_socket(SocketAction::Bind, kind, address)?
        }
        Method::SocketAccepted => {
            let SocketAccepted {
                listener,
                stream,
                peer,
            } = params.deserialized()?;
            Message::SocketAccepted {
                listener: socket_stream(listener)?,
                stream: socket_stream(stream)?,
                peer,
            }
        }
        Method::SocketShutdown => {
            let SocketShutdown { stream, how } = params.deserialized()?;
            Message::SocketShutdown {
                stream: socket_stream(stream)?,
                how,
            }
        }
        Method::SocketClose => {
            let SocketClose { stream } = params.deserialized()?;
            Message::SocketClose {
                stream: socket_stream(stream)?,
            }
        }
        Method::SocketClosed => {
            let SocketClosed { stream, errno } = params.deserialized()?;
            ensure!((0..=4095).contains(&errno), "Invalid socket result");
            Message::SocketClosed {
                stream: socket_stream(stream)?,
                errno,
            }
        }
        Method::SocketDatagram => {
            let SocketDatagram { stream, peer, data } = params.deserialized()?;
            let bytes = arg(format, data)?;
            ensure!(
                peer.len() <= 255 && !peer.contains('\0') && bytes.len() <= 65535,
                "Invalid datagram"
            );
            Message::SocketDatagram {
                stream: socket_stream(stream)?,
                peer,
                bytes,
            }
        }
        Method::ReadFile => {
            let ReadFile {
                path,
                handle,
                count,
            } = params.deserialized()?;
            match (path, handle, count) {
                (Some(path), None, None) => file(path, FileAction::Read)?,
                (None, Some(handle), count) => {
                    let count = count.unwrap_or(CHUNK as u32);
                    ensure!(count as usize <= CHUNK, "Handle read exceeds chunk size");
                    by_handle(handle, HandleOp::Read(count))?
                }
                _ => bail!("Supply path or handle with optional count"),
            }
        }
        Method::WriteFile => {
            let WriteFile { path, handle, data } = params.deserialized()?;
            match (path, handle, data) {
                (Some(path), None, None) => file(path, FileAction::Write)?,
                (None, Some(handle), Some(data)) => {
                    let bytes = arg(format, data)?;
                    ensure!(bytes.len() <= CHUNK, "Handle write exceeds chunk size");
                    by_handle(handle, HandleOp::Write(bytes))?
                }
                _ => bail!("Supply path or both handle and data"),
            }
        }
        Method::Stat => {
            let Stat { path, follow } = params.deserialized()?;
            file(path, FileAction::Stat(follow.unwrap_or(true)))?
        }
        Method::List => {
            let List { path } = params.deserialized()?;
            file(path, FileAction::List)?
        }
        Method::Mkdir => {
            let Mkdir { path, mode } = params.deserialized()?;
            let mode = mode.unwrap_or(0o777);
            ensure!(mode <= 0o7777, "Invalid file mode");
            file(path, FileAction::Mkdir(mode))?
        }
        Method::Unlink => {
            let Unlink { path } = params.deserialized()?;
            file(path, FileAction::Unlink)?
        }
        Method::Rmdir => {
            let Rmdir { path } = params.deserialized()?;
            file(path, FileAction::Rmdir)?
        }
        Method::Readlink => {
            let Readlink { path } = params.deserialized()?;
            file(path, FileAction::Readlink)?
        }
        Method::Rename => {
            let Rename { path, destination } = params.deserialized()?;
            file(path, FileAction::Rename(path_bytes(destination)?))?
        }
        Method::Link => {
            let Link { path, destination } = params.deserialized()?;
            file(path, FileAction::Link(path_bytes(destination)?))?
        }
        Method::Symlink => {
            let Symlink { path, target } = params.deserialized()?;
            file(path, FileAction::Symlink(path_bytes(target)?))?
        }
        Method::Chown => {
            let Chown { path, uid, gid } = params.deserialized()?;
            ensure!(
                (uid.is_some() || gid.is_some()) && uid != Some(u32::MAX) && gid != Some(u32::MAX),
                "Supply a valid uid or gid"
            );
            file(path, FileAction::Chown(uid, gid))?
        }
        Method::Truncate => {
            let Truncate { path, size } = params.deserialized()?;
            ensure!(size <= MAX_ID, "Invalid file size");
            file(path, FileAction::Truncate(size))?
        }
        Method::OpenFile => {
            let OpenFile { path, flags, mode } = params.deserialized()?;
            let mode = mode.unwrap_or(0o600);
            ensure!(mode <= 0o7777, "Invalid file mode");
            let flags = flags.unwrap_or_else(|| vec!["read".to_owned()]);
            ensure!(
                flags.len() <= FLAGS.len() && flags.iter().all(|s| FLAGS.contains(&s.as_str())),
                "Invalid open flags"
            );
            let has = |name: &str| flags.iter().any(|s| s == name);
            let writable = has("write") || has("append");
            ensure!(
                (writable || has("read"))
                    && (writable || !(has("create") || has("exclusive") || has("truncate")))
                    && !(has("append") && has("truncate")),
                "Inconsistent open flags"
            );
            resource(Resource::Open {
                path: path_bytes(path)?,
                flags,
                mode,
            })?
        }
        Method::Fsync => {
            let Fsync { handle } = params.deserialized()?;
            by_handle(handle, HandleOp::Fsync)?
        }
        Method::Close => {
            let Close { handle } = params.deserialized()?;
            by_handle(handle, HandleOp::Close)?
        }
        Method::Seek => {
            let Seek {
                handle,
                offset,
                whence,
            } = params.deserialized()?;
            let whence = whence.unwrap_or_else(|| "start".into());
            ensure!(
                offset.unsigned_abs() <= MAX_ID
                    && matches!(whence.as_str(), "start" | "current" | "end")
                    && (offset >= 0 || whence != "start"),
                "Invalid seek"
            );
            by_handle(handle, HandleOp::Seek { offset, whence })?
        }
        Method::Sync => {
            let Sync {} = params.deserialized()?;
            resource(Resource::Sync)?
        }
        Method::ProcessList => {
            let ProcessList {} = params.deserialized()?;
            resource(Resource::ProcessList)?
        }
        Method::NetInterfaceList => {
            let NetInterfaceList {} = params.deserialized()?;
            resource(Resource::Network(NetworkQuery::Interfaces))?
        }
        Method::NetRouteList => {
            let NetRouteList {} = params.deserialized()?;
            resource(Resource::Network(NetworkQuery::Routes))?
        }
        Method::NetRouteGet => {
            let NetRouteGet {
                destination,
                source,
                iif,
                ipproto,
            } = params.deserialized()?;
            let Ok(destination) = destination.parse::<std::net::IpAddr>() else {
                bail!("Expected a numeric guest destination IP");
            };
            let Ok(source) = source.map(|s| s.parse::<std::net::IpAddr>()).transpose() else {
                bail!("Expected a numeric guest source IP");
            };
            ensure!(
                source.is_none_or(|ip| ip.is_ipv4() == destination.is_ipv4()),
                "Route source and destination must have the same address family"
            );
            let iif = iif.map(|value| arg(format, value)).transpose()?;
            ensure!(
                iif.as_ref()
                    .is_none_or(|name| (1..=15).contains(&name.len()) && !name.contains(&0)),
                "Invalid input interface name"
            );
            ensure!(ipproto != Some(0), "Expected ipproto from 1 to 255");
            resource(Resource::Network(NetworkQuery::Route {
                destination,
                source,
                iif,
                ipproto,
            }))?
        }
        Method::ProcessInspect => {
            let ProcessInspect { pid } = params.deserialized()?;
            let Some(pid) = GuestPid::new(pid) else {
                bail!("Invalid pid");
            };
            resource(Resource::ProcessInspect(pid))?
        }
        Method::ProcessSignal => {
            let ProcessSignal { pid, signal } = params.deserialized()?;
            let (Some(pid), 1..=31) = (GuestPid::new(pid), signal) else {
                bail!("Invalid pid or signal");
            };
            resource(Resource::Signal { pid, signal })?
        }
        Method::Chmod => {
            let Chmod { path, mode } = params.deserialized()?;
            ensure!(mode <= 0o7777, "Invalid file mode");
            file(path, FileAction::Chmod(mode))?
        }
        Method::FileDone => {
            let FileDone { stream, errno } = params.deserialized()?;
            ensure!(
                stream != ClientStreamId::PRIMARY && errno != 255,
                "Invalid file result"
            );
            Message::FileDone {
                stream: safe_stream(stream)?,
                errno,
            }
        }
        Method::Shutdown => {
            let Shutdown {} = params.deserialized()?;
            Message::Shutdown {
                id: id.ok_or(CallError::MissingId)?,
            }
        }
        Method::Inspect => {
            let Inspect {} = params.deserialized()?;
            Message::Inspect {
                id: id.ok_or(CallError::MissingId)?,
            }
        }
        Method::Subscribe => {
            let Subscribe { events } = params.deserialized()?;
            Message::Subscribe {
                id: id.ok_or(CallError::MissingId)?,
                events: events.unwrap_or_default(),
            }
        }
        Method::Unsubscribe => {
            let Unsubscribe {} = params.deserialized()?;
            Message::Unsubscribe {
                id: id.ok_or(CallError::MissingId)?,
            }
        }
        Method::Event => {
            let Event { record } = params.deserialized()?;
            ensure!(record.is_object(), "Expected an event record object");
            Message::Event { record }
        }
        Method::Dropped => {
            let Dropped { count } = params.deserialized()?;
            Message::Dropped { count }
        }
        Method::Hello => {
            let Hello { accept } = params.deserialized()?;
            Message::Hello {
                id: id.ok_or(CallError::MissingId)?,
                accept,
            }
        }
        Method::Exec => {
            let Exec {
                argv,
                cwd,
                env,
                tty,
                rows,
                cols,
            } = params.deserialized()?;
            ensure!(argv.len() <= MAX_ARGS, "Too many arguments");
            let argv = argv
                .into_iter()
                .map(|a| arg(format, a))
                .collect::<Result<Vec<_>, CallError>>()?;
            let options = ExecOptions {
                cwd,
                env: env.unwrap_or_default(),
            };
            ensure!(
                options.valid(&argv),
                "Invalid command context or argument size"
            );
            let tty = if tty.unwrap_or(false) {
                Some(size(rows.unwrap_or(24), cols.unwrap_or(80))?)
            } else {
                ensure!(
                    rows.is_none() && cols.is_none(),
                    "Terminal dimensions require tty"
                );
                None
            };
            Message::Exec {
                options,
                id: id.ok_or(CallError::MissingId)?,
                argv,
                tty,
            }
        }
        Method::Data => {
            let Data {
                stream,
                fd,
                encoding,
                data,
            } = params.deserialized()?;
            let bytes = match (format, encoding.as_deref(), data) {
                (Format::Json, None, Value::Text(text)) => text.into_bytes(),
                (Format::Json, Some("base64"), Value::Text(text)) => STANDARD.decode(text)?,
                (Format::Cbor, None, Value::Bytes(bytes)) => bytes,
                _ => bail!("Invalid control data encoding"),
            };
            ensure!(bytes.len() <= CHUNK, "Control data exceeds {CHUNK} bytes");
            Message::Data {
                stream: safe_stream(stream)?,
                fd,
                bytes,
            }
        }
        Method::Eof => {
            let Eof { stream, fd } = params.deserialized()?;
            Message::Eof {
                stream: safe_stream(stream)?,
                fd,
            }
        }
        Method::Resize => {
            let Resize { stream, rows, cols } = params.deserialized()?;
            Message::Resize {
                stream: safe_stream(stream)?,
                size: size(rows, cols)?,
            }
        }
        Method::Cancel => {
            let Cancel { stream } = params.deserialized()?;
            Message::Cancel {
                stream: safe_stream(stream)?,
            }
        }
        Method::Exit => {
            let Exit {
                stream,
                code,
                signal,
            } = params.deserialized()?;
            let code = match (code, signal) {
                (Some(code), None) => code,
                (None, Some(s @ 1..=64)) => 128 + s,
                _ => bail!("Expected an exit code or signal"),
            };
            Message::Exit {
                stream: safe_stream(stream)?,
                code,
                signal,
            }
        }
        Method::Failed => {
            let Failed { stream, message } = params.deserialized()?;
            Message::Failed {
                stream: safe_stream(stream)?,
                message,
            }
        }
    })
}

// Consume each message so the wire representation can reuse its payload.
pub(crate) fn encode(format: Format, message: Message) -> ControlResult<Vec<u8>> {
    let capacity = match &message {
        // Reserve room for the CBOR envelope before appending the byte string.
        Message::Data { bytes, .. } if format == Format::Cbor => bytes.len().saturating_add(96),
        _ => 0,
    };
    let frame = Frame::from_message(format, message)?;
    if let Some(Some(id)) = frame.id {
        safe(id.as_raw())?;
    }
    let mut out = Vec::with_capacity(capacity);
    match format {
        Format::Json => {
            serde_json::to_writer(&mut out, &frame)?;
            out.push(b'\n');
        }
        Format::Cbor => cbor::write(&mut out, &frame)?,
    }
    ensure!(out.len() <= MAX_FRAME, "Control message too large");
    Ok(out)
}

// Parse exactly one item. Use the same bounded slice for complete and partial
// frames so a second item can follow the first in the same read.
#[cfg(test)]
pub(crate) fn decode(format: Format, bytes: &[u8]) -> ControlResult<Option<(Message, usize)>> {
    Decoder::default().decode(format, bytes)
}

impl Decoder {
    pub(crate) fn decode(
        &mut self,
        format: Format,
        bytes: &[u8],
    ) -> ControlResult<Option<(Message, usize)>> {
        self.decode_frame(format, bytes)
            .map_err(crate::control::ControlError::Request)
    }

    // A server must distinguish a bad complete frame from a lost frame boundary.
    // A client waiting for a specific response can propagate either failure.
    pub(in crate::control) fn decode_frame(
        &mut self,
        format: Format,
        bytes: &[u8],
    ) -> Result<Option<(Message, usize)>, RequestError> {
        let bytes = &bytes[..bytes.len().min(MAX_FRAME)];
        let parse_error = |consumed| RequestError {
            consumed,
            reply: true,
            id: None,
            code: -32700,
            message: "Invalid control encoding".into(),
        };
        let invalid = |consumed| RequestError {
            consumed: Some(consumed),
            reply: true,
            id: None,
            code: -32600,
            message: "Invalid control message structure".into(),
        };
        let incomplete = || {
            if bytes.len() == MAX_FRAME {
                Err(RequestError {
                    message: "Control message too large".into(),
                    ..parse_error(None)
                })
            } else {
                Ok(None)
            }
        };
        let (frame, consumed): (Frame, _) = match format {
            Format::Json => {
                let Some(end) = bytes.iter().position(|&b| b == b'\n') else {
                    return incomplete();
                };
                // Serde also accepts positional arrays for a struct. RPC frames
                // must always be objects, including when fields are in order.
                let line = &bytes[..end];
                if line.trim_ascii_start().starts_with(b"[") {
                    return Err(invalid(end + 1));
                }
                let frame = serde_json::from_slice(line).map_err(|e| {
                    if e.is_data() {
                        invalid(end + 1)
                    } else {
                        parse_error(Some(end + 1))
                    }
                })?;
                (frame, end + 1)
            }
            Format::Cbor => {
                // Check the complete item before interpreting the schema. An
                // invalid field must not discard the next item in the sequence.
                let Some((value, used)) = self.next(bytes).map_err(|_| parse_error(None))? else {
                    return incomplete();
                };
                let frame = Frame::deserialize(value).map_err(|_| invalid(used))?;
                (frame, used)
            }
        };
        Ok(Some((frame.message(format, consumed)?, consumed)))
    }
}
