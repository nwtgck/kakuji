use std::borrow::Cow;
use std::io::{Cursor, ErrorKind};

use anyhow::{Context as _, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ciborium::Value;
use serde::{Deserialize, Serialize};

use super::super::bridge::{CHUNK, MAX_ARGS, Snapshot, valid_args};
use super::schema::*;
use super::{Format, MAX_FRAME, MAX_ID, Message, RequestError, Size};

#[cfg(test)]
mod test;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "T: Deserialize<'de>"))]
struct Frame<T = Value> {
    jsonrpc: Cow<'static, str>,
    // A null ID is reserved for errors whose request could not be identified.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    id: Option<Option<u64>>,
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
    result: Option<Value>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    error: Option<Value>,
}

fn safe(value: u64) -> anyhow::Result<u64> {
    ensure!(
        value <= MAX_ID,
        "IDs and stream numbers must be safe integers"
    );
    Ok(value)
}

fn size(rows: u16, cols: u16) -> anyhow::Result<Size> {
    ensure!(rows > 0 && cols > 0, "Terminal dimensions must be positive");
    Ok(Size { rows, cols })
}

fn check_argv(argv: &[Vec<u8>]) -> anyhow::Result<()> {
    ensure!(valid_args(argv), "Invalid or oversized command arguments");
    Ok(())
}

fn arg(format: Format, value: Value) -> anyhow::Result<Vec<u8>> {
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

impl Frame<Params> {
    fn new(id: Option<u64>) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id: id.map(Some),
            method: None,
            params: None,
            result: None,
            error: None,
        }
    }

    fn call(id: Option<u64>, params: impl Into<Params>) -> anyhow::Result<Self> {
        let params = params.into();
        Ok(Self {
            method: Some(params.name().into()),
            params: Some(params),
            ..Self::new(id)
        })
    }

    fn reply(id: u64, result: impl Serialize) -> anyhow::Result<Self> {
        Ok(Self {
            result: Some(Value::serialized(&result)?),
            ..Self::new(Some(id))
        })
    }

    fn from_message(format: Format, message: Message) -> anyhow::Result<Self> {
        match message {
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
            Message::Exec { id, argv, tty } => {
                check_argv(&argv)?;
                if let Some(t) = tty {
                    size(t.rows, t.cols)?;
                }
                Self::call(
                    Some(id),
                    Exec {
                        argv: argv.into_iter().map(|a| encode_arg(format, a)).collect(),
                        tty: Some(tty.is_some()),
                        rows: tty.map(|s| s.rows),
                        cols: tty.map(|s| s.cols),
                    },
                )
            }
            Message::Started { id, stream } => {
                ensure!(stream != 0, "Stream 0 is reserved for the main command");
                Self::reply(
                    id,
                    Started {
                        stream: safe(stream)?,
                    },
                )
            }
            Message::Error { id, code, message } => Ok(Self {
                id: Some(id),
                error: Some(Value::serialized(&Fault { code, message })?),
                ..Self::new(None)
            }),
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
                        stream: safe(stream)?,
                        fd,
                        encoding,
                        data,
                    },
                )
            }
            Message::Eof { stream, fd } => Self::call(
                None,
                Eof {
                    stream: safe(stream)?,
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
                        stream: safe(stream)?,
                        rows,
                        cols,
                    },
                )
            }
            Message::Cancel { stream } => Self::call(
                None,
                Cancel {
                    stream: safe(stream)?,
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
                        stream: safe(stream)?,
                        code: signal.is_none().then_some(code),
                        signal,
                    },
                )
            }
            Message::Failed { stream, message } => Self::call(
                None,
                Failed {
                    stream: safe(stream)?,
                    message,
                },
            ),
        }
    }
}

impl Frame {
    fn message(self, format: Format, consumed: usize) -> anyhow::Result<Message> {
        let id = self.id.flatten();
        let notification = self.id.is_none() && self.method.is_some() && self.jsonrpc == "2.0";
        let err = |code, description: &str| RequestError {
            consumed: Some(consumed),
            reply: !notification,
            id: id.filter(|&v| v <= MAX_ID),
            code,
            message: description.chars().take(256).collect(),
        };
        if self.jsonrpc != "2.0" || id.is_some_and(|v| v > MAX_ID) {
            return Err(err(-32600, "Invalid control request").into());
        }
        match (self.id, self.method, self.params, self.result, self.error) {
            (id, Some(name), params, None, None) => {
                let method =
                    Method::parse(&name).ok_or_else(|| err(-32601, "Unknown control method"))?;
                if method.spec().result.is_some() != id.is_some() || id == Some(None) {
                    return Err(err(
                        -32600,
                        "Requests require an integer ID and notifications omit it",
                    )
                    .into());
                }
                let params = match (method, params) {
                    (_, Some(params)) => params,
                    (Method::Subscribe | Method::Unsubscribe | Method::Inspect, None) => {
                        Value::Map(Vec::new())
                    }
                    _ => return Err(err(-32602, "Missing control parameters").into()),
                };
                decode_call(format, method, id.flatten(), params)
                    .map_err(|e| err(-32602, &e.to_string()).into())
            }
            (Some(Some(id)), None, None, Some(result), None) => {
                if let Ok(Started { stream }) = result.deserialized() {
                    ensure!(stream != 0, "Stream 0 is reserved for the main command");
                    Ok(Message::Started {
                        id,
                        stream: safe(stream)?,
                    })
                } else if let Ok(Subscription { subscribed }) = result.deserialized() {
                    Ok(Message::Subscription { id, subscribed })
                } else if let Ok(snapshot) = result.deserialized() {
                    // Both counters are required even when their value is null.
                    // Serde alone also accepts omitted Option fields.
                    ensure!(
                        result
                            .as_map()
                            .is_some_and(|fields| fields.len() == Snapshot::FIELDS.len()),
                        "Incomplete inspection result"
                    );
                    Ok(Message::Snapshot { id, snapshot })
                } else {
                    let Selected { format } = result.deserialized()?;
                    Ok(Message::Selected { id, format })
                }
            }
            (Some(id), None, None, None, Some(error)) => {
                let Fault { code, message } = error.deserialized()?;
                Ok(Message::Error { id, code, message })
            }
            _ => Err(err(-32600, "Invalid control message").into()),
        }
    }
}

// HTTP specifies the method in the path. Reuse exactly the same argument
// validation as the direct protocol after extracting the upload option.
pub(in crate::control) fn http_call(
    path: &str,
    format: Format,
    bytes: &[u8],
) -> anyhow::Result<(Message, bool)> {
    let method = match path {
        "/exec" => Method::Exec,
        "/inspect" => Method::Inspect,
        "/events/subscribe" => Method::Subscribe,
        _ => bail!("Unknown HTTP operation"),
    };
    let mut params: Value = match format {
        Format::Json => serde_json::from_slice(bytes)?,
        Format::Cbor => {
            let mut reader = Cursor::new(bytes);
            let params = ciborium::de::from_reader_with_recursion_limit(&mut reader, 16)?;
            ensure!(
                reader.position() as usize == bytes.len(),
                "Expected a single CBOR map"
            );
            params
        }
    };
    let Value::Map(fields) = &mut params else {
        bail!("Expected a parameter object")
    };
    let mut upload = false;
    if matches!(method, Method::Exec)
        && let Some(i) = fields
            .iter()
            .position(|(k, _)| k.as_text() == Some("stdin"))
    {
        let (_, flag) = fields.remove(i);
        let Value::Bool(enabled) = flag else {
            bail!("Expected a boolean stdin flag")
        };
        upload = enabled;
    }
    Ok((decode_call(format, method, Some(1), params)?, upload))
}

fn decode_call(
    format: Format,
    method: Method,
    id: Option<u64>,
    params: Value,
) -> anyhow::Result<Message> {
    Ok(match method {
        Method::Inspect => {
            let Inspect {} = params.deserialized()?;
            Message::Inspect {
                id: id.context("Missing inspection ID")?,
            }
        }
        Method::Subscribe => {
            let Subscribe { events } = params.deserialized()?;
            Message::Subscribe {
                id: id.context("Missing subscription ID")?,
                events: events.unwrap_or_default(),
            }
        }
        Method::Unsubscribe => {
            let Unsubscribe {} = params.deserialized()?;
            Message::Unsubscribe {
                id: id.context("Missing subscription ID")?,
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
                id: id.context("Missing hello ID")?,
                accept,
            }
        }
        Method::Exec => {
            let Exec {
                argv,
                tty,
                rows,
                cols,
            } = params.deserialized()?;
            ensure!(argv.len() <= MAX_ARGS, "Too many arguments");
            let argv = argv
                .into_iter()
                .map(|a| arg(format, a))
                .collect::<anyhow::Result<Vec<_>>>()?;
            check_argv(&argv)?;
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
                id: id.context("Missing exec ID")?,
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
                stream: safe(stream)?,
                fd,
                bytes,
            }
        }
        Method::Eof => {
            let Eof { stream, fd } = params.deserialized()?;
            Message::Eof {
                stream: safe(stream)?,
                fd,
            }
        }
        Method::Resize => {
            let Resize { stream, rows, cols } = params.deserialized()?;
            Message::Resize {
                stream: safe(stream)?,
                size: size(rows, cols)?,
            }
        }
        Method::Cancel => {
            let Cancel { stream } = params.deserialized()?;
            Message::Cancel {
                stream: safe(stream)?,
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
                stream: safe(stream)?,
                code,
                signal,
            }
        }
        Method::Failed => {
            let Failed { stream, message } = params.deserialized()?;
            Message::Failed {
                stream: safe(stream)?,
                message,
            }
        }
    })
}

// Consume each message so the wire representation can reuse its payload.
pub(crate) fn encode(format: Format, message: Message) -> anyhow::Result<Vec<u8>> {
    let capacity = match &message {
        // Reserve room for the CBOR envelope before appending the byte string.
        Message::Data { bytes, .. } if format == Format::Cbor => bytes.len().saturating_add(96),
        _ => 0,
    };
    let frame = Frame::from_message(format, message)?;
    if let Some(Some(id)) = frame.id {
        safe(id)?;
    }
    let mut out = Vec::with_capacity(capacity);
    match format {
        Format::Json => {
            serde_json::to_writer(&mut out, &frame)?;
            out.push(b'\n');
        }
        Format::Cbor => ciborium::into_writer(&frame, &mut out)?,
    }
    ensure!(out.len() <= MAX_FRAME, "Control message too large");
    Ok(out)
}

// Parse exactly one item. Use the same bounded slice for complete and partial
// frames so a second item can follow the first in the same read.
pub(crate) fn decode(format: Format, bytes: &[u8]) -> anyhow::Result<Option<(Message, usize)>> {
    let bytes = &bytes[..bytes.len().min(MAX_FRAME)];
    let incomplete = || {
        ensure!(bytes.len() < MAX_FRAME, "Control message too large");
        Ok(None)
    };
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
    let (frame, consumed): (Frame, _) = match format {
        Format::Json => {
            let Some(end) = bytes.iter().position(|&b| b == b'\n') else {
                return incomplete();
            };
            // Serde also accepts positional arrays for a struct. RPC frames
            // must always be objects, including when fields are in order.
            let line = &bytes[..end];
            if line.trim_ascii_start().starts_with(b"[") {
                return Err(invalid(end + 1).into());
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
            let mut input = Cursor::new(bytes);
            let frame = match ciborium::de::from_reader_with_recursion_limit(&mut input, 16) {
                Ok(frame) => frame,
                Err(ciborium::de::Error::Io(e)) if e.kind() == ErrorKind::UnexpectedEof => {
                    return incomplete();
                }
                Err(ciborium::de::Error::Semantic(..)) => {
                    // A type error can occur halfway through a map. Check
                    // the boundary of the whole item before skipping it.
                    input.set_position(0);
                    match ciborium::de::from_reader_with_recursion_limit::<Value, _>(&mut input, 16)
                    {
                        Ok(_) => return Err(invalid(input.position() as usize).into()),
                        Err(ciborium::de::Error::Io(e)) if e.kind() == ErrorKind::UnexpectedEof => {
                            return incomplete();
                        }
                        Err(_) => return Err(parse_error(None).into()),
                    }
                }
                Err(_) => return Err(parse_error(None).into()),
            };
            (frame, input.position() as usize)
        }
    };
    Ok(Some((frame.message(format, consumed)?, consumed)))
}
