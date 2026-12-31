use crate::control::ControlError;
use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::sync::atomic::Ordering;

use super::super::bridge::CHUNK;
use super::{Adapter, ClientStreamId, ExchangeError, Fd, Format, Message, send, wire};
use crate::host::http::{Connection, Request};

pub(super) fn mime(format: Format, sequence: bool) -> &'static str {
    match (format, sequence) {
        (Format::Json, false) => "application/json",
        (Format::Json, true) => "application/x-ndjson",
        (Format::Cbor, false) => "application/cbor",
        (Format::Cbor, true) => "application/cbor-seq",
    }
}

pub(super) fn reject(
    conn: &mut Connection,
    status: u16,
    reason: &str,
) -> Result<(), ExchangeError> {
    conn.respond(status, "text/plain; charset=utf-8", reason.as_bytes())?;
    Ok(())
}

fn media_type(request: &Request) -> &str {
    request
        .header("content-type")
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
}

fn choose(request: &Request, sequence: bool) -> Option<Format> {
    for item in request
        .header("accept")
        .unwrap_or("*/*")
        .split(',')
        .map(str::trim)
    {
        if item == "*/*" || item.eq_ignore_ascii_case(mime(Format::Json, sequence)) {
            return Some(Format::Json);
        }
        if item.eq_ignore_ascii_case(mime(Format::Cbor, sequence)) {
            return Some(Format::Cbor);
        }
    }
    None
}

fn bad_body(conn: &mut Connection, error: io::Error) -> Result<(), ExchangeError> {
    let status = match error.kind() {
        io::ErrorKind::FileTooLarge => 413,
        io::ErrorKind::TimedOut => 408,
        _ => 400,
    };
    reject(conn, status, "Invalid control request body")
}

#[derive(Debug, thiserror::Error)]
enum UploadError {
    #[error("Reading the HTTP input body")]
    Body(#[source] io::Error),
    #[error("Forwarding control input")]
    Data(#[source] ControlError),
    #[error("Closing control input")]
    Eof(#[source] ControlError),
}

fn upload(
    conn: &mut Connection,
    socket: &UnixStream,
    stream: ClientStreamId,
) -> Result<(), UploadError> {
    let mut body = conn.body(u64::MAX).map_err(UploadError::Body)?;
    let mut buf = [0; CHUNK];
    loop {
        let n = body.read(&mut buf).map_err(UploadError::Body)?;
        if n == 0 {
            break;
        }
        send(
            socket,
            Message::Data {
                stream,
                fd: Fd::Stdin,
                bytes: buf[..n].to_vec(),
            },
        )
        .map_err(UploadError::Data)?;
    }
    send(
        socket,
        Message::Eof {
            stream,
            fd: Fd::Stdin,
        },
    )
    .map_err(UploadError::Eof)
}

impl Adapter {
    fn local(&self, request: &Request) -> bool {
        // Even a loopback listener can be reached from a browser. Do not
        // accept requests addressed to external domains or from other sites.
        let Some(host) = request.header("host") else {
            return false;
        };
        let valid = match self.shared.address {
            Some(addr) => {
                host == addr.to_string()
                    || host == format!("localhost:{}", addr.port())
                    || (addr.port() == 80 && (host == "localhost" || host == addr.ip().to_string()))
            }
            None => host == "localhost",
        };
        valid
            && request
                .header("origin")
                .is_none_or(|o| o.strip_prefix("http://") == Some(host))
            && request
                .header("sec-fetch-site")
                .is_none_or(|v| matches!(v, "same-origin" | "none"))
    }

    pub(super) fn serve(&mut self, conn: &mut Connection) -> Result<(), ExchangeError> {
        let request = conn.request()?;
        if !self.local(&request) {
            return reject(conn, 403, "Expected a local control request");
        }
        if request.method != "POST" {
            return reject(conn, 405, "Use POST");
        }
        if let Some((id, action)) = request
            .path
            .strip_prefix("/exec/")
            .and_then(|s| s.split_once('/'))
            && let Ok(stream) = id.parse::<u64>()
        {
            return self.follow_up(conn, &request, ClientStreamId::from_raw(stream), action);
        }
        if !matches!(
            request.path.as_str(),
            "/exec"
                | "/inspect"
                | "/events/subscribe"
                | "/fs/read"
                | "/fs/write"
                | "/fs/chmod"
                | "/fs/stat"
                | "/fs/list"
                | "/fs/mkdir"
                | "/fs/rename"
                | "/fs/unlink"
                | "/fs/rmdir"
                | "/fs/chown"
                | "/fs/link"
                | "/fs/symlink"
                | "/fs/readlink"
                | "/fs/truncate"
                | "/fs/sync"
                | "/process/list"
                | "/process/inspect"
                | "/process/signal"
                | "/net/interface/list"
                | "/net/route/list"
                | "/net/route/get"
                | "/machine/shutdown"
        ) {
            return reject(conn, 404, "Unknown control operation");
        }
        let input = if media_type(&request).eq_ignore_ascii_case(mime(Format::Json, false)) {
            Format::Json
        } else if media_type(&request).eq_ignore_ascii_case(mime(Format::Cbor, false)) {
            Format::Cbor
        } else {
            return reject(conn, 415, "Expected application/json or application/cbor");
        };
        let Some(output) = choose(
            &request,
            !matches!(
                request.path.as_str(),
                "/inspect"
                    | "/machine/shutdown"
                    | "/fs/sync"
                    | "/process/list"
                    | "/process/inspect"
                    | "/process/signal"
                    | "/net/interface/list"
                    | "/net/route/list"
                    | "/net/route/get"
            ),
        ) else {
            return reject(conn, 406, "Unsupported response format");
        };
        let data = match conn.read_body(wire::MAX_FRAME) {
            Ok(data) => data,
            Err(e) => return bad_body(conn, e),
        };
        match wire::http_call(&request.path, input, &data) {
            Ok((msg, upload)) => self.forward(conn, msg, upload, output),
            Err(wire::HttpCallError::Invalid) => reject(conn, 400, "Invalid control parameters"),
            Err(wire::HttpCallError::Schema) => reject(conn, 500, "Control schema mismatch"),
        }
    }

    fn follow_up(
        &self,
        conn: &mut Connection,
        request: &Request,
        stream: ClientStreamId,
        action: &str,
    ) -> Result<(), ExchangeError> {
        match action {
            "cancel" => {
                if request.chunked || request.content_length.unwrap_or(0) != 0 {
                    return reject(conn, 400, "Cancel requires an empty body");
                }
                let cancel = self
                    .shared
                    .streams()?
                    .get(&stream)
                    .map(|entry| entry.cancel.clone());
                let Some(cancel) = cancel else {
                    return reject(conn, 404, "Unknown execution");
                };
                // Dropping this adapter's private socket wakes the launcher
                // even when the target is blocked on a full input window.
                cancel.store(true, Ordering::Release);
            }
            "stdin" => {
                if !media_type(request).eq_ignore_ascii_case("application/octet-stream") {
                    return reject(conn, 415, "Expected application/octet-stream");
                }
                let input = self
                    .shared
                    .streams()?
                    .get_mut(&stream)
                    .map(|entry| (entry.input.take(), entry.cancel.clone()));
                let Some((socket, cancel)) = input else {
                    return reject(conn, 404, "Unknown execution");
                };
                let Some(socket) = socket else {
                    return reject(conn, 409, "Standard input is closed or already in use");
                };
                // Claiming stdin is irreversible. Even a failed 100 Continue
                // leaves the guest waiting for input unless we cancel it.
                if let Err(error) = upload(conn, &socket, stream) {
                    cancel.store(true, Ordering::Release);
                    return match error {
                        UploadError::Body(error) => bad_body(conn, error),
                        UploadError::Data(_) => reject(conn, 409, "Could not forward input"),
                        UploadError::Eof(_) => reject(conn, 409, "Could not close input"),
                    };
                }
            }
            _ => return reject(conn, 404, "Unknown control operation"),
        }
        conn.respond(204, "text/plain", &[])?;
        Ok(())
    }
}
