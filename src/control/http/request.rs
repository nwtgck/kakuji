use std::io::{self, Read};
use std::sync::atomic::Ordering;

use super::super::bridge::CHUNK;
use super::{Adapter, Fd, Format, Message, send, wire};
use crate::host::http::{Connection, Request};
use anyhow::Context as _;

pub(super) fn mime(format: Format, sequence: bool) -> &'static str {
    match (format, sequence) {
        (Format::Json, false) => "application/json",
        (Format::Json, true) => "application/x-ndjson",
        (Format::Cbor, false) => "application/cbor",
        (Format::Cbor, true) => "application/cbor-seq",
    }
}

pub(super) fn reject(conn: &mut Connection, status: u16, reason: &str) -> anyhow::Result<()> {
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

fn bad_body(conn: &mut Connection, error: io::Error) -> anyhow::Result<()> {
    let status = match error.kind() {
        io::ErrorKind::FileTooLarge => 413,
        io::ErrorKind::TimedOut => 408,
        _ => 400,
    };
    reject(conn, status, "Invalid control request body")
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

    pub(super) fn serve(&mut self, conn: &mut Connection) -> anyhow::Result<()> {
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
            return self.follow_up(conn, &request, stream, action);
        }
        if !matches!(
            request.path.as_str(),
            "/exec" | "/inspect" | "/events/subscribe"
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
        let Some(output) = choose(&request, request.path != "/inspect") else {
            return reject(conn, 406, "Unsupported response format");
        };
        let data = match conn.read_body(wire::MAX_FRAME) {
            Ok(data) => data,
            Err(e) => return bad_body(conn, e),
        };
        let Ok((msg, upload)) = wire::http_call(&request.path, input, &data) else {
            return reject(conn, 400, "Invalid control parameters");
        };
        self.forward(conn, msg, upload, output)
    }

    fn follow_up(
        &self,
        conn: &mut Connection,
        request: &Request,
        stream: u64,
        action: &str,
    ) -> anyhow::Result<()> {
        match action {
            "cancel" => {
                if request.chunked || request.content_length.unwrap_or(0) != 0 {
                    return reject(conn, 400, "Cancel requires an empty body");
                }
                let cancel = self
                    .shared
                    .streams
                    .lock()
                    .ok()
                    .context("HTTP service unavailable")?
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
                    .streams
                    .lock()
                    .ok()
                    .context("HTTP service unavailable")?
                    .get_mut(&stream)
                    .map(|entry| (entry.input.take(), entry.cancel.clone()));
                let Some((socket, cancel)) = input else {
                    return reject(conn, 404, "Unknown execution");
                };
                let Some(socket) = socket else {
                    return reject(conn, 409, "Standard input is closed or already in use");
                };
                let mut body = conn.body(u64::MAX)?;
                let mut buf = [0; CHUNK];
                loop {
                    let n = match body.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(e) => {
                            cancel.store(true, Ordering::Release);
                            return bad_body(conn, e);
                        }
                    };
                    if send(
                        &socket,
                        Message::Data {
                            stream,
                            fd: Fd::Stdin,
                            bytes: buf[..n].to_vec(),
                        },
                    )
                    .is_err()
                    {
                        cancel.store(true, Ordering::Release);
                        return reject(conn, 409, "Could not forward input");
                    }
                }
                if send(
                    &socket,
                    Message::Eof {
                        stream,
                        fd: Fd::Stdin,
                    },
                )
                .is_err()
                {
                    cancel.store(true, Ordering::Release);
                    return reject(conn, 409, "Could not close input");
                }
            }
            _ => return reject(conn, 404, "Unknown control operation"),
        }
        conn.respond(204, "text/plain", &[])?;
        Ok(())
    }
}
