use std::io::{self, IoSlice, Write as _};
use std::net::{IpAddr, SocketAddr, TcpStream};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha1::{Digest as _, Sha1};

pub(super) const MAX_HEADER: usize = super::bridge::MAX_PAYLOAD;

pub(super) enum Route {
    Reply(Response),
    Upgrade(WebSocketRoute, Vec<u8>),
}

// Generated once per page. This associates an optional audio connection
// with the active viewer. It is not client authentication.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct ViewerTag([u8; 32]);

impl ViewerTag {
    fn parse(query: &str) -> Option<Self> {
        let tag: [u8; 32] = query.strip_prefix("viewer=")?.as_bytes().try_into().ok()?;
        tag.iter().all(u8::is_ascii_hexdigit).then_some(Self(tag))
    }
}

pub(super) enum WebSocketRoute {
    Display(Option<ViewerTag>),
    Audio(ViewerTag),
}

pub(super) struct Response {
    header: Vec<u8>,
    body: &'static [u8],
    skip_body: bool,
    written: usize,
}

impl Response {
    fn new(
        status: &'static str,
        content_type: &'static str,
        body: &'static [u8],
        skip_body: bool,
        document_host: Option<&str>,
    ) -> Self {
        let mut header = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
             Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
             Referrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\n\
             Link: </licenses>; rel=\"license\", </wland-source>; rel=\"describedby\"\r\n",
            body.len(),
        );
        if let Some(host) = document_host {
            // Restrict the viewer's resource loads and connections to its own
            // origin. List its WebSocket explicitly where CSP permits the host
            // syntax. IPv6 literals rely on 'self'. Local data and blob URLs
            // are allowed for images such as cursors.
            header.push_str(
                "Content-Security-Policy: default-src 'none'; \
                 script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; \
                 img-src 'self' data: blob:; connect-src 'self'",
            );
            if !host.starts_with('[') {
                header.push_str(" ws://");
                header.push_str(host);
            }
            // wland can read the clipboard on focus if this origin already
            // has permission. Keep explicit paste events working instead.
            header.push_str(
                "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n\
                 Permissions-Policy: camera=(), microphone=(), geolocation=(), clipboard-read=()\r\n",
            );
        }
        header.push_str("\r\n");
        Self {
            header: header.into_bytes(),
            body,
            skip_body,
            written: 0,
        }
    }

    pub(super) fn unavailable() -> Self {
        Self::new(
            "503 Service Unavailable",
            "text/plain; charset=utf-8",
            b"The guest display server is starting.\n",
            false,
            None,
        )
    }

    pub(super) fn inactive_viewer() -> Self {
        Self::new(
            "409 Conflict",
            "text/plain; charset=utf-8",
            b"The associated viewer is not active.\n",
            false,
            None,
        )
    }

    pub(super) fn try_write(&mut self, stream: &mut TcpStream) -> io::Result<bool> {
        let header_offset = self.written.min(self.header.len());
        let body_offset = self.written.saturating_sub(self.header.len());
        let body = if self.skip_body { &[] } else { self.body };
        let parts = [
            IoSlice::new(&self.header[header_offset..]),
            IoSlice::new(&body[body_offset..]),
        ];
        match stream.write_vectored(&parts) {
            Ok(0) => Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                self.written += n;
                Ok(self.written == self.header.len() + body.len())
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }
}

pub(super) fn header_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .map(|index| index + 4)
}

pub(super) fn route(bytes: &[u8], address: SocketAddr) -> Route {
    parse(bytes, address).unwrap_or_else(|| {
        Route::Reply(Response::new(
            "400 Bad Request",
            "text/plain; charset=utf-8",
            b"Invalid GUI request.\n",
            false,
            None,
        ))
    })
}

fn parse(bytes: &[u8], address: SocketAddr) -> Option<Route> {
    let text = std::str::from_utf8(bytes).ok()?.strip_suffix("\r\n\r\n")?;
    let mut lines = text.split("\r\n");
    let mut request_line = lines.next()?.split(' ');
    let method = request_line.next()?;
    let path = request_line.next()?;
    if request_line.next()? != "HTTP/1.1" || request_line.next().is_some() {
        return None;
    }
    let mut host = None;
    let mut origin = None;
    let mut connection = None;
    let mut upgrade = None;
    let mut websocket_key = None;
    let mut websocket_version = None;
    for line in lines {
        let (name, value) = line.split_once(':')?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return None;
        }
        let value = value.trim_matches([' ', '\t']);
        if !value
            .bytes()
            .all(|b| b == b'\t' || (b' '..=b'~').contains(&b))
        {
            return None;
        }
        let header = if name.eq_ignore_ascii_case("host") {
            &mut host
        } else if name.eq_ignore_ascii_case("origin") {
            &mut origin
        } else if name.eq_ignore_ascii_case("connection") {
            &mut connection
        } else if name.eq_ignore_ascii_case("upgrade") {
            &mut upgrade
        } else if name.eq_ignore_ascii_case("sec-websocket-key") {
            &mut websocket_key
        } else if name.eq_ignore_ascii_case("sec-websocket-version") {
            &mut websocket_version
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("content-length") && value != "0"
        {
            return None;
        } else {
            continue;
        };
        if header.replace(value).is_some() {
            return None;
        }
    }

    let host = host?;
    if !allow_host(host, address) {
        return None;
    }
    let (path, query) = path
        .split_once('?')
        .map_or((path, None), |(p, q)| (p, Some(q)));
    if matches!(path, "/ws" | "/audio") {
        let target = match (path, query) {
            ("/ws", None) => WebSocketRoute::Display(None),
            ("/ws", Some(q)) => WebSocketRoute::Display(Some(ViewerTag::parse(q)?)),
            ("/audio", Some(q)) => WebSocketRoute::Audio(ViewerTag::parse(q)?),
            _ => return None,
        };
        let origin = origin?;
        let authority = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))?;
        let key = websocket_key?;
        if method != "GET"
            || !authority.eq_ignore_ascii_case(host)
            || websocket_version != Some("13")
            || !upgrade?.eq_ignore_ascii_case("websocket")
            || !connection?
                .split(',')
                .any(|item| item.trim().eq_ignore_ascii_case("upgrade"))
            || key.len() != 24
            || STANDARD.decode_slice(key, &mut [0; 16]) != Ok(16)
        {
            return None;
        }
        // RFC 6455 uses SHA-1 over the encoded key and a fixed GUID for
        // this handshake only. No HTTP headers cross the guest boundary.
        let accept = Sha1::new()
            .chain_update(key)
            .chain_update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
            .finalize();
        return Some(Route::Upgrade(
            target,
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                 Upgrade: websocket\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                STANDARD.encode(accept)
            )
            .into_bytes(),
        ));
    }
    if method != "GET" && method != "HEAD" {
        return None;
    }
    let (status, mime, body) = match asset(path) {
        Some((mime, body)) => ("200 OK", mime, body),
        None => (
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"No such asset.\n".as_slice(),
        ),
    };
    Some(Route::Reply(Response::new(
        status,
        mime,
        body,
        method == "HEAD",
        (matches!(path, "/" | "/index.html") && status == "200 OK").then_some(host),
    )))
}

fn allow_host(host: &str, address: SocketAddr) -> bool {
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".:-[]".contains(&b))
    {
        return false;
    }
    if !address.ip().is_loopback() {
        return true;
    }
    let mut localhost = host.split(':');
    let name = localhost.next().unwrap_or_default();
    if name.eq_ignore_ascii_case("localhost") {
        let port = localhost.next().map_or(Some(80), |port| port.parse().ok());
        return port == Some(address.port()) && localhost.next().is_none();
    }
    host.parse::<SocketAddr>()
        .map(|host| (host.ip(), host.port()))
        .or_else(|_| {
            host.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .map(|ip| (ip, 80))
        })
        .is_ok_and(|(ip, port)| ip.is_loopback() && port == address.port())
}

// The server and its embedded UI ship together. This interface may change
// incompatibly between Kakuji versions. The wland assets match the guest relay.
fn asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    const SCRIPT: &str = "text/javascript; charset=utf-8";
    macro_rules! wland {
        ($file:literal) => {
            include_bytes!(concat!(
                "../../../assets/gui/node_modules/wland/dist/",
                $file
            ))
            .as_slice()
        };
    }
    Some(match path {
        "/" | "/index.html" => (
            "text/html; charset=utf-8",
            include_bytes!("../../../assets/gui/index.html").as_slice(),
        ),
        "/desktop.css" => (
            "text/css; charset=utf-8",
            include_bytes!("../../../assets/gui/desktop.css").as_slice(),
        ),
        "/desktop.mjs" => (
            SCRIPT,
            include_bytes!("../../../assets/gui/desktop.mjs").as_slice(),
        ),
        "/audio.mjs" => (
            SCRIPT,
            include_bytes!("../../../assets/gui/audio.mjs").as_slice(),
        ),
        "/client.mjs" => (SCRIPT, wland!("client.mjs")),
        "/clipboard.mjs" => (SCRIPT, wland!("clipboard.mjs")),
        "/engine.mjs" => (SCRIPT, wland!("engine.mjs")),
        "/input.mjs" => (SCRIPT, wland!("input.mjs")),
        "/link-stream.mjs" => (SCRIPT, wland!("link-stream.mjs")),
        "/link-ws.mjs" => (SCRIPT, wland!("link-ws.mjs")),
        "/present.mjs" => (SCRIPT, wland!("present.mjs")),
        "/remote-core.mjs" => (SCRIPT, wland!("remote-core.mjs")),
        "/view.mjs" => (SCRIPT, wland!("view.mjs")),
        "/wm.mjs" => (SCRIPT, wland!("wm.mjs")),
        "/wland.wasm" => ("application/wasm", wland!("wland.wasm")),
        "/licenses" => (
            "text/plain; charset=utf-8",
            include_bytes!("../../../assets/gui/node_modules/wland/LICENSE").as_slice(),
        ),
        "/wland-source" => (
            "text/plain; charset=utf-8",
            include_bytes!("../../../assets/gui/NOTICE").as_slice(),
        ),
        _ => return None,
    })
}
