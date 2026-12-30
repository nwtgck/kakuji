use std::borrow::Cow;
use std::io::{self, IoSlice, Write as _};
use std::net::{IpAddr, SocketAddr, TcpStream};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha1::{Digest as _, Sha1};

use super::display::DisplayOptions;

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
    body: Cow<'static, [u8]>,
    skip_body: bool,
    written: usize,
}

impl Response {
    fn new(
        status: &'static str,
        content_type: &'static str,
        body: impl Into<Cow<'static, [u8]>>,
        skip_body: bool,
        document_host: Option<&str>,
    ) -> Self {
        let body = body.into();
        let mut header = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
             Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
             Referrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\n\
             Link: </licenses>; rel=\"license\"\r\n",
            body.len(),
        );
        if let Some(host) = document_host {
            // Restrict the viewer's resource loads and connections to its own
            // origin. List its WebSocket explicitly where CSP permits the host
            // syntax. IPv6 literals rely on 'self'.
            header.push_str(
                "Content-Security-Policy: default-src 'none'; \
                 script-src 'self'; style-src 'self'; \
                 img-src 'self'; connect-src 'self'",
            );
            if !host.starts_with('[') {
                header.push_str(" ws://");
                header.push_str(host);
            }
            // Only accept clipboard input from explicit browser paste events.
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
        let body = if self.skip_body {
            &[]
        } else {
            self.body.as_ref()
        };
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

pub(super) fn route(bytes: &[u8], address: SocketAddr, display: DisplayOptions) -> Route {
    parse(bytes, address, display).unwrap_or_else(|| {
        Route::Reply(Response::new(
            "400 Bad Request",
            "text/plain; charset=utf-8",
            b"Invalid GUI request.\n",
            false,
            None,
        ))
    })
}

fn parse(bytes: &[u8], address: SocketAddr, display: DisplayOptions) -> Option<Route> {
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
    if matches!(path, "/" | "/index.html") {
        return Some(Route::Reply(Response::new(
            "200 OK",
            "text/html; charset=utf-8",
            index(display),
            method == "HEAD",
            Some(host),
        )));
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
        None,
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

// Only validated numbers from this launch reach the page. A viewer cannot
// select a different output through the URL or a previously saved setting.
fn index(display: DisplayOptions) -> Cow<'static, [u8]> {
    const INDEX: &str = include_str!("../../../assets/gui/index.html");
    let Some(density) = display.density_120() else {
        return Cow::Borrowed(INDEX.as_bytes());
    };
    let attributes = match display.fixed_mode() {
        Some(mode) => format!(
            r#"<main data-density120="{density}" data-width="{}" data-height="{}""#,
            mode.logical_width, mode.logical_height
        ),
        None => format!(r#"<main data-density120="{density}""#),
    };
    Cow::Owned(INDEX.replacen("<main", &attributes, 1).into_bytes())
}

// The viewer and server ship together. Their private interface can change
// between releases. Serve only the files embedded here.
fn asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    const SCRIPT: &str = "text/javascript; charset=utf-8";
    Some(match path {
        "/desktop.css" => (
            "text/css; charset=utf-8",
            include_bytes!("../../../assets/gui/desktop.css"),
        ),
        "/desktop.mjs" => (SCRIPT, include_bytes!("../../../assets/gui/desktop.mjs")),
        "/audio.mjs" => (SCRIPT, include_bytes!("../../../assets/gui/audio.mjs")),
        "/protocol.mjs" => (SCRIPT, include_bytes!("../../../assets/gui/protocol.mjs")),
        "/windows.mjs" => (SCRIPT, include_bytes!("../../../assets/gui/windows.mjs")),
        "/pixels.mjs" => (SCRIPT, include_bytes!("../../../assets/gui/pixels.mjs")),
        "/input.mjs" => (SCRIPT, include_bytes!("../../../assets/gui/input.mjs")),
        "/clipboard.mjs" => (SCRIPT, include_bytes!("../../../assets/gui/clipboard.mjs")),
        "/keys.mjs" => (SCRIPT, include_bytes!("../../../assets/gui/keys.mjs")),
        "/licenses" => (
            "text/plain; charset=utf-8",
            include_bytes!("../../../LICENSE"),
        ),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::{Cow, DisplayOptions, Response, Route, route};

    fn request(method: &str, path: &str, display: DisplayOptions) -> Response {
        let address = "127.0.0.1:9000".parse().unwrap();
        let request = format!("{method} {path} HTTP/1.1\r\nHost: {address}\r\n\r\n");
        let Route::Reply(response) = route(request.as_bytes(), address, display) else {
            panic!("Expected an HTTP response");
        };
        let header = std::str::from_utf8(&response.header).unwrap();
        assert!(header.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(header.contains(&format!("Content-Length: {}\r\n", response.body.len())));
        response
    }

    #[test]
    fn default_page_and_scripts_stay_static() {
        let default = DisplayOptions::default();
        let page = request("GET", "/?density=2", default);
        assert!(matches!(page.body, Cow::Borrowed(_)));
        assert_eq!(
            page.body.as_ref(),
            include_bytes!("../../../assets/gui/index.html")
        );
        let fixed = DisplayOptions::new(Some("800x600".parse().unwrap()), None);
        for path in [
            "/desktop.mjs",
            "/audio.mjs",
            "/protocol.mjs",
            "/windows.mjs",
            "/pixels.mjs",
            "/input.mjs",
            "/clipboard.mjs",
            "/keys.mjs",
        ] {
            let script = request("GET", path, fixed);
            assert!(matches!(script.body, Cow::Borrowed(_)));
            let headers = std::str::from_utf8(&script.header).unwrap();
            assert!(headers.contains("Content-Type: text/javascript; charset=utf-8\r\n"));
            assert!(!script.body.is_empty());
            assert_eq!(script.body, request("GET", path, default).body);
        }
    }

    #[test]
    fn viewer_links_its_own_license_and_limits_scripts_and_images_to_its_origin() {
        let display = DisplayOptions::default();
        let page = request("GET", "/", display);
        let header = std::str::from_utf8(&page.header).unwrap();
        assert!(header.contains("script-src 'self';"));
        assert!(header.contains("img-src 'self';"));
        assert!(header.contains("Link: </licenses>; rel=\"license\"\r\n"));
        let license = request("GET", "/licenses", display);
        assert_eq!(license.body.as_ref(), include_bytes!("../../../LICENSE"));
        for path in ["/wland.wasm", "/wland-source", "/client.mjs"] {
            assert!(super::asset(path).is_none());
        }
    }

    #[test]
    fn page_reports_logical_dimensions_and_density_independently() {
        for (size, density, attrs) in [
            (None, Some("1"), r#"data-density120="120""#),
            (None, Some("4"), r#"data-density120="480""#),
            (
                Some("1920x1080"),
                None,
                r#"data-density120="120" data-width="1920" data-height="1080""#,
            ),
            (
                Some("1600x900"),
                Some("1.25"),
                r#"data-density120="150" data-width="1280" data-height="720""#,
            ),
            (
                Some("2560x1440"),
                Some("2"),
                r#"data-density120="240" data-width="1280" data-height="720""#,
            ),
        ] {
            let display = DisplayOptions::new(
                size.map(|s| s.parse().unwrap()),
                density.map(|d| d.parse().unwrap()),
            );
            let page = request("GET", "/", display);
            let head = request("HEAD", "/index.html", display);
            assert!(!page.skip_body && head.skip_body);
            assert_eq!(head.header, page.header);
            assert_eq!(head.body, page.body);
            let header = std::str::from_utf8(&page.header).unwrap();
            assert!(header.contains("frame-ancestors 'none'"));
            assert!(header.contains("Cache-Control: no-store"));
            let html = std::str::from_utf8(&page.body).unwrap();
            assert!(html.contains(&format!(r#"<main {attrs} id="desktop""#)));
        }
    }
}
