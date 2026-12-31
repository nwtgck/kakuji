//! Endpoint syntax is shared. The set of transports and authority for each
//! transport are specific to the service that consumes it.
mod link;
pub(in crate::cli) use link::{
    NetworkEndpoint, NetworkPeerEndpoint, PipeEndpoint, network, network_peer, pipe,
};
#[cfg(test)]
mod test;

use crate::control::{DirectEndpoint, Endpoint};
use crate::host::unix::UnixSocketAddress;
use clap::builder::{OsStringValueParser, TypedValueParser};
use std::ffi::OsStr;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::ffi::OsStrExt;

type Parsed<T> = Result<T, &'static str>;

enum EndpointWord<'a> {
    Unix(&'a OsStr),
    Tcp(&'a OsStr),
    Tagged(&'a [u8], &'a OsStr),
}

impl<'a> EndpointWord<'a> {
    fn split(raw: &'a OsStr) -> Parsed<Self> {
        let bytes = raw.as_bytes();
        if bytes.is_empty() || bytes.contains(&0) {
            return Err("Expected a nonempty endpoint without NUL bytes");
        }
        if [b"/".as_slice(), b"./", b"../", b"@"]
            .iter()
            .any(|p| bytes.starts_with(p))
        {
            return Ok(Self::Unix(raw));
        }
        if bytes.iter().all(u8::is_ascii_digit) {
            return Ok(Self::Tcp(raw));
        }
        let Some(i) = bytes.iter().position(|b| *b == b':') else {
            return Ok(Self::Unix(raw));
        };
        let tag = &bytes[..i];
        // Dotted hostnames, localhost and bracketed IPv6 addresses cannot
        // become transport prefixes in a future release.
        if tag.contains(&b'.') || tag.eq_ignore_ascii_case(b"localhost") || bytes[0] == b'[' {
            return Ok(Self::Tcp(raw));
        }
        let body = OsStr::from_bytes(&bytes[i + 1..]);
        match tag {
            b"tcp" => Ok(Self::Tcp(body)),
            b"unix" => Ok(Self::Unix(body)),
            _ => Ok(Self::Tagged(tag, body)),
        }
    }
}

fn unix_address(body: &OsStr) -> Parsed<UnixSocketAddress> {
    if body.is_empty() {
        return Err("Expected a Unix socket address");
    }
    match body.as_bytes().strip_prefix(b"@") {
        None => Ok(UnixSocketAddress::Path(body.into())),
        Some([]) => Err("Expected a name after @"),
        Some(name) if cfg!(target_os = "linux") => Ok(UnixSocketAddress::Abstract(name.into())),
        Some(_) => Err("Abstract Unix sockets require Linux. Use ./@NAME for a file"),
    }
}

fn port(text: &str) -> Parsed<u16> {
    text.parse()
        .ok()
        .filter(|&n| n != 0 && text.bytes().all(|b| b.is_ascii_digit()))
        .ok_or("Expected a port from 1 to 65535")
}

fn port_or_address(body: &OsStr) -> Parsed<SocketAddr> {
    let text = body.to_str().ok_or("Expected an IP address and port")?;
    if text.bytes().all(|b| b.is_ascii_digit()) {
        return port(text).map(|port| (Ipv4Addr::LOCALHOST, port).into());
    }
    text.parse::<SocketAddr>()
        .ok()
        .filter(|a| a.port() != 0)
        .ok_or("Expected a numeric IP address and port 1 to 65535")
}

fn direct(word: EndpointWord<'_>) -> Parsed<DirectEndpoint> {
    match word {
        EndpointWord::Unix(body) => unix_address(body).map(DirectEndpoint::Unix),
        EndpointWord::Tcp(body) => port_or_address(body).and_then(DirectEndpoint::tcp),
        EndpointWord::Tagged(b"http" | b"http+unix", _) => Err(
            "Use an HTTP client for HTTP endpoints. kakuji exec uses direct TCP or Unix sockets",
        ),
        EndpointWord::Tagged(b"stdio", _) => {
            Err("stdio: is only available when starting a guest with run --control")
        }
        EndpointWord::Tagged(_, _) => {
            Err("Unknown control endpoint. Use ./ for a path containing a colon")
        }
    }
}

fn parse_control(raw: &OsStr) -> Parsed<Endpoint> {
    match EndpointWord::split(raw)? {
        EndpointWord::Tagged(b"stdio", body) if body.is_empty() => Ok(Endpoint::Stdio),
        EndpointWord::Tagged(b"stdio", _) => Err("Use stdio: without a suffix"),
        EndpointWord::Tagged(b"http", body) => {
            let address = body
                .to_str()
                .and_then(|text| text.strip_prefix("//"))
                .ok_or("Expected http://IP:PORT")?;
            let address = address
                .strip_suffix('/')
                .unwrap_or(address)
                .parse()
                .map_err(|_| "Expected a numeric loopback address and port after http://")?;
            DirectEndpoint::check_tcp(address)?;
            Ok(Endpoint::HttpTcp(address))
        }
        EndpointWord::Tagged(b"http+unix", body) => {
            // HTTP continues to accept only filesystem paths, including @NAME.
            if body.is_empty() {
                return Err("Expected a Unix socket path after http+unix:");
            }
            Ok(Endpoint::HttpUnix(body.into()))
        }
        word => match direct(word)? {
            DirectEndpoint::Tcp(address) => Ok(Endpoint::Tcp(address)),
            DirectEndpoint::Unix(address) => Ok(Endpoint::Unix(address)),
        },
    }
}

pub(in crate::cli) fn control() -> impl TypedValueParser<Value = Endpoint> {
    OsStringValueParser::new().try_map(|raw| parse_control(&raw))
}

pub(in crate::cli) fn exec() -> impl TypedValueParser<Value = DirectEndpoint> {
    OsStringValueParser::new().try_map(|raw| EndpointWord::split(&raw).and_then(direct))
}
