use super::{EndpointWord, Parsed, port, port_or_address, unix_address};
use crate::host::unix::UnixSocketAddress;
use clap::builder::{OsStringValueParser, TypedValueParser};
use std::ffi::OsStr;
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::cli) enum NetworkEndpoint {
    Unix(UnixSocketAddress),
    Tcp(SocketAddr),
    Udp(SocketAddr),
    UnixDatagram(UnixSocketAddress),
    UnixSeqpacket(UnixSocketAddress),
    Fd(i32),
    Stdio,
}

// Only a consumer may ask the launcher to resolve a hostname. A listener
// never looks up a name to determine which host interfaces to expose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::cli) enum NetworkPeerEndpoint {
    Direct(NetworkEndpoint),
    TcpName { host: String, port: u16 },
    UdpName { host: String, port: u16 },
}

fn endpoint(word: EndpointWord<'_>) -> Parsed<NetworkEndpoint> {
    match word {
        EndpointWord::Unix(body) => unix_address(body).map(NetworkEndpoint::Unix),
        EndpointWord::Tcp(body) => port_or_address(body).map(NetworkEndpoint::Tcp),
        EndpointWord::Tagged(b"udp", body) => port_or_address(body).map(NetworkEndpoint::Udp),
        EndpointWord::Tagged(b"unix-dgram", body) => {
            if cfg!(target_os = "linux") {
                unix_address(body).map(NetworkEndpoint::UnixDatagram)
            } else {
                Err("Named Unix datagram links require Linux. Use fd:N with a connected socket")
            }
        }
        EndpointWord::Tagged(b"stdio", body) if body.is_empty() => Ok(NetworkEndpoint::Stdio),
        EndpointWord::Tagged(b"fd", body) => descriptor(body).map(NetworkEndpoint::Fd),
        EndpointWord::Tagged(b"unix-seqpacket", body) => {
            if cfg!(target_os = "linux") {
                unix_address(body).map(NetworkEndpoint::UnixSeqpacket)
            } else {
                Err("Unix SEQPACKET requires Linux")
            }
        }
        EndpointWord::Tagged(_, _) => Err(
            "Unknown network transport. Use tcp:HOST:PORT for a TCP peer or ./ for a path containing a colon",
        ),
    }
}

fn peer(word: EndpointWord<'_>) -> Parsed<NetworkPeerEndpoint> {
    if let EndpointWord::Tcp(body) | EndpointWord::Tagged(b"udp", body) = word
        && let Some((host, service)) = body.to_str().and_then(|s| s.split_once(':'))
        && !host.starts_with('[')
        && !host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        let name = host.strip_suffix('.').unwrap_or(host);
        if name.len() > 253
            || name.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err("Expected an ASCII hostname or numeric IP address");
        }
        let host = host.into();
        let port = port(service)?;
        return if matches!(word, EndpointWord::Tcp(_)) {
            Ok(NetworkPeerEndpoint::TcpName { host, port })
        } else {
            Ok(NetworkPeerEndpoint::UdpName { host, port })
        };
    }
    endpoint(word).map(NetworkPeerEndpoint::Direct)
}

pub(in crate::cli) fn network() -> impl TypedValueParser<Value = NetworkEndpoint> {
    OsStringValueParser::new().try_map(|raw| EndpointWord::split(&raw).and_then(endpoint))
}

pub(in crate::cli) fn network_peer() -> impl TypedValueParser<Value = NetworkPeerEndpoint> {
    OsStringValueParser::new().try_map(|raw| EndpointWord::split(&raw).and_then(peer))
}

fn descriptor(raw: &OsStr) -> Parsed<i32> {
    raw.to_str()
        .filter(|text| text.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|text| text.parse().ok())
        .filter(|n| *n >= 3)
        .ok_or("Expected fd:N with a decimal descriptor of 3 or greater")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::cli) enum PipeEndpoint {
    Fd(i32),
    Path(PathBuf),
}

pub(in crate::cli) fn pipe() -> impl TypedValueParser<Value = PipeEndpoint> {
    OsStringValueParser::new().try_map(|raw| match EndpointWord::split(&raw)? {
        EndpointWord::Tagged(b"fd", body) => descriptor(body).map(PipeEndpoint::Fd),
        EndpointWord::Unix(_)
            if !raw.as_bytes().starts_with(b"@") && !raw.as_bytes().starts_with(b"unix:") =>
        {
            Ok(PipeEndpoint::Path(raw.into()))
        }
        _ => Err("Expected fd:N or a FIFO path. Use ./ for ambiguous names"),
    })
}
