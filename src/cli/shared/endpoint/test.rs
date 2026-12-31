use super::{
    DirectEndpoint, Endpoint, NetworkEndpoint, NetworkPeerEndpoint, PipeEndpoint,
    UnixSocketAddress, control, exec, network, network_peer, pipe,
};
use clap::builder::TypedValueParser;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

fn parse<T: TypedValueParser>(parser: T, value: &str) -> Result<T::Value, clap::Error> {
    parser.parse_ref(&clap::Command::new("test"), None, OsStr::new(value))
}

#[test]
fn direct_endpoints_agree_on_loopback_shorthand() -> anyhow::Result<()> {
    let addr = "127.0.0.1:8080".parse()?;
    for value in ["8080", "tcp:8080", "127.0.0.1:8080", "tcp:127.0.0.1:8080"] {
        assert_eq!(parse(control(), value)?, Endpoint::Tcp(addr));
        assert_eq!(parse(exec(), value)?, DirectEndpoint::Tcp(addr));
        assert_eq!(parse(network(), value)?, NetworkEndpoint::Tcp(addr));
        assert_eq!(
            parse(network_peer(), value)?,
            NetworkPeerEndpoint::Direct(NetworkEndpoint::Tcp(addr))
        );
        assert!(parse(pipe(), value).is_err());
    }
    for value in [
        "0.0.0.0:80",
        "192.0.2.1:80",
        "[::]:8080",
        "tcp:[2001:db8::1]:88",
    ] {
        assert!(parse(control(), value).is_err());
        assert!(parse(exec(), value).is_err());
        assert!(parse(network(), value).is_ok());
    }
    Ok(())
}

#[test]
fn file_addresses_keep_their_bytes_and_ambiguous_spellings_have_an_escape() -> anyhow::Result<()> {
    for path in [
        "./dev.sock",
        "./8080",
        "/tmp/guest",
        "app",
        "./@name",
        "../dir/s:1",
    ] {
        let address = UnixSocketAddress::Path(path.into());
        for spelling in [path, &format!("unix:{path}")] {
            assert_eq!(parse(control(), spelling)?, Endpoint::Unix(address.clone()));
            assert_eq!(
                parse(exec(), spelling)?,
                DirectEndpoint::Unix(address.clone())
            );
            assert_eq!(
                parse(network(), spelling)?,
                NetworkEndpoint::Unix(address.clone())
            );
        }
        assert_eq!(parse(pipe(), path)?, PipeEndpoint::Path(path.into()));
    }
    let raw = OsStr::from_bytes(b"./sock-\xff");
    let parsed = control().parse_ref(&clap::Command::new("test"), None, raw)?;
    assert_eq!(parsed, Endpoint::Unix(UnixSocketAddress::Path(raw.into())));
    Ok(())
}

#[test]
fn abstract_namespace_is_distinct_from_the_filesystem() -> anyhow::Result<()> {
    for value in ["@vpn:1", "unix:@vpn:1"] {
        if cfg!(target_os = "linux") {
            let address = UnixSocketAddress::Abstract(b"vpn:1".into());
            assert_eq!(parse(control(), value)?, Endpoint::Unix(address.clone()));
            assert_eq!(parse(exec(), value)?, DirectEndpoint::Unix(address.clone()));
            assert_eq!(parse(network(), value)?, NetworkEndpoint::Unix(address));
        } else {
            assert!(parse(control(), value).is_err());
            assert!(parse(exec(), value).is_err());
            assert!(parse(network(), value).is_err());
        }
        assert!(parse(pipe(), value).is_err());
    }
    assert_eq!(
        parse(control(), "http+unix:@name")?,
        Endpoint::HttpUnix("@name".into())
    );
    Ok(())
}

#[test]
fn control_http_and_stdio_do_not_widen_other_services() -> anyhow::Result<()> {
    assert_eq!(
        parse(control(), "http://127.0.0.1:8080/")?,
        Endpoint::HttpTcp("127.0.0.1:8080".parse()?)
    );
    assert_eq!(
        parse(control(), "http+unix:./socket")?,
        Endpoint::HttpUnix("./socket".into())
    );
    assert_eq!(parse(control(), "stdio:")?, Endpoint::Stdio);
    for value in ["http://127.0.0.1:8080", "http+unix:./socket"] {
        assert!(parse(exec(), value).is_err());
        assert!(parse(network(), value).is_err());
        assert!(parse(network_peer(), value).is_err());
    }
    assert!(parse(exec(), "stdio:").is_err());
    assert!(parse(pipe(), "stdio:").is_err());
    assert_eq!(parse(network(), "stdio:")?, NetworkEndpoint::Stdio);
    Ok(())
}

#[test]
fn names_are_for_network_peers_only() -> anyhow::Result<()> {
    for (raw, name) in [
        ("localHost:42", "localHost"),
        ("vpn.example.com:42", "vpn.example.com"),
        ("tcp:vpn.example.com:42", "vpn.example.com"),
        ("tcp:vpn:42", "vpn"),
        ("tcp:tcp:42", "tcp"),
    ] {
        assert!(parse(network(), raw).is_err());
        assert!(parse(control(), raw).is_err());
        assert!(parse(exec(), raw).is_err());
        assert_eq!(
            parse(network_peer(), raw)?,
            NetworkPeerEndpoint::TcpName {
                host: name.to_owned(),
                port: 42
            }
        );
    }
    Ok(())
}

#[test]
fn malformed_endpoints_never_fall_back_to_paths_or_dns() {
    for value in [
        "",
        "unix:",
        "@",
        "unix:@",
        "tcp:",
        "0",
        "65536",
        "[::]:0",
        "tcp:127.0.0.1:0",
        "tpc:80",
        "vpn:80",
        "unknown:3",
        "tcp:bad..name:80",
        "tcp:-bad:80",
        "999.0.0.1:80",
        "tcp:host:0",
        "stdio:3",
        "fd:2",
        "fd:-1",
        "fd:+3",
        "fd:99999999999",
        "http://0.0.0.0:80",
        "http://127.0.0.1:9000/exec",
        "http://127.0.0.1:0",
        "http+unix:",
    ] {
        assert!(parse(control(), value).is_err(), "{value}");
        assert!(parse(exec(), value).is_err(), "{value}");
        assert!(parse(network(), value).is_err(), "{value}");
        assert!(parse(network_peer(), value).is_err(), "{value}");
        assert!(parse(pipe(), value).is_err(), "{value}");
    }
}

#[test]
fn network_transports_are_explicit() -> anyhow::Result<()> {
    for value in ["udp:8080", "udp:127.0.0.1:8080"] {
        assert_eq!(
            parse(network(), value)?,
            NetworkEndpoint::Udp("127.0.0.1:8080".parse()?)
        );
        assert!(parse(control(), value).is_err());
        assert!(parse(exec(), value).is_err());
        assert!(parse(pipe(), value).is_err());
    }
    assert_eq!(
        parse(network_peer(), "udp:gateway:99")?,
        NetworkPeerEndpoint::UdpName {
            host: "gateway".into(),
            port: 99
        }
    );
    assert!(parse(network(), "udp:gateway:99").is_err());
    assert_eq!(parse(network(), "fd:3")?, NetworkEndpoint::Fd(3));
    assert_eq!(parse(pipe(), "fd:3")?, PipeEndpoint::Fd(3));
    assert!(parse(exec(), "fd:3").is_err());
    assert!(parse(control(), "fd:3").is_err());
    for value in ["unix-dgram:./vpn", "unix-seqpacket:./vpn"] {
        assert_eq!(parse(network(), value).is_ok(), cfg!(target_os = "linux"));
        assert_eq!(
            parse(network_peer(), value).is_ok(),
            cfg!(target_os = "linux")
        );
        assert!(parse(control(), value).is_err());
        assert!(parse(exec(), value).is_err());
    }
    Ok(())
}
