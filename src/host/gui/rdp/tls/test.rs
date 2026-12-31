use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, ClientConnection, Error, RootCertStore, ServerConfig, ServerConnection,
    SupportedProtocolVersion, version,
};

use super::{configure, identity, server, test_configs};

// Trust exactly the certificate made for this listener. Exercise the normal
// certificate and name verifier in tests, even for connections in memory.
pub(super) fn client(
    identity: &CertifiedKey,
    versions: &[&'static SupportedProtocolVersion],
) -> io::Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots
        .add(
            identity
                .end_entity_cert()
                .map_err(io::Error::other)?
                .clone(),
        )
        .map_err(io::Error::other)?;
    let client = ClientConfig::builder_with_provider(Arc::new(rustls_graviola::default_provider()))
        .with_protocol_versions(versions)
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(client))
}

fn handshake(
    server: &Arc<ServerConfig>,
    client: &Arc<ClientConfig>,
    name: ServerName<'static>,
) -> Result<ClientConnection, Error> {
    let mut client = ClientConnection::new(client.clone(), name)?;
    let mut server = ServerConnection::new(server.clone())?;
    let mut bytes = Vec::new();
    for _ in 0..8 {
        bytes.clear();
        client.write_tls(&mut bytes).unwrap();
        server.read_tls(&mut bytes.as_slice()).unwrap();
        server.process_new_packets()?;
        bytes.clear();
        server.write_tls(&mut bytes).unwrap();
        client.read_tls(&mut bytes.as_slice()).unwrap();
        client.process_new_packets()?;
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(client);
        }
    }
    panic!("TLS handshake did not finish");
}

#[test]
fn connections_use_the_listener_identity_in_tls12_and_tls13() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    if !graviola::util::is_cpu_supported() {
        assert_eq!(
            configure(ip).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        return;
    }
    let key = identity(ip).unwrap();
    let cert = key.end_entity_cert().unwrap().clone();
    let fingerprint = super::fingerprint(cert.as_ref());
    assert_eq!(fingerprint.len(), 95);
    let (next, new_fingerprint) = configure(ip).unwrap();
    assert_ne!(fingerprint, new_fingerprint);
    let tls = server(key.clone()).unwrap();
    for version in [&version::TLS12, &version::TLS13] {
        let client = client(&key, &[version]).unwrap();
        let connection = handshake(&tls, &client, ip.into()).unwrap();
        assert_eq!(connection.protocol_version(), Some(version.version));
        assert_eq!(
            connection.peer_certificates().unwrap(),
            std::slice::from_ref(&cert)
        );
        assert!(matches!(
            handshake(&next, &client, ip.into()),
            Err(Error::InvalidCertificate(_))
        ));
    }
}

#[test]
fn only_loopback_listeners_include_localhost() {
    if !graviola::util::is_cpu_supported() {
        return;
    }
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        "192.0.2.10".parse().unwrap(),
        "2001:db8::9".parse().unwrap(),
    ] {
        let (server, client) = test_configs(ip).unwrap();
        handshake(&server, &client, ip.into()).unwrap();
        assert!(matches!(
            handshake(&server, &client, "192.0.2.99".try_into().unwrap()),
            Err(Error::InvalidCertificate(_))
        ));
        let local = handshake(&server, &client, "localhost".try_into().unwrap());
        assert_eq!(local.is_ok(), ip.is_loopback());
    }
}
