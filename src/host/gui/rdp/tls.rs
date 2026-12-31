//! One ephemeral identity per RDP listener, shared by all its connections.
//! TLS authenticates the server to a viewer that checks the fingerprint.
//! This layer does not authenticate the viewer.

mod certificate;
#[cfg(test)]
mod test;

use std::fmt::Write;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use graviola::signing::ecdsa::{P256, SigningKey};
use rustls::pki_types::SubjectPublicKeyInfoDer;
use rustls::sign::{CertifiedKey, Signer, SingleCertAndKey};
use rustls::{ServerConfig, SignatureAlgorithm, SignatureScheme};
use sha2::{Digest, Sha256};

use crate::secret::Secret;

pub(super) fn configure(ip: IpAddr) -> io::Result<(Arc<ServerConfig>, String)> {
    let identity = identity(ip)?;
    let cert = identity.end_entity_cert().map_err(io::Error::other)?;
    let fingerprint = fingerprint(cert.as_ref());
    Ok((server(identity)?, fingerprint))
}

fn identity(ip: IpAddr) -> io::Result<CertifiedKey> {
    if !graviola::util::is_cpu_supported() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "RDP TLS is not supported on this CPU",
        ));
    }
    let key = SigningKey::generate()
        .map_err(|_| io::Error::other("Could not generate the RDP signing key"))?;
    let key = RdpKey(Arc::new(Secret::new(key)));
    let cert = certificate::issue(ip, &key)?;
    let identity = CertifiedKey::new(vec![cert], Arc::new(key));
    identity.keys_match().map_err(io::Error::other)?;
    Ok(identity)
}

fn server(identity: CertifiedKey) -> io::Result<Arc<ServerConfig>> {
    let builder =
        ServerConfig::builder_with_provider(Arc::new(rustls_graviola::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?;
    let resolver = SingleCertAndKey::from(identity);
    Ok(Arc::new(
        builder
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver)),
    ))
}

fn fingerprint(der: &[u8]) -> String {
    let mut out = String::with_capacity(95);
    for byte in Sha256::digest(der) {
        if !out.is_empty() {
            out.push(':');
        }
        write!(out, "{byte:02x}").expect("writing to a String cannot fail");
    }
    out
}

// Let rustls use Graviola's generated key directly. Exporting it to PKCS#8
// for the provider to re-import would create another copy of the secret.
#[derive(Clone, Debug)]
struct RdpKey(Arc<Secret<SigningKey<P256>>>);

impl rustls::sign::SigningKey for RdpKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&self.scheme()) {
            Some(Box::new(self.clone()))
        } else {
            None
        }
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        let mut der = [0; 128];
        let key = self.0.expose_secret().to_spki_der(&mut der).ok()?;
        Some(key.to_vec().into())
    }
}

impl Signer for RdpKey {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let mut der = [0; 128];
        self.0
            .expose_secret()
            .sign_asn1::<graviola::hashing::Sha256>(&[message], &mut der)
            .map(<[u8]>::to_vec)
            .map_err(|_| rustls::Error::General("Could not sign RDP TLS data".into()))
    }
}

#[cfg(test)]
pub(super) fn test_configs(
    ip: IpAddr,
) -> io::Result<(Arc<ServerConfig>, Arc<rustls::ClientConfig>)> {
    let identity = identity(ip)?;
    let client = test::client(&identity, rustls::DEFAULT_VERSIONS)?;
    Ok((server(identity)?, client))
}
