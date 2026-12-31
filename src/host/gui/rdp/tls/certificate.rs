//! Fixed X.509 v3 server certificate (RFC 5280 sections 4.1 and 4.2).
//! Only the listener IP, current UTC time and public key vary. No external
//! names, configuration, private key bytes or certificate parser.

use std::io;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use rustls::pki_types::CertificateDer;
use rustls::sign::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use super::RdpKey;

// ecdsa-with-SHA256 (1.2.840.10045.4.3.2), absent parameters.
const ALGORITHM: &[u8] = b"\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
const V3: &[u8] = b"\xa0\x03\x02\x01\x02";
const COMMON_NAME: &[u8] = b"\x06\x03\x55\x04\x03";
const SERVER_AUTH: &[u8] = b"\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01";

pub(super) fn issue(ip: IpAddr, key: &RdpKey) -> io::Result<CertificateDer<'static>> {
    let public = key
        .public_key()
        .ok_or_else(|| io::Error::other("Could not encode the RDP public key"))?;
    // A positive, minimally encoded serial tied to this fresh public key.
    let mut serial = Sha256::digest(public.as_ref());
    serial[0] = (serial[0] & 0x3f) | 0x40;
    let cn = sequence(&[COMMON_NAME, &der(0x0c, &[b"Kakuji RDP"])]);
    let name = sequence(&[&der(0x31, &[&cn])]);
    let validity = validity(SystemTime::now())?;
    let tbs = sequence(&[
        V3,
        &der(0x02, &[&serial[..16]]),
        ALGORITHM,
        &name,
        &validity,
        &name,
        public.as_ref(),
        &extensions(ip),
    ]);
    let signature = key.sign(&tbs).map_err(io::Error::other)?;
    Ok(sequence(&[&tbs, ALGORITHM, &der(0x03, &[&[0], &signature])]).into())
}

fn extensions(ip: IpAddr) -> Vec<u8> {
    let address = match ip {
        IpAddr::V4(addr) => der(0x87, &[&addr.octets()]),
        IpAddr::V6(addr) => der(0x87, &[&addr.octets()]),
    };
    let names = if ip.is_loopback() {
        sequence(&[&address, &der(0x82, &[b"localhost"])])
    } else {
        sequence(&[&address])
    };
    let entries = sequence(&[
        &extension(19, true, b"\x30\x00"), // basicConstraints, CA=false
        &extension(15, true, b"\x03\x02\x07\x80"), // keyUsage, digitalSignature
        &extension(37, false, &sequence(&[SERVER_AUTH])), // extendedKeyUsage
        &extension(17, false, &names),     // subjectAltName
    ]);
    der(0xa3, &[&entries])
}

fn extension(id: u8, critical: bool, value: &[u8]) -> Vec<u8> {
    // All four extensions have an OID of the form 2.5.29.<id>.
    let flag: &[u8] = if critical { b"\x01\x01\xff" } else { &[] };
    sequence(&[&[0x06, 3, 0x55, 0x1d, id], flag, &der(0x04, &[value])])
}

fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    der(0x30, parts)
}

fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let len = parts.iter().map(|part| part.len()).sum::<usize>();
    let mut out = Vec::with_capacity(len + 4);
    out.push(tag);
    if len < 128 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let size = bytes.len() - len.leading_zeros() as usize / 8;
        out.push(0x80 | size as u8);
        out.extend_from_slice(&bytes[bytes.len() - size..]);
    }
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

fn validity(now: SystemTime) -> io::Result<Vec<u8>> {
    let invalid_time = || io::Error::other("Host clock out of range for an RDP certificate");
    let now = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid_time())?
        .as_secs();
    let before = time(now.saturating_sub(5 * 60)).ok_or_else(invalid_time)?;
    let expires = now.checked_add(365 * 86_400).ok_or_else(invalid_time)?;
    let after = time(expires).ok_or_else(invalid_time)?;
    Ok(sequence(&[&before, &after]))
}

// Encode UTC without the host's time zone database. RFC 5280 switches from
// UTCTime to GeneralizedTime in 2050. Bound iteration even for a bad clock.
fn time(seconds: u64) -> Option<Vec<u8>> {
    let mut days = seconds / 86_400;
    for year in 1970u32..=9999 {
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let count = if leap { 366 } else { 365 };
        if days >= count {
            days -= count;
            continue;
        }
        let feb = if leap { 29 } else { 28 };
        let months = [31, feb, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        for (index, count) in months.into_iter().enumerate() {
            if days < count {
                let date = format!(
                    "{year}{:02}{:02}{:02}{:02}{:02}Z",
                    index + 1,
                    days + 1,
                    seconds / 3600 % 24,
                    seconds / 60 % 60,
                    seconds % 60
                );
                return Some(if year < 2050 {
                    der(0x17, &[&date.as_bytes()[2..]])
                } else {
                    der(0x18, &[date.as_bytes()])
                });
            }
            days -= count;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::time;

    #[test]
    fn timestamps_cover_leap_days_and_the_x509_century_boundary() {
        for (seconds, expected) in [
            (0, "\x17\x0d700101000000Z"),
            (951_836_645, "\x17\x0d000229150405Z"),
            (2_524_607_999, "\x17\x0d491231235959Z"),
            (2_524_608_000, "\x18\x0f20500101000000Z"),
            (4_107_542_400, "\x18\x0f21000301000000Z"),
            (253_402_300_799, "\x18\x0f99991231235959Z"),
        ] {
            assert_eq!(time(seconds).unwrap(), expected.as_bytes());
        }
        assert!(time(253_402_300_800).is_none());
    }
}
