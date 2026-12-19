//! Reply only with private per-guest aliases. Host name resolution happens
//! at TCP connection time after rechecking the name and port together.
use super::{Denial, Gateway};
use crate::network::normalize_name;

pub(super) fn answer(query: &[u8], resolver: &mut Gateway) -> Option<Vec<u8>> {
    let (header, question) = query.split_first_chunk::<12>()?;
    if header[2] & 0xf8 != 0 || header[4..10] != [0, 1, 0, 0, 0, 0] {
        return None;
    }
    let mut remaining = question;
    let mut name = String::new();
    loop {
        let (&len, rest) = remaining.split_first()?;
        if len == 0 {
            remaining = rest;
            break;
        }
        if len > 63 || name.len() + usize::from(len) + 1 > 254 {
            return None;
        }
        let (label, rest) = rest.split_at_checked(usize::from(len))?;
        if !label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        {
            return None;
        }
        name.push_str(std::str::from_utf8(label).ok()?);
        name.push('.');
        remaining = rest;
    }
    let (&[t0, t1, c0, c1], rest) = remaining.split_first_chunk::<4>()?;
    let name = normalize_name(&name)?;
    let (code, address) = if [c0, c1] != [0, 1] {
        (4, None) // NOTIMP
    } else if !resolver.policy.allows_lookup(&name) {
        if let Some(channel) = resolver
            .denials
            .as_ref()
            .and_then(super::super::Denials::active)
        {
            Denial::Dns { host: &name }.send(channel);
        }
        (5, None) // REFUSED
    } else if [t0, t1] == [0, 1] {
        let address = resolver.name_address(name);
        (if address.is_some() { 0 } else { 2 }, address) // SERVFAIL on exhaustion
    } else {
        // Guests use IPv4 aliases, even when the host resolves the name to IPv6.
        (0, None)
    };
    let end = query.len() - rest.len();
    let mut reply = query[..end].to_vec();
    reply[2] = 0x80 | (header[2] & 1); // QR with the request's RD bit
    reply[3] = 0x80 | code; // RA and RCODE
    reply[7] = u8::from(address.is_some());
    reply[10..12].fill(0); // EDNS options are not echoed.
    if let Some(address) = address {
        // Compressed owner name, IN A, 60-second TTL, four-byte address.
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        reply.extend_from_slice(&address.octets());
    }
    Some(reply)
}
