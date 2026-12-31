//! [MS-RDPBCGR] 2.2.1.1–4. X.224 negotiation and the BER/PER
//! envelopes for T.125 and T.124. Only parse one RDP conference.
use super::wire::{self, Reader, check, invalid};
use super::{GLOBAL, SERVER, TLS};
use std::io;

pub(super) fn negotiate(packet: &[u8], out: &mut Vec<u8>) -> io::Result<Option<u32>> {
    const NEGOTIATION_REQUEST: u8 = 1;
    const NEGOTIATION_RESPONSE: u8 = 2;
    const NEGOTIATION_FAILURE: u8 = 3;
    const SSL_REQUIRED_BY_SERVER: u32 = 1;
    const RESTRICTED_ADMIN: u8 = 1;
    const REMOTE_CREDENTIAL_GUARD: u8 = 2;
    const CORRELATION_INFO: u8 = 8;

    let mut r = Reader(packet);
    check(usize::from(r.byte()?) == r.0.len() && r.byte()? == 0xe0)?;
    r.take(2)?;
    let source = r.take(2)?;
    check(r.byte()? == 0)?;
    // Drop the optional CRLF-terminated routing token or cookie. Do not
    // scan the negotiation or correlation IDs themselves for a terminator.
    if !r.0.is_empty() && r.0.first() != Some(&NEGOTIATION_REQUEST) {
        let end =
            r.0.windows(2)
                .position(|p| p == b"\r\n")
                .ok_or_else(invalid)?;
        r.take(end + 2)?;
    }
    let mut protocols = 0;
    if !r.0.is_empty() {
        check(r.byte()? == NEGOTIATION_REQUEST)?;
        let flags = r.byte()?;
        check(r.le16()? == 8)?;
        protocols = r.le32()?;
        if flags & CORRELATION_INFO != 0 {
            check(r.take(4)? == [6, 0, 36, 0])?;
            r.take(32)?;
        }
        // Restricted Admin and Remote Credential Guard require a protocol
        // this listener does not provide.
        if flags & (RESTRICTED_ADMIN | REMOTE_CREDENTIAL_GUARD) != 0 {
            protocols = 0;
        }
        r.finish()?;
    }
    let accepted = protocols & TLS != 0;
    out.extend([3, 0, 0, 19, 14, 0xd0]);
    out.extend(source);
    out.extend([0, 1, 0]); // source reference and class
    let (kind, value) = if accepted {
        (NEGOTIATION_RESPONSE, TLS)
    } else {
        (NEGOTIATION_FAILURE, SSL_REQUIRED_BY_SERVER)
    };
    out.extend([kind, 0, 8, 0]);
    out.extend(value.to_le_bytes());
    Ok(accepted.then_some(protocols))
}

pub(super) struct Settings {
    pub(super) channels: u16,
    pub(super) depth: u16,
    domain: [u16; 8],
}

fn ber<'a>(r: &mut Reader<'a>, tag: u8) -> io::Result<&'a [u8]> {
    check(r.byte()? == tag)?;
    let len = match r.byte()? {
        0x81 => r.byte()? as usize,
        0x82 => r.be16()? as usize,
        n if n < 128 => n as usize,
        _ => return Err(invalid()),
    };
    r.take(len)
}

fn parameters(r: &mut Reader<'_>) -> io::Result<[u16; 8]> {
    let mut fields = Reader(ber(r, 0x30)?);
    let mut values = [0; 8];
    for value in &mut values {
        *value = match ber(&mut fields, 2)? {
            [v] => u16::from(*v),
            [h, l] | [0, h, l] => u16::from_be_bytes([*h, *l]),
            _ => return Err(invalid()),
        }
    }
    fields.finish()?;
    Ok(values)
}

fn domain(r: &mut Reader<'_>) -> io::Result<[u16; 8]> {
    let mut values = parameters(r)?;
    let min = parameters(r)?;
    let max = parameters(r)?;
    // T.125 domain negotiation ([MS-RDPBCGR] 3.3.5.3.3). This server
    // needs at least 16 KiB for a complete, unsegmented bitmap update.
    for (i, required) in [(0, 4), (1, 3)] {
        if values[i] < required {
            check(max[i] >= required)?;
            values[i] = required;
        }
    }
    check(min[3] <= 1 && (values[5] == 1 || min[5] <= 1))?;
    check(values[7] == 2 || (min[7] <= 2 && max[7] >= 2))?;
    values[3] = 1;
    values[5] = 1;
    values[6] = values[6].min(65528);
    check(values[6] >= 16384)?;
    values[7] = 2;
    Ok(values)
}

const GCC_OID: &[u8] = &[0, 5, 0, 20, 124, 0, 1];

pub(super) fn initial(packet: &[u8]) -> io::Result<Settings> {
    const CS_CORE: u16 = 0xc001;
    const CS_SECURITY: u16 = 0xc002;
    const CS_NET: u16 = 0xc003;
    const SUPPORT_24BPP: u16 = 1;
    const SUPPORT_16BPP: u16 = 2;

    let mut r = Reader(packet);
    check(r.byte()? == 0x7f)?;
    let mut initial = Reader(ber(&mut r, 0x65)?);
    r.finish()?;
    check(ber(&mut initial, 4)? == [1] && ber(&mut initial, 4)? == [1])?;
    check(matches!(ber(&mut initial, 1)?, [1 | 0xff]))?;
    let domain = domain(&mut initial)?;
    let gcc = ber(&mut initial, 4)?;
    initial.finish()?;
    // We did not advertise Extended Client Data Blocks in X.224.
    check(gcc.len() <= 1024)?;
    let mut r = Reader(gcc);
    check(r.take(GCC_OID.len())? == GCC_OID)?;
    let mut conf = Reader(r.per_block()?);
    r.finish()?;
    // Conference name "1", one H.221 non-standard user-data set.
    check(conf.take(12)? == b"\x00\x08\x00\x10\x00\x01\xc0\x00Duca")?;
    let mut blocks = Reader(conf.per_block()?);
    conf.finish()?;
    let mut depth = None;
    let mut channels = None;
    let mut security = false;
    while !blocks.0.is_empty() {
        let kind = blocks.le16()?;
        let len = blocks.le16()?.checked_sub(4).ok_or_else(invalid)?;
        let mut block = Reader(blocks.take(len as usize)?);
        match kind {
            CS_CORE => {
                check(depth.is_none())?;
                // The TLS negotiation must agree with serverSelectedProtocol.
                // Skip machine names, keyboard metadata and product IDs.
                block.take(136)?;
                let preferred = block.le16()?;
                let supported = block.le16()?;
                block.take(68)?;
                check(block.le32()? == TLS)?;
                depth = Some(match preferred {
                    16 => 16,
                    24 | 32 => 24,
                    _ if supported & SUPPORT_24BPP != 0 => 24,
                    _ if supported & SUPPORT_16BPP != 0 => 16,
                    _ => return Err(invalid()),
                });
            }
            CS_SECURITY => {
                check(!security && len == 8)?;
                security = true;
            }
            CS_NET => {
                let count = block.le32()?;
                check(channels.is_none() && count <= 31 && block.0.len() == 12 * count as usize)?;
                channels = Some(count as u16);
            }
            _ => {} // No multi-monitor, network autodetect or multitransport.
        }
    }
    check(security)?;
    Ok(Settings {
        depth: depth.ok_or_else(invalid)?,
        channels: channels.unwrap_or(0),
        domain,
    })
}

fn tlv(tag: u8, body: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() < 256 {
        out.extend([0x81, body.len() as u8]);
    } else {
        out.push(0x82);
        out.extend((body.len() as u16).to_be_bytes());
    }
    out.extend(body);
}

pub(super) fn response(requested: u32, settings: Settings, out: &mut Vec<u8>) -> io::Result<()> {
    let mut params = Vec::new();
    for n in settings.domain {
        let [h, l] = n.to_be_bytes();
        match n {
            0..=127 => tlv(2, &[l], &mut params),
            128..=32767 => tlv(2, &[h, l], &mut params),
            _ => tlv(2, &[0, h, l], &mut params),
        }
    }
    let mut blocks = Vec::new();
    // SC_CORE, RDP 5+ with a copy of the original protocol offer.
    blocks.extend([1, 0x0c, 12, 0, 4, 0, 8, 0]);
    blocks.extend(requested.to_le_bytes());
    // SC_NET. Join requested static channel IDs but expose no services.
    let n = settings.channels;
    blocks.extend([3, 0x0c]);
    blocks.extend((8 + 2 * (n + n % 2)).to_le_bytes());
    blocks.extend(GLOBAL.to_le_bytes());
    blocks.extend(n.to_le_bytes());
    for i in 1..=n {
        blocks.extend((GLOBAL + i).to_le_bytes());
    }
    if n % 2 != 0 {
        blocks.extend([0; 2]);
    }
    // SC_SECURITY. TLS already protects the connection.
    blocks.extend([2, 0x0c, 12, 0]);
    blocks.extend([0; 8]);
    let mut conf = vec![0x14];
    conf.extend(SERVER.per_offset().to_be_bytes());
    conf.extend([1, 1, 0, 1, 0xc0, 0]);
    conf.extend(b"McDn");
    wire::per_length(&mut conf, blocks.len());
    conf.extend(blocks);
    let mut gcc = GCC_OID.to_vec();
    wire::per_length(&mut gcc, conf.len());
    gcc.extend(conf);
    let mut body = vec![10, 1, 0, 2, 1, 0]; // success, calledConnectId 0
    tlv(0x30, &params, &mut body);
    tlv(4, &gcc, &mut body);
    let mut response = vec![0x7f];
    tlv(0x66, &body, &mut response);
    wire::tpkt(out, &response)
}
