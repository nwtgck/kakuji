//! Command decoder shared by the guest and launcher protocol tests.
use super::protocol::{
    CHUNK, Command, ExecOptions, MAX_ARGS, NetworkQuery, Size, WorkerToken, fixed, invalid,
};
use std::io;
use std::net::IpAddr;

fn network_query(data: &[u8]) -> io::Result<NetworkQuery> {
    let (family, ipproto, mut addresses) = match data {
        [1] => return Ok(NetworkQuery::Interfaces),
        [3] => return Ok(NetworkQuery::Routes),
        [2, family @ (4 | 6), ipproto, rest @ ..] => (*family, *ipproto, rest),
        _ => return Err(invalid()),
    };
    let address = |bytes: &mut &[u8]| -> io::Result<IpAddr> {
        if family == 4 {
            Ok(IpAddr::from(fixed::<4>(
                bytes.split_off(..4).ok_or_else(invalid)?,
            )?))
        } else {
            Ok(IpAddr::from(fixed::<16>(
                bytes.split_off(..16).ok_or_else(invalid)?,
            )?))
        }
    };
    let destination = address(&mut addresses)?;
    let source = match addresses.split_off_first() {
        Some(0) => None,
        Some(1) => Some(address(&mut addresses)?),
        _ => return Err(invalid()),
    };
    if addresses.len() > 15 || addresses.contains(&0) {
        return Err(invalid());
    }
    Ok(NetworkQuery::Route {
        destination,
        source,
        iif: (!addresses.is_empty()).then(|| addresses.to_vec()),
        ipproto: (ipproto != 0).then_some(ipproto),
    })
}
impl Size {
    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let [a, b, c, d] = fixed(bytes)?;
        let size = Self {
            rows: u16::from_le_bytes([a, b]),
            cols: u16::from_le_bytes([c, d]),
        };
        if size.rows == 0 || size.cols == 0 {
            return Err(invalid());
        }
        Ok(size)
    }
}

pub(crate) fn decode(tag: u8, stream: WorkerToken, payload: &[u8]) -> io::Result<Command> {
    Ok(match tag {
        10 if stream != WorkerToken::PRIMARY => Command::Network {
            stream,
            query: network_query(payload)?,
        },
        9 if stream == WorkerToken::PRIMARY && matches!(payload, [0 | 1]) => Command::StopPrimary {
            force: payload == [1],
        },
        8 if payload.is_empty() => Command::Inspect { stream },
        1 | 2 => {
            let (tty, args) = if tag == 2 {
                let (size, args) = payload.split_at_checked(4).ok_or_else(invalid)?;
                (Some(Size::parse(size)?), args)
            } else {
                (None, payload)
            };
            let args = args.strip_suffix(&[0]).ok_or_else(invalid)?;
            let mut fields = args.split(|b| *b == 0);
            let mut options = ExecOptions::default();
            let mut text =
                || std::str::from_utf8(fields.next().ok_or_else(invalid)?).map_err(|_| invalid());
            let cwd = text()?;
            if !cwd.is_empty() {
                options.cwd = Some(cwd.to_owned());
            }
            loop {
                let entry = text()?;
                if entry.is_empty() {
                    break;
                }
                let (key, value) = entry.split_once('=').ok_or_else(invalid)?;
                if options.env.len() == MAX_ARGS
                    || options
                        .env
                        .insert(key.to_owned(), value.to_owned())
                        .is_some()
                {
                    return Err(invalid());
                }
            }
            let argv: Vec<_> = fields.take(MAX_ARGS + 1).map(<[u8]>::to_vec).collect();
            if !options.valid(&argv) {
                return Err(invalid());
            }
            Command::Exec {
                stream,
                argv,
                tty,
                options,
            }
        }
        3 if payload.len() <= CHUNK => Command::Data {
            stream,
            bytes: payload.to_vec(),
        },
        4 if payload.is_empty() => Command::Eof { stream },
        5 if payload.is_empty() => Command::Cancel { stream },
        6 => Command::Resize {
            stream,
            size: Size::parse(payload)?,
        },
        7 => Command::Credit {
            stream,
            bytes: u32::from_le_bytes(fixed(payload)?),
        },
        _ => return Err(invalid()),
    })
}
