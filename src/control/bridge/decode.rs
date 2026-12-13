//! Command decoder shared by the guest and launcher protocol tests.
use super::protocol::{CHUNK, Command, MAX_ARGS, Size, fixed, invalid, valid_args};
use std::io;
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

pub(crate) fn decode(tag: u8, stream: u64, payload: &[u8]) -> io::Result<Command> {
    Ok(match tag {
        8 if payload.is_empty() => Command::Inspect { stream },
        1 | 2 => {
            let (tty, args) = if tag == 2 {
                let (size, args) = payload.split_at_checked(4).ok_or_else(invalid)?;
                (Some(Size::parse(size)?), args)
            } else {
                (None, payload)
            };
            let args = args.strip_suffix(&[0]).ok_or_else(invalid)?;
            let argv: Vec<_> = args
                .split(|b| *b == 0)
                .take(MAX_ARGS + 1)
                .map(<[u8]>::to_vec)
                .collect();
            if !valid_args(&argv) {
                return Err(invalid());
            }
            Command::Exec { stream, argv, tty }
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
