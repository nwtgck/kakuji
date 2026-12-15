//! The Control subset of RFC 8949. Keep progress across reads of a CBOR
//! sequence (RFC 8742), even when the next byte ends an indefinite item.

#[derive(Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Unsigned(u64),
    Negative(i64),
    Float(f64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    // Retain duplicate keys for the schema to reject. Never turn an
    // ambiguous request into a valid one by overwriting earlier fields.
    Map(Vec<(Value, Value)>),
}

#[derive(Debug, thiserror::Error)]
pub enum CborError {
    #[error("Invalid or unsupported CBOR item")]
    Encoding,
    #[error("CBOR nesting or item count exceeds the Control limit")]
    Limit,
}

use CborError::{Encoding, Limit};

enum Container {
    Array(Option<u64>, Vec<Value>),
    Map(Option<u64>, Vec<(Value, Value)>, Option<Value>),
    Bytes(Vec<u8>),
    Text(String),
}

impl Container {
    fn complete(&self) -> bool {
        matches!(self, Self::Array(Some(0), _) | Self::Map(Some(0), _, None))
    }

    fn finish(self) -> Result<Value, CborError> {
        match self {
            Self::Array(None | Some(0), items) => Ok(Value::Array(items)),
            Self::Map(None | Some(0), fields, None) => Ok(Value::Map(fields)),
            Self::Bytes(bytes) => Ok(Value::Bytes(bytes)),
            Self::Text(text) => Ok(Value::Text(text)),
            Self::Array(..) | Self::Map(..) => Err(Encoding),
        }
    }
}

#[derive(Default)]
pub struct Decoder {
    position: usize,
    stack: Vec<Container>,
    items: usize,
}

// Never reserve storage based on a length from the wire. The caller caps
// bytes, and this second limit bounds the expansion of tiny nested values.
const MAX_ITEMS: usize = 16 * 1024;
const MAX_DEPTH: usize = 16;

// A header and its immediate payload. Arrays and maps only consume
// their header here. The stack tracks their children across reads.
struct Item<'a> {
    major: u8,
    info: u8,
    arg: u64,
    body: &'a [u8],
    size: usize,
}

fn item(first: u8, rest: &[u8]) -> Result<Option<Item<'_>>, CborError> {
    let major = first >> 5;
    let info = first & 31;
    let mut head = 1;
    let arg = match info {
        0..=23 => u64::from(info),
        24..=27 => {
            let n = 1 << (info - 24);
            head += n;
            let Some(data) = rest.get(1..head) else {
                return Ok(None);
            };
            let mut bytes = [0; 8];
            bytes[8 - n..].copy_from_slice(data);
            u64::from_be_bytes(bytes)
        }
        31 if (2..=5).contains(&major) => 0,
        _ => return Err(Encoding),
    };
    let definite = info != 31;
    let body = if definite && matches!(major, 2 | 3) {
        // A length larger than usize::MAX is necessarily incomplete.
        let Some(bytes) = usize::try_from(arg)
            .ok()
            .and_then(|n| rest[head..].get(..n))
        else {
            return Ok(None);
        };
        bytes
    } else {
        &[][..]
    };
    Ok(Some(Item {
        major,
        info,
        arg,
        body,
        size: head + body.len(),
    }))
}

impl Decoder {
    // Supply the same unconsumed prefix plus any new bytes until an item
    // completes. A structural error leaves no reliable boundary to resume at.
    pub fn next(&mut self, input: &[u8]) -> Result<Option<(Value, usize)>, CborError> {
        loop {
            let rest = input.get(self.position..).ok_or(Encoding)?;
            let Some(&first) = rest.first() else {
                return Ok(None);
            };
            let value = if first == 0xff {
                self.position += 1;
                self.stack.pop().ok_or(Encoding)?.finish()?
            } else {
                let Some(Item {
                    major,
                    info,
                    arg,
                    body,
                    size,
                }) = item(first, rest)?
                else {
                    return Ok(None);
                };
                let definite = info != 31;
                let chunk = matches!(
                    self.stack.last(),
                    Some(Container::Bytes(_) | Container::Text(_))
                );
                if chunk && (!definite || !matches!(major, 2 | 3)) {
                    return Err(Encoding);
                }
                if !chunk {
                    self.items += 1;
                    if self.items > MAX_ITEMS {
                        return Err(Limit);
                    }
                }
                let start = self.position;
                self.position += size;
                match major {
                    0 => Value::Unsigned(arg),
                    1 => Value::Negative(!i64::try_from(arg).map_err(|_| Encoding)?),
                    2 if definite => match self.stack.last_mut() {
                        Some(Container::Bytes(bytes)) => {
                            bytes.extend_from_slice(body);
                            continue;
                        }
                        Some(Container::Text(_)) => return Err(Encoding),
                        _ => Value::Bytes(body.to_vec()),
                    },
                    3 if definite => {
                        let text = std::str::from_utf8(body).map_err(|_| Encoding)?;
                        match self.stack.last_mut() {
                            Some(Container::Text(s)) => {
                                s.push_str(text);
                                continue;
                            }
                            Some(Container::Bytes(_)) => return Err(Encoding),
                            _ => Value::Text(text.to_owned()),
                        }
                    }
                    2..=5 => {
                        if self.stack.len() >= MAX_DEPTH {
                            return Err(Limit);
                        }
                        let len = definite.then_some(arg);
                        let container = match major {
                            2 => Container::Bytes(Vec::new()),
                            3 => Container::Text(String::new()),
                            4 => Container::Array(len, Vec::new()),
                            _ => Container::Map(len, Vec::new(), None),
                        };
                        if !container.complete() {
                            self.stack.push(container);
                            continue;
                        }
                        container.finish()?
                    }
                    // The optional self-described CBOR tag is only a prefix.
                    6 if start == 0 && arg == 55799 => continue,
                    7 => match info {
                        20 | 21 => Value::Bool(info == 21),
                        22 => Value::Null,
                        25..=27 => {
                            let number = match info {
                                25 => half(arg as u16),
                                26 => f64::from(f32::from_bits(arg as u32)),
                                _ => f64::from_bits(arg),
                            };
                            if !number.is_finite() {
                                return Err(Encoding);
                            }
                            Value::Float(number)
                        }
                        _ => return Err(Encoding),
                    },
                    _ => return Err(Encoding),
                }
            };
            if let Some(value) = self.accept(value)? {
                self.items = 0;
                return Ok(Some((value, std::mem::take(&mut self.position))));
            }
        }
    }

    // A completed item may finish any number of enclosing arrays or maps.
    fn accept(&mut self, mut value: Value) -> Result<Option<Value>, CborError> {
        while let Some(parent) = self.stack.last_mut() {
            let remaining = match parent {
                Container::Array(len, items) => {
                    items.push(value);
                    len
                }
                Container::Map(len, fields, key) => {
                    let Some(k) = key.take() else {
                        *key = Some(value);
                        return Ok(None);
                    };
                    fields.push((k, value));
                    len
                }
                Container::Bytes(_) | Container::Text(_) => return Err(Encoding),
            };
            let Some(count) = remaining else {
                return Ok(None);
            };
            *count -= 1;
            if *count != 0 {
                return Ok(None);
            }
            value = self.stack.pop().ok_or(Encoding)?.finish()?;
        }
        Ok(Some(value))
    }
}

// JSON event records can carry finite numbers encoded at any CBOR precision.
fn half(bits: u16) -> f64 {
    let sign = if bits >> 15 == 0 { 1.0 } else { -1.0 };
    let fraction = f64::from(bits & 1023);
    match (bits >> 10) & 31 {
        0 => sign * fraction * 2f64.powi(-24),
        31 => f64::NAN,
        exponent => sign * (1024.0 + fraction) * 2f64.powi(i32::from(exponent) - 25),
    }
}
