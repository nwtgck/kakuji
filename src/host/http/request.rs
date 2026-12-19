use std::collections::BTreeMap;
use std::io::{self, BufRead as _, BufReader, Read as _};

use super::Request;
use super::socket::Socket;

const MAX_HEADER: usize = 16 * 1024;
const MAX_FIELDS: usize = 64;
const MAX_CHUNK_LINE: usize = 1024;

fn malformed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Malformed HTTP request")
}

fn too_large() -> io::Error {
    io::Error::new(
        io::ErrorKind::FileTooLarge,
        "HTTP request exceeds size limit",
    )
}

fn read_line(reader: &mut BufReader<Socket>, out: &mut Vec<u8>, limit: usize) -> io::Result<usize> {
    let n = reader
        .take((limit - out.len() + 1) as u64)
        .read_until(b'\n', out)?;
    if out.len() > limit {
        return Err(too_large());
    }
    if n == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    if n < 2 || !out.ends_with(b"\r\n") {
        return Err(malformed());
    }
    Ok(n)
}

fn read_fields(reader: &mut BufReader<Socket>) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    while read_line(reader, &mut buf, MAX_HEADER)? != 2 {}
    Ok(buf)
}

pub(super) fn parse(reader: &mut BufReader<Socket>) -> io::Result<Request> {
    let input = read_fields(reader)?;
    let mut fields = [httparse::EMPTY_HEADER; MAX_FIELDS];
    let mut request = httparse::Request::new(&mut fields);
    match request.parse(&input) {
        Ok(httparse::Status::Complete(n)) if n == input.len() && request.version == Some(1) => {}
        Err(httparse::Error::TooManyHeaders) => return Err(too_large()),
        _ => return Err(malformed()),
    }
    let method = request.method.ok_or_else(malformed)?.to_owned();
    let path = request
        .path
        .filter(|target| target.starts_with('/') && !target.contains('#'))
        .ok_or_else(malformed)?
        .to_owned();
    let mut headers = BTreeMap::new();
    for field in request.headers {
        if !field.value.is_ascii() {
            return Err(malformed());
        }
        let value = std::str::from_utf8(field.value).map_err(|_| malformed())?;
        if headers
            .insert(field.name.to_ascii_lowercase(), value.to_owned())
            .is_some()
        {
            return Err(malformed());
        }
    }
    if headers.get("host").is_none_or(|host| host.is_empty()) {
        return Err(malformed());
    }
    let content_length = headers
        .get("content-length")
        .map(|s| {
            if !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(malformed());
            }
            s.parse::<u64>().map_err(|_| malformed())
        })
        .transpose()?;
    let chunked = if let Some(encoding) = headers.get("transfer-encoding") {
        if content_length.is_some() || !encoding.eq_ignore_ascii_case("chunked") {
            return Err(malformed());
        }
        true
    } else {
        false
    };
    Ok(Request {
        method,
        path,
        headers,
        content_length,
        chunked,
    })
}

pub(crate) struct Body<'a> {
    reader: &'a mut BufReader<Socket>,
    remaining: u64,
    chunked: bool,
    separator: bool,
    limit: u64,
    line: Vec<u8>,
}

impl<'a> Body<'a> {
    pub(super) fn new(
        reader: &'a mut BufReader<Socket>,
        length: u64,
        chunked: bool,
        limit: u64,
    ) -> Self {
        Self {
            reader,
            remaining: length,
            chunked,
            separator: false,
            limit,
            line: Vec::new(),
        }
    }

    fn next_chunk(&mut self) -> io::Result<()> {
        if self.separator {
            let mut terminator = [0; 2];
            self.reader.read_exact(&mut terminator)?;
            if terminator != *b"\r\n" {
                return Err(malformed());
            }
        }
        self.line.clear();
        read_line(self.reader, &mut self.line, MAX_CHUNK_LINE)?;
        if !self.line[0].is_ascii_hexdigit() {
            return Err(malformed());
        }
        let Ok(httparse::Status::Complete((_, length))) = httparse::parse_chunk_size(&self.line)
        else {
            return Err(malformed());
        };
        if length > self.limit {
            return Err(too_large());
        }
        self.limit -= length;
        self.remaining = length;
        self.separator = true;
        if length == 0 {
            // Consume the trailer section without merging fields into the request.
            let trailers = read_fields(self.reader)?;
            let mut fields = [httparse::EMPTY_HEADER; MAX_FIELDS];
            match httparse::parse_headers(&trailers, &mut fields) {
                Ok(httparse::Status::Complete((n, _))) if n == trailers.len() => {}
                _ => return Err(malformed()),
            }
            self.chunked = false;
        }
        Ok(())
    }
}

impl std::io::Read for Body<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.chunked && self.remaining == 0 {
            self.next_chunk()?
        }
        if self.remaining == 0 {
            return Ok(0);
        }
        let want = self.remaining.min(out.len() as u64) as usize;
        let n = self.reader.read(&mut out[..want])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}
