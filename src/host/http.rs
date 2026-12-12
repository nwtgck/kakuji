// One HTTP/1.1 request per accepted socket. The caller owns the listener,
// concurrency limit, endpoint policy and application routing.
mod request;
mod socket;
#[cfg(test)]
mod test;

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, Read as _, Write};
use std::sync::{Arc, atomic::AtomicBool};
use std::time::Instant;

pub(crate) use request::Body;
use socket::Socket;

pub(crate) struct Request {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) content_length: Option<u64>,
    pub(crate) chunked: bool,
    headers: BTreeMap<String, String>,
}

impl Request {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

enum State {
    Ready,
    Headers {
        length: u64,
        chunked: bool,
        expect_continue: bool,
    },
    Body,
    Responded,
}

pub(crate) struct Connection {
    reader: BufReader<Socket>,
    state: State,
    head: bool,
}

impl Connection {
    pub(crate) fn new(file: File, stop: Arc<AtomicBool>) -> io::Result<Self> {
        Ok(Self {
            reader: BufReader::new(Socket::new(file, stop)?),
            state: State::Ready,
            head: false,
        })
    }

    pub(crate) fn request(&mut self) -> io::Result<Request> {
        if !matches!(self.state, State::Ready) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let socket = self.reader.get_mut();
        socket.header_deadline = Some(Instant::now() + socket.timeout);
        let result = request::parse(&mut self.reader);
        self.reader.get_mut().header_deadline = None;
        let request = match result {
            Ok(request) => request,
            Err(error) => {
                let code = match error.kind() {
                    io::ErrorKind::TimedOut => 408,
                    io::ErrorKind::FileTooLarge => 431,
                    io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => 400,
                    _ => return Err(error),
                };
                let _ = self.respond(code, "text/plain", b"");
                return Err(error);
            }
        };
        self.head = request.method == "HEAD";
        let expect = request.header("expect");
        if expect.is_some_and(|value| !value.eq_ignore_ascii_case("100-continue")) {
            let _ = self.respond(417, "text/plain", b"");
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unsupported HTTP expectation",
            ));
        }
        self.state = State::Headers {
            length: request.content_length.unwrap_or(0),
            chunked: request.chunked,
            expect_continue: expect.is_some(),
        };
        Ok(request)
    }

    /// Validate application policy before reading the first byte of a body.
    /// The limit is the combined payload length across all chunks.
    pub(crate) fn body(&mut self, limit: u64) -> io::Result<Body<'_>> {
        let State::Headers {
            length,
            chunked,
            expect_continue,
        } = self.state
        else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        self.state = State::Body;
        if length > limit {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        if expect_continue && (length > 0 || chunked) {
            self.reader
                .get_mut()
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        }
        Ok(Body::new(&mut self.reader, length, chunked, limit))
    }

    pub(crate) fn read_body(&mut self, limit: usize) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.body(limit as u64)?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// After reading the request, treat input EOF (including a half-close) as
    /// a cancellation hint for long-lived streams.
    pub(crate) fn disconnected(&self) -> io::Result<bool> {
        self.reader.get_ref().disconnected()
    }

    fn begin(
        &mut self,
        status: u16,
        content_type: &str,
        length: Option<usize>,
    ) -> io::Result<&mut Socket> {
        if matches!(self.state, State::Responded)
            || !content_type.bytes().all(|b| (b' '..=b'~').contains(&b))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let reason = match status {
            200 => "OK",
            201 => "Created",
            202 => "Accepted",
            204 => "No Content",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            406 => "Not Acceptable",
            408 => "Request Timeout",
            409 => "Conflict",
            410 => "Gone",
            411 => "Length Required",
            413 => "Content Too Large",
            415 => "Unsupported Media Type",
            417 => "Expectation Failed",
            422 => "Unprocessable Content",
            429 => "Too Many Requests",
            431 => "Request Header Fields Too Large",
            500 => "Internal Server Error",
            501 => "Not Implemented",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            200..=599 => "",
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        };
        let framing = match (status, length) {
            (204, Some(0)) => String::new(),
            (204, _) => return Err(io::ErrorKind::InvalidInput.into()),
            (_, Some(n)) => format!("Content-Length: {n}\r\n"),
            (_, None) => "Transfer-Encoding: chunked\r\n".into(),
        };
        let head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\n{framing}\
             Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
             Referrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\n\r\n"
        );
        self.state = State::Responded;
        let socket = self.reader.get_mut();
        socket.write_all(head.as_bytes())?;
        Ok(socket)
    }

    pub(crate) fn respond(
        &mut self,
        status: u16,
        content_type: &str,
        bytes: &[u8],
    ) -> io::Result<()> {
        let head = self.head;
        let socket = self.begin(status, content_type, Some(bytes.len()))?;
        if !head {
            socket.write_all(bytes)?
        }
        Ok(())
    }

    pub(crate) fn stream(&mut self, status: u16, content_type: &str) -> io::Result<Stream<'_>> {
        if self.head {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let socket = self.begin(status, content_type, None)?;
        Ok(Stream { socket })
    }
}

/// Each nonempty write is immediately sent as an HTTP chunk. Only a successful
/// handler calls finish. Dropping the stream leaves an interrupted transfer.
pub(crate) struct Stream<'a> {
    socket: &'a mut Socket,
}
impl Stream<'_> {
    pub(crate) fn disconnected(&self) -> io::Result<bool> {
        self.socket.disconnected()
    }
    pub(crate) fn finish(self) -> io::Result<()> {
        self.socket.write_all(b"0\r\n\r\n")
    }
}

impl Write for Stream<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        // Two hex digits per byte of usize, followed by CRLF.
        const HEADER_SIZE: usize = size_of::<usize>() * 2 + 2;
        let mut header = [0; HEADER_SIZE];
        let mut buf = &mut header[..];
        write!(buf, "{:x}\r\n", bytes.len())?;
        let length = HEADER_SIZE - buf.len();
        self.socket
            .write_parts([&header[..length], bytes, b"\r\n"])?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}
