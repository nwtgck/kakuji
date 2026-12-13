use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread;
use std::time::Duration;

use super::Connection;

const WAIT: Duration = Duration::from_secs(3);

fn pair() -> io::Result<(Connection, UnixStream)> {
    let (server, client) = UnixStream::pair()?;
    client.set_read_timeout(Some(WAIT))?;
    client.set_write_timeout(Some(WAIT))?;
    let c = Connection::new(OwnedFd::from(server).into(), Arc::default())?;
    Ok((c, client))
}

fn response(mut client: impl io::Read) -> io::Result<String> {
    let mut output = String::new();
    client.read_to_string(&mut output)?;
    Ok(output)
}

#[test]
fn tcp_request_and_response_have_independent_lengths() -> io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let mut client = TcpStream::connect(listener.local_addr()?)?;
    client.set_read_timeout(Some(WAIT))?;
    client.write_all(
        b"POST /submit?q=1 HTTP/1.1\r\nhost: localhost\r\nContent-Length: 4\r\n\r\n\xFF\0a\n",
    )?;
    let mut connection =
        Connection::new(OwnedFd::from(listener.accept()?.0).into(), Arc::default())?;
    let req = connection.request()?;
    assert_eq!(req.method, "POST");
    assert_eq!(req.path, "/submit?q=1");
    assert_eq!(req.header("HOST"), Some("localhost"));
    assert_eq!(req.content_length, Some(4));
    assert!(!req.chunked);
    assert_eq!(connection.read_body(4)?, b"\xFF\0a\n");
    assert!(connection.read_body(4).is_err());
    assert!(connection.request().is_err());
    connection.respond(200, "application/json", b"{}")?;
    assert!(connection.respond(200, "text/plain", b"again").is_err());
    drop(connection);
    let text = response(client)?;
    assert!(
        text.starts_with(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n"
        )
    );
    assert!(text.contains("\r\nConnection: close\r\n"));
    assert!(text.ends_with("\r\n\r\n{}"));
    Ok(())
}

#[test]
fn chunked_upload_and_download_stream_before_eof() -> io::Result<()> {
    let (mut connection, mut client) = pair()?;
    client.write_all(b"POST /data HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n")?;
    assert!(connection.request()?.chunked);
    let mut input = connection.body(5)?;
    let mut interim = [0; 25];
    client.read_exact(&mut interim)?;
    assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
    client.write_all(b"2;name=first\r\n\0\xff")?;
    let mut first = [0; 2];
    input.read_exact(&mut first)?;
    assert_eq!(first, [0, 255]);
    client.write_all(b"\r\n3\r\nxyz\r\n0\r\nX-Extra: value\r\n\r\n")?;
    let mut rest = Vec::new();
    input.read_to_end(&mut rest)?;
    assert_eq!(rest, b"xyz");
    assert_eq!(input.read(&mut first)?, 0);

    let mut stream = connection.stream(200, "application/octet-stream")?;
    assert!(!stream.disconnected()?);
    stream.write_all(&first)?;
    let mut reader = BufReader::new(client);
    let mut headers = String::new();
    while !headers.ends_with("\r\n\r\n") {
        assert_ne!(reader.read_line(&mut headers)?, 0);
    }
    assert!(headers.contains("\r\nTransfer-Encoding: chunked\r\n"));
    let mut encoded = [0; 7];
    reader.read_exact(&mut encoded)?;
    assert_eq!(&encoded, b"2\r\n\0\xff\r\n");
    stream.write_all(b"")?;
    stream.write_all(b"x")?;
    stream.finish()?;
    drop(connection);
    assert_eq!(response(reader)?, "1\r\nx\r\n0\r\n\r\n");
    Ok(())
}

#[test]
fn large_chunk_survives_partial_writes() -> io::Result<()> {
    let (mut c, mut client) = pair()?;
    client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
    c.request()?;
    let handle = thread::spawn(move || {
        let mut stream = c.stream(200, "application/octet-stream")?;
        stream.write_all(&vec![0xab; 2 * 1024 * 1024])?;
        stream.finish()
    });
    let mut output = Vec::new();
    client.read_to_end(&mut output)?;
    handle.join().expect("response thread panicked")?;
    let header_end = output.windows(4).position(|s| s == b"\r\n\r\n").unwrap() + 4;
    let data = output[header_end..].strip_prefix(b"200000\r\n").unwrap();
    let bytes = data.strip_suffix(b"\r\n0\r\n\r\n").unwrap();
    assert_eq!(bytes.len(), 2 * 1024 * 1024);
    assert!(bytes.iter().all(|&byte| byte == 0xab));
    Ok(())
}

#[test]
fn interrupted_response_has_no_chunk_terminator() -> io::Result<()> {
    let (mut c, mut client) = pair()?;
    client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
    c.request()?;
    c.stream(200, "text/plain")?.write_all(b"hi")?;
    drop(c);
    assert!(response(client)?.ends_with("\r\n\r\n2\r\nhi\r\n"));
    Ok(())
}

#[test]
fn head_and_no_content_suppress_payloads() -> io::Result<()> {
    for (method, status, data) in [("HEAD", 200, "test"), ("POST", 204, "")] {
        let (mut c, mut client) = pair()?;
        write!(client, "{method} / HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
        c.request()?;
        c.respond(status, "text/plain", data.as_bytes())?;
        drop(c);
        let text = response(client)?;
        assert!(text.ends_with("\r\n\r\n"));
        assert_eq!(text.contains("Content-Length:"), status != 204);
    }
    Ok(())
}

#[test]
fn rejects_ambiguous_or_unsupported_request_framing() -> io::Result<()> {
    for (fields, status) in [
        ("Content-Length: 1\r\nTransfer-Encoding: chunked", 400),
        ("Content-Length: 1\r\ncontent-length: 1", 400),
        ("Host: localhost", 400),
        ("Transfer-Encoding: gzip", 400),
        ("Content-Length: +1", 400),
        ("Content-Length: 18446744073709551616", 400),
        ("Expect: unsupported", 417),
    ] {
        let (mut c, mut client) = pair()?;
        write!(
            client,
            "POST / HTTP/1.1\r\nHost: localhost\r\n{fields}\r\n\r\n"
        )?;
        assert!(c.request().is_err());
        drop(c);
        assert!(response(client)?.starts_with(&format!("HTTP/1.1 {status} ")));
    }
    let (mut c, mut client) = pair()?;
    // The maximum header can exceed a local socket's send buffer.
    let reader = thread::spawn(move || {
        assert_eq!(
            c.request().err().unwrap().kind(),
            io::ErrorKind::FileTooLarge
        );
    });
    let mut request = b"POST / HTTP/1.1\r\nHost: localhost\r\nX-Long: ".to_vec();
    request.resize(16 * 1024 + 1, b'x');
    client.write_all(&request)?;
    let mut status = [0; 12];
    client.read_exact(&mut status)?;
    assert_eq!(&status, b"HTTP/1.1 431");
    reader.join().expect("request thread panicked");
    Ok(())
}

#[test]
fn incomplete_and_oversized_bodies_report_distinct_errors() -> io::Result<()> {
    use io::ErrorKind::{FileTooLarge, InvalidData, UnexpectedEof};
    for (header, data, kind) in [
        ("Content-Length: 5", "", FileTooLarge),
        ("Content-Length: 3", "a", UnexpectedEof),
        ("Transfer-Encoding: chunked", "3\r\na", UnexpectedEof),
        (
            "Transfer-Encoding: chunked",
            "3\r\nabc\r\n2\r\n",
            FileTooLarge,
        ),
        ("Transfer-Encoding: chunked", "1\r\naXY", InvalidData),
        ("Transfer-Encoding: chunked", "\r\n", InvalidData),
    ] {
        let (mut c, mut client) = pair()?;
        write!(
            client,
            "POST / HTTP/1.1\r\nHost: localhost\r\n{header}\r\n\r\n{data}"
        )?;
        client.shutdown(Shutdown::Write)?;
        c.request()?;
        assert_eq!(c.read_body(4).unwrap_err().kind(), kind);
    }
    Ok(())
}

#[test]
fn rejects_large_body_before_sending_continue() -> io::Result<()> {
    let (mut c, mut client) = pair()?;
    client.write_all(
        b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n",
    )?;
    c.request()?;
    assert_eq!(
        c.read_body(4).unwrap_err().kind(),
        io::ErrorKind::FileTooLarge
    );
    c.respond(413, "text/plain", b"")?;
    drop(c);
    assert!(response(client)?.starts_with("HTTP/1.1 413 "));
    Ok(())
}

#[test]
fn idle_body_reports_timeout_to_handler() -> io::Result<()> {
    let (mut c, mut client) = pair()?;
    client.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\nx")?;
    c.request()?;
    c.reader.get_mut().timeout = Duration::from_millis(75);
    assert_eq!(c.read_body(2).unwrap_err().kind(), io::ErrorKind::TimedOut);
    c.respond(408, "text/plain", b"")?;
    drop(c);
    assert!(response(client)?.starts_with("HTTP/1.1 408 "));
    Ok(())
}

#[test]
fn idle_header_read_times_out_and_thread_exits() -> anyhow::Result<()> {
    let (mut c, mut client) = pair()?;
    client.write_all(b"GET / HTTP/1.1\r\n")?;
    c.reader.get_mut().timeout = Duration::from_millis(75);
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || tx.send(c.request().err().map(|error| error.kind())));
    assert_eq!(rx.recv_timeout(WAIT)?, Some(io::ErrorKind::TimedOut));
    handle.join().expect("request thread panicked")?;
    assert!(response(client)?.starts_with("HTTP/1.1 408 "));
    Ok(())
}

#[test]
fn unix_request_eof_keeps_the_response_open() -> io::Result<()> {
    let (mut c, mut client) = pair()?;
    client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
    client.shutdown(Shutdown::Write)?;
    c.request()?;
    assert!(!c.disconnected()?);
    let mut stream = c.stream(200, "text/plain")?;
    assert!(!stream.disconnected()?);
    stream.write_all(b"hi")?;
    stream.finish()?;
    drop(c);
    assert!(response(client)?.ends_with("\r\n\r\n2\r\nhi\r\n0\r\n\r\n"));
    Ok(())
}

#[test]
fn peer_close_wakes_body_reader_and_is_detected_by_writer() -> anyhow::Result<()> {
    let (mut c, mut client) = pair()?;
    client.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\nx")?;
    c.request()?;
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || tx.send(c.read_body(2).unwrap_err().kind()));
    drop(client);
    assert_eq!(rx.recv_timeout(WAIT)?, io::ErrorKind::UnexpectedEof);
    handle.join().expect("request thread panicked")?;

    let (mut c, mut client) = pair()?;
    client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
    c.request()?;
    assert!(!c.disconnected()?);
    let mut stream = c.stream(200, "text/plain")?;
    drop(client);
    assert!(stream.disconnected()?);
    assert!(stream.write_all(b"closed").is_err());
    Ok(())
}

#[test]
fn stop_interrupts_idle_reads_and_blocked_writes() -> anyhow::Result<()> {
    for writing in [false, true] {
        let (server, mut client) = UnixStream::pair()?;
        client.write_all(b"GET / HTTP/1.1\r\n")?;
        if writing {
            client.write_all(b"Host: localhost\r\n\r\n")?;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let mut c = Connection::new(OwnedFd::from(server).into(), stop.clone())?;
        if writing {
            c.request()?;
        }
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let error = if writing {
                c.respond(200, "application/octet-stream", &vec![0; 2 * 1024 * 1024])
                    .unwrap_err()
            } else {
                c.request().err().unwrap()
            };
            tx.send(error.kind())
        });
        thread::sleep(Duration::from_millis(30));
        stop.store(true, Ordering::Relaxed);
        assert_eq!(rx.recv_timeout(WAIT)?, io::ErrorKind::ConnectionAborted);
        handle.join().expect("request thread panicked")?;
        drop(client);
    }
    Ok(())
}

#[test]
fn shutdown_finishes_immediately_writable_chunks() -> io::Result<()> {
    let (server, mut client) = UnixStream::pair()?;
    client.set_read_timeout(Some(WAIT))?;
    client.write_all(b"POST /exec HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
    let stop = Arc::new(AtomicBool::new(false));
    let mut conn = Connection::new(OwnedFd::from(server).into(), stop.clone())?;
    conn.request()?;
    let mut stream = conn.stream(200, "application/x-ndjson")?;
    stop.store(true, Ordering::Release);
    stream.write_all(b"last\n")?;
    stream.finish()?;
    drop(conn);
    assert!(response(client)?.ends_with("5\r\nlast\n\r\n0\r\n\r\n"));
    Ok(())
}
