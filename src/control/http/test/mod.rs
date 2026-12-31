use super::*;
use crate::control::bridge::{Command, Event, WorkerToken};
use anyhow::Context as _;
use std::io::{BufRead, BufReader};
use std::net::{TcpListener, TcpStream};
use std::time::Instant;

const TOKEN: WorkerToken = WorkerToken::from_raw(7);

fn request(
    service: &mut Service,
    path: &str,
    headers: &str,
    data: &[u8],
) -> anyhow::Result<(Client, BufReader<UnixStream>)> {
    let (mut peer, file) = UnixStream::pair()?;
    peer.set_read_timeout(Some(Duration::from_secs(3)))?;
    let control = service.accept(File::from(OwnedFd::from(file)))?;
    write!(
        peer,
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n{headers}\r\n\r\n",
        data.len()
    )?;
    peer.write_all(data)?;
    Ok((control, BufReader::new(peer)))
}

fn command(client: &mut Client) -> anyhow::Result<Command> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut next = TOKEN;
    loop {
        client.read()?;
        client.process(&mut next)?;
        client.pump_input();
        if let Some(item) = client.pending.pop_front() {
            return Ok(item);
        }
        ensure!(
            !client.disconnected && Instant::now() < deadline,
            "Missing control command"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

fn status(reader: &mut impl BufRead) -> anyhow::Result<String> {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        ensure!(reader.read_line(&mut head)? != 0, "Missing HTTP headers");
    }
    Ok(head)
}

#[test]
fn unavailable_stream_table_returns_503_for_follow_up() -> anyhow::Result<()> {
    let mut service = Service::new(None);
    let shared = service.shared.clone();
    let result = std::panic::catch_unwind(|| {
        let _guard = shared.streams.lock().unwrap();
        panic!("Poison the stream table");
    });
    assert!(result.is_err());
    let (_client, mut response) = request(
        &mut service,
        "/exec/1/cancel",
        "Content-Type: application/json",
        b"",
    )?;
    assert!(status(&mut response)?.starts_with("HTTP/1.1 503 "));
    let (_client, mut response) = request(
        &mut service,
        "/unknown",
        "Content-Type: application/json",
        b"",
    )?;
    assert!(status(&mut response)?.starts_with("HTTP/1.1 404 "));
    Ok(())
}

fn frame(reader: &mut impl BufRead) -> anyhow::Result<serde_json::Value> {
    let mut count = String::new();
    reader.read_line(&mut count)?;
    let mut frame = vec![0; usize::from_str_radix(count.trim(), 16)?];
    reader.read_exact(&mut frame)?;
    let mut end = [0; 2];
    reader.read_exact(&mut end)?;
    assert_eq!(&end, b"\r\n");
    Ok(serde_json::from_slice(&frame)?)
}

fn tcp_exec(half_close: bool) -> anyhow::Result<(Service, Client, BufReader<TcpStream>)> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let address = listener.local_addr()?;
    let mut service = Service::new(Some(address));
    let mut peer = TcpStream::connect(address)?;
    peer.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut client = service.accept(File::from(OwnedFd::from(listener.accept()?.0)))?;
    let body = r#"{"argv":["sleep","1"]}"#;
    write!(
        peer,
        "POST /exec HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )?;
    if half_close {
        peer.shutdown(Shutdown::Write)?;
    }
    assert!(matches!(
        command(&mut client)?,
        Command::Exec { stream: TOKEN, .. }
    ));
    client.event(TOKEN, Event::Started { stream: TOKEN })?;
    client.write()?;
    let mut reader = BufReader::new(peer);
    assert!(status(&mut reader)?.starts_with("HTTP/1.1 200 "));
    assert!(frame(&mut reader)?["result"]["stream"].is_u64());
    assert_eq!(command(&mut client)?, Command::Eof { stream: TOKEN });
    Ok((service, client, reader))
}

fn released(service: &Service, client: &mut Client) -> anyhow::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !service.threads[0].is_finished() {
        ensure!(Instant::now() < deadline, "HTTP adapter did not exit");
        thread::sleep(Duration::from_millis(1));
    }
    assert!(service.shared.streams.lock().unwrap().is_empty());
    client.read()?;
    assert!(client.disconnected);
    Ok(())
}

#[test]
fn half_closed_tcp_request_receives_delayed_output_and_exit() -> anyhow::Result<()> {
    let (service, mut client, mut reader) = tcp_exec(true)?;
    // Wait through more than one idle check before the next guest output.
    thread::sleep(Duration::from_millis(300));
    for event in [
        Event::Data {
            stream: TOKEN,
            stderr: false,
            bytes: b"after\n".to_vec(),
        },
        Event::Eof {
            stream: TOKEN,
            stderr: false,
        },
        Event::Eof {
            stream: TOKEN,
            stderr: true,
        },
        Event::Exit {
            stream: TOKEN,
            code: 17,
            signal: None,
        },
    ] {
        client.event(TOKEN, event)?;
        client.write()?;
    }
    assert_eq!(frame(&mut reader)?["params"]["data"], "after\n");
    for fd in ["stdout", "stderr"] {
        let eof = frame(&mut reader)?;
        assert_eq!(eof["method"], "eof");
        assert_eq!(eof["params"]["fd"], fd);
    }
    let exit = frame(&mut reader)?;
    assert_eq!(exit["method"], "exit");
    assert_eq!(exit["params"]["code"], 17);
    let mut tail = Vec::new();
    reader.read_to_end(&mut tail)?;
    assert_eq!(tail, b"0\r\n\r\n");
    released(&service, &mut client)
}

#[test]
fn reset_tcp_client_releases_a_silent_execution() -> anyhow::Result<()> {
    let (service, mut client, reader) = tcp_exec(false)?;
    sockopt::set_socket_linger(reader.get_ref(), Some(Duration::ZERO))?;
    drop(reader);
    released(&service, &mut client)
}

#[test]
fn rejected_requests_do_not_start_commands() -> anyhow::Result<()> {
    let mut service = Service::new(None);
    for (headers, body, expected) in [
        ("Content-Type: text/plain", "{}", 415),
        (
            "Content-Type: application/json\r\nOrigin: https://other.invalid",
            "{}",
            403,
        ),
        (
            "Content-Type: application/json\r\nAccept: image/png",
            "{}",
            406,
        ),
        ("Content-Type: application/json", "{", 400),
        ("Content-Type: application/cbor", "", 400),
        ("Content-Type: application/json", r#"{"argv":[]}"#, 400),
        (
            "Content-Type: application/json",
            r#"{"argv":[{"base64":"!"}]}"#,
            400,
        ),
        (
            "Content-Type: application/json",
            r#"{"argv":["cat"],"stdin":false,"stdin":true}"#,
            400,
        ),
    ] {
        let (mut c, mut reader) = request(&mut service, "/exec", headers, body.as_bytes())?;
        assert!(status(&mut reader)?.starts_with(&format!("HTTP/1.1 {expected} ")));
        c.read()?;
        let mut next = WorkerToken::from_raw(1);
        assert!(!c.process(&mut next)?);
        assert!(c.pending.is_empty());
    }
    Ok(())
}

#[test]
fn closed_control_stream_before_a_response_returns_bad_gateway() -> anyhow::Result<()> {
    let mut service = Service::new(None);
    let (mut control, mut reader) = request(
        &mut service,
        "/exec",
        "Content-Type: application/json",
        br#"{"argv":["true"]}"#,
    )?;
    assert!(matches!(command(&mut control)?, Command::Exec { .. }));
    drop(control);
    assert!(status(&mut reader)?.starts_with("HTTP/1.1 502 "));
    Ok(())
}

#[test]
fn failed_continue_response_cancels_the_claimed_input() -> anyhow::Result<()> {
    let mut service = Service::new(None);
    let (mut control, mut reader) = request(
        &mut service,
        "/exec",
        "Content-Type: application/json",
        br#"{"argv":["cat"],"stdin":true}"#,
    )?;
    assert!(matches!(
        command(&mut control)?,
        Command::Exec { stream: TOKEN, .. }
    ));
    control.event(TOKEN, Event::Started { stream: TOKEN })?;
    control.write()?;
    assert!(status(&mut reader)?.starts_with("HTTP/1.1 200 "));
    let stream = frame(&mut reader)?["result"]["stream"]
        .as_u64()
        .context("Expected stream number")?;
    // The upload connection fails before it can receive 100 Continue.
    // The original /exec connection is still reading and needs a result.
    let (mut upload, file) = UnixStream::pair()?;
    upload.shutdown(Shutdown::Read)?;
    write!(
        upload,
        "POST /exec/{stream}/stdin HTTP/1.1\r\nHost: localhost\r\n\
         Content-Type: application/octet-stream\r\nExpect: 100-continue\r\n\
         Content-Length: 1\r\n\r\n"
    )?;
    let _client = service.accept(File::from(OwnedFd::from(file)))?;
    assert_eq!(command(&mut control)?, Command::Cancel { stream: TOKEN });
    Ok(())
}

#[test]
fn separate_http_requests_share_one_execution() -> anyhow::Result<()> {
    let mut service = Service::new(None);
    let (mut control, mut reader) = request(
        &mut service,
        "/exec",
        "Content-Type: application/json",
        br#"{"argv":["cat"],"stdin":true}"#,
    )?;
    assert!(matches!(
        command(&mut control)?,
        Command::Exec { stream: TOKEN, .. }
    ));
    control.event(TOKEN, Event::Started { stream: TOKEN })?;
    control.write()?;
    let head = status(&mut reader)?;
    assert!(head.starts_with("HTTP/1.1 200 ") && head.contains("application/x-ndjson"));
    let stream = frame(&mut reader)?["result"]["stream"]
        .as_u64()
        .context("Expected stream number")?;
    let input = format!("/exec/{stream}/stdin");
    for expected in [204, 409] {
        let (_client, mut response) = request(
            &mut service,
            &input,
            "Content-Type: application/octet-stream",
            b"a\0\xff",
        )?;
        assert!(status(&mut response)?.starts_with(&format!("HTTP/1.1 {expected} ")));
    }
    assert_eq!(
        command(&mut control)?,
        Command::Data {
            stream: TOKEN,
            bytes: b"a\0\xff".to_vec()
        }
    );
    assert_eq!(command(&mut control)?, Command::Eof { stream: TOKEN });
    let (_client, mut response) = request(
        &mut service,
        &format!("/exec/{stream}/cancel"),
        "Content-Type: application/json",
        b"",
    )?;
    assert!(status(&mut response)?.starts_with("HTTP/1.1 204 "));
    assert_eq!(command(&mut control)?, Command::Cancel { stream: TOKEN });
    Ok(())
}

#[test]
fn rejected_command_returns_its_http_slot_before_adapter_teardown() -> anyhow::Result<()> {
    let service = Service::new(None);
    let (worker, peer) = UnixStream::pair()?;
    let (client, file) = UnixStream::pair()?;
    let mut conn = Connection::new(File::from(OwnedFd::from(file)), Arc::default())?;
    let mut adapter = Adapter {
        shared: service.shared.clone(),
        peer,
        number: ClientStreamId::FIRST,
        cancel: Arc::default(),
        decoder: wire::Decoder::default(),
        buffer: vec![],
        registered: false,
    };
    send(
        &worker,
        Message::Error {
            id: Some(wire::ControlRequestId::from_raw(1)),
            code: -32001,
            message: "Too many concurrent guest commands".into(),
        },
    )?;
    adapter.forward(
        &mut conn,
        Message::Exec {
            options: Default::default(),
            id: wire::ControlRequestId::from_raw(1),
            argv: vec![b"cat".to_vec()],
            tty: None,
        },
        false,
        Format::Json,
    )?;
    assert!(status(&mut BufReader::new(client))?.starts_with("HTTP/1.1 422 "));
    assert!(service.shared.streams()?.is_empty());
    drop(adapter);
    Ok(())
}

#[test]
fn http_network_inspections_are_single_responses() -> anyhow::Result<()> {
    use crate::control::bridge::{NetworkQuery, network::NetworkReport};
    let mut service = Service::new(None);
    for (path, params, query, report, expected) in [
        (
            "/net/interface/list",
            "{}",
            NetworkQuery::Interfaces,
            Ok(NetworkReport::Interfaces(vec![])),
            serde_json::json!({"errno":0,"interfaces":[]}),
        ),
        (
            "/net/route/list",
            "{}",
            NetworkQuery::Routes,
            Ok(NetworkReport::Routes(vec![])),
            serde_json::json!({"errno":0,"routes":[]}),
        ),
        (
            "/net/route/get",
            r#"{"destination":"192.0.2.1"}"#,
            NetworkQuery::Route {
                destination: "192.0.2.1".parse()?,
                source: None,
                iif: None,
                ipproto: None,
            },
            Err(101),
            serde_json::json!({"errno":101}),
        ),
    ] {
        let (mut c, mut reader) = request(
            &mut service,
            path,
            "Content-Type: application/json\r\nAccept: application/json",
            params.as_bytes(),
        )?;
        assert_eq!(
            command(&mut c)?,
            Command::Network {
                stream: TOKEN,
                query
            }
        );
        c.event(
            TOKEN,
            Event::Network {
                stream: TOKEN,
                report,
            },
        )?;
        c.write()?;
        let head = status(&mut reader)?;
        assert!(head.starts_with("HTTP/1.1 200 ") && head.contains("application/json"));
        let body: serde_json::Value = serde_json::from_reader(reader)?;
        assert_eq!(body["result"], expected);
    }
    Ok(())
}
