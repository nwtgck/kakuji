use super::*;
use crate::control::bridge::{Command, Event};
use std::io::{BufRead as _, BufReader};
use std::time::Instant;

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
    let mut next = 7;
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

fn status(reader: &mut BufReader<UnixStream>) -> anyhow::Result<String> {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        ensure!(reader.read_line(&mut head)? != 0, "Missing HTTP headers");
    }
    Ok(head)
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
        ("Content-Type: application/json", r#"{"argv":[]}"#, 400),
        (
            "Content-Type: application/json",
            r#"{"argv":["cat"],"stdin":false,"stdin":true}"#,
            400,
        ),
    ] {
        let (mut c, mut reader) = request(&mut service, "/exec", headers, body.as_bytes())?;
        assert!(status(&mut reader)?.starts_with(&format!("HTTP/1.1 {expected} ")));
        c.read()?;
        let mut next = 1;
        assert!(!c.process(&mut next)?);
        assert!(c.pending.is_empty());
    }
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
        Command::Exec { stream: 7, .. }
    ));
    control.event(7, Event::Started { stream: 7 })?;
    control.write()?;
    let head = status(&mut reader)?;
    assert!(head.starts_with("HTTP/1.1 200 ") && head.contains("application/x-ndjson"));
    let mut count = String::new();
    reader.read_line(&mut count)?;
    let mut frame = vec![0; usize::from_str_radix(count.trim(), 16)?];
    reader.read_exact(&mut frame)?;
    let stream = serde_json::from_slice::<serde_json::Value>(&frame)?["result"]["stream"]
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
            stream: 7,
            bytes: b"a\0\xff".to_vec()
        }
    );
    assert_eq!(command(&mut control)?, Command::Eof { stream: 7 });
    let (_client, mut response) = request(
        &mut service,
        &format!("/exec/{stream}/cancel"),
        "Content-Type: application/json",
        b"",
    )?;
    assert!(status(&mut response)?.starts_with("HTTP/1.1 204 "));
    assert_eq!(command(&mut control)?, Command::Cancel { stream: 7 });
    Ok(())
}
