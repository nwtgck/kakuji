//! All endpoints live in an empty guest, including the Unix socket paths.
use super::{Guest, receive, runner, send};
use anyhow::{Context as _, ensure};
use serde_json::{Value, json};
use std::io::BufReader;
use std::os::{fd::OwnedFd, unix::net::UnixStream};
use std::process::Stdio;
use std::time::Duration;

struct Session {
    guest: Guest,
    writer: UnixStream,
    reader: BufReader<UnixStream>,
    queued: Vec<Value>,
}

impl Session {
    fn start() -> anyhow::Result<Self> {
        let (writer, pipe) = UnixStream::pair()?;
        writer.set_read_timeout(Some(Duration::from_secs(30)))?;
        writer.set_write_timeout(Some(Duration::from_secs(30)))?;
        let reader = BufReader::new(writer.try_clone()?);
        let guest = Guest(
            runner()
                .args(["--control", "stdio:", "--idle"])
                .stdin(Stdio::from(OwnedFd::from(pipe.try_clone()?)))
                .stdout(Stdio::from(OwnedFd::from(pipe)))
                .spawn()?,
        );
        Ok(Self {
            guest,
            writer,
            reader,
            queued: Vec::new(),
        })
    }

    // Replies and accepted streams may arrive in either order.
    fn next(&mut self, accept: impl Fn(&Value) -> bool) -> anyhow::Result<Value> {
        loop {
            if let Some(i) = self.queued.iter().position(&accept) {
                return Ok(self.queued.remove(i));
            }
            let item = receive(&mut self.reader)?;
            ensure!(
                item["method"] != "failed" && item["error"].is_null(),
                "{item}"
            );
            self.queued.push(item);
            ensure!(
                self.queued.len() < 16,
                "Unexpected replies: {:?}",
                self.queued
            );
        }
    }

    fn call(&mut self, method: &str, params: Value) -> anyhow::Result<Value> {
        send(
            &mut self.writer,
            json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}),
        )?;
        Ok(self.next(|m| m["id"] == 1)?["result"].take())
    }

    fn notify(&mut self, method: &str, params: Value) -> anyhow::Result<()> {
        send(
            &mut self.writer,
            json!({"jsonrpc":"2.0","method":method,"params":params}),
        )
    }

    fn event(&mut self, method: &str, stream: u64) -> anyhow::Result<Value> {
        Ok(
            self.next(|m| m["method"] == method && m["params"]["stream"] == stream)?["params"]
                .take(),
        )
    }

    fn close(&mut self, stream: u64) -> anyhow::Result<()> {
        self.notify("socket.close", json!({"stream":stream}))?;
        assert_eq!(self.event("socket.closed", stream)?["errno"], 0);
        Ok(())
    }

    fn stop(mut self) -> anyhow::Result<()> {
        assert_eq!(self.call("machine.shutdown", json!({}))?["stopping"], true);
        assert!(self.queued.is_empty(), "{:?}", self.queued);
        ensure!(self.guest.0.wait()?.success());
        Ok(())
    }
}

#[test]
fn response_can_follow_the_last_request_byte() -> anyhow::Result<()> {
    let mut c = Session::start()?;
    for (kind, address) in [("tcp", "127.0.0.1:0"), ("unix", "/tmp/test.sock")] {
        let listener = c.call("socket.listen", json!({"kind":kind,"address":address}))?;
        let client = c.call(
            "socket.connect",
            json!({"kind":kind,"address":listener["local"]}),
        )?;
        let accepted = c.next(|m| m["method"] == "socket.accepted")?;
        assert_eq!(accepted["params"]["listener"], listener["stream"]);
        let a = client["stream"].as_u64().context("outgoing stream")?;
        let b = accepted["params"]["stream"]
            .as_u64()
            .context("incoming stream")?;
        assert_ne!(a, b);
        c.notify("data", json!({"stream":a,"fd":"stdin","data":"a"}))?;
        c.notify("eof", json!({"stream":a,"fd":"stdin"}))?;
        assert_eq!(c.event("data", b)?["data"], "a");
        assert_eq!(c.event("eof", b)?["fd"], "stdout");
        c.notify("data", json!({"stream":b,"fd":"stdin","data":"b"}))?;
        c.notify("socket.shutdown", json!({"stream":b,"how":"write"}))?;
        assert_eq!(c.event("data", a)?["data"], "b");
        assert_eq!(c.event("eof", a)?["fd"], "stdout");
        for s in [a, b] {
            assert_eq!(c.event("socket.closed", s)?["errno"], 0);
        }
        c.close(listener["stream"].as_u64().context("listener")?)?;
    }
    c.stop()
}

#[test]
fn datagrams_preserve_the_peer_and_empty_messages() -> anyhow::Result<()> {
    let mut c = Session::start()?;
    for (kind, source, target) in [
        ("udp", "127.0.0.1:0", "127.0.0.1:0"),
        ("unixgram", "/tmp/a", "/tmp/b"),
    ] {
        let from = c.call("socket.bind", json!({"kind":kind,"address":source}))?;
        let to = c.call("socket.bind", json!({"kind":kind,"address":target}))?;
        let receiver = to["stream"].as_u64().context("receiver")?;
        for base64 in ["", "AP8="] {
            c.notify(
                "socket.datagram",
                json!({"stream":from["stream"],"peer":to["local"],"data":{"base64":base64}}),
            )?;
            let packet = c.event("socket.datagram", receiver)?;
            assert_eq!(packet["peer"], from["local"]);
            assert_eq!(packet["data"]["base64"], base64);
        }
        c.close(from["stream"].as_u64().context("sender")?)?;
        c.close(receiver)?;
    }
    c.stop()
}
