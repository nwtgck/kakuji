//! Exercise the real guest helpers, including Linux open file lifetimes.
use super::{Guest, image, receive, runner, send};
use anyhow::{Context as _, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::io::BufReader;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::Duration;

struct Client {
    guest: Guest,
    tx: UnixStream,
    rx: BufReader<UnixStream>,
}

impl Client {
    fn start(command: &mut Command) -> anyhow::Result<Self> {
        let (tx, remote) = UnixStream::pair()?;
        tx.set_read_timeout(Some(Duration::from_secs(30)))?;
        tx.set_write_timeout(Some(Duration::from_secs(30)))?;
        let rx = BufReader::new(tx.try_clone()?);
        let guest = Guest(
            command
                .stdin(Stdio::from(OwnedFd::from(remote.try_clone()?)))
                .stdout(Stdio::from(OwnedFd::from(remote)))
                .spawn()?,
        );
        Ok(Self { guest, tx, rx })
    }

    fn call(&mut self, method: &str, params: Value) -> anyhow::Result<Value> {
        send(
            &mut self.tx,
            json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}),
        )?;
        let reply = receive(&mut self.rx)?;
        assert_eq!(reply["id"], 1, "{reply}");
        Ok(reply)
    }

    fn result(&mut self, method: &str, params: Value) -> anyhow::Result<Value> {
        let reply = self.call(method, params)?;
        ensure!(reply.get("result").is_some(), "{method}: {reply}");
        Ok(reply["result"].clone())
    }

    fn stream(&mut self, method: &str, params: Value) -> anyhow::Result<Vec<u8>> {
        let stream = self.result(method, params)?["stream"]
            .as_u64()
            .context("Missing stream")?;
        let mut output = vec![];
        let mut eof = [false; 2];
        loop {
            let msg = receive(&mut self.rx)?;
            let p = &msg["params"];
            assert_eq!(p["stream"], stream, "{msg}");
            match msg["method"].as_str() {
                Some("data") => {
                    assert_eq!(p["fd"], "stdout");
                    let data = p["data"].as_str().context("Missing data")?;
                    if p["encoding"] == "base64" {
                        output.extend(STANDARD.decode(data)?);
                    } else {
                        output.extend_from_slice(data.as_bytes());
                    }
                }
                Some("eof") => eof[usize::from(p["fd"] == "stderr")] = true,
                Some("fs.done") if method != "exec" => {
                    assert_eq!(p["errno"], 0, "{method}: {msg}");
                    break;
                }
                Some("exit") if method == "exec" => {
                    assert_eq!(p["code"], 0, "{msg}");
                    break;
                }
                _ => anyhow::bail!("Unexpected {method} message {msg}"),
            }
        }
        assert_eq!(eof, [true, true]);
        Ok(output)
    }

    fn shutdown(mut self) -> anyhow::Result<()> {
        assert_eq!(
            self.result("machine.shutdown", json!({}))?,
            json!({"stopping":true})
        );
        assert!(self.guest.0.wait()?.success());
        Ok(())
    }
}

#[test]
fn an_unlinked_file_stays_open_until_close() -> anyhow::Result<()> {
    let mut c = Client::start(runner().args(["--control", "stdio:", "--idle"]))?;
    let path = "/tmp/test/data";
    c.stream("fs.mkdir", json!({"path":"/tmp/test"}))?;
    let file = c.result(
        "fs.open",
        json!({"path":path,"flags":["read","write","exclusive"]}),
    )?;
    assert_eq!(file["errno"], 0);
    let h = &file["handle"];
    let content = json!({"base64":"AP8B"});
    assert_eq!(
        c.result("fs.write", json!({"handle":h,"data":content}))?,
        json!({"errno":0,"count":3})
    );
    c.stream(
        "fs.link",
        json!({"path":path,"destination":"/tmp/test/other"}),
    )?;
    c.stream(
        "fs.rename",
        json!({"path":path,"destination":"/tmp/test/moved"}),
    )?;
    c.stream("fs.symlink", json!({"path":path,"target":"moved"}))?;
    assert_eq!(c.stream("fs.readlink", json!({"path":path}))?, b"moved");
    let metadata: Value = serde_json::from_slice(&c.stream("fs.stat", json!({"path":path}))?)?;
    assert_eq!(metadata["nlink"], 2);
    for file in ["moved", "other", "data"] {
        c.stream("fs.unlink", json!({"path":format!("/tmp/test/{file}")}))?;
    }
    c.stream("fs.rmdir", json!({"path":"/tmp/test"}))?;
    assert_eq!(
        c.result("fs.open", json!({"path":path}))?,
        json!({"errno":2})
    );
    assert_eq!(
        c.result(
            "fs.seek",
            json!({"handle":h,"whence":"current","offset":-3})
        )?,
        json!({"errno":0,"offset":0})
    );
    assert_eq!(
        c.result("fs.read", json!({"handle":h}))?,
        json!({"errno":0,"data":content})
    );
    assert_eq!(
        c.result("fs.read", json!({"handle":h}))?,
        json!({"errno":0,"data":""})
    );
    assert_eq!(
        c.result("fs.fsync", json!({"handle":h}))?,
        json!({"errno":0})
    );
    assert_eq!(
        c.result("fs.close", json!({"handle":h}))?,
        json!({"errno":0})
    );
    assert_eq!(
        c.call("fs.read", json!({"handle":h}))?["error"]["code"],
        -32001
    );
    c.shutdown()
}

#[test]
fn process_queries_and_signals_use_guest_pids() -> anyhow::Result<()> {
    let mut c = Client::start(runner().args(["--control", "stdio:", "--idle"]))?;
    let processes = c.result("process.list", json!({}))?;
    assert_eq!(processes["processes"][0]["pid"], 1);
    let details = c.result("process.inspect", json!({"pid":1}))?;
    assert!(
        details["status"]
            .as_str()
            .context("Missing status")?
            .lines()
            .any(|line| line == "Pid:\t1")
    );
    assert_eq!(
        c.result("process.signal", json!({"pid":2147483647,"signal":15}))?,
        json!({"errno":3})
    );
    assert_eq!(
        c.call("process.signal", json!({"pid":0,"signal":15}))?["error"]["code"],
        -32602
    );
    c.shutdown()
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn exec_overrides_are_local_to_one_command() -> anyhow::Result<()> {
    let mut c = Client::start(
        runner()
            .args(["--control", "stdio:", "--idle", "-e", "MODE=initial"])
            .arg(image()?),
    )?;
    let argv = ["sh", "-c", r#"printf '%s %s' "$PWD" "$MODE""#];
    let baseline = c.stream("exec", json!({"argv":argv}))?;
    assert!(baseline.ends_with(b" initial"));
    assert_eq!(
        c.stream(
            "exec",
            json!({"argv":argv,"cwd":"/tmp","env":{"MODE":"updated"}})
        )?,
        b"/tmp updated"
    );
    assert_eq!(c.stream("exec", json!({"argv":argv}))?, baseline);
    c.shutdown()
}
