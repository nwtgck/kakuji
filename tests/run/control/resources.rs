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
fn disk_file_survives_idle_shutdown_and_is_a_raw_filesystem() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let empty = dir.path().join("empty.tar");
    std::fs::write(&empty, crate::prepare::archive()?)?;
    for fs in ["ext4", "btrfs"] {
        let disk = dir.path().join(format!("{fs}.tar"));
        let mut command = runner();
        command
            .args(["--control", "stdio:", "--idle", "--disk-file"])
            .arg(&disk);
        let mut c = Client::start(command.args(["--disk", "128M", "--disk-fs", fs]))?;
        let path = "/tmp/saved";
        let file = c.result(
            "fs.open",
            json!({"path":path,"flags":["write","exclusive"]}),
        )?;
        assert_eq!(file["errno"], 0);
        let handle = &file["handle"];
        assert_eq!(
            c.result("fs.write", json!({"handle":handle,"data":"abc"}))?,
            json!({"errno":0,"count":3})
        );
        assert_eq!(c.result("fs.fsync", json!({"handle":handle}))?["errno"], 0);
        // The first guest owns the file for its lifetime, even for raw readers.
        let conflict = runner().arg(&disk).output()?;
        assert!(!conflict.status.success());
        assert!(
            String::from_utf8_lossy(&conflict.stderr).contains("already in use"),
            "{conflict:?}"
        );
        c.shutdown()?;

        // The image and the writable disk must be distinct even through aliases.
        let alias = disk.with_extension("alias");
        std::fs::hard_link(&disk, &alias)?;
        let conflict = runner()
            .arg("--disk-file")
            .arg(&alias)
            .arg(&disk)
            .output()?;
        assert!(!conflict.status.success());
        assert!(
            String::from_utf8_lossy(&conflict.stderr).contains("already in use"),
            "{conflict:?}"
        );

        let mut c = Client::start(
            runner()
                .args(["--control", "stdio:", "--idle", "--disk-file"])
                .arg(&disk),
        )?;
        assert_eq!(c.stream("fs.read", json!({"path":path}))?, b"abc");
        c.shutdown()?;

        // SOURCE selects the filesystem itself, with no extension or
        // purpose check. A file of changes need not contain /bin/sh.
        let mut raw = Client::start(runner().args(["--control", "stdio:", "--idle"]).arg(&disk))?;
        assert_eq!(
            raw.stream("fs.read", json!({"path":"/upper/tmp/saved"}))?,
            b"abc"
        );
        raw.stream("fs.unlink", json!({"path":"/upper/tmp/saved"}))?;
        raw.shutdown()?;
        // Switch from no image to an empty Docker archive. Kakuji leaves
        // compatibility of a different lower layer up to Linux and the caller.
        let mut c = Client::start(
            runner()
                .args(["--control", "stdio:", "--idle", "--disk-file"])
                .arg(&disk)
                .arg(&empty),
        )?;
        assert_eq!(c.stream("fs.read", json!({"path":path}))?, b"abc");
        c.shutdown()?;
    }
    Ok(())
}

#[test]
fn in_place_uses_the_source_without_an_overlay_or_a_second_disk() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    for fs in ["ext4", "btrfs"] {
        let path = dir.path().join(format!("{fs}.tar"));
        let args = ["--control", "stdio:", "--idle"];
        // A disk of changes is also a raw filesystem. Treat its root
        // literally, without looking for a shell or interpreting upper/.
        Client::start(
            runner()
                .args(args)
                .args(["--disk", "128M", "--disk-fs", fs, "--disk-file"])
                .arg(&path),
        )?
        .shutdown()?;
        let alias = path.with_extension("alias");
        std::fs::hard_link(&path, &alias)?;
        for diagnostic in ["--event-log", "--profile"] {
            let rejected = runner()
                .args(["--in-place", diagnostic])
                .arg(&alias)
                .arg(&path)
                .output()?;
            assert!(!rejected.status.success());
        }
        let mut c = Client::start(runner().args(args).arg("--in-place").arg(&path))?;
        let mounts = String::from_utf8(c.stream("fs.read", json!({"path":"/proc/mounts"}))?)?;
        let root = format!("/dev/vda / {fs} rw,");
        assert!(
            mounts.lines().any(|line| line.starts_with(&root)),
            "{mounts}"
        );
        assert_eq!(
            c.result(
                "fs.open",
                json!({"path":"/sys/block/vdb/ro","flags":["read"]})
            )?["errno"],
            2
        );
        for flag in ["--disk-file", "--in-place"] {
            let rejected = runner().args(args).arg(flag).arg(&alias).output()?;
            assert!(!rejected.status.success());
            assert!(
                String::from_utf8_lossy(&rejected.stderr).contains("already in use"),
                "{rejected:?}"
            );
        }
        let file = c.result(
            "fs.open",
            json!({"path":"/direct","flags":["write","exclusive"]}),
        )?;
        assert_eq!(file["errno"], 0);
        assert_eq!(
            c.result("fs.write", json!({"handle":file["handle"],"data":"kept"}))?,
            json!({"errno":0,"count":4})
        );
        c.shutdown()?;
        assert_eq!(std::fs::metadata(&path)?.len(), 128 << 20);
        let mut c = Client::start(runner().args(args).arg(&path))?;
        assert_eq!(c.stream("fs.read", json!({"path":"/direct"}))?, b"kept");
        c.shutdown()?;
    }
    Ok(())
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
