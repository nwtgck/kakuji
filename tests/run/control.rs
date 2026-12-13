use super::{KAKUJI_BIN, image, runner};
use anyhow::{Context as _, ensure};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use serde_json::{Value, json};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Guest(Child);

impl Drop for Guest {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[test]
fn hierarchy_is_available_without_a_guest() -> anyhow::Result<()> {
    for path in [
        &[][..],
        &["exec"],
        &["events"],
        &["events", "subscribe"],
        &["--all"],
    ] {
        let output = Command::new(KAKUJI_BIN)
            .args(["control", "spec"])
            .args(path)
            .arg("--json")
            .output()?;
        ensure!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty());
        let _: Value = serde_json::from_slice(&output.stdout)?;
    }
    for path in [
        &["events", "unknown"][..],
        &["--all", "exec"],
        &["events", "subscribe", "extra"],
    ] {
        let output = Command::new(KAKUJI_BIN)
            .args(["control", "spec"])
            .args(path)
            .output()?;
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
    Ok(())
}

fn send(writer: &mut UnixStream, value: Value) -> anyhow::Result<()> {
    writeln!(writer, "{value}")?;
    Ok(())
}

fn receive(reader: &mut BufReader<UnixStream>) -> anyhow::Result<Value> {
    let mut line = String::new();
    ensure!(
        reader.read_line(&mut line)? > 0,
        "Unexpected end of control stream"
    );
    let value: Value = serde_json::from_str(&line)?;
    assert_eq!(value["jsonrpc"], "2.0");
    Ok(value)
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn unix_stream_shares_the_guest_and_separates_executions() -> anyhow::Result<()> {
    let (mut client, guest) = UnixStream::pair()?;
    client.set_read_timeout(Some(Duration::from_secs(30)))?;
    client.set_write_timeout(Some(Duration::from_secs(30)))?;
    let mut input = BufReader::new(client.try_clone()?);
    let mut main = Guest(
        runner()
            .args(["--control", "stdio:", "-e", "MODE=initial"])
            .arg(image()?)
            .arg("bash")
            .stdin(Stdio::from(OwnedFd::from(guest.try_clone()?)))
            .stdout(Stdio::from(OwnedFd::from(guest)))
            .spawn()?,
    );
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"hello","id":1,"params":{"accept":["ndjson"]}}),
    )?;
    assert_eq!(receive(&mut input)?["result"]["format"], "ndjson");
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"data","params":{"stream":0,"fd":"stdin","data":"echo shared >/tmp/guest; cd /tmp; export MODE=changed; echo ready\n"}}),
    )?;
    assert_eq!(receive(&mut input)?["params"]["data"], "ready\n");
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"inspect","id":2}),
    )?;
    let snapshot = receive(&mut input)?;
    let processes = snapshot["result"]["processes"]
        .as_array()
        .context("Expected guest processes")?;
    assert!(processes.iter().any(|p| p["name"] == "bash"));
    assert!(
        processes
            .iter()
            .all(|p| p["pid"].is_number() && p["state"].is_string())
    );
    // A rejected command must leave both the guest and this connection usable.
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"exec","id":3,"params":{"argv":["missing-command"]}}),
    )?;
    let rejection = receive(&mut input)?;
    assert_eq!(rejection["id"], 3);
    assert_eq!(rejection["error"]["code"], -32001);
    assert!(
        rejection["error"]["message"]
            .as_str()
            .is_some_and(|s| s.contains("missing-command"))
    );
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"exec","id":4,"params":{"argv":["sh","-c","cat /tmp/guest; echo $MODE; pwd; echo diagnostic >&2; wc -c; exit 23"]}}),
    )?;
    let stream = receive(&mut input)?["result"]["stream"]
        .as_u64()
        .context("Missing stream")?;
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"data","params":{"stream":stream,"fd":"stdin","data":"hello\n"}}),
    )?;
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"eof","params":{"stream":stream,"fd":"stdin"}}),
    )?;
    let mut out = String::new();
    let mut err = String::new();
    let mut ended = [false, false];
    loop {
        let value = receive(&mut input)?;
        let params = &value["params"];
        assert_eq!(params["stream"], stream);
        if value["method"] == "exit" {
            assert_eq!(ended, [true, true]);
            assert_eq!(params["code"], 23);
            break;
        }
        let stderr = params["fd"] == "stderr";
        assert!(!ended[usize::from(stderr)]);
        if value["method"] == "eof" {
            ended[usize::from(stderr)] = true;
        } else {
            assert_eq!(value["method"], "data");
            let text = params["data"].as_str().context("Missing output")?;
            if stderr {
                err.push_str(text)
            } else {
                out.push_str(text)
            }
        }
    }
    assert_eq!(out, "shared\ninitial\n/\n6\n");
    assert_eq!(err, "diagnostic\n");
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"data","params":{"stream":0,"fd":"stdin","data":"echo alive; exit 8\n"}}),
    )?;
    assert_eq!(receive(&mut input)?["params"]["data"], "alive\n");
    for _ in 0..2 {
        assert_eq!(receive(&mut input)?["method"], "eof");
    }
    let exit = receive(&mut input)?;
    assert_eq!(exit["method"], "exit");
    assert_eq!(exit["params"]["code"], 8);
    assert_eq!(main.0.wait()?.code(), Some(8));
    Ok(())
}

fn controlled_shell() -> anyhow::Result<(Guest, String)> {
    let addr = TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .to_string();
    let mut main = Guest(
        runner()
            .args(["--control", &addr])
            .arg(image()?)
            .arg("bash")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?,
    );
    writeln!(main.0.stdin.as_mut().unwrap(), "echo ready")?;
    let mut ready = [0; 6];
    main.0.stdout.as_mut().unwrap().read_exact(&mut ready)?;
    assert_eq!(&ready, b"ready\n");
    Ok((main, addr))
}

fn wait_for_output(file: &impl AsFd) -> anyhow::Result<()> {
    let timeout = Timespec {
        tv_sec: 10,
        tv_nsec: 0,
    };
    let mut fds = [PollFd::new(file, PollFlags::IN)];
    ensure!(
        poll(&mut fds, Some(&timeout))? > 0,
        "Timed out waiting for output"
    );
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar and host loopback sockets"]
fn blocked_primary_output_does_not_stop_other_executions() -> anyhow::Result<()> {
    let script = r#"
import os, select, sys
fd = int(sys.argv[1])
data = memoryview(bytes(range(256)) * 4096)
os.set_blocking(fd, False)
while data:
    try:
        data = data[os.write(fd, data):]
    except BlockingIOError:
        break
assert data
assert not select.select([], [fd], [], 0)[1]
p = select.poll()
p.register(fd, select.POLLOUT)
assert not p.poll(0)
os.set_blocking(fd, True)
os.write(3 - fd, b'ready\n')
assert os.writev(fd, [data[:1000], data[1000:]]) == len(data)
"#;
    for fd in ["1", "2"] {
        let addr = TcpListener::bind(("127.0.0.1", 0))?
            .local_addr()?
            .to_string();
        let (mut slow, writer) = std::io::pipe()?;
        let flags = rustix::fs::fcntl_getfl(&writer)?;
        let (mut ready, marker) = std::io::pipe()?;
        let (stdout, stderr) = if fd == "1" {
            (writer.try_clone()?, marker)
        } else {
            (marker, writer.try_clone()?)
        };
        let mut main = Guest(
            runner()
                .args(["--control", &addr])
                .arg(image()?)
                .args(["python3", "-S", "-c", script, fd])
                .stdin(Stdio::null())
                .stdout(stdout)
                .stderr(stderr)
                .spawn()?,
        );
        wait_for_output(&ready)?;
        let mut marker = [0; 6];
        ready.read_exact(&mut marker)?;
        assert_eq!(&marker, b"ready\n");
        assert_eq!(rustix::fs::fcntl_getfl(&writer)?, flags);

        // Do not drain the full pipe until a second command has exited.
        let mut other = Guest(
            Command::new(KAKUJI_BIN)
                .args(["exec", &addr, "--", "echo", "other"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let reply = other.0.stdout.as_mut().unwrap();
        wait_for_output(reply)?;
        reply.read_exact(&mut marker)?;
        assert_eq!(&marker, b"other\n");
        wait_for_output(reply)?;
        assert!(other.0.wait()?.success());
        assert_eq!(rustix::fs::fcntl_getfl(&writer)?, flags);
        drop(writer);
        let mut bytes = Vec::new();
        slow.read_to_end(&mut bytes)?;
        assert!(main.0.wait()?.success());
        assert_eq!(bytes.len(), 1024 * 1024);
        assert!(
            bytes
                .iter()
                .copied()
                .eq((0..=255u8).cycle().take(bytes.len()))
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar and host loopback sockets"]
fn exec_tty_eof_only_applies_to_canonical_input() -> anyhow::Result<()> {
    let (mut main, addr) = controlled_shell()?;
    // In raw mode use VTIME to finish the read. A PTY has no half-close.
    for (mode, marker, bytes) in [
        ("raw -echo min 0 time 2", "ready\n", b"abc\x04".as_slice()),
        ("icanon -echo eof ^T", "ready\r\n", b"abc".as_slice()),
    ] {
        let mut command = Guest(
            Command::new(KAKUJI_BIN)
                .args([
                    "exec",
                    "--tty",
                    &addr,
                    "--",
                    "sh",
                    "-c",
                    &format!("stty {mode}; echo ready; cat"),
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let reply = command.0.stdout.as_mut().unwrap();
        wait_for_output(reply)?;
        let mut ready = vec![0; marker.len()];
        reply.read_exact(&mut ready)?;
        assert_eq!(ready, marker.as_bytes());
        command.0.stdin.take().unwrap().write_all(bytes)?;
        let mut actual = vec![];
        let mut buf = [0; 16];
        loop {
            wait_for_output(reply)?;
            let n = reply.read(&mut buf)?;
            if n == 0 {
                break;
            }
            actual.extend_from_slice(&buf[..n]);
        }
        assert_eq!(actual, bytes);
        assert!(command.0.wait()?.success());
    }
    writeln!(main.0.stdin.as_mut().unwrap(), "exit 0")?;
    assert!(main.0.wait()?.success());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar and host loopback sockets"]
fn exec_cli_preserves_binary_data_and_reports_status() -> anyhow::Result<()> {
    let (mut main, addr) = controlled_shell()?;
    let mut command = Guest(
        Command::new(KAKUJI_BIN)
            .args([
                "exec",
                &addr,
                "--",
                "sh",
                "-c",
                "cat; echo diag >&2; exit 42",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let mut writer = command.0.stdin.take().unwrap();
    let bytes: Vec<_> = (0u8..=255).cycle().take(512 * 1024 + 5).collect();
    let send = std::thread::spawn(move || writer.write_all(&bytes).map(|_| bytes));
    let mut output = Vec::new();
    command
        .0
        .stdout
        .as_mut()
        .unwrap()
        .read_to_end(&mut output)?;
    assert_eq!(output, send.join().unwrap()?);
    let mut err = String::new();
    command
        .0
        .stderr
        .as_mut()
        .unwrap()
        .read_to_string(&mut err)?;
    assert_eq!(err, "diag\n");
    assert_eq!(command.0.wait()?.code(), Some(42));
    writeln!(main.0.stdin.as_mut().unwrap(), "exit 0")?;
    assert!(main.0.wait()?.success());
    Ok(())
}
