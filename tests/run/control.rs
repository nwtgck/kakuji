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
    assert_eq!(snapshot["id"], 2);
    let total = snapshot["result"]["memory_limit"]
        .as_u64()
        .context("Missing Linux MemTotal")?;
    let used = snapshot["result"]["memory_used"]
        .as_u64()
        .context("Missing Linux used memory")?;
    assert!(0 < used && used <= total);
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

#[path = "../../src/control/wire/cbor/decode.rs"]
mod cbor;

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn stdio_switches_to_cbor_and_drains_after_pipe_eof() -> anyhow::Result<()> {
    use cbor::Value as Cbor;

    fn field<'a>(map: &'a Cbor, key: &str) -> anyhow::Result<&'a Cbor> {
        let Cbor::Map(map) = map else {
            anyhow::bail!("Expected a map")
        };
        let (_, value) = map
            .iter()
            .find(|(k, _)| matches!(k, Cbor::Text(s) if s == key))
            .with_context(|| format!("Missing {key}"))?;
        Ok(value)
    }

    fn text(value: &Cbor) -> anyhow::Result<&str> {
        let Cbor::Text(s) = value else {
            anyhow::bail!("Expected text")
        };
        Ok(s)
    }

    fn receive(reader: &mut impl std::io::Read, buf: &mut Vec<u8>) -> anyhow::Result<Cbor> {
        let mut decoder = cbor::Decoder::default();
        loop {
            if let Some((value, n)) = decoder.next(buf)? {
                buf.drain(..n);
                return Ok(value);
            }
            let mut part = [0; 4096];
            let n = reader.read(&mut part)?;
            ensure!(n != 0, "Truncated CBOR");
            buf.extend_from_slice(&part[..n]);
        }
    }

    let mut run = Guest(
        runner()
            .args(["--control", "stdio:"])
            .arg(image()?)
            .arg("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?,
    );
    let mut input = run.0.stdin.take().unwrap();
    let mut output = BufReader::new(run.0.stdout.take().unwrap());
    writeln!(
        input,
        "{}",
        json!({"jsonrpc":"2.0","method":"hello","id":1,"params":{"accept":["cbor-seq"]}})
    )?;
    let mut hello = String::new();
    output.read_line(&mut hello)?;
    assert_eq!(
        serde_json::from_str::<Value>(&hello)?["result"]["format"],
        "cbor-seq"
    );
    // Independent byte fixtures. The client sends an inspect request and
    // then one 8192-byte data notification, split across multiple writes.
    input.write_all(b"\xa3\x67jsonrpc\x632.0\x66method\x67inspect\x62id\x02")?;
    let mut buffer = Vec::new();
    let snapshot = receive(&mut output, &mut buffer)?;
    assert_eq!(field(&snapshot, "id")?, &Cbor::Unsigned(2));
    let result = field(&snapshot, "result")?;
    let Cbor::Array(tasks) = field(result, "processes")? else {
        anyhow::bail!("Expected guest processes")
    };
    assert!(
        tasks
            .iter()
            .any(|task| field(task, "name").and_then(text).ok() == Some("cat"))
    );
    let bytes: Vec<_> = (0u8..=255).cycle().take(8192).collect();
    input.write_all(b"\xa3\x67jsonrpc\x632.0\x66method\x64data\x66params\xa3\x62fd\x65stdin\x66stream\x00\x64data\x59\x20\x00")?;
    for part in bytes.chunks(511) {
        input.write_all(part)?;
    }
    drop(input);
    let mut result = Vec::new();
    let mut closed = [false; 2];
    loop {
        let event = receive(&mut output, &mut buffer)?;
        let params = field(&event, "params")?;
        assert_eq!(field(params, "stream")?, &Cbor::Unsigned(0));
        match text(field(&event, "method")?)? {
            "data" => {
                assert_eq!(text(field(params, "fd")?)?, "stdout");
                assert!(!closed[0]);
                let Cbor::Bytes(data) = field(params, "data")? else {
                    anyhow::bail!("Expected bytes")
                };
                result.extend_from_slice(data);
            }
            "eof" => {
                let index = match text(field(params, "fd")?)? {
                    "stdout" => 0,
                    "stderr" => 1,
                    _ => anyhow::bail!("Invalid EOF"),
                };
                assert!(!closed[index]);
                closed[index] = true;
            }
            "exit" => {
                assert_eq!(field(params, "code")?, &Cbor::Unsigned(0));
                break;
            }
            _ => anyhow::bail!("Unexpected frame {event:?}"),
        }
    }
    assert_eq!(closed, [true; 2]);
    assert_eq!(result, bytes);
    assert!(run.0.wait()?.success());
    assert!(output.fill_buf()?.is_empty());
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
p = select.poll()
p.register(fd, select.POLLOUT)
while data:
    try:
        data = data[os.write(fd, data):]
    except BlockingIOError:
        # A guest pipe can fill before PID 1 has forwarded a single byte.
        # Keep filling until the host reader is the one holding us up.
        if not p.poll(50):
            break
assert data
assert not select.select([], [fd], [], 0)[1]
assert not p.poll(0)
os.set_blocking(fd, True)
os.write(3 - fd, b'ready\n')
# A blocking write can still return a short count.
while data:
    n = os.writev(fd, [data[:1000], data[1000:]])
    assert 0 < n <= len(data)
    data = data[n:]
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
fn exec_uses_a_shared_terminal_unless_disabled() -> anyhow::Result<()> {
    use rustix::fs::{Mode, OFlags, open};
    let (mut main, addr) = controlled_shell()?;
    let pair = portable_pty::native_pty_system().openpty(Default::default())?;
    let path = pair.master.tty_name().context("Missing PTY path")?;
    let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC;
    let tty = std::fs::File::from(open(path, flags, Mode::empty())?);
    for (option, checks) in [
        (None, "test -t 0 && test -t 1 && test -t 2"),
        (
            Some("--no-tty"),
            "test ! -t 0 && test ! -t 1 && test ! -t 2",
        ),
    ] {
        let status = Command::new(KAKUJI_BIN)
            .arg("exec")
            .args(option)
            .args([addr.as_str(), "--", "bash", "-c", checks])
            .stdin(tty.try_clone()?)
            .stdout(tty.try_clone()?)
            .stderr(tty.try_clone()?)
            .status()?;
        assert!(status.success(), "{option:?}: {status}");
    }
    writeln!(main.0.stdin.as_mut().unwrap(), "exit 0")?;
    assert!(main.0.wait()?.success());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar and host loopback sockets"]
fn exec_terminal_owns_a_guest_session() -> anyhow::Result<()> {
    let (mut main, addr) = controlled_shell()?;
    let script = r#"
import os, sys
assert all(os.isatty(fd) for fd in (0, 1, 2))
assert os.ttyname(0).startswith('/dev/pts/')
assert os.getsid(0) == os.getpid() == os.getpgrp() == os.tcgetpgrp(0)
print("terminal", file=sys.stderr)
sys.exit(17)
"#;
    let output = Command::new(KAKUJI_BIN)
        .args(["exec", "--tty", &addr, "--", "python3", "-S", "-c", script])
        .output()?;
    assert_eq!(output.status.code(), Some(17), "{output:?}");
    assert_eq!(output.stdout, b"terminal\r\n");
    assert!(output.stderr.is_empty());
    writeln!(main.0.stdin.as_mut().unwrap(), "exit 0")?;
    assert!(main.0.wait()?.success());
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

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn stdio_network_subscription_excludes_syscalls_and_stops_on_request() -> anyhow::Result<()> {
    let (mut client, guest) = UnixStream::pair()?;
    client.set_read_timeout(Some(Duration::from_secs(25)))?;
    let mut input = BufReader::new(client.try_clone()?);
    let script = r#"
import ctypes, errno, socket, sys
for port in sys.stdin:
    assert ctypes.CDLL(None).syscall(50122) == -1
    with socket.socket() as conn:
        assert conn.connect_ex(('198.18.0.254', int(port))) == errno.ECONNREFUSED
    # A one-byte marker cannot be split across output frames.
    sys.stdout.write('!')
"#;
    let mut main = Guest(
        runner()
            .args(["--control", "stdio:", "--allow-net", "allowed.test:443"])
            .arg(image()?)
            .args(["--", "python3", "-Su", "-c", script])
            .stdin(Stdio::from(OwnedFd::from(guest.try_clone()?)))
            .stdout(Stdio::from(OwnedFd::from(guest)))
            .spawn()?,
    );
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"events.subscribe","id":1,"params":{"events":["network.denied"]}}),
    )?;
    assert_eq!(receive(&mut input)?["result"]["subscribed"], true);
    let request = |port| json!({"jsonrpc":"2.0","method":"data","params":{"stream":0,"fd":"stdin","data":format!("{port}\n")}});
    send(&mut client, request(8081))?;
    let mut seen = false;
    let mut done = false;
    while !(done && seen) {
        let event = receive(&mut input)?;
        match event["method"].as_str() {
            Some("data") => {
                assert_eq!(event["params"]["data"], "!");
                done = true;
            }
            Some("events.record") => {
                let r = &event["params"]["record"];
                assert_eq!(r["event"], "network.denied");
                assert_eq!(r["host"], "198.18.0.254");
                assert_eq!(r["port"], 8081);
                assert_eq!(r["reason"], "policy");
                assert!(!seen);
                seen = true;
            }
            _ => anyhow::bail!("Unexpected frame {event:?}"),
        }
    }
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"events.unsubscribe","id":2}),
    )?;
    assert_eq!(receive(&mut input)?["result"]["subscribed"], false);
    send(&mut client, request(8082))?;
    assert_eq!(receive(&mut input)?["params"]["data"], "!");
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"eof","params":{"stream":0,"fd":"stdin"}}),
    )?;
    for _ in 0..2 {
        assert_eq!(receive(&mut input)?["method"], "eof");
    }
    let end = receive(&mut input)?;
    assert_eq!(end["method"], "exit");
    assert_eq!(end["params"]["code"], 0);
    assert!(main.0.wait()?.success());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar with glibc"]
fn stdio_cpu_subscription_reports_a_handled_exception_in_the_faulting_thread() -> anyhow::Result<()>
{
    let (mut client, guest) = UnixStream::pair()?;
    client.set_read_timeout(Some(Duration::from_secs(25)))?;
    let mut input = BufReader::new(client.try_clone()?);
    let script = r#"
import ctypes as c, mmap, signal, struct, sys, threading
libc = c.CDLL(None)
page = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS, prot=7)
pc = c.addressof(c.c_char.from_buffer(page))
page[:8] = struct.pack('<II', 0xd4200040, 0xd65f03c0) # brk #2, ret
called = []
@c.CFUNCTYPE(None, c.c_int, c.c_void_p, c.c_void_p)
def handler(number, info, context):
    saved = c.c_uint64.from_address(context + 176 + 8 + 32*8)
    called.append((number, saved.value, threading.get_native_id()))
    saved.value += 4
act = c.create_string_buffer(160)
struct.pack_into('Q', act, 0, c.cast(handler, c.c_void_p).value)
struct.pack_into('i', act, 136, 4) # SA_SIGINFO
assert libc.sigaction(signal.SIGTRAP, act, None) == 0
def trigger():
    assert libc.syscall(50122) == -1
    c.CFUNCTYPE(None)(pc)()
sys.stdout.write('R')
for line in sys.stdin:
    t = threading.Thread(target=trigger)
    t.start()
    t.join()
    assert called.pop() == (signal.SIGTRAP, pc, t.native_id)
    sys.stdout.write('!')
"#;
    let mut main = Guest(
        runner()
            .args(["--control", "stdio:"])
            .arg(image()?)
            .args(["--", "python3", "-Su", "-c", script])
            .stdin(Stdio::from(OwnedFd::from(guest.try_clone()?)))
            .stdout(Stdio::from(OwnedFd::from(guest)))
            .spawn()?,
    );
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"hello","id":3,"params":{"accept":["ndjson"]}}),
    )?;
    assert_eq!(receive(&mut input)?["result"]["format"], "ndjson");
    assert_eq!(receive(&mut input)?["params"]["data"], "R");
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"events.subscribe","id":1,"params":{"events":["cpu.exception"]}}),
    )?;
    assert_eq!(receive(&mut input)?["result"]["subscribed"], true);
    let request =
        json!({"jsonrpc":"2.0","method":"data","params":{"stream":0,"fd":"stdin","data":"go\n"}});
    send(&mut client, request.clone())?;
    let mut seen = false;
    let mut done = false;
    while !(done && seen) {
        let notice = receive(&mut input)?;
        match notice["method"].as_str() {
            Some("data") => {
                assert_eq!(notice["params"]["data"], "!");
                done = true;
            }
            Some("events.record") => {
                let record = &notice["params"]["record"];
                assert_eq!(record["event"], "cpu.exception");
                assert_eq!(record["kind"], "breakpoint");
                assert_eq!(record["instruction"], "0xd4200040");
                assert_ne!(record["pid"], record["tid"]);
                assert!(record.get("action").is_none());
                assert!(!seen);
                seen = true;
            }
            _ => anyhow::bail!("Unexpected frame {notice:?}"),
        }
    }
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"events.unsubscribe","id":2}),
    )?;
    assert_eq!(receive(&mut input)?["result"]["subscribed"], false);
    send(&mut client, request)?;
    assert_eq!(receive(&mut input)?["params"]["data"], "!");
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"eof","params":{"stream":0,"fd":"stdin"}}),
    )?;
    for _ in 0..2 {
        assert_eq!(receive(&mut input)?["method"], "eof");
    }
    let end = receive(&mut input)?;
    assert_eq!(end["method"], "exit");
    assert_eq!(end["params"]["code"], 0);
    assert!(main.0.wait()?.success());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn sixteen_additional_commands_share_the_guest_and_reuse_slots() -> anyhow::Result<()> {
    let (mut client, guest) = UnixStream::pair()?;
    client.set_read_timeout(Some(Duration::from_secs(30)))?;
    client.set_write_timeout(Some(Duration::from_secs(30)))?;
    let mut reader = BufReader::new(client.try_clone()?);
    let mut main = Guest(
        runner()
            .args(["--control", "stdio:"])
            .arg(image()?)
            .arg("cat")
            .stdin(Stdio::from(OwnedFd::from(guest.try_clone()?)))
            .stdout(Stdio::from(OwnedFd::from(guest)))
            .spawn()?,
    );
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"hello","id":1,"params":{"accept":["ndjson"]}}),
    )?;
    assert_eq!(receive(&mut reader)?["result"]["format"], "ndjson");
    let mut streams = Vec::new();
    for id in 2..=17 {
        send(
            &mut client,
            json!({"jsonrpc":"2.0","method":"exec","id":id,"params":{"argv":["cat"]}}),
        )?;
        let started = receive(&mut reader)?;
        assert_eq!(started["id"], id);
        let stream = started["result"]["stream"]
            .as_u64()
            .context("Missing stream")?;
        assert_ne!(stream, 0);
        assert!(!streams.contains(&stream));
        streams.push(stream);
    }
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"exec","id":18,"params":{"argv":["true"]}}),
    )?;
    let rejected = receive(&mut reader)?;
    assert_eq!(rejected["error"]["code"], -32001);
    assert_eq!(
        rejected["error"]["message"],
        "Too many concurrent guest commands"
    );
    for &stream in &streams {
        let data = format!("stream {stream}\n");
        send(
            &mut client,
            json!({"jsonrpc":"2.0","method":"data","params":{"stream":stream,"fd":"stdin","data":data}}),
        )?;
        let reply = receive(&mut reader)?;
        assert_eq!(reply["method"], "data");
        assert_eq!(
            reply["params"],
            json!({"stream":stream,"fd":"stdout","data":data})
        );
    }
    fn finished(reader: &mut BufReader<UnixStream>, stream: u64) -> anyhow::Result<()> {
        for _ in 0..2 {
            let end = receive(reader)?;
            assert_eq!(end["method"], "eof");
            assert_eq!(end["params"]["stream"], stream);
        }
        let exit = receive(reader)?;
        assert_eq!(exit["method"], "exit");
        assert_eq!(exit["params"]["stream"], stream);
        assert_eq!(exit["params"]["code"], 0);
        Ok(())
    }
    let first = streams.remove(0);
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"eof","params":{"stream":first,"fd":"stdin"}}),
    )?;
    finished(&mut reader, first)?;
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"exec","id":19,"params":{"argv":["true"]}}),
    )?;
    let retry = receive(&mut reader)?["result"]["stream"]
        .as_u64()
        .context("Missing retry stream")?;
    finished(&mut reader, retry)?;
    for stream in streams {
        send(
            &mut client,
            json!({"jsonrpc":"2.0","method":"eof","params":{"stream":stream,"fd":"stdin"}}),
        )?;
        finished(&mut reader, stream)?;
    }
    send(
        &mut client,
        json!({"jsonrpc":"2.0","method":"eof","params":{"stream":0,"fd":"stdin"}}),
    )?;
    finished(&mut reader, 0)?;
    assert!(main.0.wait()?.success());
    Ok(())
}

// A self-contained AArch64 executable lets this test run without any
// external images, cross compiler, shell, libraries or registry access.
fn exit_42() -> Vec<u8> {
    let mut elf = vec![0; 132];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (offset, value) in [(16, 2u16), (18, 183), (52, 64), (54, 56), (56, 1)] {
        elf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    for (offset, value) in [
        (20, 1u32),
        (64, 1),           // PT_LOAD
        (68, 5),           // read and execute
        (120, 0xd2800540), // mov x0, 42
        (124, 0xd2800ba8), // mov x8, __NR_exit
        (128, 0xd4000001), // svc 0
    ] {
        elf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    for (offset, value) in [
        (24, 0x400000u64 + 120),
        (32, 64),
        (80, 0x400000),
        (88, 0x400000),
        (96, 132),
        (104, 132),
        (112, 4096),
    ] {
        elf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    elf
}

#[test]
fn idle_guest_accepts_a_binary_and_runs_it_without_an_image() -> anyhow::Result<()> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    let (mut client, guest) = UnixStream::pair()?;
    client.set_read_timeout(Some(Duration::from_secs(30)))?;
    client.set_write_timeout(Some(Duration::from_secs(30)))?;
    let mut reader = BufReader::new(client.try_clone()?);
    let mut main = Guest(
        runner()
            .args(["--control", "stdio:", "--idle"])
            .stdin(Stdio::from(OwnedFd::from(guest.try_clone()?)))
            .stdout(Stdio::from(OwnedFd::from(guest)))
            .spawn()?,
    );
    let elf = exit_42();
    for (id, method, params, expected) in [
        (1, "fs.read", json!({"path":"/tmp/missing"}), 2),
        (2, "fs.write", json!({"path":"/tmp/test"}), 0),
        (3, "fs.read", json!({"path":"/tmp/test"}), 0),
        (4, "exec", json!({"argv":["/tmp/test"]}), 0),
        (5, "fs.chmod", json!({"path":"/tmp/test","mode":0o755}), 0),
        (6, "exec", json!({"argv":["/tmp/test"]}), 42),
    ] {
        send(
            &mut client,
            json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}),
        )?;
        let reply = receive(&mut reader)?;
        assert_eq!(reply["id"], id);
        if id == 4 {
            // A new file is not executable until chmod succeeds.
            assert_eq!(reply["error"]["code"], -32001);
            continue;
        }
        let stream = reply["result"]["stream"]
            .as_u64()
            .context("Missing stream")?;
        assert_ne!(stream, 0);
        if method == "fs.write" {
            send(
                &mut client,
                json!({"jsonrpc":"2.0","method":"data","params":{
                    "stream":stream,"fd":"stdin","encoding":"base64","data":STANDARD.encode(&elf)
                }}),
            )?;
            send(
                &mut client,
                json!({"jsonrpc":"2.0","method":"eof","params":{"stream":stream,"fd":"stdin"}}),
            )?;
        }
        let mut output = Vec::new();
        let mut closed = [false; 2];
        loop {
            let message = receive(&mut reader)?;
            let params = &message["params"];
            assert_eq!(params["stream"], stream);
            match message["method"].as_str() {
                Some("data") => {
                    assert_eq!(params["fd"], "stdout");
                    let data = params["data"].as_str().context("Missing output")?;
                    if params["encoding"] == "base64" {
                        output.extend(STANDARD.decode(data)?);
                    } else {
                        output.extend(data.as_bytes());
                    }
                }
                Some("eof") => {
                    let index = usize::from(params["fd"] == "stderr");
                    assert!(!std::mem::replace(&mut closed[index], true));
                }
                Some("fs.done") if method != "exec" => {
                    assert_eq!(params["errno"], expected);
                    break;
                }
                Some("exit") if method == "exec" => {
                    assert_eq!(params["code"], expected);
                    break;
                }
                _ => anyhow::bail!("Unexpected message {message}"),
            }
        }
        assert_eq!(closed, [true, true]);
        if id == 3 {
            assert_eq!(output, elf);
        } else {
            assert!(output.is_empty());
        }
    }
    send(
        &mut client,
        json!({"jsonrpc":"2.0","id":7,"method":"machine.shutdown"}),
    )?;
    assert_eq!(receive(&mut reader)?["result"]["stopping"], true);
    assert_eq!(reader.read(&mut [0])?, 0);
    assert!(main.0.wait()?.success());
    Ok(())
}

#[test]
fn idle_stdio_eof_drains_inspection_without_a_main_stream() -> anyhow::Result<()> {
    let mut main = runner()
        .args(["--control", "stdio:", "--idle"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    writeln!(
        main.stdin.take().context("Missing controller input")?,
        "{}",
        json!({"jsonrpc":"2.0","id":1,"method":"inspect"})
    )?;
    let output = main.wait_with_output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    // Exactly one JSON value, with no stream 0 EOF or exit messages.
    let message: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(message["id"], 1);
    assert_eq!(message["result"]["processes"][0]["pid"], 1);
    Ok(())
}

#[path = "control/resources.rs"]
mod resources;
#[path = "control/sockets.rs"]
mod sockets;
