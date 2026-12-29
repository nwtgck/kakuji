use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use anyhow::Context as _;
use serde_json::Value;

use super::{images, runner};

fn records(path: &Path) -> anyhow::Result<Vec<Value>> {
    assert_eq!(fs::metadata(path)?.permissions().mode() & 0o077, 0);
    let text = fs::read_to_string(path)?;
    assert!(text.ends_with('\n'));
    assert!(!text.contains("private marker"));
    let mut events = Vec::new();
    let mut previous = 0;
    for line in text.lines() {
        let event: Value = serde_json::from_str(line)?;
        let elapsed = event["elapsed_us"]
            .as_u64()
            .context("Missing elapsed time")?;
        assert!(elapsed >= previous);
        previous = elapsed;
        for field in ["pid", "tid"] {
            if matches!(
                event["event"].as_str(),
                Some("network.denied" | "host.sandbox" | "host.cpu")
            ) {
                assert_eq!(event.get(field), Some(&Value::Null));
            } else {
                assert!(event[field].as_u64().is_some_and(|id| id > 0));
            }
        }
        events.push(event);
    }
    Ok(events)
}

#[cfg(target_os = "linux")]
#[test]
fn worker_protections_are_logged_once_before_image_loading() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("invalid.tar");
    fs::write(&source, b"invalid")?;
    let path = directory.path().join("events.jsonl");
    let output = runner()
        .arg("--event-log")
        .arg(&path)
        .arg(source)
        .output()?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8(output.stderr)?.contains("host.sandbox"));
    let events = records(&path)?;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["event"], "host.sandbox");
    assert_eq!(events[0]["elapsed_us"], 0);
    assert_eq!(events[0]["cpu"], "software");
    assert!(events[0].get("kvm").is_none());
    for field in ["landlock", "seccomp"] {
        assert!(matches!(
            events[0][field].as_str(),
            Some("applied" | "unavailable")
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn stderr_receives_events_even_when_it_is_a_socket() -> anyhow::Result<()> {
    use std::io::Read as _;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let directory = tempfile::tempdir()?;
    let source = directory.path().join("invalid.tar");
    fs::write(&source, b"invalid")?;
    let (mut reader, writer) = UnixStream::pair()?;
    let output = runner()
        .args(["--event-log", "/dev/stderr"])
        .arg(source)
        .stderr(OwnedFd::from(writer))
        .output()?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let mut stderr = String::new();
    reader.read_to_string(&mut stderr)?;
    let mut lines = stderr.lines();
    let event: Value = serde_json::from_str(lines.next().context("Missing event")?)?;
    assert_eq!(event["event"], "host.sandbox");
    assert!(lines.any(|line| line.starts_with("kakuji: ")));
    Ok(())
}

#[test]
fn never_overwrites_an_existing_path() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("image.tar");
    fs::write(&path, b"original")?;
    let output = runner().arg("--event-log").arg(&path).arg(&path).output()?;
    assert!(!output.status.success());
    assert!(String::from_utf8(output.stderr)?.contains("Creating guest event log"));
    assert_eq!(fs::read(&path)?, b"original");
    let link = directory.path().join("stderr");
    std::os::unix::fs::symlink("/dev/stderr", &link)?;
    let output = runner().arg("--event-log").arg(&link).arg(&path).output()?;
    assert!(!output.status.success());
    assert!(String::from_utf8(output.stderr)?.contains("Creating guest event log"));
    Ok(())
}

#[test]
fn reports_enosys_and_disabled_network_without_changing_stdio_or_status() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("events.jsonl");
    let script = r#"
import ctypes, errno, os, socket, sys
libc = ctypes.CDLL(None, use_errno=True)
assert libc.syscall(10000) == -1 and ctypes.get_errno() == errno.ENOSYS
assert libc.socket(12345, 3, 16) == -1 and ctypes.get_errno() == errno.EAFNOSUPPORT
# The same errno from another syscall and a different errno from socket
# must not be classified as a failed socket family request.
pair = (ctypes.c_int * 2)()
assert libc.socketpair(12346, 3, 16, pair) == -1 and ctypes.get_errno() == errno.EAFNOSUPPORT
assert libc.socket(12347, 0x10000000, 16) == -1 and ctypes.get_errno() == errno.EINVAL
assert libc.getsockopt(-1, 1, 123457, None, None) == -1 and ctypes.get_errno() == errno.EBADF
assert libc.setsockopt(-1, 1, 123458, None, 0) == -1 and ctypes.get_errno() == errno.EBADF
with socket.socket() as client:
    assert client.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM
    for operation in (client.getsockopt, client.setsockopt):
        args = () if operation == client.getsockopt else (b'private option value',)
        try:
            operation(socket.SOL_SOCKET, 123456, *args)
        except OSError as error:
            assert error.errno == errno.ENOPROTOOPT
        else:
            raise AssertionError('unknown socket option succeeded')
    # Keep the port reserved but not listening on the guest's loopback.
    with socket.socket() as bound:
        bound.bind(('127.0.0.2', 0))
        assert client.connect_ex(bound.getsockname()) == errno.ECONNREFUSED
with socket.socket() as client:
    assert client.connect_ex(('203.0.113.1', 80)) == errno.ENETUNREACH
print(os.getpid())
print('private marker', file=sys.stderr)
sys.exit(17)
"#;
    let output = runner()
        .arg("--no-host-hvf")
        .arg("--event-log")
        .arg(&path)
        .arg(images::registry::python()?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert_eq!(output.status.code(), Some(17), "{output:?}");
    assert_eq!(output.stderr, b"private marker\n");
    let pid = String::from_utf8(output.stdout)?.trim().parse::<u64>()?;
    let events = records(&path)?;
    assert!(events.iter().any(|e| e["pid"] == pid
        && e["tid"] == pid
        && e["event"] == "syscall.unsupported"
        && e["number"] == 10000
        && e["name"].is_null()
        && e["errno"] == "ENOSYS"));
    let sockets: Vec<_> = events
        .iter()
        .filter(|e| {
            e["pid"] == pid
                && matches!(
                    e["event"].as_str(),
                    Some("socket.unsupported_family" | "socket.unsupported_option")
                )
        })
        .collect();
    assert_eq!(sockets.len(), 3, "{sockets:?}");
    assert_eq!(sockets[0]["event"], "socket.unsupported_family");
    assert_eq!(sockets[0]["tid"], pid);
    assert_eq!(sockets[0]["family"], 12345);
    assert_eq!(sockets[0]["socket_type"], 3);
    assert_eq!(sockets[0]["protocol"], 16);
    assert_eq!(sockets[0]["errno"], "EAFNOSUPPORT");
    for (event, operation) in sockets[1..].iter().zip(["getsockopt", "setsockopt"]) {
        assert_eq!(event["event"], "socket.unsupported_option");
        assert_eq!(event["tid"], pid);
        assert_eq!(event["name"], operation);
        assert_eq!(event["level"], 1);
        assert_eq!(event["option"], 123456);
        assert_eq!(event["errno"], "ENOPROTOOPT");
        assert!(event.get("protocol").is_none());
        assert!(event.get("value").is_none());
    }
    assert!(!fs::read_to_string(&path)?.contains("private option value"));
    // Both failures came from guest Linux. No host policy was consulted.
    assert!(events.iter().all(|e| e["event"] != "network.denied"));
    Ok(())
}

#[test]
fn distinguishes_policy_denials_from_refused_loopback_connections() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("events.jsonl");
    let service = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    let port = service.local_addr()?.port();
    let script = r#"
import errno, socket, sys
try:
    socket.getaddrinfo('denied.test', None, socket.AF_INET, socket.SOCK_STREAM)
except socket.gaierror:
    pass
else:
    raise AssertionError('unexpected DNS answer')
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
    client.sendto(b'private marker', ('allowed.test', 443))
with socket.socket() as client:
    assert client.connect_ex(('allowed.test', 80)) == errno.ECONNREFUSED
with socket.socket() as client:
    assert client.connect_ex(('198.18.0.254', 80)) == errno.ECONNREFUSED
with socket.socket() as client:
    assert client.connect_ex(('127.0.0.1', 80)) == errno.ECONNREFUSED
with socket.create_connection(('localhost',int(sys.argv[1])), timeout=5) as client:
    client.sendall(b'private marker')
"#;
    let output = runner()
        .args([
            "--allow-tcp",
            "allowed.test:443",
            "--allow-udp",
            "allowed.test:80",
            "--allow-net",
            &format!("localhost:{port}"),
            "--event-log",
        ])
        .arg(&path)
        .arg(images::registry::python()?)
        .args(["--", "python3", "-S", "-c", script, &port.to_string()])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    let events = records(&path)?;
    let denied: Vec<_> = events
        .iter()
        .filter(|e| e["event"] == "network.denied")
        .collect();
    assert!(denied.iter().any(|e| e["protocol"] == "dns"
        && e["host"] == "denied.test"
        && e["reason"] == "policy"
        && e.get("port").is_none()));
    assert!(denied.iter().any(|e| e["protocol"] == "tcp"
        && e["host"] == "allowed.test"
        && e["port"] == 80
        && e["reason"] == "policy"));
    assert!(denied.iter().any(|e| e["protocol"] == "udp"
        && e["host"] == "allowed.test"
        && e["port"] == 443
        && e["reason"] == "policy"));
    assert!(denied.iter().any(|e| e["protocol"] == "tcp"
        && e["host"] == "198.18.0.254"
        && e["port"] == 80
        && e["reason"] == "policy"));
    assert!(denied.iter().all(|e| matches!(
        e["host"].as_str(),
        Some("denied.test" | "allowed.test" | "198.18.0.254")
    )));
    Ok(())
}

#[test]
fn logs_an_unhandled_illegal_instruction_and_returns_sigill() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("events.jsonl");
    // The zero word is permanently undefined on AArch64.
    let script = r#"
import ctypes, mmap
page = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS,
                 prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
ctypes.CFUNCTYPE(None)(ctypes.addressof(ctypes.c_char.from_buffer(page)))()
"#;
    let output = runner()
        .arg("--no-host-hvf")
        .arg("--event-log")
        .arg(&path)
        .arg(images::registry::python()?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert_eq!(output.status.code(), Some(128 + 4), "{output:?}");
    let events = records(&path)?;
    let last = events
        .iter()
        .rev()
        .find(|e| e["event"] == "cpu.exception")
        .context("Missing CPU event")?;
    assert_eq!(last["kind"], "undefined_instruction");
    assert_eq!(last["instruction"], "0x00000000");
    assert!(last.get("action").is_none());
    assert!(last["pc"].as_str().is_some_and(|pc| pc.starts_with("0x")));
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
fn cpu_faults_reach_the_faulting_thread_or_terminate_its_process() -> anyhow::Result<()> {
    // Signal delivery and recovery must work without any observation enabled.
    let script = r#"
import ctypes as c, mmap, os, signal, struct
libc = c.CDLL(None, use_errno=True)

def page():
    m = mmap.mmap(-1, mmap.PAGESIZE, flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS, prot=7)
    return m, c.addressof(c.c_char.from_buffer(m))

code, pc = page()
buf, addr = page()
libc.mprotect.argtypes = [c.c_void_p, c.c_size_t, c.c_int]
called = []

# AArch64 Linux places sigcontext at byte 176 of ucontext. Skip just
# the faulting word and verify that rt_sigreturn resumes at the return.
@c.CFUNCTYPE(None, c.c_int, c.c_void_p, c.c_void_p)
def handler(number, info, context):
    try:
        record = c.string_at(info, 24)
        fault = c.c_uint64.from_address(context + 176)
        saved = c.c_uint64.from_address(context + 176 + 8 + 32*8)
        called.append((number, *struct.unpack_from('i4xQ', record, 8), fault.value, saved.value))
        saved.value = (saved.value & ~3) + 4
    except BaseException:
        os._exit(91)

# The glibc sigaction layout includes a 128-byte sigset_t.
act = c.create_string_buffer(160)
struct.pack_into('Q', act, 0, c.cast(handler, c.c_void_p).value)
struct.pack_into('i', act, 136, 4)  # SA_SIGINFO
for sig in (signal.SIGILL, signal.SIGSEGV, signal.SIGBUS, signal.SIGTRAP):
    assert libc.sigaction(sig, act, None) == 0
call = c.CFUNCTYPE(None, c.c_void_p)(pc)
code[:8] = struct.pack('<II', 0, 0xd65f03c0) # undefined, ret
call(None)
assert called.pop() == (signal.SIGILL, 1, pc, 0, pc)
code[:4] = struct.pack('<I', 0xf9400000) # ldr x0, [x0]
call(8)
assert called.pop() == (signal.SIGSEGV, 1, 8, 8, pc)
assert libc.mprotect(addr, mmap.PAGESIZE, 0) == 0
call(addr)
assert called.pop() == (signal.SIGSEGV, 2, addr, addr, pc)

fd = os.memfd_create('short')
os.ftruncate(fd, mmap.PAGESIZE)
with mmap.mmap(fd, mmap.PAGESIZE, flags=mmap.MAP_PRIVATE) as file:
    point = c.addressof(c.c_char.from_buffer(file)) + 8
    file[8] = 17
    os.ftruncate(fd, 0)
    call(point)
    assert called.pop() == (signal.SIGBUS, 2, point, point, pc)
os.close(fd)

code[:4] = struct.pack('<I', 0xd4200000) # brk #0
call(None)
number, cause, address, _, saved = called.pop()
assert (number, cause, address, saved) == (signal.SIGTRAP, 1, pc, pc)

# Recover from a misaligned branch target by returning to the aligned ret.
c.CFUNCTYPE(None)(pc + 1)()
number, cause, address, _, saved = called.pop()
assert (number, cause, address, saved) == (signal.SIGBUS, 1, pc + 1, pc + 1)

# Ordinary scalar loads may be unaligned. Ordered and exclusive
# instructions must deliver a data alignment fault without a partial store.
assert libc.mprotect(addr, mmap.PAGESIZE, 3) == 0
code[:4] = struct.pack('<I', 0xf9400001) # ldr x1, [x0]
call(addr + 1)
assert not called
for op in (0xc8dffc01, 0xc89ffc01, 0xc85f7c01): # ldar, stlr, ldxr
    code[:4] = struct.pack('<I', op)
    call(addr + 1)
    number, cause, address, _, saved = called.pop()
    assert (number, cause, address, saved) == (signal.SIGBUS, 1, addr + 1, pc)
    assert buf[:16] == bytes(16)

# A synchronous fault with no usable handler terminates only its process.
for sig, insn in [(signal.SIGILL, 0), (signal.SIGSEGV, 0xf9400000), (signal.SIGTRAP, 0xd4200000)]:
    code[:4] = struct.pack('<I', insn)
    for state in ('block', 'ignore', 'default'):
        child = os.fork()
        if not child:
            if state == 'block':
                signal.pthread_sigmask(signal.SIG_BLOCK, {sig})
            else:
                signal.signal(sig, signal.SIG_IGN if state == 'ignore' else signal.SIG_DFL)
            call(None)
            os._exit(77)
        got,status = os.waitpid(child,0)
        assert got == child and os.WIFSIGNALED(status) and os.WTERMSIG(status)==sig

child = os.fork()
if not child:
    signal.signal(signal.SIGBUS, signal.SIG_DFL)
    c.CFUNCTYPE(None)(pc + 1)()
    os._exit(78)
assert os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == -signal.SIGBUS
print("parent survived")
"#;
    let output = runner()
        .arg(images::registry::python()?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"parent survived\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
fn cpu_exception_records_identify_the_child_without_guessing_signal_actions() -> anyhow::Result<()>
{
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("events.jsonl");
    let script = r#"
import ctypes as c, mmap, os, signal, struct
code = mmap.mmap(-1, mmap.PAGESIZE, flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS, prot=7)
pc = c.addressof(c.c_char.from_buffer(code))
print(hex(pc), hex(pc+1))
for word in (0xd4200000, 0xc8dffc01, 0xc89ffc01, None):
    pid = os.fork()
    if not pid:
        code[:8] = struct.pack('<II', word or 0, 0xd65f03c0)
        c.CFUNCTYPE(None,c.c_void_p)(pc+int(word is None))(pc+1)
        os._exit(79)
    print(pid)
    expected = signal.SIGTRAP if word == 0xd4200000 else signal.SIGBUS
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == -expected
"#;
    let output = runner()
        .arg("--no-host-hvf")
        .arg("--event-log")
        .arg(&path)
        .arg(images::registry::python()?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let text = std::str::from_utf8(&output.stdout)?;
    let mut fields = text.split_whitespace();
    let pc = fields.next().context("Missing code address")?;
    let address = fields.next().context("Missing unaligned address")?;
    let events = records(&path)?;
    for (kind, access, instruction) in [
        ("breakpoint", None, Some("0xd4200000")),
        ("data_alignment", Some("read"), Some("0xc8dffc01")),
        ("data_alignment", Some("write"), Some("0xc89ffc01")),
        ("pc_alignment", Some("execute"), None),
    ] {
        let pid = fields.next().context("Missing child PID")?.parse::<u64>()?;
        let mut matching = events
            .iter()
            .filter(|e| e["event"] == "cpu.exception" && e["pid"] == pid);
        let fault = matching.next().context("Missing exception")?;
        assert!(matching.next().is_none());
        assert_eq!(fault["tid"], pid);
        assert_eq!(fault["kind"], kind);
        assert_eq!(
            fault["pc"],
            if kind == "pc_alignment" { address } else { pc }
        );
        assert_eq!(fault["instruction"].as_str(), instruction);
        assert_eq!(fault["access"].as_str(), access);
        assert_eq!(fault["address"].as_str(), access.map(|_| address));
        assert!(fault.get("action").is_none());
    }
    assert!(fields.next().is_none());
    Ok(())
}

#[test]
fn classifies_returns_by_linux_process_and_thread() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("events.jsonl");
    let script = r#"
import ctypes, errno, os, threading
libc = ctypes.CDLL(None, use_errno=True)
def probe():
    print(os.getpid(), threading.get_native_id(), flush=True)
    assert libc.syscall(10000) == -1 and ctypes.get_errno() == errno.ENOSYS
probe()
t = threading.Thread(target=probe)
t.start()
t.join()
if os.fork() == 0:
    probe()
    os._exit(0)
assert os.wait()[1] == 0
"#;
    let output = runner()
        .arg("--no-host-hvf")
        .arg("--event-log")
        .arg(&path)
        .arg(images::registry::python()?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    let pairs = String::from_utf8(output.stdout)?;
    let events = records(&path)?;
    let mut observed = Vec::new();
    for e in events.iter().filter(|e| e["number"] == 10000) {
        assert_eq!(e["event"], "syscall.unsupported");
        assert_eq!(e["errno"], "ENOSYS");
        assert!(e["name"].is_null());
        observed.push(format!("{} {}", e["pid"], e["tid"]));
    }
    assert_eq!(observed.len(), 3);
    assert_eq!(observed, pairs.lines().collect::<Vec<_>>());
    Ok(())
}
