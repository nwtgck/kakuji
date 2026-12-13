use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use anyhow::Context as _;
use serde_json::Value;

use super::{image, runner};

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
            assert!(event[field].as_u64().is_some_and(|id| id > 0));
        }
        events.push(event);
    }
    Ok(events)
}

#[test]
fn never_overwrites_an_existing_path() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("image.tar");
    fs::write(&path, b"original")?;
    let output = runner().arg("--event-log").arg(&path).arg(&path).output()?;
    assert!(!output.status.success());
    assert!(String::from_utf8(output.stderr)?.contains("Creating guest event log"));
    assert_eq!(fs::read(path)?, b"original");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn reports_enosys_and_disabled_network_without_changing_stdio_or_status() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("events.jsonl");
    let script = r#"
import ctypes, errno, os, socket, sys
libc = ctypes.CDLL(None, use_errno=True)
assert libc.syscall(10000) == -1 and ctypes.get_errno() == errno.ENOSYS
assert libc.socket(12345, 3, 16) == -1 and ctypes.get_errno() == errno.EAFNOSUPPORT
with socket.socket() as client:
    for operation in (client.getsockopt, client.setsockopt):
        args = () if operation == client.getsockopt else (b'private option value',)
        try:
            operation(socket.SOL_SOCKET, 123456, *args)
        except OSError as error:
            assert error.errno == errno.ENOPROTOOPT
        else:
            raise AssertionError('unknown socket option succeeded')
    assert client.connect_ex(('127.0.0.2', 8080)) == errno.ENETUNREACH
print(os.getpid())
print('private marker', file=sys.stderr)
sys.exit(17)
"#;
    let output = runner()
        .arg("--event-log")
        .arg(&path)
        .arg(image()?)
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
    assert!(events.iter().any(|e| e["pid"] == pid
        && e["event"] == "socket.unsupported_family"
        && e["family"] == 12345
        && e["socket_type"] == 3
        && e["protocol"] == 16
        && e["errno"] == "EAFNOSUPPORT"));
    for operation in ["getsockopt", "setsockopt"] {
        assert!(events.iter().any(|e| e["pid"] == pid
            && e["event"] == "socket.unsupported_option"
            && e["name"] == operation
            && e["protocol"] == "tcp"
            && e["level"] == 1
            && e["option"] == 123456
            && e["errno"] == "ENOPROTOOPT"
            && e.get("value").is_none()));
    }
    assert!(!fs::read_to_string(&path)?.contains("private option value"));
    assert!(events.iter().any(|e| e["pid"] == pid
        && e["event"] == "network.denied"
        && e["protocol"] == "tcp"
        && e["host"] == "127.0.0.2"
        && e["port"] == 8080
        && e["reason"] == "disabled"));
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn distinguishes_policy_denials_from_refused_loopback_connections() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("events.jsonl");
    let script = r#"
import errno, socket
try:
    socket.getaddrinfo('denied.test', None, socket.AF_INET, socket.SOCK_STREAM)
except socket.gaierror:
    pass
else:
    raise AssertionError('unexpected DNS answer')
with socket.socket() as client:
    assert client.connect_ex(('allowed.test', 80)) == errno.EACCES
with socket.socket() as client:
    assert client.connect_ex(('127.0.0.1', 80)) == errno.ECONNREFUSED
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
    try:
        client.sendto(b'private marker', ('127.0.0.2', 8080))
    except PermissionError:
        pass
    else:
        raise AssertionError('unexpected UDP route')
"#;
    let output = runner()
        .args(["--allow-net", "allowed.test:443", "--event-log"])
        .arg(&path)
        .arg(image()?)
        .args(["--", "python3", "-S", "-c", script])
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
        && e["host"] == "127.0.0.2"
        && e["port"] == 8080
        && e["reason"] == "unsupported_route"));
    assert!(!denied.iter().any(|e| e["host"] == "127.0.0.1"));
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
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
        .arg("--event-log")
        .arg(&path)
        .arg(image()?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert_eq!(output.status.code(), Some(128 + 4), "{output:?}");
    let events = records(&path)?;
    let last = events.last().context("Missing CPU event")?;
    assert_eq!(last["event"], "cpu.unsupported_instruction");
    assert_eq!(last["instruction"], "0x00000000");
    assert_eq!(last["action"], "terminate");
    assert!(last["pc"].as_str().is_some_and(|pc| pc.starts_with("0x")));
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar with glibc"]
fn cpu_faults_reach_the_faulting_thread_or_terminate_its_process() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("events.jsonl");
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
        saved.value += 4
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
"#;
    let output = runner()
        .arg("--event-log")
        .arg(&path)
        .arg(image()?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let faults = records(&path)?
        .into_iter()
        .filter(|e| e["event"].as_str().is_some_and(|s| s.starts_with("cpu.")))
        .collect::<Vec<_>>();
    assert_eq!(faults.len(), 15, "{faults:?}");
    assert_eq!(faults[0]["event"], "cpu.unsupported_instruction");
    assert_eq!(faults[1]["event"], "cpu.memory_fault");
    assert_eq!(faults[1]["code"], "SEGV_MAPERR");
    assert_eq!(faults[1]["address"], "0x8");
    assert_eq!(faults[1]["access"], "read");
    assert_eq!(faults[2]["code"], "SEGV_ACCERR");
    assert_eq!(faults[3]["code"], "BUS_ADRERR");
    assert_eq!(faults[3]["access"], "read");
    assert_eq!(faults[4]["event"], "cpu.breakpoint");
    assert_eq!(faults[4]["instruction"], "0xd4200000");
    assert_eq!(faults[4]["pc"], faults[0]["pc"]);
    assert_eq!(faults[14]["code"], "BUS_ADRALN");
    assert_eq!(faults[14]["access"], "execute");
    assert!(
        faults[..5]
            .iter()
            .all(|e| e["action"] == "handler" && e["pid"] == faults[0]["pid"])
    );
    assert!(
        faults[5..]
            .iter()
            .all(|e| e["action"] == "terminate" && e["pid"] != faults[0]["pid"])
    );
    Ok(())
}
