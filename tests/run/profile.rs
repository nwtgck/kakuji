use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use serde_json::Value;

use super::{images, runner};

fn rows(path: &Path) -> anyhow::Result<Vec<Value>> {
    let data = fs::read_to_string(path)?;
    assert!(data.ends_with('\n'));
    assert!(!data.contains("private marker"));
    assert_eq!(fs::metadata(path)?.permissions().mode() & 0o077, 0);
    Ok(data
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?)
}

#[test]
fn diagnostic_paths_must_be_new_and_distinct() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("source");
    fs::write(&source, b"original")?;
    let path = directory.path().join("both.jsonl");
    for profile in ["both.jsonl", "./both.jsonl"] {
        let duplicate = runner()
            .current_dir(directory.path())
            .args(["--event-log", "both.jsonl", "--profile", profile])
            .arg(&source)
            .output()?;
        assert!(!duplicate.status.success());
        assert!(!path.exists());
    }
    for profile in [&source, &directory.path().join("missing/profile.jsonl")] {
        let output = runner()
            .arg("--event-log")
            .arg(&path)
            .arg("--profile")
            .arg(profile)
            .arg(&source)
            .output()?;
        assert!(!output.status.success());
        assert!(String::from_utf8(output.stderr)?.contains("Creating guest profile"));
        assert!(!path.exists());
    }
    assert_eq!(fs::read(source)?, b"original");
    Ok(())
}

#[test]
fn reports_image_load_failure_without_claiming_a_guest_exit() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("invalid.tar");
    fs::write(&source, b"invalid")?;
    let profile = directory.path().join("profile.jsonl");
    let output = runner()
        .arg("--profile")
        .arg(&profile)
        .arg(source)
        .output()?;
    assert!(!output.status.success());
    let records = rows(&profile)?;
    assert_eq!(records[0]["event"], "profile.start");
    let last = records.last().context("Missing final record")?;
    assert_eq!(last["event"], "profile.finish");
    assert!(last["exit_code"].is_null());
    assert_eq!(last["cpu_us"], 0);
    assert_eq!(last["instructions"], 0);
    assert_eq!(last["page_faults"], 0);
    assert_eq!(last["page_fault_us"], 0);
    assert_eq!(last["syscalls"], serde_json::json!([]));
    Ok(())
}

// Linux can idle during boot. Wait for a new interval of idle time after
// the shell's first output, reading only complete records from the live log.
fn sample_after_output(path: &Path) -> Option<Value> {
    let data = fs::read_to_string(path).ok()?;
    let mut rows = data
        .split_inclusive('\n')
        .filter(|line| line.ends_with('\n'))
        .filter_map(|line| serde_json::from_str::<Value>(line).ok());
    let output = rows.find(|row| row["event"] == "stdio.output")?;
    let idle = output["idle_us"].as_u64()?;
    rows.find(|row| {
        row["event"] == "profile.sample" && row["idle_us"].as_u64().is_some_and(|n| n > idle)
    })
}

#[test]
fn can_read_a_live_profile_while_the_terminal_waits_for_input() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("profile.jsonl");
    let mut child = runner()
        .args(["--tty", "--profile"])
        .arg(&path)
        .arg(images::registry::python()?)
        .args([
            "--",
            "sh",
            "-c",
            "echo ready; read -r line; echo done; exit 17",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut ready = [0; b"ready\r\n".len()];
    let mut received = 0;
    let sample = loop {
        if received < ready.len() {
            let stdout = child.stdout.as_mut().context("Missing stdout")?;
            let mut fds = [PollFd::new(stdout, PollFlags::IN)];
            if poll(&mut fds, Some(&Timespec::default()))? > 0 {
                received += stdout.read(&mut ready[received..])?;
            }
        }
        if ready == *b"ready\r\n"
            && let Some(sample) = sample_after_output(&path)
        {
            break sample;
        }
        if Instant::now() >= deadline || child.try_wait()?.is_some() {
            let _ = child.kill();
            let output = child.wait_with_output()?;
            anyhow::bail!("Missing ready marker or live profile sample: {ready:?} {output:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    // Keep the PTY relay from sending an additional EOF before guest exit.
    let mut input_pipe = child.stdin.take().context("Missing stdin")?;
    input_pipe.write_all(b"private marker\n")?;
    let output = child.wait_with_output()?;
    drop(input_pipe);
    assert_eq!(output.status.code(), Some(17), "{output:?}");
    assert!(output.stdout.ends_with(b"done\r\n"));
    let records = rows(&path)?;
    assert_eq!(records[0]["tty"], true);
    assert_eq!(records[1]["event"], "profile.ready");
    // Console buffers may split a line. The profile records the first output
    // and the first response after each delivery of input, including echo.
    let mut first = true;
    let mut input = None;
    let mut responses = 0;
    for record in &records {
        match record["event"].as_str() {
            Some("stdio.output") if first => {
                assert!(record["since_input_us"].is_null());
                first = false;
            }
            Some("stdio.input") => {
                assert!(!first, "Input reached the guest before its first output");
                input = record["elapsed_us"].as_u64();
            }
            Some("stdio.output") => {
                let start = input.take().context("Output without new input")?;
                let end = record["elapsed_us"]
                    .as_u64()
                    .context("Missing output time")?;
                assert_eq!(
                    end.checked_sub(start).context("Output before input")?,
                    record["since_input_us"]
                );
                responses += 1;
            }
            _ => {}
        }
    }
    assert!(
        responses > 0 && input.is_none(),
        "Missing response to input"
    );
    let last = records.last().context("Missing final record")?;
    assert_eq!(last["event"], "profile.finish");
    assert_eq!(last["exit_code"], 17);
    assert!(last["idle_us"].as_u64() >= sample["idle_us"].as_u64());
    for field in ["instructions", "page_faults", "page_fault_us"] {
        let before = sample[field].as_u64().context("Missing CPU counters")?;
        assert!(before > 0);
        assert!(last[field].as_u64() >= Some(before));
    }
    assert!(last["instructions"].as_u64() > sample["instructions"].as_u64());
    assert!(last["page_fault_us"].as_u64() <= last["cpu_us"].as_u64());
    let mut total = 0;
    for field in ["setup_us", "cpu_us", "syscall_us", "idle_us", "other_us"] {
        total += last[field].as_u64().context("Missing duration")?;
    }
    assert!(last["elapsed_us"].as_u64().unwrap() - total < 5);
    // A blocked read is handled inside Linux. There is no host retry loop.
    let read_count = |row: &Value| {
        row["syscalls"]
            .as_array()?
            .iter()
            .find(|s| s["name"] == "read" && s["number"] == 63)?["calls"]
            .as_u64()
    };
    assert!(read_count(&sample).context("Missing read while blocked")? > 0);
    assert!(read_count(last) >= read_count(&sample));
    let user = last["user_us"].as_u64().context("Missing user time")?;
    let kernel = last["kernel_us"].as_u64().context("Missing kernel time")?;
    assert!(user > 0 && kernel > 0);
    let execution = last["cpu_us"].as_u64().unwrap() + last["syscall_us"].as_u64().unwrap();
    assert!(execution.abs_diff(user + kernel) <= 1);
    Ok(())
}

#[test]
fn profile_and_event_log_keep_separate_records() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let events = directory.path().join("events.jsonl");
    let profile = directory.path().join("profile.jsonl");
    let script = r#"
import ctypes, errno
libc = ctypes.CDLL(None, use_errno=True)
for n in range(10000, 10100):
    assert libc.syscall(n) == -1 and ctypes.get_errno() == errno.ENOSYS
assert libc.prctl(0x7fffffff, 0, 0, 0, 0) == -1
assert ctypes.get_errno() == errno.EINVAL
assert libc.prctl(0x53564d41, 0, 1, 4096, 0) == -1  # PR_SET_VMA
assert ctypes.get_errno() == errno.EINVAL
assert libc.prctl(4, 2, 0, 0, 0) == -1  # Invalid argument to PR_SET_DUMPABLE.
assert ctypes.get_errno() == errno.EINVAL
print('private marker')
"#;
    let output = runner()
        .arg("--event-log")
        .arg(&events)
        .arg("--profile")
        .arg(&profile)
        .arg(images::registry::python()?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"private marker\n");
    assert!(output.stderr.is_empty());
    let records = rows(&events)?;
    #[cfg(target_os = "linux")]
    let records = {
        assert_eq!(records[0]["event"], "host.sandbox");
        &records[1..]
    };
    #[cfg(host_hvf)]
    let records = {
        assert_eq!(records[0]["event"], "host.cpu");
        assert_eq!(records[0]["cpu"], "software");
        &records[1..]
    };
    // EINVAL alone cannot distinguish an unknown operation from bad
    // arguments to an operation Linux implements.
    assert!(records.iter().all(|r| r["event"] == "cpu.exception"
        || (r["event"] == "syscall.unsupported" && r["errno"] == "ENOSYS")));
    assert!(!records.iter().any(|r| r["name"] == "prctl"));
    let unknown: Vec<_> = records
        .iter()
        .filter_map(|r| r["number"].as_u64())
        .filter(|nr| *nr >= 10000)
        .collect();
    assert_eq!(unknown, (10000..10100).collect::<Vec<_>>());
    let records = rows(&profile)?;
    assert!(records.iter().all(|r| r["event"] != "host.sandbox"));
    let last = records.last().context("Missing final record")?;
    assert_eq!(last["exit_code"], 0);
    let calls = last["syscalls"]
        .as_array()
        .context("Missing syscall statistics")?;
    let unknown: Vec<_> = calls.iter().filter(|r| r["number"].is_null()).collect();
    assert_eq!(unknown.len(), 1);
    assert_eq!(unknown[0]["calls"], 100);
    Ok(())
}

#[test]
fn host_cpu_limits_preserve_guest_topology_and_forked_memory() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let script = r#"
import ctypes as c, mmap, os, struct
assert os.cpu_count() == 1 and os.sched_getaffinity(0) == {0}
code = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE, prot=7)
# Increment a private counter at x1, x0 times.
code.write(struct.pack('<6I',
    0xf9400022, # ldr x2, [x1]
    0x91000442, # add x2, x2, #1
    0xf9000022, # str x2, [x1]
    0xf1000400, # subs x0, x0, #1
    0x54ffff81, # b.ne -16
    0xd65f03c0)) # ret
add = c.CFUNCTYPE(None, c.c_ulong, c.c_void_p)(c.addressof(c.c_char.from_buffer(code)))
shared = mmap.mmap(-1, 4096, flags=mmap.MAP_SHARED)
counter = c.c_ulong(21)
children = []
for i in range(3):
    pid = os.fork()
    if pid == 0:
        add(900000+i, c.byref(counter))
        assert counter.value == 900021+i
        offset = i*8
        add(130000+i, c.addressof(c.c_char.from_buffer(shared, offset)))
        os._exit(10+i)
    children.append(pid)
for i, pid in enumerate(children):
    assert os.waitpid(pid,0) == (pid,(10+i)<<8)
assert counter.value == 21
print(*struct.unpack_from('<3Q', shared))
"#;
    // A higher ceiling neither reserves CPUs nor guarantees parallel work.
    for count in [1, 2, 4, 100] {
        let path = directory.path().join(format!("cpu-{count}.jsonl"));
        let output = std::process::Command::new(super::KAKUJI_BIN)
            .args(["run", "--host-cpus", &count.to_string(), "--profile"])
            .arg(&path)
            .arg(images::registry::python()?)
            .args(["--", "python3", "-S", "-c", script])
            .output()?;
        assert!(output.status.success(), "--host-cpus {count}: {output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        assert_eq!(output.stdout, b"130000 130001 130002\n");
        let records = rows(&path)?;
        let last = records.last().context("Missing final record")?;
        assert_eq!(last["event"], "profile.finish");
        assert_eq!(last["exit_code"], 0);
        assert!(
            last["instructions"]
                .as_u64()
                .context("Missing instruction count")?
                > 0
        );
    }
    Ok(())
}
