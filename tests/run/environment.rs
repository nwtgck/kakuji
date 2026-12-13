use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::process::Command;

use super::{KAKUJI_BIN, image, runner};

#[test]
fn container_validates_files_before_resolving_the_image() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("app.env");
    std::fs::write(&path, b"OK=1\ninvalid key=private value\n")?;
    let output = Command::new(KAKUJI_BIN)
        .args(["cont", "run", "--pull=never", "--env-file"])
        .arg(path)
        .arg("example:latest")
        .output()?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr)?;
    assert!(
        error.contains("line 2") && error.contains("app.env"),
        "{error}"
    );
    assert!(!error.contains("private value"));
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_receives_only_selected_host_values_and_explicit_overrides() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let log = dir.path().join("events.jsonl");
    let script = r#"
import os, sys
env = os.environb
assert os.environ['HOSTNAME'] == os.uname().nodename
assert env[b'SHARED'] == b'private marker=\xff'
assert env[b'EMPTY'] == env[b'ALSO_EMPTY'] == b''
assert env[b'REPEATED'] == b'last=x'
assert env[b'RAW'] == b'\xfe'
assert env[b'KAKUJI_INTERNAL_WORKER'] == b'guest only'
assert all(k not in env for k in [b'KAKUJI_PARENT_PID', b'HIDDEN', b'PATH', b'RUST_BACKTRACE', b'RUST_LIB_BACKTRACE'])
assert sys.argv[1:] == ['-e', 'EMPTY=unexpected']
print('ok')
"#;
    let output = runner()
        .env("SHARED", OsStr::from_bytes(b"private marker=\xff"))
        .env("HIDDEN", "host only")
        .env("RUST_LIB_BACKTRACE", "1")
        .env("RUST_BACKTRACE", "full")
        .env("ALSO_EMPTY", "")
        .env_remove("PATH")
        .args(["--event-log"])
        .arg(&log)
        .args([
            "-e",
            "SHARED",
            "--env",
            "EMPTY=",
            "-e",
            "ALSO_EMPTY",
            "--env",
            "PATH",
        ])
        .args([
            "--env=REPEATED=first",
            "-e",
            "REPEATED=last=x",
            "-e",
            "KAKUJI_INTERNAL_WORKER=guest only",
        ])
        .arg("-e")
        .arg(OsStr::from_bytes(b"RAW=\xfe"))
        .arg(image()?)
        .args([
            "--",
            "/usr/local/bin/python3",
            "-S",
            "-c",
            script,
            "-e",
            "EMPTY=unexpected",
        ])
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    assert_eq!(output.stdout, b"ok\n");
    assert!(!std::fs::read_to_string(log)?.contains("private marker"));
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn shell_cd_uses_the_guest_account_home() -> anyhow::Result<()> {
    let image = image()?;
    for (args, expected) in [(&[][..], "/root"), (&["--env", "HOME=/tmp"][..], "/tmp")] {
        let output = runner()
            .env("HOME", "/unrelated-host-home")
            .args(args)
            .arg(&image)
            .args(["--", "/bin/sh", "-c", "cd && pwd"])
            .output()?;
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, format!("{expected}\n").as_bytes());
        assert!(output.stderr.is_empty());
    }
    let output = runner()
        .env_remove("HOME")
        .args(["--env", "HOME"])
        .arg(&image)
        .args([
            "--",
            "python3",
            "-S",
            "-c",
            "import os; assert 'HOME' not in os.environ",
        ])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    Ok(())
}

#[test]
fn backtraces_are_opt_in_and_stay_on_stderr() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("missing.tar");
    for (lib, panic, expected) in [
        (None, None, false),
        (Some("0"), Some("1"), false),
        (Some("1"), Some("0"), true),
        (None, Some("1"), true),
    ] {
        let mut command = Command::new(KAKUJI_BIN);
        command
            .env_remove("RUST_LIB_BACKTRACE")
            .env_remove("RUST_BACKTRACE");
        if let Some(level) = lib {
            command.env("RUST_LIB_BACKTRACE", level);
        }
        if let Some(level) = panic {
            command.env("RUST_BACKTRACE", level);
        }
        let output = command.arg("run").arg(&missing).output()?;
        assert_eq!(output.status.code(), Some(125));
        assert!(output.stdout.is_empty());
        let text = String::from_utf8(output.stderr)?;
        assert!(
            text.contains("missing.tar") && text.contains("os error 2"),
            "{text}"
        );
        assert_eq!(text.contains("Stack backtrace:"), expected, "{text}");
    }
    Ok(())
}
