use std::ffi::OsString;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use anyhow::Context as _;

fn run(image: &Path, args: &[&str], stdin: &[u8]) -> anyhow::Result<Output> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_kakuji"))
        .arg("run")
        .arg(image)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .context("Missing Kakuji stdin")?
        .write_all(stdin)?;
    Ok(child.wait_with_output()?)
}

fn image() -> anyhow::Result<OsString> {
    std::env::var_os("KAKUJI_TEST_IMAGE")
        .context("Set KAKUJI_TEST_IMAGE to a linux/arm64 Python image tar")
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn isolated_image_default_command_uses_stdio_and_returns_its_status() -> anyhow::Result<()> {
    let image = image()?;
    let mut host_file = tempfile::NamedTempFile::new()?;
    host_file.write_all(b"host-only\n")?;
    let host_path = serde_json::to_string(&host_file.path().to_string_lossy())?;
    let script = format!(
        r#"import errno, os, socket, sys
assert os.getenv("KAKUJI_PARENT_PID") is None
try:
    open({host_path}, "rb")
except FileNotFoundError:
    pass
else:
    raise AssertionError("opened a host-only file")
try:
    socket.socket(socket.AF_INET, socket.SOCK_STREAM)
except OSError as error:
    assert error.errno in (errno.ENOSYS, errno.EPERM, errno.EAFNOSUPPORT)
else:
    raise AssertionError("opened a socket")
sys.stdout.buffer.write(b"x" * 1081344)
sys.stderr.write("guest stderr\n")
raise SystemExit(7)
"#
    );
    let output = run(Path::new(&image), &[], script.as_bytes())?;
    assert_eq!(
        output.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout.len(), 1_081_344);
    assert!(output.stdout.iter().all(|&byte| byte == b'x'));
    assert_eq!(output.stderr, b"guest stderr\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn image_commands_use_the_guest_path() -> anyhow::Result<()> {
    let image = image()?;
    let image = Path::new(&image);
    for args in [&["ls"][..], &["--", "ls", "-la"][..]] {
        let output = run(image, args, b"")?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("usr"));
        assert!(output.stderr.is_empty());
    }
    let output = run(
        image,
        &["python3"],
        b"print('explicit Python'); raise SystemExit(9)\n",
    )?;
    assert_eq!(
        output.status.code(),
        Some(9),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"explicit Python\n");
    Ok(())
}
