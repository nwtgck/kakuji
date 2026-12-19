use super::{KAKUJI_BIN, image};
use anyhow::{Context as _, ensure};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn cli(home: &Path) -> Command {
    let mut command = Command::new(KAKUJI_BIN);
    command.env("HOME", home).env("XDG_DATA_HOME", home);
    command
}

fn success(output: Output) -> anyhow::Result<Vec<u8>> {
    ensure!(output.status.success(), "{output:?}");
    Ok(output.stdout)
}

pub(super) struct Guest(Child);

impl Drop for Guest {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Guest {
    fn ready(&mut self) -> anyhow::Result<()> {
        let output = self.0.stdout.as_mut().context("Missing main output")?;
        let timeout = Timespec::try_from(Duration::from_secs(30))?;
        let mut fds = [PollFd::new(&*output, PollFlags::IN)];
        ensure!(
            poll(&mut fds, Some(&timeout))? > 0,
            "Timed out waiting for guest"
        );
        let mut bytes = [0; 6];
        output.read_exact(&mut bytes)?;
        assert_eq!(&bytes, b"ready\n");
        Ok(())
    }
}

pub(super) struct Fixture {
    root: tempfile::TempDir,
    image: String,
}

impl Fixture {
    pub(super) fn new() -> anyhow::Result<Self> {
        let root = tempfile::tempdir()?;
        // Exercise Unix socket limits with a long data directory.
        let mut fixture = Self {
            root,
            image: String::new(),
        };
        let output = success(
            fixture
                .cli()
                .args(["cont", "load", "-qi"])
                .arg(image()?)
                .output()?,
        )?;
        fixture.image = String::from_utf8(output)?
            .lines()
            .find_map(|line| line.strip_prefix("Loaded image: "))
            .context("A tagged Docker image is required")?
            .to_owned();
        Ok(fixture)
    }

    pub(super) fn cli(&self) -> Command {
        cli(&self.root.path().join("x".repeat(110)))
    }

    fn ids(&self) -> anyhow::Result<Vec<String>> {
        let output = success(
            self.cli()
                .args(["cont", "ps", "-q", "--no-trunc"])
                .output()?,
        )?;
        Ok(String::from_utf8(output)?
            .lines()
            .map(str::to_owned)
            .collect())
    }

    pub(super) fn start(&self, name: Option<&str>, script: &str) -> anyhow::Result<Guest> {
        let initial = self.ids()?;
        let mut cmd = self.cli();
        cmd.args(["cont", "run", "--pull=never", "-i"]);
        if let Some(name) = name {
            cmd.args(["--name", name]);
        }
        let mut guest = Guest(
            cmd.args([&self.image, "sh", "-c", script])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        // Each poll launches another CLI process. Back off so that checking
        // for readiness does not dominate startup on a single guest CPU.
        let mut delay = Duration::from_millis(25);
        while self.ids()?.len() == initial.len() {
            ensure!(
                guest.0.try_wait()?.is_none(),
                "Container exited before registration"
            );
            ensure!(Instant::now() < deadline, "Container did not become ready");
            std::thread::sleep(delay.min(deadline.saturating_duration_since(Instant::now())));
            delay = (delay * 2).min(Duration::from_millis(500));
        }
        Ok(guest)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Reclaim any transient records left by a test killing a launcher.
        let _ = self.ids();
    }
}

#[test]
fn empty_listing_and_validation_do_not_need_an_image() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let cli = || cli(dir.path());
    assert!(success(cli().args(["cont", "ps", "-q"]).output()?)?.is_empty());
    let listing = success(cli().args(["container", "ps"]).output()?)?;
    assert_eq!(listing, b"CONTAINER ID\tIMAGE\tSTATUS\tNAMES\n");
    for args in [
        vec!["cont", "exec", "missing", "true"],
        vec!["container", "stop", "missing"],
    ] {
        let out = cli().args(args).output()?;
        ensure!(!out.status.success());
        assert!(String::from_utf8(out.stderr)?.contains("No such running container"));
    }
    for invalid in ["", "../data", "-option", "space here", "a:b", "new\nline"] {
        let out = cli()
            .args(["cont", "run", "--pull=never", "--name", invalid, "invalid"])
            .output()?;
        assert_eq!(out.status.code(), Some(2));
    }
    Ok(())
}

#[test]
#[ignore = "requires a tagged linux/arm64 Docker image with a POSIX shell and Unix sockets"]
fn plain_run_with_explicit_control_is_never_registered() -> anyhow::Result<()> {
    let fixture = Fixture::new()?;
    let socket = fixture.root.path().join("private.sock");
    let mut guest = Guest(
        fixture
            .cli()
            .args(["run", "--no-tty", "--control"])
            .arg(&socket)
            .args([
                "--pull=never",
                "--image",
                &fixture.image,
                "sh",
                "-c",
                "echo ready; cat",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?,
    );
    guest.ready()?;
    assert_eq!(
        success(
            fixture
                .cli()
                .arg("exec")
                .arg(&socket)
                .args(["echo", "ok"])
                .output()?
        )?,
        b"ok\n"
    );
    assert!(fixture.ids()?.is_empty());
    let out = fixture
        .cli()
        .args(["cont", "exec"])
        .arg(&socket)
        .arg("true")
        .output()?;
    ensure!(!out.status.success());
    guest.0.stdin.take();
    assert!(guest.0.wait()?.success());
    Ok(())
}

#[test]
#[ignore = "requires a tagged linux/arm64 Docker image with a POSIX shell and Unix sockets"]
fn exec_reuses_the_running_guest_and_preserves_stdio_and_status() -> anyhow::Result<()> {
    let fixture = Fixture::new()?;
    let mut main = fixture.start(Some("demo.1"), "echo data >/tmp/existing; echo ready; cat")?;
    main.ready()?;
    let ids = fixture.ids()?;
    assert_eq!(ids.len(), 1);
    let id = &ids[0];
    assert_eq!(id.len(), 64);
    let short = &id[..12];
    assert_eq!(
        success(fixture.cli().args(["cont", "ps", "-q"]).output()?)?,
        format!("{short}\n").as_bytes()
    );
    assert_eq!(
        String::from_utf8(success(fixture.cli().args(["cont", "ps"]).output()?)?)?
            .lines()
            .nth(1),
        Some(format!("{short}\t{}\tUp\tdemo.1", fixture.image).as_str())
    );
    let collision = fixture
        .cli()
        .args([
            "cont",
            "run",
            "--pull=never",
            "--name",
            "demo.1",
            &fixture.image,
            "true",
        ])
        .output()?;
    ensure!(!collision.status.success());
    assert!(String::from_utf8(collision.stderr)?.contains("already in use"));
    let mut exec = fixture
        .cli()
        .args([
            "container",
            "exec",
            "-i",
            "demo.1",
            "sh",
            "-c",
            "cat /tmp/existing -; echo err >&2; exit 23",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    exec.stdin.take().unwrap().write_all(b"in\0put")?;
    let result = exec.wait_with_output()?;
    assert_eq!(result.status.code(), Some(23), "{result:?}");
    assert_eq!(result.stdout, b"data\nin\0put");
    assert_eq!(result.stderr, b"err\n");
    for selector in [id.as_str(), short, &id[..16]] {
        let mut exec = fixture
            .cli()
            .args(["cont", "exec", selector, "cat"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        exec.stdin.take().unwrap().write_all(b"must not be read")?;
        assert!(success(exec.wait_with_output()?)?.is_empty());
    }
    success(
        fixture
            .cli()
            .args([
                "cont",
                "exec",
                "-t",
                short,
                "sh",
                "-c",
                "test -t 0 && test -t 1",
            ])
            .output()?,
    )?;
    let pair = portable_pty::native_pty_system().openpty(Default::default())?;
    let path = pair.master.tty_name().context("Missing PTY path")?;
    let tty = std::fs::File::from(rustix::fs::open(
        path,
        rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?);
    success(
        fixture
            .cli()
            .args([
                "cont",
                "exec",
                "-it",
                "demo.1",
                "sh",
                "-c",
                "test -t 0 && test -t 1 && test -t 2",
            ])
            .stdin(tty)
            .output()?,
    )?;
    main.0.stdin.take().unwrap().write_all(b"primary")?;
    let mut text = Vec::new();
    main.0.stdout.take().unwrap().read_to_end(&mut text)?;
    assert_eq!(text, b"primary");
    assert!(main.0.wait()?.success());
    assert!(fixture.ids()?.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a tagged linux/arm64 Docker image with a POSIX shell and Unix sockets"]
fn stop_targets_the_primary_and_respects_the_grace_period() -> anyhow::Result<()> {
    let fixture = Fixture::new()?;
    // The fixture keeps stdin open. Wait in a shell builtin so the first
    // guest can handle TERM without continually forking while the second boots.
    let mut graceful = fixture.start(
        Some("graceful"),
        "trap 'exit 17' TERM; echo ready; read -r line",
    )?;
    graceful.ready()?;
    let first = fixture.ids()?.remove(0);
    let mut stubborn = fixture.start(None, "trap '' TERM; echo ready; exec sleep 90")?;
    stubborn.ready()?;
    let second = fixture
        .ids()?
        .into_iter()
        .find(|id| *id != first)
        .context("missing anonymous container")?;
    assert_eq!(
        success(
            fixture
                .cli()
                .args(["cont", "stop", "-t", "5", "graceful"])
                .output()?
        )?,
        b"graceful\n"
    );
    assert_eq!(graceful.0.wait()?.code(), Some(17));
    assert_eq!(fixture.ids()?, [second.as_str()]);
    let start = Instant::now();
    success(
        fixture
            .cli()
            .args(["container", "stop", "--timeout=1", &second[..12]])
            .output()?,
    )?;
    assert!(start.elapsed() >= Duration::from_secs(1));
    assert_eq!(stubborn.0.wait()?.code(), Some(137));
    assert!(fixture.ids()?.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a tagged linux/arm64 Docker image with a POSIX shell and Unix sockets"]
fn reclaim_after_a_crash_and_failed_start() -> anyhow::Result<()> {
    let fixture = Fixture::new()?;
    let mut guest = fixture.start(Some("again"), "sleep 90")?;
    let id = fixture.ids()?.remove(0);
    guest.0.kill()?;
    guest.0.wait()?;
    let failed = fixture
        .cli()
        .args([
            "cont",
            "run",
            "--pull=never",
            "--name",
            "again",
            &fixture.image,
            "/no-such-command",
        ])
        .output()?;
    assert_eq!(failed.status.code(), Some(127), "{failed:?}");
    assert!(fixture.ids()?.is_empty());
    let mut new = fixture.start(Some("again"), "sleep 90")?;
    ensure!(
        !fixture
            .cli()
            .args(["cont", "stop", &id])
            .output()?
            .status
            .success()
    );
    success(
        fixture
            .cli()
            .args(["cont", "stop", "-t0", "again"])
            .output()?,
    )?;
    assert_eq!(new.0.wait()?.code(), Some(137));
    Ok(())
}
