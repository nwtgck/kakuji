use super::{images, runner};
use anyhow::Context as _;
use std::net::SocketAddr;
use std::process::Output;

#[test]
fn ordinary_runs_have_no_display_service() -> anyhow::Result<()> {
    let output = runner()
        .env("WAYLAND_DISPLAY", "host")
        .env("XDG_RUNTIME_DIR", "/host")
        .env("XDG_SESSION_TYPE", "host")
        .arg(images::registry::alpine()?)
        .args([
            "--",
            "sh",
            "-ec",
            r#"
                test -z "${WAYLAND_DISPLAY+x}"
                test -z "${XDG_RUNTIME_DIR+x}"
                test -z "${XDG_SESSION_TYPE+x}"
                test ! -e /dev/vport0p4
                test ! -e /dev/kakuji-display
                test ! -e /dev/snd/pcmC0D0p
                test ! -e /dev/snd/controlC0
            "#,
        ])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

fn run_without_viewer(endpoint: &str, guest_port: u16) -> anyhow::Result<Output> {
    let script = r#"
import os, socket, stat, struct, sys
assert not os.path.exists('/kakuji-display')
assert os.environ['XDG_SESSION_TYPE'] == 'wayland'
runtime = os.stat(os.environ['XDG_RUNTIME_DIR'])
assert stat.S_IMODE(runtime.st_mode) == 0o700
assert runtime.st_uid == os.getuid()
for path, mode in [('/dev/snd/pcmC0D0p', os.O_WRONLY), ('/dev/snd/controlC0', os.O_RDWR)]:
    if sys.argv[1] == '--gui':
        assert stat.S_ISCHR(os.stat(path).st_mode)
        os.close(os.open(path, mode | os.O_NONBLOCK))
    else:
        assert not os.path.exists(path)
with socket.socket() as server, socket.socket(socket.AF_UNIX) as display:
    server.bind(('127.0.0.1', int(sys.argv[2])))
    server.listen()
    display.settimeout(5)
    display.connect(os.environ['WAYLAND_DISPLAY'])
    creds = display.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    pid, uid, gid = struct.unpack('iII', creds)
    assert (uid, gid) == (os.getuid(), os.getgid())
    with open(f'/proc/{pid}/comm') as peer:
        assert peer.read().strip() == 'kakuji-display'
    # wl_display.sync with a new wl_callback object, followed by its done event.
    display.sendall(struct.pack('IHHI', 1, 0, 12, 2))
    with display.makefile('rb') as events:
        reply = events.read(12)
    assert struct.unpack('IHHI', reply)[:3] == (2, 0, 12), reply
print('sync')
sys.exit(43)
"#;
    Ok(runner()
        .args([endpoint, "0"])
        .arg(images::registry::python()?)
        .args(["--", "python3", "-S", "-c", script, endpoint])
        .arg(guest_port.to_string())
        .output()?)
}

#[test]
fn gui_supplies_a_ready_wayland_display_without_a_viewer_or_a_guest_tcp_port() -> anyhow::Result<()>
{
    let output = run_without_viewer("--gui", 8080)?;
    assert_eq!(output.status.code(), Some(43), "{output:?}");
    assert_eq!(output.stdout, b"sync\n");
    let stderr = String::from_utf8(output.stderr)?;
    assert!(stderr.starts_with("GUI at http://127.0.0.1:"), "{stderr}");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    Ok(())
}

#[test]
fn rdp_supplies_wayland_without_a_viewer_audio_or_a_guest_tcp_port() -> anyhow::Result<()> {
    let output = run_without_viewer("--rdp", 3389)?;
    let stderr = std::str::from_utf8(&output.stderr)?;
    if !graviola::util::is_cpu_supported() {
        assert!(!output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(
            stderr.contains("RDP TLS is not supported on this CPU"),
            "{stderr}"
        );
        assert!(!stderr.contains("RDP at "), "{stderr}");
        return Ok(());
    }
    assert_eq!(output.status.code(), Some(43), "{output:?}");
    assert_eq!(output.stdout, b"sync\n");
    let mut lines = stderr.lines();
    let address: SocketAddr = lines
        .next()
        .and_then(|line| line.strip_prefix("RDP at "))
        .context("Missing RDP listener address")?
        .parse()?;
    assert_eq!(address.ip(), std::net::Ipv4Addr::LOCALHOST);
    assert_ne!(address.port(), 0);
    let fingerprint = lines
        .next()
        .and_then(|line| line.strip_prefix("RDP certificate SHA-256: "))
        .context("Missing RDP certificate fingerprint")?;
    assert_eq!(fingerprint.split(':').count(), 32, "{stderr}");
    assert!(
        fingerprint
            .split(':')
            .all(|byte| byte.len() == 2 && byte.bytes().all(|b| b.is_ascii_hexdigit())),
        "{stderr}"
    );
    assert!(lines.next().is_none(), "{stderr}");
    Ok(())
}
