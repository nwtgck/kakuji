use super::{images, runner};
use anyhow::{Context as _, ensure};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::process::Stdio;
use std::time::{Duration, Instant};

// The stock Python image has no desktop. Make a Wayland window with two
// distinct XRGB pixels and keep it around while viewers come and go.
const WINDOW: &str = r#"
import os, socket, struct, sys

assert os.environ["XDG_SESSION_TYPE"] == "wayland"
assert not os.path.exists("/dev/snd/pcmC0D0p")
assert not os.path.exists("/dev/snd/controlC0")

display = socket.socket(socket.AF_UNIX)
display.settimeout(10)
display.connect(os.environ["WAYLAND_DISPLAY"])
events = display.makefile("rb")

def request(obj, opcode, *args):
    data = b"".join(a if isinstance(a, bytes) else struct.pack("<I", a) for a in args)
    return struct.pack("<IHH", obj, opcode, 8 + len(data)) + data

def event():
    obj, opcode, size = struct.unpack("<IHH", events.read(8))
    data = events.read(size - 8)
    assert (obj, opcode) != (1, 0), data
    if (obj, opcode) == (5, 0):  # xdg_wm_base.ping
        display.sendall(request(5, 3, data))
    return obj, opcode, data

display.sendall(request(1, 1, 2) + request(1, 0, 3))  # get_registry + sync
interfaces = {}
while True:
    obj, opcode, data = event()
    if (obj, opcode) == (3, 0):
        break
    if (obj, opcode) == (2, 0):
        name, size = struct.unpack_from("<II", data)
        interfaces[data[8:8 + size - 1]] = name

for interface, obj in [(b"wl_compositor", 4), (b"xdg_wm_base", 5), (b"wl_shm", 6)]:
    name = interface + b"\0"
    display.sendall(request(2, 0, interfaces[interface], len(name), name + bytes(-len(name) % 4), 1, obj))

# create_surface, get_xdg_surface, get_toplevel, initial commit
display.sendall(request(4, 0, 7) + request(5, 2, 8, 7) + request(8, 1, 9) + request(7, 6))
while True:
    obj, opcode, data = event()
    if (obj, opcode) == (8, 0):  # xdg_surface.configure
        display.sendall(request(8, 4, data))
        break

pixels = bytes.fromhex("11759aff da6032ff") * 2
fd = os.memfd_create("pixels")
assert os.write(fd, pixels) == len(pixels)
pool = request(6, 0, 10, len(pixels))
assert display.sendmsg([pool], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", fd))]) == len(pool)
os.close(fd)
# create_buffer, attach, damage, commit
display.sendall(request(10, 0, 11, 0, 2, 2, 8, 1) + request(7, 1, 11, 0, 0)
                + request(7, 2, 0, 0, 2, 2) + request(7, 6))
assert input() == "done"
print("guest")
sys.exit(43)
"#;

fn receive_window(address: SocketAddr) -> anyhow::Result<()> {
    let timeout = Duration::from_secs(20);
    let mut viewer = TcpStream::connect_timeout(&address, timeout)?;
    viewer.set_read_timeout(Some(timeout))?;
    viewer.set_write_timeout(Some(timeout))?;
    let mut banner = [0; 12];
    viewer.read_exact(&mut banner)?;
    ensure!(&banner == b"RFB 003.008\n");
    viewer.write_all(&banner)?;
    let mut types = [0; 2];
    viewer.read_exact(&mut types)?;
    ensure!(types == [1, 1]); // SecurityType None
    viewer.write_all(&[1])?;
    let mut status = [0; 4];
    viewer.read_exact(&mut status)?;
    ensure!(status == [0; 4]);
    viewer.write_all(&[0])?; // ClientInit
    let mut init = [0; 24];
    viewer.read_exact(&mut init)?;
    let name_len = u32::from_be_bytes(init[20..24].try_into()?);
    ensure!(name_len <= 1024);
    let mut name = vec![0; name_len as usize];
    viewer.read_exact(&mut name)?;
    ensure!(init[4..8] == [32, 24, 0, 1]); // BGRX, little endian
    let mut request = [3, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    request[6..].copy_from_slice(&init[..4]);
    // The first update can predate the guest's initial Wayland commit.
    let deadline = Instant::now() + timeout;
    loop {
        ensure!(Instant::now() < deadline, "Wayland pixels did not appear");
        viewer.write_all(&request)?;
        request[1] = 1; // subsequent requests are incremental
        let mut update = [0; 4];
        viewer.read_exact(&mut update)?;
        ensure!(update[0] == 0);
        let count = u16::from_be_bytes([update[2], update[3]]);
        for _ in 0..count {
            let mut rect = [0; 12];
            viewer.read_exact(&mut rect)?;
            ensure!(rect[8..] == [0; 4], "Expected a Raw rectangle");
            let width = usize::from(u16::from_be_bytes([rect[4], rect[5]]));
            let height = usize::from(u16::from_be_bytes([rect[6], rect[7]]));
            ensure!(width <= 4096 && height <= 4096);
            let mut pixels = vec![0; width * height * 4];
            viewer.read_exact(&mut pixels)?;
            if pixels
                .windows(8)
                .step_by(4)
                .any(|pair| pair == [0x11, 0x75, 0x9a, 0, 0xda, 0x60, 0x32, 0])
            {
                return Ok(());
            }
        }
    }
}

#[test]
fn vnc_reconnects_to_a_guest_wayland_window_without_enabling_audio() -> anyhow::Result<()> {
    let mut guest = runner()
        .args(["--vnc", "0"])
        .arg(images::registry::python()?)
        .args(["--", "python3", "-S", "-c", WINDOW])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let exchange = (|| -> anyhow::Result<()> {
        let mut stderr =
            BufReader::with_capacity(1, guest.stderr.as_mut().context("Missing stderr")?);
        let mut line = String::new();
        stderr.read_line(&mut line)?;
        let addr: SocketAddr = line
            .trim()
            .strip_prefix("VNC at ")
            .with_context(|| format!("Expected VNC announcement, got {line:?}"))?
            .parse()?;
        ensure!(addr.ip().is_loopback() && addr.port() != 0, "{addr}");
        receive_window(addr).context("Initial VNC viewer")?;
        receive_window(addr).context("Replacement VNC viewer")?;
        guest
            .stdin
            .take()
            .context("Missing stdin")?
            .write_all(b"done\n")?;
        Ok(())
    })();
    if exchange.is_err() {
        let _ = guest.kill();
    }
    let output = guest.wait_with_output()?;
    exchange.with_context(|| format!("{output:?}"))?;
    assert_eq!(output.status.code(), Some(43), "{output:?}");
    assert_eq!(output.stdout, b"guest\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}
