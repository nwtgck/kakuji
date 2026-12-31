use super::{Server, protocol, tls};
use crate::framed::FramedChannel;
use crate::host::gui::bridge::{GuiChannel, PACKET_CAPACITY, Packet};
use crate::host::gui::display::DisplayMode;
use crate::host::gui::viewer_call::{Call, call};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection, StreamOwned};

const TIMEOUT: Duration = Duration::from_secs(5);
// Fast-path A down followed by a held left click on the one-pixel window.
const PRESS: [u8; 11] = [8, 11, 0, 30, 32, 0, 0x90, 24, 0, 48, 0];
type Client = StreamOwned<ClientConnection, TcpStream>;

struct Fixture {
    address: SocketAddr,
    client: Arc<ClientConfig>,
    guest: GuiChannel,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<io::Result<()>>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.thread.take().map(thread::JoinHandle::join);
    }
}

impl Fixture {
    fn new(mode: DisplayMode) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        rustix::net::sockopt::set_socket_send_buffer_size(&listener, 4096)?;
        let address = listener.local_addr()?;
        let (config, client) = tls::test_configs(address.ip())?;
        let server = Server {
            config,
            fingerprint: String::new(),
        };
        let (channel, guest) = FramedChannel::pair()?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let thread = thread::spawn(move || server.run(listener, GuiChannel(channel), &flag, mode));
        Ok(Self {
            address,
            client,
            guest: GuiChannel(guest),
            stop,
            thread: Some(thread),
        })
    }

    fn connect(&self) -> io::Result<TcpStream> {
        let stream = TcpStream::connect(self.address)?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        Ok(stream)
    }

    fn secure(&self, early_hello: bool) -> anyhow::Result<Client> {
        let mut stream = self.connect()?;
        // Deliberately leave the large initial bitmap unread.
        rustix::net::sockopt::set_socket_recv_buffer_size(&stream, 4096)?;
        let mut client = ClientConnection::new(self.client.clone(), self.address.ip().into())?;
        let mut request = protocol::connection_frames().remove(0);
        if early_hello {
            client.write_tls(&mut request)?;
        }
        stream.write_all(&request)?;
        expect_negotiation(stream, 2).map(|tcp| StreamOwned::new(client, tcp))
    }
}

fn expect_negotiation(mut stream: TcpStream, kind: u8) -> anyhow::Result<TcpStream> {
    let mut reply = [0; 19];
    stream.read_exact(&mut reply)?;
    assert_eq!(&reply[11..], &[kind, 0, 8, 0, 1, 0, 0, 0]);
    Ok(stream)
}

fn receive(
    guest: &mut GuiChannel,
    check: impl FnOnce(Packet<'_>) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let deadline = Instant::now() + TIMEOUT;
    let mut buffer = [0; PACKET_CAPACITY];
    loop {
        if let Some(packet) = guest.try_receive(&mut buffer)? {
            return check(packet);
        }
        anyhow::ensure!(Instant::now() < deadline, "No guest display packet");
        thread::sleep(Duration::from_millis(1));
    }
}

fn expect(guest: &mut GuiChannel, expected: Packet<'_>) -> anyhow::Result<()> {
    receive(guest, |actual| {
        assert_eq!(actual, expected);
        Ok(())
    })
}

fn focus(guest: &mut GuiChannel, id: u32, locks: Option<u32>) -> anyhow::Result<()> {
    expect(guest, Packet::Open(id))?;
    // A one-pixel toplevel for receiving the test key.
    let mut record = vec![12, 4, 0, 0, 0, 8, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 17];
    for word in [2_u32, 7, 1, 1, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0] {
        record.extend(word.to_le_bytes());
    }
    record.push(2);
    for word in [2_u32, 7, 1, 1, 1, 0, 0, 1, 1, 0xffffffff] {
        record.extend(word.to_le_bytes());
    }
    let mut message = Vec::from((record.len() as u32).to_le_bytes());
    message.extend(record);
    assert!(guest.try_send(Packet::Bytes(id, &message))?);
    let mut expected = Vec::new();
    call(&mut expected, Call::Init, &[1, 120, 0]);
    call(&mut expected, Call::SetGpuSource, &[0]);
    call(&mut expected, Call::DesktopSize, &[1280, 720]);
    call(&mut expected, Call::SetBounds, &[1280, 720, 1280, 720]);
    if let Some(locks) = locks {
        call(&mut expected, Call::KeyboardLocks, &[locks]);
    }
    call(&mut expected, Call::SetWindowPosition, &[2, 7, 24, 48]);
    call(&mut expected, Call::KeyboardEnter, &[2, 7]);
    expect(guest, Packet::Bytes(id, &expected))
}

fn held_input(guest: &mut GuiChannel, id: u32, down: bool) -> anyhow::Result<()> {
    receive(guest, |packet| {
        let Packet::Bytes(generation, data) = packet else {
            anyhow::bail!("Expected input");
        };
        assert_eq!(generation, id);
        // Each of these calls has four words. Ignore the two event times.
        let timestamp = |record: &[u8]| u32::from_le_bytes(record[15..19].try_into().unwrap());
        let mut expected = Vec::new();
        let first = timestamp(data);
        let last = timestamp(&data[data.len() - 27..]);
        if down {
            call(&mut expected, Call::Key, &[2, first, 30, 1]);
            call(&mut expected, Call::PointerEnter, &[2, 7, 0, 0]);
            call(&mut expected, Call::PointerButton, &[2, last, 272, 1]);
        } else {
            call(&mut expected, Call::PointerButton, &[2, first, 272, 0]);
            call(&mut expected, Call::Key, &[2, last, 30, 0]);
        }
        assert_eq!(data, expected);
        Ok(())
    })
}

fn released(guest: &mut GuiChannel, id: u32) -> anyhow::Result<()> {
    held_input(guest, id, false)?;
    expect(guest, Packet::End(id))?;
    assert!(guest.try_send(Packet::End(id))?);
    expect(guest, Packet::Close(id))
}

#[test]
fn activation_alone_takes_over_and_releases_held_input() -> anyhow::Result<()> {
    if !graviola::util::is_cpu_supported() {
        return Ok(());
    }
    let mut fixture = Fixture::new(DisplayMode::default())?;
    let frames = protocol::connection_frames();
    let mut first = fixture.secure(true)?;
    first.write_all(&frames[1..].concat())?;
    focus(&mut fixture.guest, 1, None)?;

    // A plaintext-only peer must receive the rejection before EOF.
    let mut plain = fixture.connect()?;
    let mut request = frames[0].clone();
    request[15..].fill(0);
    plain.write_all(&request)?;
    let mut rejected = expect_negotiation(plain, 3)?;
    assert_eq!(rejected.read(&mut [0])?, 0);

    // Neither an unfinished TLS handshake nor a valid TLS session with an
    // unfinished activation takes away control from the original peer.
    let mut pending = fixture.connect()?;
    pending.write_all(&frames[0])?;
    let _pending = expect_negotiation(pending, 2)?;
    let mut second = fixture.secure(false)?;
    let last = frames.len() - 1;
    second.write_all(&frames[1..last].concat())?;
    // Before activation, only the last synchronization (Caps Lock) should
    // reach the new seat. Neither seat should see this early S press.
    second.write_all(&[4, 3, 0x62, 4, 3, 0x64, 4, 4, 0, 31])?;
    first.write_all(&PRESS[..1])?;
    first.write_all(&PRESS[1..])?;
    held_input(&mut fixture.guest, 1, true)?;

    second.write_all(&frames[last])?;
    released(&mut fixture.guest, 1)?;
    focus(&mut fixture.guest, 2, Some(1))?;
    // The matching S release crosses activation. It must not become an
    // orphan key-up in the new guest link.
    second.write_all(&[4, 4, 1, 31])?;
    second.write_all(&PRESS)?;
    held_input(&mut fixture.guest, 2, true)?;
    drop(second);
    released(&mut fixture.guest, 2)?;
    Ok(())
}

#[test]
fn suppress_output_keeps_input_and_only_affects_the_requesting_viewer() -> anyhow::Result<()> {
    if !graviola::util::is_cpu_supported() {
        return Ok(());
    }
    let mut fixture = Fixture::new(DisplayMode::default())?;
    let activate = protocol::connection_frames()[1..].concat();
    let mut first = fixture.secure(false)?;
    first.write_all(&activate)?;
    focus(&mut fixture.guest, 1, None)?;
    for on in [true, false, true] {
        let request = protocol::suppress_frame(on);
        first.write_all(&request)?;
        first.write_all(&request)?;
        let mut expected = Vec::new();
        call(&mut expected, Call::SetSuspended, &[u32::from(on)]);
        expect(&mut fixture.guest, Packet::Bytes(1, &expected))?;
    }
    first.write_all(&PRESS)?;
    held_input(&mut fixture.guest, 1, true)?;
    let mut second = fixture.secure(false)?;
    second.write_all(&activate)?;
    released(&mut fixture.guest, 1)?;
    focus(&mut fixture.guest, 2, None)?;
    Ok(())
}

#[test]
fn active_viewers_get_a_final_mcs_reason_and_clean_tls_eof() -> anyhow::Result<()> {
    if !graviola::util::is_cpu_supported() {
        return Ok(());
    }
    // Keep the full first frame within the client's small receive buffer.
    let mut fixture = Fixture::new(DisplayMode {
        width: 8,
        height: 8,
        logical_width: 8,
        logical_height: 8,
        density_120: 120,
    })?;
    let activate = protocol::connection_frames()[1..].concat();
    let mut first = fixture.secure(false)?;
    first.write_all(&activate)?;
    expect(&mut fixture.guest, Packet::Open(1))?;
    let mut second = fixture.secure(false)?;
    second.write_all(&activate)?;
    expect(&mut fixture.guest, Packet::Close(1))?;
    expect(&mut fixture.guest, Packet::Open(2))?;

    // rustls reports UnexpectedEof if the server simply drops its socket.
    let mut bytes = Vec::new();
    first.read_to_end(&mut bytes)?;
    assert!(bytes.ends_with(&[3, 0, 0, 9, 2, 0xf0, 0x80, 0x20, 0x80]));
    fixture.stop.store(true, Ordering::Relaxed);
    bytes.clear();
    second.read_to_end(&mut bytes)?;
    assert!(bytes.ends_with(&[3, 0, 0, 9, 2, 0xf0, 0x80, 0x21, 0x80]));
    Ok(())
}

#[test]
fn shutdown_does_not_wait_for_a_slow_viewer() -> anyhow::Result<()> {
    if !graviola::util::is_cpu_supported() {
        return Ok(());
    }
    let mut fixture = Fixture::new(DisplayMode::default())?;
    let mut client = fixture.secure(false)?;
    client.write_all(&protocol::connection_frames()[1..].concat())?;
    focus(&mut fixture.guest, 1, None)?;
    fixture.stop.store(true, Ordering::Relaxed);
    let worker = fixture.thread.take().unwrap();
    let deadline = Instant::now() + TIMEOUT;
    while !worker.is_finished() {
        anyhow::ensure!(Instant::now() < deadline, "RDP server stalled on shutdown");
        thread::sleep(Duration::from_millis(2));
    }
    worker.join().unwrap()?;
    Ok(())
}

#[test]
fn announce_the_actual_bind_address_and_warn_only_for_non_loopback() -> anyhow::Result<()> {
    if !graviola::util::is_cpu_supported() {
        return Ok(());
    }
    let server = Server::new("127.0.0.1".parse()?)?;
    for address in [
        "127.0.0.1:3001",
        "[::1]:3002",
        "0.0.0.0:3003",
        "[::]:3004",
        "192.0.2.5:3005",
    ] {
        let endpoint: SocketAddr = address.parse()?;
        let notice = server.announcement(endpoint);
        let mut lines = notice.lines();
        assert_eq!(lines.next(), Some(format!("RDP at {address}").as_str()));
        assert!(
            lines
                .next()
                .unwrap()
                .starts_with("RDP certificate SHA-256: ")
        );
        assert_eq!(lines.next().is_some(), !endpoint.ip().is_loopback());
        assert!(lines.next().is_none());
    }
    Ok(())
}
