use super::super::bridge::{GuiChannel, PACKET_CAPACITY, Packet};
use super::super::display::{DisplayMode, DisplayOptions};
use super::super::scene::Rect;
use super::super::{GuiListener, PreparedGui, VncPassword};
use super::updates::Updates;
use super::{Peer, Viewer};
use crate::host::policy::GuiListenerHostPolicy;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(4);
const HELLO: &[u8] = b"RFB 003.008\n";
const REQUEST: &[u8] = &[3, 0, 0, 5, 0, 4, 0, 1, 0, 1];
const SCREEN: Rect = Rect {
    x: 0,
    y: 0,
    width: DisplayMode::DEFAULT.width,
    height: DisplayMode::DEFAULT.height,
};

fn connect(address: SocketAddr) -> anyhow::Result<TcpStream> {
    let mut peer = TcpStream::connect(address)?;
    peer.set_read_timeout(Some(TIMEOUT))?;
    peer.set_write_timeout(Some(TIMEOUT))?;
    let mut version = [0; 12];
    peer.read_exact(&mut version)?;
    assert_eq!(version, HELLO);
    Ok(peer)
}

fn handshake(stream: &mut TcpStream) -> anyhow::Result<()> {
    // The first update request can arrive in the same read as ClientInit.
    stream.write_all(&[HELLO, &[1, 1], REQUEST].concat())?;
    let mut data = [0; 36];
    stream.read_exact(&mut data)?;
    assert_eq!(&data[..6], &[1, 1, 0, 0, 0, 0]);
    assert_eq!(&data[6..8], &DisplayMode::DEFAULT.width.to_be_bytes());
    assert_eq!(&data[8..10], &DisplayMode::DEFAULT.height.to_be_bytes());
    assert_eq!(&data[30..], b"Kakuji");
    pixel(stream)
}

fn pixel(stream: &mut TcpStream) -> anyhow::Result<()> {
    let mut data = [0; 20];
    stream.read_exact(&mut data)?;
    assert_eq!(&data[..4], &[0, 0, 0, 1]);
    assert_eq!(&data[4..12], &REQUEST[2..]);
    assert_eq!(&data[12..16], &[0; 4]); // Raw
    Ok(())
}

fn expect(guest: &mut GuiChannel, expected: Packet<'_>) -> anyhow::Result<()> {
    let deadline = Instant::now() + TIMEOUT;
    let mut packet = [0; PACKET_CAPACITY];
    loop {
        if let Some(actual) = guest.try_receive(&mut packet)? {
            assert_eq!(actual, expected);
            return Ok(());
        }
        assert!(Instant::now() < deadline, "Missing {expected:?}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn takeover_waits_for_client_init_and_resets_the_display_without_audio() -> anyhow::Result<()> {
    let (listener, worker) = GuiListener::bind(super::super::prepare(
        GuiListenerHostPolicy::Vnc {
            address: "127.0.0.1:0".parse()?,
            password_file: None,
        },
        DisplayOptions::default(),
    )?)?;
    let address = listener.tcp.local_addr()?;
    assert!(address.ip().is_loopback());
    assert!(worker.playback.is_none());
    let mut guest = worker.display;
    let _server = listener.serve()?;
    let mut first = connect(address)?;
    handshake(&mut first)?;
    expect(&mut guest, Packet::Open(1))?;

    let mut second = connect(address)?;
    first.write_all(REQUEST)?;
    pixel(&mut first)?;
    handshake(&mut second)?;
    expect(&mut guest, Packet::Close(1))?;
    expect(&mut guest, Packet::Open(2))?;
    assert_eq!(first.read(&mut [0])?, 0);

    // Late malformed data from the retired viewer cannot affect its replacement.
    assert!(guest.try_send(Packet::Bytes(1, &[0xff; 4]))?);
    second.write_all(REQUEST)?;
    pixel(&mut second)?;
    assert!(guest.try_send(Packet::Bytes(2, &[0xff; 4]))?);
    expect(&mut guest, Packet::Close(2))?;
    assert_eq!(second.read(&mut [0])?, 0);

    let mut third = connect(address)?;
    handshake(&mut third)?;
    expect(&mut guest, Packet::Open(3))?;
    drop(third);
    expect(&mut guest, Packet::Close(3))?;
    Ok(())
}

fn viewer() -> anyhow::Result<(Viewer<'static>, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let client = TcpStream::connect(listener.local_addr()?)?;
    let server = listener.accept()?.0;
    server.set_nonblocking(true)?;
    let mut peer = Peer::new(server, None, DisplayMode::DEFAULT);
    peer.output.clear();
    Ok((Viewer::new(peer), client))
}

fn challenge(address: SocketAddr, version: &[u8; 12]) -> anyhow::Result<(TcpStream, [u8; 16])> {
    let mut stream = connect(address)?;
    stream.write_all(version)?;
    if version == b"RFB 003.003\n" {
        let mut security = [0; 4];
        stream.read_exact(&mut security)?;
        assert_eq!(security, 2_u32.to_be_bytes());
    } else {
        let mut security = [0; 2];
        stream.read_exact(&mut security)?;
        assert_eq!(security, [1, 2]);
        stream.write_all(&[2])?;
    }
    let mut nonce = [0; 16];
    stream.read_exact(&mut nonce)?;
    Ok((stream, nonce))
}

#[test]
fn only_an_authenticated_and_initialized_viewer_can_take_over() -> anyhow::Result<()> {
    use des::cipher::{BlockEncrypt, KeyInit};

    let (listener, worker) = GuiListener::bind(PreparedGui {
        gui_host_policy: GuiListenerHostPolicy::Vnc {
            address: "127.0.0.1:0".parse()?,
            password_file: None,
        },
        password: Some(VncPassword::new(b"test")?),
        display: DisplayOptions::new(
            Some("1600x900".parse().unwrap()),
            Some("1.25".parse().unwrap()),
        ),
    })?;
    let address = listener.tcp.local_addr()?;
    let mut guest = worker.display;
    let _server = listener.serve()?;
    // VNC key bytes for the public "test" fixture.
    let cipher = des::Des::new(&[0x2e, 0xa6, 0xce, 0x2e, 0, 0, 0, 0].into());
    let mut active: Option<TcpStream> = None;
    for (session, version) in [
        (1, b"RFB 003.003\n"),
        (2, b"RFB 003.007\n"),
        (3, b"RFB 003.008\n"),
    ] {
        let (mut next, mut response) = challenge(address, version)?;
        for block in response.as_chunks_mut::<8>().0 {
            cipher.encrypt_block(block.into());
        }
        next.write_all(&response)?;
        let mut result = [0; 4];
        next.read_exact(&mut result)?;
        assert_eq!(result, [0; 4]);
        if let Some(first) = &mut active {
            first.write_all(REQUEST)?;
            pixel(first)?;
        }
        next.write_all(&[&[1], REQUEST].concat())?;
        let mut init = [0; 30];
        next.read_exact(&mut init)?;
        assert_eq!(&init[..2], &1600_u16.to_be_bytes());
        assert_eq!(&init[2..4], &900_u16.to_be_bytes());
        assert_eq!(&init[24..], b"Kakuji");
        pixel(&mut next)?;
        if active.is_some() {
            expect(&mut guest, Packet::Close(session - 1))?;
        }
        expect(&mut guest, Packet::Open(session))?;

        let (mut pending, previous) = challenge(address, b"RFB 003.008\n")?;
        pending.write_all(&[0; 7])?;
        next.write_all(REQUEST)?;
        pixel(&mut next)?;
        drop(pending);
        let (mut denied, fresh) = challenge(address, b"RFB 003.008\n")?;
        assert_ne!(previous, fresh);
        denied.write_all(&[0; 17])?;
        let mut failure = [0; 29];
        denied.read_exact(&mut failure)?;
        assert_eq!(&failure[..4], &1_u32.to_be_bytes());
        assert_eq!(&failure[8..], b"Authentication failed");
        assert_eq!(denied.read(&mut [0])?, 0);
        next.write_all(REQUEST)?;
        pixel(&mut next)?;
        active = Some(next);
    }
    drop(active);
    expect(&mut guest, Packet::Close(3))?;
    Ok(())
}

#[test]
fn partial_updates_leave_the_rest_of_the_desktop_dirty() {
    let center = Rect {
        x: 100,
        y: 20,
        width: 112,
        height: 25,
    };
    let mut changes = Updates::new(DisplayMode::DEFAULT);
    changes.request(false, center);
    assert_eq!(changes.take(Some(SCREEN)), Some(center));
    changes.request(true, center);
    assert_eq!(changes.take(None), None);
    let pixel = Rect {
        width: 1,
        height: 1,
        ..center
    };
    assert_eq!(changes.take(Some(pixel)), Some(pixel));
    changes.request(true, SCREEN);
    assert_eq!(changes.take(None), Some(SCREEN));
    changes.request(true, SCREEN);
    assert_eq!(changes.take(None), None);
    changes.request(false, center);
    assert_eq!(changes.take(None), Some(SCREEN));
    assert!(!changes.requested());
}

#[test]
fn a_fragmented_4k_update_keeps_the_far_corner_dirty() {
    let mode = DisplayOptions::new(
        Some("3840x2160".parse().unwrap()),
        Some("2".parse().unwrap()),
    )
    .framebuffer_mode();
    let mut changes = Updates::new(mode);
    let corner = Rect {
        x: 3839,
        y: 2159,
        width: 1,
        height: 1,
    };
    changes.request(true, corner);
    // Fill the bounded dirty region list with unrelated changes, forcing
    // the fallback to mark the whole negotiated display as dirty.
    for x in 0..64 {
        assert_eq!(changes.take(Some(Rect { x, y: 0, ..corner })), None);
    }
    assert_eq!(changes.take(Some(corner)), Some(corner));
    changes.request(true, corner);
    assert_eq!(changes.take(None), None);
    let next = Rect { x: 3838, ..corner };
    assert_eq!(changes.take(Some(next)), None);
    changes.request(true, next);
    assert_eq!(changes.take(None), Some(next));
}

#[test]
fn stalled_tcp_output_keeps_one_frame_and_one_coalesced_request() -> anyhow::Result<()> {
    let (mut view, client) = viewer()?;
    rustix::net::sockopt::set_socket_send_buffer_size(&view.peer.stream, 4096)?;
    rustix::net::sockopt::set_socket_recv_buffer_size(&client, 4096)?;
    let frame_bytes =
        16 + usize::from(DisplayMode::DEFAULT.width) * usize::from(DisplayMode::DEFAULT.height) * 4;
    for _ in 0..128 {
        view.updates.request(false, SCREEN);
        view.update()?;
        assert_eq!(view.peer.output.len(), frame_bytes);
    }
    assert!(view.updates.requested());
    assert!(view.peer.sent < frame_bytes);

    // A slow viewer must still allow the guest to negotiate its display.
    let hello = [
        17, 0, 0, 0, 12, 4, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let mut commands = Vec::new();
    view.scene.feed_bytes(&hello, &mut commands)?;
    assert!(!commands.is_empty());
    assert_eq!(view.peer.output.len(), frame_bytes);
    Ok(())
}
