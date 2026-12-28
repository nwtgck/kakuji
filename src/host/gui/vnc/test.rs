use super::super::bridge::{GuiChannel, PACKET_CAPACITY, Packet};
use super::super::scene::Rect;
use super::super::{GuiListener, VNC_HEIGHT, VNC_WIDTH};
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
    width: VNC_WIDTH,
    height: VNC_HEIGHT,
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
    assert_eq!(&data[6..8], &VNC_WIDTH.to_be_bytes());
    assert_eq!(&data[8..10], &VNC_HEIGHT.to_be_bytes());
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
    let (listener, worker) = GuiListener::bind(GuiListenerHostPolicy::Vnc("127.0.0.1:0".parse()?))?;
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

fn viewer() -> anyhow::Result<(Viewer, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let client = TcpStream::connect(listener.local_addr()?)?;
    let server = listener.accept()?.0;
    server.set_nonblocking(true)?;
    let mut peer = Peer::new(server);
    peer.output.clear();
    Ok((Viewer::new(peer), client))
}

#[test]
fn partial_updates_leave_the_rest_of_the_desktop_dirty() {
    let center = Rect {
        x: 100,
        y: 20,
        width: 112,
        height: 25,
    };
    let mut changes = Updates::default();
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
fn stalled_tcp_output_keeps_one_frame_and_one_coalesced_request() -> anyhow::Result<()> {
    let (mut view, client) = viewer()?;
    rustix::net::sockopt::set_socket_send_buffer_size(&view.peer.stream, 4096)?;
    rustix::net::sockopt::set_socket_recv_buffer_size(&client, 4096)?;
    let frame_bytes = 16 + usize::from(VNC_WIDTH) * usize::from(VNC_HEIGHT) * 4;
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
