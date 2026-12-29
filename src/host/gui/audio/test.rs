use super::super::GuiListener;
use super::super::bridge::{PACKET_CAPACITY, Packet};
use super::{MAX_PACKET, MAX_UNACKED, Playback};
use crate::host::policy::GuiListenerHostPolicy;
use std::io::{self, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(3);

#[test]
fn only_the_active_display_can_request_playback() -> anyhow::Result<()> {
    let (listener, worker) = GuiListener::bind(super::super::prepare(
        GuiListenerHostPolicy::Http("127.0.0.1:0".parse()?),
        Default::default(),
    )?)?;
    let mut guest = worker.display;
    let address = listener.tcp.local_addr()?;
    let source = worker.playback.unwrap();
    let _server = listener.serve()?;
    let origin = format!("http://{address}");
    let tag = "0123456789abcdef0123456789abcdef";
    let path = format!("/audio?viewer={tag}");
    let connect = |path: &str, origin: &str| -> io::Result<TcpStream> {
        let mut stream = TcpStream::connect(address)?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: {address}\r\nOrigin: {origin}\r\n\
             Connection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )?;
        Ok(stream)
    };
    let response = |stream: &mut TcpStream, code: u16| -> io::Result<()> {
        let mut reply = Vec::new();
        while !reply.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte)?;
            reply.push(byte[0]);
        }
        assert!(reply.starts_with(format!("HTTP/1.1 {code} ").as_bytes()));
        Ok(())
    };
    response(&mut connect(&path, &origin)?, 409)?;
    let mut view = connect(&format!("/ws?viewer={tag}"), &origin)?;
    let mut buf = [0; PACKET_CAPACITY];
    let start = Instant::now();
    while guest.try_receive(&mut buf)? != Some(Packet::Open(1)) {
        assert!(start.elapsed() < TIMEOUT);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(guest.try_send(Packet::Bytes(1, b"\x02\0\0\0hi"))?);
    response(&mut view, 101)?;
    response(&mut connect(&path, "http://other.test")?, 400)?;
    response(&mut connect("/audio?viewer=0123", &origin)?, 400)?;
    response(
        &mut connect("/audio?viewer=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", &origin)?,
        409,
    )?;
    let mut playback = connect(&path, &origin)?;
    response(&mut playback, 101)?;
    // Drop an empty packet, an incomplete stereo frame and an oversized
    // datagram without losing the first complete packet that follows.
    source.send(&[0; 8])?;
    source.send(&[0; 11])?;
    source.send(&[0; MAX_PACKET + 4])?;
    let packet = [1; MAX_PACKET];
    source.send(&packet)?;
    let mut frame = [0; MAX_PACKET + 4];
    playback.read_exact(&mut frame)?;
    assert_eq!(&frame[..2], b"\x82\x7e");
    assert_eq!(&frame[2..4], &(MAX_PACKET as u16).to_be_bytes());
    assert_eq!(&frame[4..], &packet);
    let mut resumed = connect(&path, &origin)?;
    response(&mut resumed, 101)?;
    assert_eq!(playback.read(&mut buf)?, 0);
    // A new display replaces the old viewer, even if it never requests sound.
    let _other = connect("/ws", &origin)?;
    assert_eq!(resumed.read(&mut buf)?, 0);
    let mut reply = Vec::new();
    view.read_to_end(&mut reply)?;
    assert_eq!(reply, b"\x82\x02hi\x88\x02\x0f\xa0");
    response(&mut connect(&path, &origin)?, 409)?;
    Ok(())
}

#[test]
fn a_stalled_client_drops_packets_and_resumes_at_the_live_position() -> anyhow::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut receiver = TcpStream::connect(listener.local_addr()?)?;
    let stream = listener.accept()?.0;
    stream.set_read_timeout(Some(TIMEOUT))?;
    receiver.set_read_timeout(Some(TIMEOUT))?;
    let mut playback = Playback::new(stream, Vec::new());
    for position in 0..100 {
        playback.play(&[position; 12])?;
    }
    assert_eq!(playback.unacked, MAX_UNACKED);
    let mut frame = [0; 14];
    for position in 0..MAX_UNACKED {
        receiver.read_exact(&mut frame)?;
        assert_eq!(&frame[..2], b"\x82\x0c");
        assert_eq!(&frame[2..], &[position; 12]);
    }
    // A masked binary ACK split between reads grants exactly one packet.
    receiver.write_all(b"\x82\x81\0\0\0\0")?;
    playback.ready()?;
    assert_eq!(playback.unacked, MAX_UNACKED);
    receiver.write_all(&[1])?;
    let start = Instant::now();
    while playback.unacked == MAX_UNACKED {
        assert!(start.elapsed() < TIMEOUT);
        playback.ready()?;
    }
    playback.play(&[100; 12])?;
    receiver.read_exact(&mut frame)?;
    assert_eq!(&frame[2..], &[100; 12]);
    // Audio is output only. Reject input larger than one ACK from the header.
    receiver.write_all(b"\x82\x82\0\0\0\0")?;
    let start = Instant::now();
    let error = loop {
        assert!(start.elapsed() < TIMEOUT);
        if let Err(error) = playback.ready() {
            break error;
        }
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    Ok(())
}
