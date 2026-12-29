use super::{GuiChannel, MAX_PAYLOAD, PACKET_CAPACITY, Packet, serve};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

fn channel(stream: UnixStream) -> GuiChannel {
    File::from(OwnedFd::from(stream)).into()
}

fn send(client: &mut GuiChannel, packet: Packet<'_>) -> io::Result<()> {
    assert!(client.try_send(packet)?);
    assert!(client.flush_pending()?);
    Ok(())
}

#[test]
fn relays_split_records_and_replaces_viewers_without_leaking_old_data() -> io::Result<()> {
    let (serial, client) = UnixStream::pair()?;
    serial.set_nonblocking(true)?;
    let timeout = Some(Duration::from_secs(3));
    client.set_read_timeout(timeout)?;
    client.set_write_timeout(timeout)?;
    let mut client = channel(client);
    let (first, mut previous) = UnixStream::pair()?;
    let (second, mut current) = UnixStream::pair()?;
    previous.set_read_timeout(timeout)?;
    current.set_read_timeout(timeout)?;
    current.set_write_timeout(timeout)?;
    let relay = std::thread::spawn(move || {
        let mut links = [first, second].into_iter();
        serve(channel(serial), || {
            links.next().ok_or_else(|| io::ErrorKind::BrokenPipe.into())
        })
    });
    send(&mut client, Packet::Open(1))?;
    send(&mut client, Packet::Bytes(1, &[4, 0]))?;
    send(&mut client, Packet::Open(2))?;
    send(&mut client, Packet::Bytes(1, &[0, 0]))?;
    send(&mut client, Packet::Close(1))?;
    let mut old = Vec::new();
    previous.read_to_end(&mut old)?;
    assert_eq!(old, [4, 0]);

    let record = [4, 0, 0, 0, 10, 11, 12, 13];
    for bytes in record.chunks(3) {
        send(&mut client, Packet::Bytes(2, bytes))?;
    }
    send(&mut client, Packet::End(2))?;
    let mut received = Vec::new();
    current.read_to_end(&mut received)?;
    assert_eq!(received, record);

    let mut response = u32::try_from(MAX_PAYLOAD).unwrap().to_le_bytes().to_vec();
    response.resize(MAX_PAYLOAD + 4, 9);
    current.write_all(&response)?;
    current.shutdown(Shutdown::Write)?;
    received.clear();
    let mut buffer = [0; PACKET_CAPACITY];
    loop {
        match client.try_receive(&mut buffer)? {
            Some(Packet::Bytes(2, bytes)) => received.extend_from_slice(bytes),
            Some(Packet::End(2)) => break,
            other => panic!("Unexpected relay response: {other:?}"),
        }
    }
    assert_eq!(received, response);
    send(&mut client, Packet::Close(2))?;
    send(&mut client, Packet::Open(3))?;
    assert_eq!(client.try_receive(&mut buffer)?, Some(Packet::Close(3)));
    drop(client);
    assert_eq!(
        relay.join().unwrap().unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    Ok(())
}
