use super::super::channel::{CAPACITY, decode};
use super::*;
use std::net::TcpListener;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

#[derive(Default)]
struct Sink {
    bytes: Vec<u8>,
    room: usize,
}

impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.room == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let n = bytes.len().min(self.room);
        self.bytes.extend_from_slice(&bytes[..n]);
        self.room -= n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn short_writes_preserve_order_and_credit_only_complete_frames() -> io::Result<()> {
    let mut output = Output::default();
    let mut sink = Sink {
        room: 5,
        ..Sink::default()
    };
    output.receive(&mut sink, b"abc")?;
    assert!(output.queue.is_empty());
    output.receive(&mut sink, b"defgh")?;
    output.receive(&mut sink, b"ijk")?;
    output.service(&mut sink)?;
    assert_eq!(sink.bytes, b"abcde");
    assert_eq!(output.credits, 1);
    assert_eq!(output.pending(), 3);

    sink.room = 4;
    output.receive(&mut sink, b"lm")?;
    assert_eq!(sink.bytes, b"abcde");
    output.service(&mut sink)?;
    assert_eq!(sink.bytes, b"abcdefghi");
    assert_eq!(output.credits, 2);
    assert_eq!(output.pending(), 4);
    sink.room = 4;
    output.service(&mut sink)?;
    assert_eq!(sink.bytes, b"abcdefghijklm");
    assert_eq!(output.credits, 4);
    assert!(output.queue.is_empty());
    Ok(())
}

fn pair() -> io::Result<(Stream, TcpStream)> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let client = TcpStream::connect(listener.local_addr()?)?;
    let (socket, _) = listener.accept()?;
    for tcp in [&client, &socket] {
        tcp.set_read_timeout(Some(Duration::from_secs(2)))?;
        tcp.set_nodelay(true)?;
    }
    Ok((Stream::new(socket, Phase::Active), client))
}

#[test]
fn full_window_pauses_reads_and_end_waits_for_all_credits() -> io::Result<()> {
    let (mut stream, mut client) = pair()?;
    let (a, b) = UnixStream::pair()?;
    b.set_nonblocking(true)?;
    let channel = |socket: UnixStream| Channel::from(std::fs::File::from(OwnedFd::from(socket)));
    let (mut tx, mut rx) = (channel(a), channel(b));
    let mut frame = [0; CAPACITY];
    for byte in 0..WINDOW {
        assert!(stream.interest().unwrap().1.contains(PollFlags::IN));
        client.write_all(&[byte])?;
        stream.service(PollFlags::IN);
        assert!(!stream.flush(&mut tx, 1)?);
        assert_eq!(
            decode(rx.try_receive(&mut frame)?.unwrap())?,
            (1, Packet::Data(&[byte]))
        );
    }
    assert!(stream.interest().is_none());
    client.shutdown(Shutdown::Write)?;
    stream.receive(Packet::Credit(1));
    assert!(stream.interest().unwrap().1.contains(PollFlags::IN));
    stream.service(PollFlags::IN);
    assert!(!stream.has_output());
    assert!(!stream.flush(&mut tx, 1)?);
    assert!(rx.try_receive(&mut frame)?.is_none());

    stream.receive(Packet::Credit(WINDOW - 1));
    assert!(stream.has_output());
    assert!(!stream.flush(&mut tx, 1)?);
    assert_eq!(
        decode(rx.try_receive(&mut frame)?.unwrap())?,
        (1, Packet::End)
    );
    // Half-closing one direction leaves the reverse channel available.
    stream.receive(Packet::Data(b"rep"));
    stream.receive(Packet::Data(b"ly"));
    assert!(!stream.flush(&mut tx, 1)?);
    assert_eq!(
        decode(rx.try_receive(&mut frame)?.unwrap())?,
        (1, Packet::Credit(2))
    );
    stream.receive(Packet::End);
    assert!(stream.flush(&mut tx, 1)?);
    let mut response = Vec::new();
    client.read_to_end(&mut response)?;
    assert_eq!(response, b"reply");
    Ok(())
}

#[test]
fn invalid_credits_excess_data_and_premature_end_abort_the_stream() -> io::Result<()> {
    for packet in [
        Packet::Credit(0),
        Packet::Credit(2),
        Packet::Data(b"x"),
        Packet::End,
    ] {
        let (mut stream, _client) = pair()?;
        stream.in_flight = 1;
        for _ in 0..WINDOW {
            stream.receive(Packet::Data(b"data"));
        }
        assert!(matches!(stream.phase, Phase::Active));
        stream.receive(packet);
        assert!(matches!(stream.phase, Phase::Aborting));
        assert_eq!(stream.output.pending(), usize::from(WINDOW));
    }
    Ok(())
}
