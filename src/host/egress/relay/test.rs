use super::*;
use handshake::{Flow, Redirect};
use std::cell::Cell;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

// This mock leaves excess connection requests in the simulated guest
// queue, like NFQUEUE. No host connection or resolver is involved.
struct Queue {
    listener: TcpListener,
    source: Cell<u16>,
}

impl Redirect for Queue {
    fn listener(&self) -> &TcpListener {
        &self.listener
    }
    fn queue(&self) -> BorrowedFd<'_> {
        self.listener.as_fd()
    }
    fn next(&self) -> io::Result<Option<(u32, Flow)>> {
        let source = self.source.get();
        let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80);
        self.source.set(source + 1);
        Ok(Some((source.into(), Flow { source, target })))
    }
    fn accept(&self, token: u32) -> io::Result<()> {
        assert_eq!(token, 2);
        Ok(())
    }
    fn deny(&self, token: u32) -> io::Result<()> {
        assert_eq!(token, 1);
        Ok(())
    }
    fn discard(&self, _: u32) -> io::Result<()> {
        unreachable!()
    }
    fn original(&self, _: &TcpStream) -> Option<Flow> {
        unreachable!()
    }
}

#[test]
fn excess_dials_wait_in_linux_until_a_slot_is_free() -> io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let redirect: Box<dyn Redirect> = Box::new(Queue {
        listener,
        source: Cell::new(1),
    });
    let mut handshake = Handshake::from(redirect);
    let (local, _peer) = UnixStream::pair()?;
    local.set_nonblocking(true)?;
    let mut channel: Channel = std::fs::File::from(OwnedFd::from(local)).into();
    let mut streams = BTreeMap::new();
    let mut next = 1;
    let mut close = VecDeque::new();
    for (iteration, released) in [0, 0, 1, 2].into_iter().enumerate() {
        if iteration == 2 {
            assert!(handshake.answer(1, &Packet::Close)?);
        } else if iteration == 3 {
            assert!(handshake.answer(2, &Packet::Connected)?);
        }
        handshake.service(
            &mut channel,
            &mut streams,
            &mut next,
            MAX_STREAMS,
            &mut close,
            &mut Acceptor::default(),
        )?;
        assert_eq!(handshake.dial_slots(), 0);
        assert_eq!(handshake.len(), MAX_DIALS + usize::from(iteration == 3));
        assert_eq!(next as usize, 1 + MAX_DIALS + released);
        assert!(close.is_empty());
    }
    Ok(())
}

#[test]
fn a_cancelled_dial_stays_charged_until_the_connector_finishes() -> io::Result<()> {
    let mut relay = Relay::new(Side::Host);
    let (ready, peer) = UnixStream::pair()?;
    let (_send, result) = std::sync::mpsc::channel();
    relay.dialing.insert(1, (Pending { ready, result }, false));
    relay.receive(1, Packet::Close);
    assert_eq!(relay.capacity(), relay.stream_limit - 1);
    drop(peer);
    let (local, _peer) = UnixStream::pair()?;
    let channel: Channel = std::fs::File::from(OwnedFd::from(local)).into();
    relay.wait(&channel)?;
    assert_eq!(relay.capacity(), relay.stream_limit);
    assert!(relay.streams.is_empty() && relay.refused.is_empty());
    Ok(())
}
