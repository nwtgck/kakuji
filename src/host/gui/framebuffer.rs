//! Common bridge handling for the local compositors used by VNC and RDP.
//! HTTP forwards display records directly and has no host-side Scene.

use std::io;
use std::net::TcpListener;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;

use super::bridge::{GuiChannel, PACKET_CAPACITY};
use super::scene::Scene;
use super::session::{DisplayEvent, DisplaySession};

// Drain even when the TCP send buffer is full. Only the latest scene and
// one in-flight update are needed for an arbitrarily slow client. The
// protocol-specific viewer owns its Scene and is dropped along with it.
pub(super) fn receive_guest<V>(
    channel: &mut GuiChannel,
    display: &mut DisplaySession,
    packet: &mut [u8; PACKET_CAPACITY],
    viewer: &mut Option<V>,
    scene: impl Fn(&mut V) -> &mut Scene,
) -> io::Result<()> {
    // A continuous stream of pointer events must leave room to read
    // guest updates on the same turn.
    if display.input_pending() {
        display.flush(channel, false)?;
    }
    for _ in 0..32 {
        if display.input_pending() {
            break;
        }
        let Some(data) = channel.try_receive(packet)? else {
            break;
        };
        // A retired link can still be waiting for acknowledgement of End.
        let event = display.event(data);
        let Some(active) = viewer.as_mut() else {
            continue;
        };
        match event {
            Some(DisplayEvent::Bytes(data)) => {
                if scene(active)
                    .feed_bytes(data, display.input_buffer())
                    .is_ok()
                {
                    continue;
                }
            }
            Some(DisplayEvent::Close | DisplayEvent::End) => {}
            None => continue,
        }
        display.detach();
        *viewer = None;
    }
    Ok(())
}

pub(super) fn wait(
    listener: &TcpListener,
    channel: &GuiChannel,
    display: &DisplaySession,
    handshake: Option<PollFd<'_>>,
    viewer: Option<PollFd<'_>>,
) -> io::Result<()> {
    let mut bridge = PollFlags::empty();
    if channel.has_pending() || (!display.draining() && display.has_pending(false)) {
        bridge |= PollFlags::OUT;
    }
    if !display.input_pending() {
        bridge |= PollFlags::IN;
    }
    let mut fds = [
        PollFd::new(listener, PollFlags::IN),
        PollFd::new(channel, bridge),
        PollFd::new(listener, PollFlags::empty()),
        PollFd::new(listener, PollFlags::empty()),
    ];
    let mut n = 2;
    for fd in [handshake, viewer].into_iter().flatten() {
        fds[n] = fd;
        n += 1;
    }
    // Check for guest shutdown even when no client or bridge is active.
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 50_000_000,
    };
    match poll(&mut fds[..n], Some(&timeout)) {
        Ok(_) | Err(Errno::INTR) => Ok(()),
        Err(e) => Err(e.into()),
    }
}
