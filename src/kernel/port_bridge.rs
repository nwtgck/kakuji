use crate::kernel::{KernelError, KernelResult};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use crate::host::egress::MAX_PAYLOAD;
use rustix::event::{PollFd, Timespec, poll};

use super::egress::{Egress, Stream};
use super::tcp_loopback::{SharedNetwork, TcpSocket, WOULD_BLOCK};

const CONNECT_RETRY: Duration = Duration::from_millis(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Default)]
pub(super) struct PortBridge {
    connections: Vec<Connection>,
}

struct Connection {
    id: u32,
    target: SocketAddrV4,
    socket: TcpSocket,
    connecting: Option<(Instant, Instant)>,
    host_ended: bool,
    guest_ended: bool,
}

impl PortBridge {
    pub(super) fn pump(&mut self, network: &SharedNetwork) -> bool {
        let accepted = network
            .borrow_mut()
            .egress
            .as_mut()
            .map(Egress::accepted)
            .unwrap_or_default();
        let mut progress = !accepted.is_empty();
        for (id, port) in accepted {
            let now = Instant::now();
            let socket = TcpSocket::new(network.clone(), true);
            socket.set_no_delay(true);
            self.connections.push(Connection {
                id,
                target: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
                socket,
                connecting: Some((now, now + CONNECT_TIMEOUT)),
                host_ended: false,
                guest_ended: false,
            });
        }
        let mut index = 0;
        while index < self.connections.len() {
            let connection = &mut self.connections[index];
            let id = connection.id;
            let mut stream = network
                .borrow_mut()
                .egress
                .as_mut()
                .expect("port broker")
                .take_incoming(id);
            let (moved, finished) = connection.service(&mut stream);
            let mut network_ref = network.borrow_mut();
            let broker = network_ref.egress.as_mut().expect("port broker");
            broker.put_incoming(id, stream);
            if finished {
                broker.close(id);
            }
            drop(network_ref);
            progress |= moved || finished;
            if finished {
                self.connections.swap_remove(index);
            } else {
                index += 1;
            }
        }
        progress
    }

    pub(super) fn next_deadline(&self) -> Option<Instant> {
        self.connections
            .iter()
            .filter_map(|connection| connection.connecting.map(|(retry, _)| retry))
            .min()
    }

    pub(super) fn finish(&mut self, network: &SharedNetwork) -> KernelResult<()> {
        let deadline = Instant::now() + Duration::from_secs(2);
        for connection in &mut self.connections {
            connection.host_ended = true;
        }
        while self
            .connections
            .iter()
            .any(|connection| connection.connecting.is_none() && !connection.guest_ended)
            && Instant::now() < deadline
        {
            let progressed = network
                .borrow_mut()
                .pump_egress()
                .map_err(|e| KernelError::Io(e).context("Draining forwarded connections"))?
                .unwrap_or(false);
            if self.pump(network) || progressed {
                continue;
            }
            let network = network.borrow();
            let Some((fd, flags)) = network.egress.as_ref().and_then(Egress::poll_fd) else {
                break;
            };
            let timeout = Timespec {
                tv_sec: 0,
                tv_nsec: 2_000_000,
            };
            match poll(&mut [PollFd::from_borrowed_fd(fd, flags)], Some(&timeout)) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(KernelError::Os(e).context("Polling the network broker")),
            }
        }
        Ok(())
    }
}

impl Connection {
    fn service(&mut self, stream: &mut Stream) -> (bool, bool) {
        if stream.connected().is_err() {
            return (false, true);
        }
        let mut progress = false;
        if let Some((retry, deadline)) = self.connecting {
            let now = Instant::now();
            if now < retry {
                return (false, false);
            }
            match self.socket.connect_local(self.target) {
                Ok(()) => {
                    self.connecting = None;
                    progress = true;
                }
                Err(111 | 114 | 115) if now < deadline => {
                    self.connecting = Some((now + CONNECT_RETRY, deadline));
                    return (false, false);
                }
                Err(_) => return (false, true),
            }
        }
        if !self.host_ended
            && let Some(data) = stream.incoming()
        {
            match self.socket.send(data) {
                Ok(count) => {
                    stream.consume(count);
                    progress |= count != 0;
                }
                Err(WOULD_BLOCK) => {}
                Err(_) => return (false, true),
            }
        }
        if !self.host_ended && stream.read_ended() {
            self.socket.shutdown_write();
            self.host_ended = true;
            progress = true;
        }
        if !self.guest_ended && stream.can_write() {
            // A failed send must leave the TCP input unconsumed. Both ends
            // return socket errnos and affect only this forwarded connection.
            let result = self
                .socket
                .receive(MAX_PAYLOAD, false, |data| stream.send(data));
            match result.flatten() {
                Ok(0) => {
                    stream.shutdown_write();
                    self.guest_ended = true;
                    progress = true;
                }
                Ok(_) => progress = true,
                Err(WOULD_BLOCK) => {}
                Err(_) => return (false, true),
            }
        }
        (progress, self.host_ended && self.guest_ended)
    }
}
