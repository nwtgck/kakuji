use super::*;

#[derive(Clone, Copy)]
pub(super) struct TransportOptions {
    send: usize,
    receive: usize,
    ttl: u8,
}

impl Default for TransportOptions {
    fn default() -> Self {
        Self {
            send: BUFFER_SIZE,
            receive: RECEIVE_QUEUE_BYTES,
            ttl: 64,
        }
    }
}

impl TransportOptions {
    pub(super) fn create(self) -> tcp::Socket<'static> {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; self.receive]),
            tcp::SocketBuffer::new(vec![0; self.send]),
        );
        socket.set_hop_limit(Some(self.ttl));
        socket
    }
}

impl TcpSocket {
    pub(in super::super) fn buffer(&self, receive: bool) -> usize {
        let limits = self.options.get();
        if receive { limits.receive } else { limits.send }
    }

    pub(in super::super) fn set_buffer(&self, receive: bool, bytes: usize) -> Result<(), i32> {
        if self.buffer(receive) == bytes {
            return Ok(());
        }
        let mut limits = self.options.get();
        if receive {
            limits.receive = bytes;
        } else {
            limits.send = bytes;
        }
        // smoltcp owns fixed rings once a connection is established. Changing
        // their size here would lose data or advertise a false receive window.
        match self.endpoint.get() {
            Endpoint::Unbound | Endpoint::Bound(_) => {}
            Endpoint::Listener(_, id) => {
                let mut network = self.network.borrow_mut();
                let listener = network.listeners.get_mut(&id).ok_or(22)?;
                if !listener.sockets.is_empty() {
                    return Err(105); // ENOBUFS
                }
                listener.options = limits;
            }
            Endpoint::Stream { .. } | Endpoint::Remote { .. } => return Err(105),
        }
        self.options.set(limits);
        Ok(())
    }

    pub(in super::super) fn ttl(&self) -> u8 {
        self.options.get().ttl
    }

    pub(in super::super) fn set_ttl(&self, ttl: u8) {
        let options = TransportOptions {
            ttl,
            ..self.options.get()
        };
        self.options.set(options);
        let mut network = self.network.borrow_mut();
        match self.endpoint.get() {
            Endpoint::Stream { handle, .. } => {
                network
                    .sockets
                    .get_mut::<tcp::Socket>(handle)
                    .set_hop_limit(Some(ttl));
            }
            Endpoint::Listener(_, id) => {
                let Network {
                    listeners, sockets, ..
                } = &mut *network;
                if let Some(listener) = listeners.get_mut(&id) {
                    listener.options = options;
                    for &handle in &listener.sockets {
                        sockets
                            .get_mut::<tcp::Socket>(handle)
                            .set_hop_limit(Some(ttl));
                    }
                }
            }
            _ => {}
        }
    }
}

pub(super) struct Closing {
    pub(super) handle: SocketHandle,
    pub(super) deadline: Option<HostInstant>,
}

impl Network {
    pub(super) fn close_local(&mut self, handle: SocketHandle, linger: (bool, u32)) {
        let deadline = linger
            .0
            .then(|| HostInstant::now() + Duration::from_secs(linger.1.into()));
        self.resets.remove(&handle);
        self.sockets.get_mut::<tcp::Socket>(handle).close();
        self.closing.push(Closing { handle, deadline });
    }

    pub(super) fn expire_linger(&mut self) {
        let now = HostInstant::now();
        for closing in &mut self.closing {
            if !closing.deadline.is_some_and(|deadline| now >= deadline) {
                continue;
            }
            closing.deadline = None;
            let socket = self.sockets.get::<tcp::Socket>(closing.handle);
            // Once the peer acknowledged the FIN it may still use the read
            // half. A positive linger timeout must not turn EOF into a reset.
            if socket.state() == State::FinWait2 {
                continue;
            }
            let (local, remote) = (socket.local_endpoint(), socket.remote_endpoint());
            if let (Some(local), Some(remote)) = (local, remote) {
                for (handle, other) in self.sockets.iter() {
                    let smoltcp::socket::Socket::Tcp(other) = other;
                    if other.local_endpoint() == Some(remote)
                        && other.remote_endpoint() == Some(local)
                    {
                        self.resets.insert(handle);
                        break;
                    }
                }
            }
            self.sockets.get_mut::<tcp::Socket>(closing.handle).abort();
        }
    }
}
