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
    pub(super) waiting: Option<Rc<()>>,
}

pub(in super::super) struct LingerTarget {
    network: SharedNetwork,
    handle: SocketHandle,
    seconds: u32,
}

pub(in super::super) struct LingerWait {
    completion: std::rc::Weak<()>,
    pub(in super::super) deadline: HostInstant,
}

impl LingerWait {
    pub(in super::super) fn pending(&self) -> bool {
        self.completion.strong_count() != 0 && HostInstant::now() < self.deadline
    }
}

impl TcpSocket {
    pub(in super::super) fn linger_target(&self) -> Option<LingerTarget> {
        let (enabled, seconds) = self.linger.get();
        if !enabled || seconds == 0 {
            return None;
        }
        let Endpoint::Stream { handle, .. } = self.endpoint.get() else {
            return None;
        };
        Some(LingerTarget {
            network: self.network.clone(),
            handle,
            seconds,
        })
    }
}

impl LingerTarget {
    // Check immediately after fput. A duplicate, inherited descriptor or
    // in-flight reference keeps the socket open, so no close is pending.
    pub(in super::super) fn after_close(self) -> Option<LingerWait> {
        let mut network = self.network.borrow_mut();
        let index = network
            .closing
            .iter()
            .position(|entry| entry.handle == self.handle)?;
        if !awaiting_fin_ack(network.sockets.get::<tcp::Socket>(self.handle).state()) {
            return None;
        }
        // Track this specific close even if another thread reuses the fd
        // or smoltcp reuses the slot before the closing thread runs again.
        let completion = Rc::new(());
        let wait = LingerWait {
            completion: Rc::downgrade(&completion),
            deadline: HostInstant::now() + Duration::from_secs(self.seconds.into()),
        };
        network.closing[index].waiting = Some(completion);
        Some(wait)
    }
}

pub(super) fn awaiting_fin_ack(state: State) -> bool {
    matches!(state, State::FinWait1 | State::Closing | State::LastAck)
}

impl Network {
    pub(super) fn close_local(&mut self, handle: SocketHandle, linger: (bool, u32)) {
        self.resets.remove(&handle);
        self.abort_on_data.remove(&handle);
        let socket = self.sockets.get::<tcp::Socket>(handle);
        // A positive timeout bounds only the caller's wait. Transmission
        // continues after timeout or interruption. Zero requests a reset.
        if linger == (true, 0) {
            if let (Some(local), Some(remote)) = (socket.local_endpoint(), socket.remote_endpoint())
            {
                for (peer, other) in self.sockets.iter() {
                    let smoltcp::socket::Socket::Tcp(other) = other;
                    if other.local_endpoint() == Some(remote)
                        && other.remote_endpoint() == Some(local)
                    {
                        self.resets.insert(peer, reset_errno(other));
                        break;
                    }
                }
            }
            self.sockets.get_mut::<tcp::Socket>(handle).abort();
        } else {
            self.sockets.get_mut::<tcp::Socket>(handle).close();
        }
        self.closing.push(Closing {
            handle,
            waiting: None,
        });
    }
}
