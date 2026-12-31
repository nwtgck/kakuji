//! Worker end of a dedicated, nonblocking stream provided by the launcher.
//! A zero length raises carrier once. EOF or an invalid record retires this
//! slot permanently. Nothing read from the stream can select a host resource.
use super::{BATCH, Carrier, ETHERNET, Enqueue, Ethernet, MAX_FRAME, MAX_MTU, Receive, Transmit};
use crate::host::link::GuestNic;
use crate::machine::virtio::Memory;
use crate::machine::{LINK_SLOTS, MachineError, Stop};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::fs::File;
use std::io::{self, IoSlice, Read as _};

pub(in crate::machine) fn devices(interfaces: Vec<GuestNic>) -> Result<Box<[Link]>, MachineError> {
    if interfaces.is_empty() || interfaces.len() > LINK_SLOTS {
        return Err(MachineError::Boot("invalid Ethernet device count"));
    }
    for (i, nic) in interfaces.iter().enumerate() {
        if nic.mac[0] & 3 != 2 || interfaces[..i].iter().any(|prior| prior.mac == nic.mac) {
            return Err(MachineError::Boot("invalid Ethernet device address"));
        }
        if !(1280..=MAX_MTU).contains(&nic.mtu) {
            return Err(MachineError::Boot("invalid Ethernet device MTU"));
        }
    }
    Ok(interfaces.into_iter().map(Link::new).collect())
}

pub(in crate::machine) struct Link {
    nic: Ethernet,
    stream: Option<File>,
    input: [u8; MAX_FRAME + 2],
    filled: usize,
    no_credit: bool,
    output: Output,
    blocked: bool,
    service: bool,
}

impl Link {
    pub(super) fn new(interface: GuestNic) -> Self {
        Self {
            nic: Ethernet::new(interface.mac, interface.mtu),
            stream: Some(interface.channel),
            input: [0; MAX_FRAME + 2],
            filled: 0,
            no_credit: false,
            output: Output::default(),
            blocked: false,
            service: false,
        }
    }

    pub(in crate::machine) fn access(
        &mut self,
        addr: u64,
        bytes: usize,
        write: Option<u32>,
    ) -> Result<u32, Stop> {
        let value = self.nic.access(addr, bytes, write)?;
        // A kick can release a blocked receive as well as start transmission.
        if write.is_some() && matches!(addr & 0xfff, 0x50 | 0x70) {
            self.service = true;
        }
        Ok(value)
    }

    pub(in crate::machine) fn irq(&self) -> bool {
        self.nic.irq()
    }

    pub(in crate::machine) fn needs_service(&self) -> bool {
        self.service
    }

    pub(in crate::machine) fn interest(&self) -> Option<(&File, PollFlags)> {
        let file = self.stream.as_ref()?;
        let mut flags = PollFlags::empty();
        if !self.no_credit {
            flags |= PollFlags::IN;
        }
        if self.blocked {
            flags |= PollFlags::OUT;
        }
        // Errors and hangups wake even when RX credit is exhausted.
        Some((file, flags))
    }

    pub(in crate::machine) fn wait_fd(&self) -> Option<PollFd<'_>> {
        self.interest()
            .map(|(file, flags)| PollFd::new(file, flags))
    }

    fn retire(&mut self) {
        // The HVF readiness helper may still hold a duplicate descriptor.
        // Shut down the endpoint so the launcher observes our departure.
        #[cfg(target_os = "macos")]
        if let Some(stream) = &self.stream {
            let _ = rustix::net::shutdown(stream, rustix::net::Shutdown::Both);
        }
        self.stream = None;
        self.filled = 0;
        self.output = Output::default();
        self.nic.disconnect();
    }

    pub(in crate::machine) fn poll(&mut self, mem: &mut Memory<'_>) -> Result<(), Stop> {
        self.service = false;
        self.receive(mem)?;
        if let Some(file) = &self.stream {
            match self.output.flush(file) {
                Ok(true) => {}
                Ok(false) => {
                    self.blocked = true;
                    return Ok(());
                }
                Err(_) => self.retire(),
            }
        }
        let status = self.nic.transmit(mem, |frame| match &self.stream {
            Some(file) => self.output.send(file, frame),
            None => Enqueue::Disconnected,
        })?;
        if self.nic.carrier == Carrier::Closed && self.stream.is_some() {
            self.retire();
        }
        self.blocked = status == Transmit::WaitWritable || !self.output.rest.is_empty();
        self.service |= status == Transmit::Reschedule;
        Ok(())
    }

    fn receive(&mut self, mem: &mut Memory<'_>) -> Result<(), Stop> {
        let Some(mut file) = self.stream.as_ref() else {
            return Ok(());
        };
        for _ in 0..BATCH {
            if self.no_credit {
                if !self.nic.wants_receive(mem)? {
                    let mut fds = [PollFd::new(file, PollFlags::empty())];
                    if matches!(poll(&mut fds, Some(&Timespec::default())), Ok(1)) {
                        self.retire();
                    }
                    return Ok(());
                }
                self.no_credit = false;
            }
            let needed = if self.filled < 2 {
                2
            } else {
                2 + usize::from(u16::from_be_bytes([self.input[0], self.input[1]]))
            };
            if self.filled < needed {
                match file.read(&mut self.input[self.filled..needed]) {
                    Ok(0) => {
                        self.retire();
                        return Ok(());
                    }
                    Ok(n) => self.filled += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                    Err(_) => {
                        self.retire();
                        return Ok(());
                    }
                }
            }
            if self.filled < 2 {
                continue;
            }
            let len = usize::from(u16::from_be_bytes([self.input[0], self.input[1]]));
            if len == 0 && self.nic.connect() {
                self.filled = 0;
                continue;
            }
            if !(ETHERNET..=MAX_FRAME).contains(&len) || self.nic.carrier != Carrier::Up {
                self.retire();
                return Ok(());
            }
            if self.filled == len + 2 {
                match self.nic.receive(mem, &self.input[2..self.filled])? {
                    Receive::Delivered | Receive::Dropped => self.filled = 0,
                    Receive::NoBuffer => {
                        self.no_credit = true;
                        return Ok(());
                    }
                }
            }
        }
        self.service = true;
        Ok(())
    }
}

// On a full socket the NIC retains its DMA snapshot. Only a short write
// needs a separate suffix, which must survive even a guest device reset.
#[derive(Default)]
struct Output {
    rest: Vec<u8>,
    sent: usize,
}

impl Output {
    fn send(&mut self, mut file: impl io::Write, frame: &[u8]) -> Enqueue {
        if !self.rest.is_empty() {
            return Enqueue::Full;
        }
        let length = (frame.len() as u16).to_be_bytes();
        match file.write_vectored(&[IoSlice::new(&length), IoSlice::new(frame)]) {
            Ok(0) => Enqueue::Disconnected,
            Ok(n) => {
                if n < 2 {
                    self.rest.extend_from_slice(&length[n..]);
                }
                if n < 2 + frame.len() {
                    self.rest.extend_from_slice(&frame[n.saturating_sub(2)..]);
                }
                Enqueue::Accepted
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                Enqueue::Full
            }
            Err(_) => Enqueue::Disconnected,
        }
    }

    fn flush(&mut self, mut file: impl io::Write) -> io::Result<bool> {
        if self.rest.is_empty() {
            return Ok(true);
        }
        match file.write(&self.rest[self.sent..]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => self.sent += n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(false);
            }
            Err(e) => return Err(e),
        }
        if self.sent < self.rest.len() {
            return Ok(false);
        }
        self.rest.clear();
        self.sent = 0;
        Ok(true)
    }
}

#[cfg(test)]
#[path = "../test/net_link.rs"]
mod test;
