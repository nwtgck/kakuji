//! One multiport virtio console. Linux owns the terminal line discipline.
//! Port 0 handles streams or a full duplex HVC. Ports 1/2 carry stdout/stderr and
//! port 3 carries the clock, exit code and optional final input position.
//! The optional streams have fixed port numbers even when used separately.
use super::Stop;
use super::interrupt::SpiInterruptId;
use super::ram::Ram;
use super::virtio::{Action, Memory, QueueError, Transport};
#[cfg(unix)]
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
    termios::tcgetwinsize,
};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::io::{Seek, SeekFrom};
#[cfg(windows)]
mod windows;
#[cfg(unix)]
use std::os::fd::BorrowedFd;
#[cfg(unix)]
use std::rc::Rc;

pub(super) const IRQ: SpiInterruptId = SpiInterruptId::new(49);
const LIMIT: u16 = 16;
const CONTROL_RX: usize = 2;
const CONTROL_TX: usize = 3;
const PORT_OPEN: u16 = 6;
const RESIZE: u16 = 5;
const FIRST_CHANNEL: u32 = 4;
const CHANNELS: usize = 3;
#[cfg(any(host_hvf, all(test, unix)))]
const NETWORK: usize = 2;
// Queues 2 and 3 are reserved for control, ahead of ports 1 and up.
const FIRST_RX: usize = 2 * (FIRST_CHANNEL as usize + 1);
const QUEUES: usize = FIRST_RX + 2 * CHANNELS;
const OUTPUT_QUEUES: [usize; 3] = [1, 5, 7];

#[cfg(all(test, unix))]
#[path = "test/console.rs"]
mod test;

struct Channel {
    stream: File,
    opened: bool,
    disconnected: bool,
    // Keep ownership of the guest descriptor until all bytes have been
    // accepted. A slow client must never block the guest CPU.
    pending: Option<usize>,
}

// A readiness probe for the HVF wake thread. Only the vCPU thread may
// consume bytes, inspect descriptors or write guest RAM.
#[cfg(any(host_hvf, all(test, unix)))]
pub(super) struct NetworkInput(File);

#[cfg(any(host_hvf, all(test, unix)))]
impl NetworkInput {
    pub(super) fn poll_fd(&self) -> PollFd<'_> {
        PollFd::new(&self.0, PollFlags::IN)
    }
    pub(super) fn wait(&self, timeout: std::time::Duration) -> io::Result<bool> {
        let mut fds = [PollFd::new(&self.0, PollFlags::IN)];
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: timeout.subsec_nanos().into(),
        };
        // Report hangup and errors to the normal channel handler, too.
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) | Err(Errno::INTR) => Ok(false),
            Ok(_) => Ok(true),
            Err(error) => Err(error.into()),
        }
    }
}

impl Channel {
    #[cfg(unix)]
    fn new(stream: File) -> Self {
        Self {
            stream,
            opened: false,
            disconnected: false,
            pending: None,
        }
    }

    fn transmit(&mut self, bytes: &[u8]) -> Result<bool, Stop> {
        if self.disconnected {
            return Ok(true);
        }
        let mut offset = self.pending.take().unwrap_or(0);
        let Some(mut rest) = bytes.get(offset..) else {
            return Err(Stop::Queue(QueueError::TransferSize));
        };
        while !rest.is_empty() {
            match self.stream.write(rest) {
                Ok(0) => break,
                Ok(n) => {
                    offset += n;
                    rest = &rest[n..];
                }
                Err(e) if retry(&e) => {
                    self.pending = Some(offset);
                    return Ok(false);
                }
                Err(_) => break,
            }
        }
        self.disconnected = !rest.is_empty();
        Ok(true)
    }
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

pub(super) struct Console {
    bus: Transport<QUEUES>,
    channels: [Option<Channel>; CHANNELS],
    outputs: [Output; 3],
    control: VecDeque<Vec<u8>>,
    tty: bool,
    #[cfg(windows)]
    input: windows::Input,
    #[cfg(unix)]
    input: Rc<File>,
    #[cfg(unix)]
    initial_position: Option<u64>,
    #[cfg(unix)]
    readable: bool,
    opened: bool,
    closed: bool,
    size: [u16; 2],
    pub status: Option<u8>,
}

impl Console {
    #[cfg(unix)]
    pub fn new(
        input: File,
        readable: bool,
        nonblocking: [bool; 2],
        tty: bool,
        streams: [Option<File>; CHANNELS],
    ) -> Self {
        let multiplex = streams.iter().any(Option::is_some);
        let stdout = rustix::stdio::stdout();
        let stderr = rustix::stdio::stderr();
        Self {
            bus: Transport::default(),
            outputs: [
                Output::new(stdout, multiplex && !nonblocking[0]),
                Output::new(stdout, multiplex && !nonblocking[0]),
                Output::new(stderr, multiplex && !nonblocking[1]),
            ],
            channels: streams.map(|stream| stream.map(Channel::new)),
            control: VecDeque::new(),
            tty,
            input: Rc::new(input),
            initial_position: None,
            readable,
            opened: false,
            closed: false,
            size: [80, 24],
            status: None,
        }
    }

    // Keep regular input off port 0. Speculative reads from a stream would
    // move the caller's file offset past the last byte consumed by Linux.
    #[cfg(unix)]
    pub(super) fn regular_input(&mut self) -> io::Result<Option<super::shares::RegularInput>> {
        #[cfg(unix)]
        use rustix::fs::{FileType, fstat};

        if self.tty
            || FileType::from_raw_mode(fstat(self.input.as_ref())?.st_mode) != FileType::RegularFile
        {
            return Ok(None);
        }
        let position = self.input.as_ref().stream_position()?;
        self.initial_position = Some(position);
        let readable = std::mem::take(&mut self.readable);
        Ok(Some(super::shares::RegularInput::new(
            self.input.clone(),
            readable,
            position,
        )))
    }

    #[cfg(unix)]
    pub(super) fn streams(&mut self, read_only: [bool; 2], reserved: bool) -> [u8; 3] {
        use crate::guest::streams::*;
        if self.tty {
            return TTY;
        }
        if reserved {
            return [PIPE; 3];
        }

        let mut modes = [PIPE; 3];
        if !self.readable && self.initial_position.is_none() {
            modes[0] = WRITE_ONLY;
        }
        for (index, read_only) in read_only.into_iter().enumerate() {
            modes[index + 1] = if read_only {
                READ_ONLY
            } else {
                self.outputs[index + 1].kind()
            };
        }
        modes
    }

    #[cfg(unix)]
    fn restore_position(&self, bytes: &[u8]) -> Result<(), Stop> {
        let (Some(start), Ok(bytes)) = (self.initial_position, bytes.try_into()) else {
            return Err(Stop::Queue(QueueError::RequestLayout));
        };
        let position = u64::from_le_bytes(bytes);
        if position > i64::MAX as u64 {
            return Err(Stop::Queue(QueueError::RequestLayout));
        }
        // Never seek any descriptor other than the original regular input.
        // If another host reader moved it, leave its newer position alone.
        let mut file = self.input.as_ref();
        if start != position && file.stream_position().map_err(Stop::Serial)? == start {
            file.seek(SeekFrom::Start(position)).map_err(Stop::Serial)?;
        }
        Ok(())
    }

    // Observe completed console buffers without counting bytes on the I/O path.
    pub(super) fn stream_positions(&self) -> (u16, Option<[u16; 3]>) {
        // A device reset zeros the queue cursors without transferring data.
        let outputs =
            (self.bus.status & 4 != 0).then(|| [1, 5, 7].map(|i| self.bus.queues[i].seen));
        (self.bus.queues[0].seen, outputs)
    }

    pub fn irq(&self) -> bool {
        self.bus.irq
    }

    #[cfg(any(host_hvf, all(test, unix)))]
    pub(super) fn network_input(&self) -> Option<NetworkInput> {
        // If the host cannot spare a descriptor the periodic check still
        // services every device.
        self.channels[NETWORK]
            .as_ref()?
            .stream
            .try_clone()
            .ok()
            .map(NetworkInput)
    }

    #[cfg(any(host_hvf, all(test, unix)))]
    pub(super) fn network_can_receive(&self, base: u64, data: &mut Ram) -> Result<bool, Stop> {
        if !self.channels[NETWORK]
            .as_ref()
            .is_some_and(|ch| ch.opened && !ch.disconnected)
        {
            return Ok(false);
        }
        let queue = FIRST_RX + 2 * NETWORK;
        Ok(self.bus.pending(&Memory { base, data }, queue)?.is_some())
    }

    fn port_count(&self) -> u32 {
        let count = self
            .channels
            .iter()
            .rposition(Option::is_some)
            .map_or(0, |i| i + 1);
        FIRST_CHANNEL + count as u32
    }

    fn channel(&mut self, id: u32) -> Option<&mut Channel> {
        let offset = id.checked_sub(FIRST_CHANNEL)?;
        self.channels.get_mut(offset as usize)?.as_mut()
    }

    fn event(&mut self, id: u32, event: u16, value: u16) -> Result<(), Stop> {
        if self.control.len() >= 32 {
            return Err(Stop::Queue(QueueError::Overrun));
        }
        let mut data = Vec::with_capacity(12);
        data.extend(id.to_le_bytes());
        data.extend(event.to_le_bytes());
        data.extend(value.to_le_bytes());
        if event == RESIZE {
            for n in self.size {
                data.extend(n.to_le_bytes());
            }
        }
        self.control.push_back(data);
        Ok(())
    }

    fn message(&mut self, packet: &[u8]) -> Result<(), Stop> {
        let [a, b, c, d, e, f, g, h] = *packet
            .first_chunk()
            .ok_or(Stop::Queue(QueueError::RequestLayout))?;
        let id = u32::from_le_bytes([a, b, c, d]);
        let value = u16::from_le_bytes([g, h]);
        match u16::from_le_bytes([e, f]) {
            0 if value == 1 => {
                for port in 0..self.port_count() {
                    if port < FIRST_CHANNEL || self.channel(port).is_some() {
                        self.event(port, 1, 1)?;
                    }
                }
            }
            3 if id < self.port_count() && value == 1 => {
                let connected =
                    id < FIRST_CHANNEL || self.channel(id).is_some_and(|d| !d.disconnected);
                self.event(id, PORT_OPEN, u16::from(connected))?;
                if self.tty && id == 0 {
                    self.event(id, 4, 1)?;
                    self.event(id, RESIZE, 1)?;
                }
            }
            PORT_OPEN if id == 0 => self.opened = value == 1,
            PORT_OPEN if matches!(id, 1 | 2) => self.outputs[id as usize].opened = value == 1,
            PORT_OPEN => {
                if let Some(channel) = self.channel(id) {
                    channel.opened = value == 1 && !channel.disconnected;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn send_control(&mut self, mem: &mut Memory<'_>) -> Result<(), Stop> {
        while let Some(packet) = self.control.front() {
            let Some(item) = self.bus.pending(mem, CONTROL_RX)? else {
                break;
            };
            let chain = self.bus.queues[CONTROL_RX].chain(mem, item.head)?;
            let [(range, true)] = chain.as_slice() else {
                return Err(Stop::Queue(QueueError::DescriptorDirection));
            };
            if packet.len() > range.len() {
                return Err(Stop::Queue(QueueError::TransferSize));
            }
            mem.data.write(range.start, packet)?;
            self.bus
                .finish(mem, CONTROL_RX, item, packet.len() as u32)?;
            self.control.pop_front();
        }
        Ok(())
    }

    // Linux has posted receive buffers by the time PID 1 opens port 3.
    // Sample the RTC on demand: staging the initramfs can precede boot by
    // an arbitrary amount of host time.
    fn send_realtime(&mut self, mem: &mut Memory<'_>) -> Result<(), Stop> {
        const RX: usize = 8;
        let item = self
            .bus
            .pending(mem, RX)?
            .ok_or(Stop::Queue(QueueError::RequestLayout))?;
        let chain = self.bus.queues[RX].chain(mem, item.head)?;
        let [(range, true)] = chain.as_slice() else {
            return Err(Stop::Queue(QueueError::DescriptorDirection));
        };
        if range.len() < 8 {
            return Err(Stop::Queue(QueueError::TransferSize));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_nanos()).ok())
            .ok_or_else(|| Stop::Serial(io::Error::other("system clock out of range")))?;
        mem.data.write(range.start, &now.to_le_bytes())?;
        self.bus.finish(mem, RX, item, 8)
    }

    fn output(&mut self, mem: &mut Memory<'_>, queue: usize) -> Result<(), Stop> {
        for _ in 0..LIMIT {
            let Some(item) = self.bus.pending(mem, queue)? else {
                break;
            };
            let chain = self.bus.queues[queue].chain(mem, item.head)?;
            let [(range, false)] = chain.as_slice() else {
                return Err(Stop::Queue(QueueError::DescriptorDirection));
            };
            if range.len() > 32768 {
                return Err(Stop::Queue(QueueError::TransferSize));
            }
            let data = &mem.data.dma_read(range.clone())?;
            match queue {
                CONTROL_TX => self.message(data)?,
                1 | 5 | 7 if queue != 1 || self.tty => {
                    let index = if queue == 1 {
                        0
                    } else if queue == 5 {
                        1
                    } else {
                        2
                    };
                    match self.outputs[index].transmit(data) {
                        Ok(true) => {}
                        Ok(false) => break,
                        Err(Stop::Serial(e))
                            if self.outputs[index].pipe == PipeState::Connected
                                && e.kind() == io::ErrorKind::BrokenPipe =>
                        {
                            self.disconnect_pipe(index)?;
                        }
                        Err(e) => return Err(e),
                    }
                }
                9 if data.as_ref() == b"rtc" && self.status.is_none() => {
                    self.send_realtime(mem)?;
                }
                9 if matches!(data.len(), 1 | 9) && self.status.is_none() => {
                    if data.len() == 9 {
                        #[cfg(unix)]
                        self.restore_position(&data[1..])?;
                        #[cfg(windows)]
                        return Err(Stop::Queue(QueueError::RequestLayout));
                    }
                    self.status = Some(data[0]);
                    // Linux can power off immediately after the final status
                    // write, even if some earlier descriptors are still live.
                    #[cfg(unix)]
                    self.drain_outputs(mem)?;
                }
                q if q >= FIRST_RX && q & 1 != 0 => {
                    let Some(channel) = &mut self.channels[(q - FIRST_RX) / 2] else {
                        return Err(Stop::Queue(QueueError::RequestLayout));
                    };
                    if !channel.transmit(data)? {
                        break;
                    }
                }
                _ => return Err(Stop::Queue(QueueError::RequestLayout)),
            }
            self.bus.finish(mem, queue, item, 0)?;
        }
        self.send_control(mem)
    }

    pub fn access(
        &mut self,
        addr: u64,
        bytes: usize,
        write: Option<u32>,
        base: u64,
        data: &mut Ram,
    ) -> Result<u32, Stop> {
        if write.is_none() {
            match (addr & 0xfff, bytes) {
                (0x100, 2) => return Ok(self.size[0] as u32),
                (0x102, 2) => return Ok(self.size[1] as u32),
                (0x104, 4) => return Ok(self.port_count()),
                _ => {}
            }
        }
        if write == Some(0) && addr & 0xfff == 0x70 {
            self.control.clear();
            for output in &mut self.outputs {
                output.opened = false;
                output.pending = None;
            }
            self.opened = false;
            for channel in self.channels.iter_mut().flatten() {
                channel.opened = false;
                channel.pending = None;
            }
        }
        let mut mem = Memory { base, data };
        match self.bus.access(addr, bytes, write, 3, [3, 1], LIMIT)? {
            Action::Value(v) => return Ok(v),
            Action::Notify(CONTROL_RX) => self.send_control(&mut mem)?,
            Action::Notify(q) if q & 1 != 0 => self.output(&mut mem, q)?,
            Action::Notify(_) => {}
        }
        Ok(0)
    }

    fn resume_outputs(&mut self, mem: &mut Memory<'_>) -> Result<(), Stop> {
        for (index, queue) in OUTPUT_QUEUES.into_iter().enumerate() {
            if self.outputs[index].pending.is_some() {
                self.output(mem, queue)?;
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    fn drain_outputs(&mut self, mem: &mut Memory<'_>) -> Result<(), Stop> {
        while self.outputs.iter().any(|o| o.pending.is_some()) {
            let mut writable = self
                .outputs
                .iter()
                .filter(|o| o.pending.is_some())
                .map(|o| PollFd::from_borrowed_fd(o.fd, PollFlags::OUT))
                .collect::<Vec<_>>();
            match poll(&mut writable, None) {
                Ok(_) => self.resume_outputs(mem)?,
                Err(Errno::INTR) => continue,
                Err(e) => return Err(Stop::Serial(e.into())),
            }
        }
        Ok(())
    }

    fn poll_channel(&mut self, mem: &mut Memory<'_>, index: usize) -> Result<(), Stop> {
        let rx = FIRST_RX + 2 * index;
        if self.channels[index]
            .as_ref()
            .is_some_and(|d| d.pending.is_some())
        {
            self.output(mem, rx + 1)?;
        }
        let Some(channel) = &mut self.channels[index] else {
            return Ok(());
        };
        if !channel.opened {
            return Ok(());
        }
        for _ in 0..LIMIT {
            if channel.disconnected {
                break;
            }
            let Some(item) = self.bus.pending(mem, rx)? else {
                break;
            };
            let range = input_range(&self.bus.queues[rx], mem, item.head)?;
            // A device may return a short read at a RAM region boundary.
            match mem.data.dma_fill(range, |buf| channel.stream.read(buf))? {
                Ok(0) => channel.disconnected = true,
                Ok(n) => self.bus.finish(mem, rx, item, n as u32)?,
                Err(e) if retry(&e) => break,
                Err(_) => channel.disconnected = true,
            }
        }
        if channel.disconnected {
            channel.opened = false;
            self.event(FIRST_CHANNEL + index as u32, PORT_OPEN, 0)?;
            self.send_control(mem)?;
        }
        Ok(())
    }

    fn disconnect_pipe(&mut self, index: usize) -> Result<(), Stop> {
        // Linux wakes the relay on POLLHUP. Closing its read end lets
        // Linux deliver SIGPIPE to the guest writer, including for splice.
        self.outputs[index].pipe = PipeState::Closed;
        self.event(index as u32, PORT_OPEN, 0)
    }

    // WFI can be interrupted by any live channel, including control and
    // display when stdin is closed. Do not spin on a readable descriptor
    // until Linux has offered a receive buffer for it.
    #[cfg(unix)]
    pub fn wait_for_io(
        &mut self,
        base: u64,
        data: &mut Ram,
        timeout: std::time::Duration,
        observations: Option<PollFd<'_>>,
        changes: Option<PollFd<'_>>,
        links: &[super::net::Link],
        cpu: Option<PollFd<'_>>,
    ) -> Result<bool, Stop> {
        // In software an asserted interrupt wakes WFI. The hardware CPU
        // receives the line independently and can issue concurrent MMIO.
        if timeout.is_zero() || (cpu.is_none() && self.irq()) {
            return Ok(false);
        }
        let mut mem = Memory { base, data };
        let mut fds = Vec::with_capacity(1 + OUTPUT_QUEUES.len() + CHANNELS + links.len());
        if self.opened && !self.closed && self.bus.pending(&mem, 0)?.is_some() {
            if !self.readable {
                return Ok(false);
            }
            fds.push(PollFd::new(self.input.as_ref(), PollFlags::IN));
        }
        let mut watched = [None; 3];
        for (index, output) in self.outputs.iter().enumerate() {
            // A hangup before the guest opens this port would be lost
            // during negotiation. A closed reader stays pollable.
            if output.opened && output.pipe == PipeState::Connected {
                watched[index] = Some(fds.len());
            }
            if output.pending.is_some() {
                fds.push(PollFd::from_borrowed_fd(output.fd, PollFlags::OUT));
            } else if watched[index].is_some() {
                // Detect a departing reader without waking for writable space.
                fds.push(PollFd::from_borrowed_fd(output.fd, PollFlags::empty()));
            }
        }
        for (index, channel) in self.channels.iter().enumerate() {
            let Some(channel) = channel else { continue };
            let mut events = PollFlags::empty();
            if channel.opened && self.bus.pending(&mem, FIRST_RX + 2 * index)?.is_some() {
                events |= PollFlags::IN;
            }
            if channel.pending.is_some() {
                events |= PollFlags::OUT;
            }
            if !events.is_empty() {
                fds.push(PollFd::new(&channel.stream, events));
            }
        }
        fds.extend(observations);
        fds.extend(changes);
        fds.extend(links.iter().filter_map(super::net::Link::wait_fd));
        // A bounded TX/RX batch can leave work ready without a new FD edge.
        // Still poll the KVM channel on a zero timeout to avoid starving MMIO.
        let timeout = if links.iter().any(super::net::Link::needs_service) {
            std::time::Duration::ZERO
        } else {
            timeout
        };
        let cpu_index = fds.len();
        fds.extend(cpu);
        // Terminal size changes do not necessarily make stdin readable.
        let timeout = if self.tty {
            timeout.min(std::time::Duration::from_millis(50))
        } else {
            timeout
        };
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: timeout.subsec_nanos().into(),
        };
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) | Err(Errno::INTR) => return Ok(false),
            Err(e) => return Err(Stop::Serial(e.into())),
            Ok(_) => {}
        }
        let closed = watched.map(|slot| slot.is_some_and(|n| disconnected(&fds[n])));
        let cpu_ready = fds
            .get(cpu_index)
            .is_some_and(|fd| !fd.revents().is_empty());
        drop(fds);
        for (index, closed) in closed.into_iter().enumerate() {
            if closed {
                self.disconnect_pipe(index)?;
            }
        }
        self.send_control(&mut mem)?;
        Ok(cpu_ready)
    }

    pub fn poll(&mut self, base: u64, data: &mut Ram) -> Result<(), Stop> {
        let mut mem = Memory { base, data };
        self.resume_outputs(&mut mem)?;
        for index in 0..CHANNELS {
            if self.channels[index].is_some() {
                self.poll_channel(&mut mem, index)?;
            }
        }
        if !self.opened || self.closed {
            return Ok(());
        }
        #[cfg(unix)]
        if self.tty
            && let Ok(window) = tcgetwinsize(rustix::stdio::stdout())
        {
            let dims = [window.ws_col, window.ws_row];
            if !dims.contains(&0) && dims != self.size {
                self.size = dims;
                self.event(0, RESIZE, 1)?;
                self.send_control(&mut mem)?;
            }
        }
        let Some(item) = self.bus.pending(&mem, 0)? else {
            return Ok(());
        };
        #[cfg(windows)]
        if !self.input.ready(std::time::Duration::ZERO)? {
            return Ok(());
        }
        #[cfg(unix)]
        {
            let mut polls = [PollFd::new(self.input.as_ref(), PollFlags::IN)];
            let timeout = Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            if self.readable {
                match poll(&mut polls, Some(&timeout)) {
                    Ok(0) | Err(Errno::INTR) => return Ok(()),
                    Ok(_) => {}
                    Err(e) => return Err(Stop::Serial(e.into())),
                }
            }
        }
        let range = input_range(&self.bus.queues[0], &mem, item.head)?;
        #[cfg(unix)]
        let read = if !self.readable {
            0
        } else {
            match mem
                .data
                .dma_fill(range, |buf| self.input.as_ref().read(buf))?
            {
                Ok(n) => n,
                Err(e) if retry(&e) => return Ok(()),
                Err(e) => return Err(Stop::Serial(e)),
            }
        };
        #[cfg(windows)]
        let read = mem
            .data
            .dma_fill(range, |buf| Ok(self.input.copy(buf)))?
            .map_err(Stop::Serial)?;
        if read == 0 {
            self.closed = true;
            self.event(0, PORT_OPEN, 0)?;
            self.send_control(&mut mem)?;
        } else {
            self.bus.finish(&mut mem, 0, item, read as u32)?;
        }
        Ok(())
    }
}

fn input_range(
    queue: &super::virtio::Queue,
    mem: &Memory<'_>,
    head: u16,
) -> Result<std::ops::Range<usize>, Stop> {
    let chain = queue.chain(mem, head)?;
    let [(range, true)] = chain.as_slice() else {
        return Err(Stop::Queue(QueueError::DescriptorDirection));
    };
    if range.is_empty() {
        return Err(Stop::Queue(QueueError::TransferSize));
    }
    Ok(range.start..range.end.min(range.start + 4096))
}

// Each queue owns its current descriptor until the entire payload is
// written. On backpressure the guest CPU must service other queues, including
// the port that carries additional executions.
#[derive(Clone, Copy, Eq, PartialEq)]
enum PipeState {
    #[cfg(unix)]
    Other,
    Connected,
    Closed,
}

#[cfg(unix)]
fn disconnected(fd: &PollFd<'_>) -> bool {
    fd.revents().intersects(PollFlags::ERR | PollFlags::HUP)
}

struct Output {
    #[cfg(unix)]
    fd: BorrowedFd<'static>,
    #[cfg(unix)]
    probe: bool,
    opened: bool,
    pipe: PipeState,
    #[cfg(windows)]
    stderr: bool,
    pending: Option<usize>,
}

#[cfg(unix)]
impl Output {
    fn new(fd: BorrowedFd<'static>, probe: bool) -> Self {
        Self {
            fd,
            probe,
            opened: false,
            pipe: PipeState::Other,
            pending: None,
        }
    }

    fn kind(&mut self) -> u8 {
        use crate::guest::streams::*;
        #[cfg(unix)]
        use rustix::fs::{FileType, fstat};
        let Ok(stat) = fstat(self.fd) else {
            return PIPE;
        };
        match FileType::from_raw_mode(stat.st_mode) {
            // Linux devices.txt assigns major 1, minor 7 to /dev/full.
            #[cfg(target_os = "linux")]
            FileType::CharacterDevice if stat.st_rdev == rustix::fs::makedev(1, 7) => FULL,
            FileType::Fifo => {
                let mut fds = [PollFd::from_borrowed_fd(self.fd, PollFlags::OUT)];
                let timeout = Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                };
                if poll(&mut fds, Some(&timeout)).is_ok() && disconnected(&fds[0]) {
                    self.pipe = PipeState::Closed;
                    return CLOSED;
                }
                self.pipe = PipeState::Connected;
                PIPE
            }
            _ => PIPE,
        }
    }

    fn transmit(&mut self, data: &[u8]) -> Result<bool, Stop> {
        if self.pipe == PipeState::Closed {
            self.pending = None;
            return Ok(true);
        }
        let mut offset = self.pending.take().unwrap_or(0);
        let mut rest = data
            .get(offset..)
            .ok_or(Stop::Queue(QueueError::TransferSize))?;
        while !rest.is_empty() {
            let part = if self.probe {
                // An inherited blocking descriptor shares its flags with the
                // caller. Check readiness and use at most POSIX's minimum
                // atomic pipe write size without changing those flags.
                let mut out = [PollFd::from_borrowed_fd(self.fd, PollFlags::OUT)];
                match poll(
                    &mut out,
                    Some(&Timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    }),
                ) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(Errno::INTR) => continue,
                    Err(e) => return Err(Stop::Serial(e.into())),
                }
                &rest[..rest.len().min(512)]
            } else {
                rest
            };
            match rustix::io::write(self.fd, part) {
                Ok(0) => return Err(Stop::Serial(io::ErrorKind::WriteZero.into())),
                Ok(n) => {
                    offset += n;
                    rest = &rest[n..];
                }
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => break,
                Err(e) => return Err(Stop::Serial(e.into())),
            }
        }
        if rest.is_empty() {
            return Ok(true);
        }
        self.pending = Some(offset);
        Ok(false)
    }
}
