//! Virtio sound with one playback stream. Linux owns ALSA and the PCM
//! buffer. Attach the device only when the launcher supplies a nonblocking
//! playback channel, independently of the display channel.
use super::Stop;
use super::interrupt::SpiInterruptId;
use super::ram::Ram;
use super::virtio::{Action, Memory, Pending, QueueError, Transport};
use std::fs::File;
use std::io::Write as _;
use std::ops::Range;
use std::time::{Duration, Instant};

pub(super) const IRQ: SpiInterruptId = SpiInterruptId::new(53);
const CONTROL: usize = 0;
const EVENT: usize = 1;
const TX: usize = 2;
const RX: usize = 3;
const MAX_QUEUE: u16 = 128;

// include/uapi/linux/virtio_snd.h
const PCM_INFO: u32 = 0x100;
const SET_PARAMS: u32 = 0x101;
const PREPARE: u32 = 0x102;
const RELEASE: u32 = 0x103;
const START: u32 = 0x104;
const STOP: u32 = 0x105;
const OK: u32 = 0x8000;
const BAD_MSG: u32 = 0x8001;
const NOT_SUPP: u32 = 0x8002;
const S16: u8 = 5;
const RATE_48000: u8 = 7;
const FRAME_BYTES: usize = 4;
const CHUNK: usize = 480 * FRAME_BYTES;

#[derive(PartialEq, Default)]
enum Stream {
    #[default]
    Idle,
    Prepared,
    Running,
}

#[derive(Default)]
struct Pcm {
    state: Stream,
    period: usize,
    sent: usize,
    deadline: Option<Instant>,
}

pub(super) struct Playback {
    bus: Transport<4>,
    output: File,
    position: u64,
    pcm: Pcm,
}

impl Playback {
    pub fn new(output: File) -> Self {
        Self {
            bus: Transport::default(),
            output,
            position: 0,
            pcm: Pcm::default(),
        }
    }

    pub fn irq(&self) -> bool {
        self.bus.irq
    }

    pub fn access(
        &mut self,
        addr: u64,
        size: usize,
        write: Option<u32>,
        base: u64,
        data: &mut Ram,
    ) -> Result<u32, Stop> {
        match (addr & 0xfff, size, write) {
            (0x100 | 0x108 | 0x10c, 4, None) => return Ok(0),
            (0x104, 4, None) => return Ok(1),
            (0x70, 4, Some(0)) => self.pcm = Pcm::default(),
            _ => {}
        }
        let mut mem = Memory { base, data };
        match self.bus.access(addr, size, write, 25, [0, 1], MAX_QUEUE)? {
            Action::Value(value) => return Ok(value),
            Action::Notify(CONTROL) => self.control(&mut mem)?,
            // No jacks, capture streams or asynchronous error events.
            Action::Notify(EVENT | RX) => {}
            Action::Notify(TX) => self.arm(&mem)?,
            Action::Notify(_) => return Err(Stop::Queue(QueueError::RequestLayout)),
        }
        Ok(0)
    }

    fn control(&mut self, mem: &mut Memory<'_>) -> Result<(), Stop> {
        for _ in 0..MAX_QUEUE {
            let Some(item) = self.bus.pending(mem, CONTROL)? else {
                break;
            };
            let chain = self.bus.queues[CONTROL].chain(mem, item.head)?;
            let [(request, false), (response, true), extra @ ..] = chain.as_slice() else {
                return Err(Stop::Queue(QueueError::RequestLayout));
            };
            if response.len() < 4 {
                return Err(Stop::Queue(QueueError::TransferSize));
            }
            let (status, written) = self.command(mem, request, extra)?;
            mem.data.write(response.start, &status.to_le_bytes())?;
            self.bus.finish(mem, CONTROL, item, 4 + written)?;
        }
        Ok(())
    }

    fn command(
        &mut self,
        mem: &mut Memory<'_>,
        request: &Range<usize>,
        extra: &[(Range<usize>, bool)],
    ) -> Result<(u32, u32), Stop> {
        if !matches!(request.len(), 8 | 16 | 24) {
            return Ok((BAD_MSG, 0));
        }
        let bytes = mem.data.dma_read(request.clone())?;
        let word = |start| u32::from_le_bytes(bytes[start..start + 4].try_into().expect("word"));
        let code = word(0);
        // Only stream 0 exists.
        if word(4) != 0 {
            return Ok((BAD_MSG, 0));
        }
        match (code, bytes.len(), extra) {
            (PCM_INFO, 16, [(dest, true)])
                if word(8) == 1 && word(12) == 32 && dest.len() >= 32 =>
            {
                let mut info = [0; 32];
                info[8] = 1 << S16;
                info[16] = 1 << RATE_48000;
                info[25] = 2; // channels_min
                info[26] = 2; // channels_max
                mem.data.write(dest.start, &info)?;
                return Ok((OK, 32));
            }
            (SET_PARAMS, 24, []) if self.pcm.state != Stream::Running => {
                let buffer = word(8) as usize;
                let period = word(12) as usize;
                if bytes[20..23] != [2, S16, RATE_48000] || word(16) != 0 {
                    return Ok((NOT_SUPP, 0));
                }
                if period == 0
                    || !period.is_multiple_of(FRAME_BYTES)
                    || buffer < period
                    || !buffer.is_multiple_of(period)
                {
                    return Ok((BAD_MSG, 0));
                }
                self.pcm = Pcm {
                    period,
                    ..Pcm::default()
                };
            }
            (PREPARE, 8, []) if self.pcm.period > 0 && self.pcm.state != Stream::Running => {
                self.pcm.state = Stream::Prepared;
                self.pcm.sent = 0;
            }
            (RELEASE, 8, []) => {
                // Linux waits for all outstanding TX messages before it
                // can free the PCM buffer. Return them even after a STOP.
                self.pcm.state = Stream::Idle;
                self.pcm.deadline = None;
                self.pcm.sent = 0;
                for _ in 0..MAX_QUEUE {
                    let Some(item) = self.bus.pending(mem, TX)? else {
                        break;
                    };
                    self.transfer(mem, item, false)?;
                }
            }
            (START, 8, []) if self.pcm.state == Stream::Prepared => {
                self.pcm.state = Stream::Running;
                self.arm(mem)?;
            }
            (STOP, 8, []) if self.pcm.state != Stream::Idle => {
                self.pcm.state = Stream::Prepared;
                self.pcm.deadline = None;
            }
            (PCM_INFO..=STOP, _, _) => return Ok((BAD_MSG, 0)),
            _ => return Ok((NOT_SUPP, 0)),
        }
        Ok((OK, 0))
    }

    // Linux can queue buffers both before and after START. Once the
    // queue empties, another notification starts the clock again.
    fn arm(&mut self, mem: &Memory<'_>) -> Result<(), Stop> {
        if self.pcm.state == Stream::Running
            && self.pcm.deadline.is_none()
            && self.bus.pending(mem, TX)?.is_some()
        {
            self.schedule(Instant::now());
        }
        Ok(())
    }

    fn schedule(&mut self, start: Instant) {
        let bytes = (self.pcm.period - self.pcm.sent).min(CHUNK);
        let nanos = (bytes / FRAME_BYTES) as u64 * 1_000_000_000 / 48_000;
        self.pcm.deadline = Some(start + Duration::from_nanos(nanos));
    }

    pub fn timeout(&self, limit: Duration) -> Duration {
        self.pcm.deadline.map_or(limit, |at| {
            limit.min(at.saturating_duration_since(Instant::now()))
        })
    }

    pub fn poll(&mut self, base: u64, data: &mut Ram) -> Result<bool, Stop> {
        let Some(at) = self.pcm.deadline else {
            return Ok(false);
        };
        let now = Instant::now();
        if now < at {
            return Ok(false);
        }
        self.pcm.deadline = None;
        let mut mem = Memory { base, data };
        let Some(item) = self.bus.pending(&mem, TX)? else {
            return Ok(false);
        };
        self.transfer(&mut mem, item, true)?;
        if self.pcm.sent > 0 || self.bus.pending(&mem, TX)?.is_some() {
            // Preserve phase across normal polling jitter. After a long
            // suspension do not burst through the entire guest queue.
            self.schedule(if now - at > Duration::from_millis(100) {
                now
            } else {
                at
            });
        }
        Ok(self.pcm.sent == 0)
    }

    fn transfer(&mut self, mem: &mut Memory<'_>, item: Pending, play: bool) -> Result<(), Stop> {
        let chain = self.bus.queues[TX].chain(mem, item.head)?;
        let [(header, false), samples @ .., (status, true)] = chain.as_slice() else {
            return Err(Stop::Queue(QueueError::RequestLayout));
        };
        if status.len() < 8 {
            return Err(Stop::Queue(QueueError::TransferSize));
        }
        let length = samples.iter().try_fold(0usize, |len, (r, writable)| {
            if *writable {
                None
            } else {
                len.checked_add(r.len())
            }
        });
        let result = if header.len() == 4
            && mem.data.dma_array::<4>(header.clone())? == [0; 4]
            && length == Some(self.pcm.period)
            && self.pcm.period > 0
        {
            if play {
                self.write_chunk(mem, samples)?;
                if self.pcm.sent < self.pcm.period {
                    return Ok(());
                }
            }
            OK
        } else {
            BAD_MSG
        };
        self.pcm.sent = 0;
        let mut response = [0; 8];
        response[..4].copy_from_slice(&result.to_le_bytes());
        mem.data.write(status.start, &response)?;
        self.bus.finish(mem, TX, item, 8)
    }

    fn write_chunk(
        &mut self,
        mem: &Memory<'_>,
        samples: &[(Range<usize>, bool)],
    ) -> Result<(), Stop> {
        let mut packet = [0; 8 + CHUNK];
        packet[..8].copy_from_slice(&self.position.to_le_bytes());
        let mut end = 8;
        let mut skip = self.pcm.sent;
        for (r, _) in samples {
            if skip >= r.len() {
                skip -= r.len();
                continue;
            }
            let start = r.start + skip;
            let n = (r.end - start).min(packet.len() - end);
            packet[end..end + n].copy_from_slice(&mem.data.dma_read(start..start + n)?);
            end += n;
            skip = 0;
            if end == packet.len() {
                break;
            }
        }
        // A full or closed viewer socket drops this chunk. The position
        // advances regardless so a receiver can detect any gap.
        let _ = self.output.write(&packet[..end]);
        self.position = self.position.wrapping_add(((end - 8) / FRAME_BYTES) as u64);
        self.pcm.sent += end - 8;
        Ok(())
    }
}

#[cfg(test)]
#[path = "test/sound.rs"]
mod test;
