//! Windows pipes and console handles cannot join a socket poll. The CLI runs
//! one guest per process. Only its stdin reader can block awaiting more input,
//! and it need not be joined when Linux exits before the host closes stdin.
use super::{Console, Memory, Output, PipeState, Ram, Stop};
use std::io::{self, Read, Write};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::Duration;

pub(super) struct Input {
    receiver: Receiver<io::Result<Vec<u8>>>,
    bytes: Vec<u8>,
    offset: usize,
}

impl Input {
    fn new() -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("kakuji-stdin".into())
            .spawn(move || {
                let mut input = io::stdin().lock();
                let mut buf = [0; 16384];
                loop {
                    let bytes = match input.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => Ok(buf[..n].to_vec()),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => break,
                        Err(e) => {
                            let _ = sender.send(Err(e));
                            break;
                        }
                    };
                    if sender.send(bytes).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            receiver,
            bytes: Vec::new(),
            offset: 0,
        })
    }

    pub(super) fn ready(&mut self, timeout: Duration) -> Result<bool, Stop> {
        if self.offset == self.bytes.len() {
            match self.receiver.recv_timeout(timeout) {
                Ok(Ok(bytes)) => {
                    self.bytes = bytes;
                    self.offset = 0;
                }
                Ok(Err(e)) => return Err(Stop::Serial(e)),
                Err(RecvTimeoutError::Timeout) => return Ok(false),
                Err(RecvTimeoutError::Disconnected) => {}
            }
        }
        Ok(true)
    }

    pub(super) fn copy(&mut self, dst: &mut [u8]) -> usize {
        let n = dst.len().min(self.bytes.len() - self.offset);
        dst[..n].copy_from_slice(&self.bytes[self.offset..self.offset + n]);
        self.offset += n;
        n
    }
}

impl Console {
    pub(in crate::machine) fn local() -> io::Result<Self> {
        Ok(Self::with_input(Input::new()?))
    }

    #[cfg(test)]
    pub(in crate::machine) fn empty() -> Self {
        let (_, receiver) = mpsc::sync_channel(1);
        Self::with_input(Input {
            receiver,
            bytes: Vec::new(),
            offset: 0,
        })
    }

    fn with_input(input: Input) -> Self {
        Self {
            bus: Default::default(),
            outputs: [false, false, true].map(|stderr| Output {
                stderr,
                opened: false,
                pipe: PipeState::Connected,
                pending: None,
            }),
            channels: std::array::from_fn(|_| None),
            control: Default::default(),
            tty: false,
            input,
            opened: false,
            closed: false,
            size: [80, 24],
            status: None,
        }
    }

    pub(in crate::machine) fn wait_for_io(
        &mut self,
        base: u64,
        data: &mut Ram,
        timeout: Duration,
    ) -> Result<(), Stop> {
        if timeout.is_zero() || self.irq() {
            return Ok(());
        }
        if self.opened && !self.closed && self.bus.pending(&Memory { base, data }, 0)?.is_some() {
            self.input.ready(timeout)?;
        } else {
            std::thread::sleep(timeout);
        }
        Ok(())
    }
}

impl Output {
    pub(super) fn transmit(&mut self, data: &[u8]) -> Result<bool, Stop> {
        if self.pipe == PipeState::Closed {
            return Ok(true);
        }
        let result = if self.stderr {
            io::stderr().lock().write_all(data)
        } else {
            let mut output = io::stdout().lock();
            output.write_all(data).and_then(|()| output.flush())
        };
        result.map(|()| true).map_err(Stop::Serial)
    }
}

#[test]
fn buffered_input_drains_before_eof() {
    let (sender, receiver) = mpsc::sync_channel(1);
    let mut input = Input {
        receiver,
        bytes: Vec::new(),
        offset: 0,
    };
    assert!(!input.ready(Duration::ZERO).unwrap());
    sender.send(Ok(vec![0, 255, 1])).unwrap();
    drop(sender);
    let mut dst = [0; 2];
    assert!(input.ready(Duration::ZERO).unwrap());
    assert_eq!(input.copy(&mut dst), 2);
    assert_eq!(dst, [0, 255]);
    assert!(input.ready(Duration::ZERO).unwrap());
    assert_eq!(input.copy(&mut dst), 1);
    assert_eq!(dst[0], 1);
    assert!(input.ready(Duration::ZERO).unwrap());
    assert_eq!(input.copy(&mut dst), 0);
}
