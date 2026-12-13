use crate::diagnostic::{bail, ensure};
use crate::kernel::{KernelError, KernelResult};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::ops::Range;
#[cfg(test)]
use std::path::Path;

#[cfg(test)]
use anyhow::Context as _;

use crate::guest::shared_memory::SharedPage;
use crate::host::process::CpuPipes;

use super::{Access, CpuEvent, Engine, PAGE, Registers, Stop};

const SNAPSHOT_BYTES: usize = 800;

pub(super) struct Kwemu {
    #[cfg(test)]
    child: Option<crate::host::process::RunProcess>,
    input: BufWriter<File>,
    output: BufReader<File>,
}

impl Kwemu {
    pub(super) fn new(pipes: CpuPipes) -> Self {
        Self {
            #[cfg(test)]
            child: None,
            input: BufWriter::new(pipes.input),
            output: BufReader::new(pipes.output),
        }
    }

    #[cfg(test)]
    pub(super) fn start(helper: &Path) -> anyhow::Result<Self> {
        let shared_memory =
            crate::host::process::new_shared_memory().context("Creating test shared memory")?;
        let (child, pipes, _) =
            crate::host::process::start_cpu(helper, &shared_memory).context("Starting test CPU")?;
        Ok(Self {
            child: Some(child),
            ..Self::new(pipes)
        })
    }

    fn queue(&mut self, command: u8, words: &[u64], bytes: &[u8]) -> std::io::Result<()> {
        self.input.write_all(&[command])?;
        for value in words {
            self.input.write_all(&value.to_le_bytes())?;
        }
        self.input.write_all(bytes)
    }

    fn request(&mut self, command: u8, words: &[u64], bytes: &[u8]) -> KernelResult<()> {
        // After a partial command the instruction stream cannot be resumed.
        self.queue(command, words, bytes)
            .and_then(|()| self.input.flush())
            .map_err(|e| KernelError::Io(e).context("Sending kwemu command"))
    }

    fn receive_words<const N: usize>(&mut self) -> KernelResult<[u64; N]> {
        let mut response = [0; N];
        for word in &mut response {
            let mut bytes = [0; 8];
            self.output
                .read_exact(&mut bytes)
                .map_err(|e| KernelError::Io(e).context("Reading kwemu response"))?;
            *word = u64::from_le_bytes(bytes);
        }
        Ok(response)
    }

    fn receive_page(&mut self, base: u64, bytes: &mut [u8; PAGE]) -> KernelResult<()> {
        let [present] = self.receive_words()?;
        ensure!(present == 1, "Missing kwemu page {base:#x}");
        self.output
            .read_exact(bytes)
            .map_err(|e| KernelError::Io(e).context("Reading kwemu page"))
    }
}

impl Engine for Kwemu {
    fn reset(&mut self, registers: &Registers) -> KernelResult<()> {
        ensure!(registers.x[0] == 0, "kwemu reset requires zero in x0");
        self.request(b'F', &[0], &encode(registers))
    }

    fn run(&mut self, budget: u64) -> KernelResult<CpuEvent> {
        self.request(b'R', &[budget], &[])?;
        let [kind, access, address, word, instructions, pc, sp] = self.receive_words()?;
        let registers = self.receive_words()?;
        let stop = match kind {
            0 => Stop::Budget,
            1 => Stop::Syscall,
            2 => Stop::Fault {
                address,
                access: match access {
                    0 => Access::Read,
                    1 => Access::Write,
                    2 => Access::Execute,
                    _ => bail!("Invalid kwemu access type {access}"),
                },
            },
            3 | 4 if word > u64::from(u32::MAX) => bail!("Invalid kwemu instruction {word:#x}"),
            3 => Stop::Illegal(word as u32),
            4 => Stop::Breakpoint(word as u32),
            5 => Stop::Misaligned(address),
            6 => Stop::Interrupt,
            _ => bail!("Invalid kwemu stop reason {kind}"),
        };
        Ok(CpuEvent {
            stop,
            instructions,
            pc,
            sp,
            registers,
        })
    }

    fn save_registers(&mut self) -> KernelResult<Registers> {
        self.request(b'G', &[], &[])?;
        let mut bytes = [0; SNAPSHOT_BYTES];
        self.output
            .read_exact(&mut bytes)
            .map_err(|e| KernelError::Io(e).context("Reading kwemu registers"))?;
        Ok(decode(&bytes))
    }

    fn restore_registers(
        &mut self,
        registers: &Registers,
        awaiting_result: bool,
    ) -> KernelResult<()> {
        self.request(b'L', &[u64::from(awaiting_result)], &encode(registers))
    }

    fn map_page(&mut self, base: u64, permissions: u64, bytes: [u8; PAGE]) -> KernelResult<()> {
        self.request(b'M', &[base, permissions], &bytes)
    }

    fn map_shared(&mut self, base: u64, permissions: u64, page: &SharedPage) -> KernelResult<()> {
        ensure!(
            page.contents().is_none(),
            "kwemu requires file-backed shared memory"
        );
        self.request(b'A', &[base, permissions, page.offset()], &[])
    }

    fn read_page(&mut self, base: u64) -> KernelResult<[u8; PAGE]> {
        self.request(b'P', &[base], &[])?;
        let mut bytes = [0; PAGE];
        self.receive_page(base, &mut bytes)?;
        Ok(bytes)
    }

    fn read_pages(&mut self, addresses: &[u64], pages: &mut [[u8; PAGE]]) -> KernelResult<()> {
        // The worker writes replies in request order. Send all addresses before
        // reading replies so multiple pages share the pipe round trip.
        addresses
            .iter()
            .try_for_each(|&address| self.queue(b'P', &[address], &[]))
            .and_then(|()| self.input.flush())
            .map_err(|e| KernelError::Io(e).context("Requesting kwemu pages"))?;
        for (&address, page) in addresses.iter().zip(pages) {
            self.receive_page(address, page)?;
        }
        Ok(())
    }

    fn write_page(&mut self, base: u64, offset: usize, bytes: &[u8]) -> KernelResult<()> {
        self.request(b'W', &[base, offset as u64, bytes.len() as u64], bytes)
    }

    fn unmap(&mut self, range: Range<u64>) -> KernelResult<()> {
        self.request(b'U', &[range.start, range.end], &[])
    }

    fn protect(&mut self, range: Range<u64>, permissions: u64) -> KernelResult<()> {
        self.request(b'T', &[range.start, range.end, permissions], &[])
    }

    fn syscall_result(&mut self, value: u64) -> KernelResult<()> {
        // Results only update this CPU's registers. The next request flushes
        // the result ahead of any command that can observe it.
        self.queue(b'S', &[value], &[])
            .map_err(|e| KernelError::Io(e).context("Sending kwemu syscall result"))
    }

    fn finish(&mut self) -> KernelResult<()> {
        self.request(b'Q', &[], &[])?;
        #[cfg(test)]
        if let Some(child) = &mut self.child {
            let status = child.wait().map_err(KernelError::Io)?;
            ensure!(status.success(), "kwemu exited with {status}");
        }
        Ok(())
    }
}

fn encode(registers: &Registers) -> [u8; SNAPSHOT_BYTES] {
    let mut bytes = [0; SNAPSHOT_BYTES];
    for (chunk, value) in bytes[..264].chunks_exact_mut(8).zip(
        registers
            .x
            .iter()
            .copied()
            .chain([registers.sp, registers.pc]),
    ) {
        chunk.copy_from_slice(&value.to_le_bytes());
    }
    bytes[264..268].copy_from_slice(&registers.nzcv.to_le_bytes());
    bytes[268..272].copy_from_slice(&registers.fpcr.to_le_bytes());
    bytes[272..276].copy_from_slice(&registers.fpsr.to_le_bytes());
    bytes[280..288].copy_from_slice(&registers.tpidr_el0.to_le_bytes());
    for (chunk, value) in bytes[288..]
        .chunks_exact_mut(8)
        .zip(registers.simd.iter().flatten())
    {
        chunk.copy_from_slice(&value.to_le_bytes());
    }
    bytes
}

fn decode(bytes: &[u8; SNAPSHOT_BYTES]) -> Registers {
    let word = |offset| u64::from_le_bytes(std::array::from_fn(|index| bytes[offset + index]));
    let narrow = |offset| u32::from_le_bytes(std::array::from_fn(|index| bytes[offset + index]));
    Registers {
        x: std::array::from_fn(|index| word(index * 8)),
        sp: word(248),
        pc: word(256),
        nzcv: narrow(264),
        fpcr: narrow(268),
        fpsr: narrow(272),
        tpidr_el0: word(280),
        simd: std::array::from_fn(|index| [word(288 + index * 16), word(296 + index * 16)]),
    }
}
