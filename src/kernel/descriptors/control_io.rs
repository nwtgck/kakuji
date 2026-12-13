// The scheduler owns the opposite ends of ordinary guest pipes or a guest
// PTY. Only the process ends enter the descriptor table and survive fork.
use crate::diagnostic::Required as _;
use crate::diagnostic::{DiagnosticError, bail, ensure};
use crate::kernel::KernelResult;
use std::cell::RefCell;
use std::convert::Infallible;
use std::rc::Rc;

use super::super::{
    Device, EventFile, FMODE_CAN_READ, FMODE_CAN_WRITE, FMODE_READ, FMODE_STREAM, FMODE_WRITE,
    FileData, SyscallContext, io, write_u16, write_u32,
};
use super::PipeEnd;
use crate::control::bridge::Size;
use crate::kernel::job_control::JobControl;
use crate::kernel::pty::{self, Endpoint};
use crate::kernel::run::control::InstallError;

pub(in crate::kernel::run) struct ControlIo {
    ports: Ports,
}

enum Ports {
    Pipes {
        input: Option<Rc<PipeEnd>>,
        output: [Rc<PipeEnd>; 2],
    },
    Terminal(Rc<Endpoint>),
}

pub(in crate::kernel::run) struct ProcessIo {
    ends: ProcessEnds,
}

enum ProcessEnds {
    Pipes([Rc<PipeEnd>; 3]),
    Terminal(Rc<Endpoint>),
}

fn winsize(size: Size) -> [u8; 8] {
    let mut bytes = [0; 8];
    bytes[..2].copy_from_slice(&size.rows.to_le_bytes());
    bytes[2..4].copy_from_slice(&size.cols.to_le_bytes());
    bytes
}

impl ControlIo {
    pub(in crate::kernel::run) fn pipes() -> (Self, ProcessIo) {
        let [stdin, input] = PipeEnd::pair(0);
        let [out, stdout] = PipeEnd::pair(0);
        let [err, stderr] = PipeEnd::pair(0);
        let ports = Ports::Pipes {
            input: Some(input),
            output: [out, err],
        };
        let ends = ProcessEnds::Pipes([stdin, stdout, stderr]);
        (Self { ports }, ProcessIo { ends })
    }

    pub(in crate::kernel::run) fn terminal(
        size: Size,
        jobs: &Rc<RefCell<JobControl>>,
        uid: u32,
    ) -> Result<(Self, ProcessIo), i32> {
        let master = jobs
            .borrow_mut()
            .ptys
            .allocate(Rc::downgrade(jobs), uid, true)?;
        master.pty.locked.set(false);
        master.pty.size.set(winsize(size));
        let slave = master.pty.open(false)?;
        let ports = Ports::Terminal(master);
        let ends = ProcessEnds::Terminal(slave);
        Ok((Self { ports }, ProcessIo { ends }))
    }

    pub(in crate::kernel::run) fn resize(&self, jobs: &RefCell<JobControl>, size: Size) {
        if let Ports::Terminal(master) = &self.ports {
            let size = winsize(size);
            if master.pty.size.replace(size) != size
                && let Some(control) = master.pty.control.get()
            {
                jobs.borrow_mut().signal_group(control.group, 28); // SIGWINCH
            }
        }
    }

    // Return zero for backpressure. A closed guest stdin discards further
    // input without affecting the command's independently open outputs.
    pub(in crate::kernel::run) fn write(
        &mut self,
        jobs: &RefCell<JobControl>,
        bytes: &[u8],
    ) -> Result<usize, DiagnosticError> {
        match &mut self.ports {
            Ports::Pipes { input, .. } => {
                let Some(pipe) = input else {
                    return Ok(bytes.len());
                };
                let Ok(written) =
                    pipe.write::<Infallible>(bytes.len() as u64, |n| Ok(Some(bytes[..n].to_vec())));
                match written as i64 {
                    -11 => Ok(0),
                    -32 => {
                        *input = None;
                        Ok(bytes.len())
                    }
                    n if n >= 0 && n as u64 <= bytes.len() as u64 => Ok(n as usize),
                    n => bail!("Unexpected guest pipe write result ({n})"),
                }
            }
            Ports::Terminal(master) => {
                if master.hung_up() {
                    return Ok(bytes.len());
                }
                match master.write(bytes, |group, signal| {
                    jobs.borrow_mut().signal_group(group, signal)
                }) {
                    Ok(n) => Ok(n),
                    Err(11) => Ok(0),
                    Err(error) => bail!("Writing guest terminal input failed ({error})"),
                }
            }
        }
    }

    pub(in crate::kernel::run) fn close_input(
        &mut self,
        jobs: &RefCell<JobControl>,
    ) -> Result<bool, DiagnosticError> {
        match &mut self.ports {
            Ports::Pipes { input, .. } => {
                *input = None;
                Ok(true)
            }
            Ports::Terminal(master) => {
                // A PTY has no half-close. Preserve the output side even when
                // the current line discipline has no way to signal input EOF.
                let (eof, count) = master.pty.eof_input();
                Ok(count == 0 || self.write(jobs, &[eof; 2][..count])? == count)
            }
        }
    }

    // None means no data is available. An empty buffer is a real EOF.
    pub(in crate::kernel::run) fn read(
        &self,
        stderr: bool,
        max: usize,
    ) -> Result<Option<Vec<u8>>, DiagnosticError> {
        ensure!(max > 0, "Missing control output credit");
        let mut bytes = Vec::new();
        match &self.ports {
            Ports::Pipes { output, .. } => {
                let pipe = &output[usize::from(stderr)];
                let Ok(n) = pipe.read::<Infallible>(max as u64, |_, chunk| {
                    bytes.extend_from_slice(chunk);
                    Ok(chunk.len())
                });
                let n = n as i64;
                if n == -11 {
                    return Ok(None);
                }
                ensure!(n >= 0, "Reading guest pipe failed ({n})");
            }
            Ports::Terminal(master) if !stderr => {
                let Ok(result) = master.read::<Infallible>(max, false, |data| {
                    bytes.extend_from_slice(data);
                    Ok(data.len())
                });
                match result {
                    Ok(_) | Err(5) => {} // EIO after the last slave closes.
                    Err(11) => return Ok(None),
                    Err(error) => bail!("Reading guest terminal failed ({error})"),
                }
            }
            Ports::Terminal(_) => {} // Terminal output is a single stream.
        }
        Ok(Some(bytes))
    }
}

impl ProcessIo {
    pub(in crate::kernel::run) fn install(
        self,
        kernel: &mut SyscallContext<'_, '_>,
        memory: &mut [u8],
    ) -> Result<(), InstallError> {
        if let ProcessEnds::Terminal(slave) = &self.ends {
            kernel
                .task
                .rootfs
                .jobs
                .borrow_mut()
                .attach_pty(kernel.task.pid, &slave.pty)
                .map_err(InstallError::Terminal)?;
        }
        // Standard descriptors and their kernel backing already exist.
        // Only corrupted worker state can prevent their replacement.
        self.replace_streams(kernel, memory)
            .map_err(InstallError::Internal)
    }

    fn replace_streams(
        self,
        kernel: &mut SyscallContext<'_, '_>,
        memory: &mut [u8],
    ) -> KernelResult<()> {
        kernel.stream_files.clear();
        for fd in 0..3 {
            let file = kernel
                .descriptor_file(fd as u32)
                .or_invariant("Missing standard descriptor")?;
            let handle = kernel
                .task
                .files
                .get_mut(&file)
                .or_invariant("Missing standard file")?;
            match &self.ends {
                ProcessEnds::Pipes(ends) => {
                    let metadata = handle
                        .metadata
                        .as_mut()
                        .or_invariant("Missing guest pipe metadata")?;
                    metadata.owner = kernel.task.credentials.effective();
                    kernel.pipes.insert(file, ends[fd].clone());
                }
                ProcessEnds::Terminal(slave) => {
                    let pair = &slave.pty;
                    let metadata = pty::metadata(pair.id, pair.uid);
                    handle.data = FileData::Device(Device::Pts(pair.id));
                    write_u16(memory, handle.inode, metadata.mode)?;
                    handle.metadata = Some(metadata);
                    write_u32(
                        memory,
                        file + io::FILE_FIELD_1 as u64,
                        FMODE_STREAM | FMODE_READ | FMODE_CAN_READ | FMODE_WRITE | FMODE_CAN_WRITE,
                    )?;
                    write_u32(memory, file + io::FILE_FIELD_6 as u64, 2)?; // O_RDWR
                    kernel
                        .event_files
                        .insert(file, EventFile::Pty(slave.clone()));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_eof_delivers_an_unterminated_line_then_a_zero_length_read() -> anyhow::Result<()> {
        let jobs = Rc::new(RefCell::new(JobControl::default()));
        let size = Size { rows: 24, cols: 80 };
        let (mut io, process) = ControlIo::terminal(size, &jobs, 0).unwrap();
        let ProcessEnds::Terminal(slave) = process.ends else {
            panic!("expected a PTY");
        };
        assert_eq!(io.write(&jobs, b"abc")?, 3);
        assert!(io.close_input(&jobs)?);
        let bytes = slave.read::<Infallible>(80, false, |data| {
            assert_eq!(data, b"abc");
            Ok(data.len())
        })?;
        assert_eq!(bytes, Ok(3));
        assert_eq!(slave.read::<Infallible>(80, false, |_| Ok(0))?, Ok(0));
        Ok(())
    }

    #[test]
    fn full_stdin_and_half_close_leave_both_outputs_readable() -> anyhow::Result<()> {
        let jobs = Rc::new(RefCell::new(JobControl::default()));
        let (mut io, process) = ControlIo::pipes();
        let ProcessEnds::Pipes([stdin, stdout, stderr]) = process.ends else {
            panic!("expected pipes");
        };
        let data = vec![0x98; stdin.capacity() as usize];
        assert_eq!(io.write(&jobs, &data)?, data.len());
        assert_eq!(io.write(&jobs, b"x")?, 0);
        assert!(io.close_input(&jobs)?);
        let mut received = Vec::new();
        stdin.read::<Infallible>(stdin.capacity(), |_, chunk| {
            received.extend_from_slice(chunk);
            Ok(chunk.len())
        })?;
        assert_eq!(received, data);
        assert_eq!(stdin.read::<Infallible>(1, |_, _| unreachable!())?, 0);

        assert_eq!(io.read(false, 2)?, None);
        assert_eq!(io.read(true, 2)?, None);
        stdout.write::<Infallible>(3, |_| Ok(Some(vec![0, 255, 1])))?;
        stderr.write::<Infallible>(1, |_| Ok(Some(vec![2])))?;
        drop((stdout, stderr));
        assert_eq!(io.read(false, 2)?, Some(vec![0, 255]));
        assert_eq!(io.read(true, 2)?, Some(vec![2]));
        assert_eq!(io.read(false, 2)?, Some(vec![1]));
        assert_eq!(io.read(true, 2)?, Some(vec![]));
        assert_eq!(io.read(false, 2)?, Some(vec![]));
        Ok(())
    }
}
