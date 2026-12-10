use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::ops::Range;
#[cfg(test)]
use std::path::Path;

use crate::guest::io::GuestInput;
use crate::guest::memory::read_u64;
#[cfg(test)]
use crate::guest::memory::{read_c_string, read_u16, read_u32};
use crate::host::process::CpuPipes;
use anyhow::{Context as _, bail, ensure};

use super::address_space::{AddressSpace, EXECUTE, PAGE, READ, WRITE};
#[cfg(test)]
use super::address_space::{MAP_FIXED, MAP_PRIVATE, VM_MAY_ACCESS};
use super::{ElfLoader, KERNEL_MEMORY, PT_REGS_PC, PT_REGS_SP, Symbols, initramfs};
#[cfg(test)]
use super::{USER_STACK_BYTES, load_elf_binary};

#[path = "syscall.rs"]
mod syscall;
use super::exec::ExecEntry;
#[cfg(test)]
use syscall::SYS_BRK;
use syscall::{ChildStart, ExecRequest};
use syscall::{GuestExit, SyscallContext};

const SLICE: u64 = 250_000;
const MAX_INSTRUCTIONS_PER_SYSCALL: u64 = 64_000_000;
const TRAP_BUDGET: u64 = 0;
const TRAP_SYSCALL: u64 = 1;
const TRAP_FAULT: u64 = 2;
#[cfg(test)]
const MAP_ANONYMOUS: u64 = 0x20;

#[derive(Debug)]
struct CpuEvent {
    kind: u64,
    access: u64,
    address: u64,
    word: u64,
    instructions: u64,
    pc: u64,
    sp: u64,
    registers: [u64; 31],
}

impl CpuEvent {
    fn syscall(&self) -> u64 {
        self.registers[8]
    }
}

pub(super) struct CpuProbe {
    #[cfg(test)]
    child: Option<crate::host::process::RunProcess>,
    input: BufWriter<File>,
    output: BufReader<File>,
    resident: BTreeSet<u64>,
    retired: u64,
}

enum UserString {
    Value(Vec<u8>),
    Fault,
    TooLong,
}

impl CpuProbe {
    fn new(pipes: CpuPipes) -> Self {
        Self {
            #[cfg(test)]
            child: None,
            input: BufWriter::new(pipes.input),
            output: BufReader::new(pipes.output),
            resident: BTreeSet::new(),
            retired: 0,
        }
    }

    #[cfg(test)]
    fn start(helper: &Path, pc: u64, sp: u64) -> anyhow::Result<Self> {
        let (child, pipes) = crate::host::process::start_cpu(helper)?;
        let mut cpu = Self::new(pipes);
        cpu.child = Some(child);
        cpu.boot(pc, sp)?;
        Ok(cpu)
    }

    fn boot(&mut self, pc: u64, sp: u64) -> anyhow::Result<()> {
        self.request(b'I', &[pc, sp], &[])?;
        self.resident.clear();
        self.retired = 0;
        Ok(())
    }

    fn fork_cpu(&mut self, child: &mut Self, stack: u64) -> anyhow::Result<()> {
        self.request(b'G', &[], &[])?;
        let mut registers = [0; 800];
        self.output.read_exact(&mut registers)?;
        child.request(b'F', &[stack], &registers)
    }

    fn snapshot_memory(&mut self, vm: &mut AddressSpace<'_>) -> anyhow::Result<()> {
        for base in self.resident.iter().copied().collect::<Vec<_>>() {
            vm.snapshot_resident_page(base, self.resident_page(base)?)?;
        }
        Ok(())
    }

    fn reset_residency(&mut self) -> anyhow::Result<()> {
        while let Some(&base) = self.resident.first() {
            let mut end = base + PAGE as u64;
            for &next in self.resident.range(end..) {
                if next != end {
                    break;
                }
                end += PAGE as u64;
            }
            self.invalidate_pages(base..end)?;
        }
        Ok(())
    }

    fn request(&mut self, command: u8, words: &[u64], bytes: &[u8]) -> anyhow::Result<()> {
        self.input.write_all(&[command])?;
        for value in words {
            self.input.write_all(&value.to_le_bytes())?;
        }
        self.input.write_all(bytes)?;
        Ok(self.input.flush()?)
    }

    fn receive_words<const N: usize>(&mut self) -> anyhow::Result<[u64; N]> {
        let mut response = [0; N];
        for word in &mut response {
            let mut bytes = [0; 8];
            self.output
                .read_exact(&mut bytes)
                .context("Reading CPU probe response")?;
            *word = u64::from_le_bytes(bytes);
        }
        Ok(response)
    }

    fn run(&mut self) -> anyhow::Result<CpuEvent> {
        self.request(b'R', &[SLICE], &[])?;
        let [kind, access, address, word, instructions, pc, sp] = self.receive_words()?;
        let registers = self.receive_words()?;
        ensure!(
            instructions >= self.retired
                && (kind != TRAP_BUDGET || instructions - self.retired == SLICE),
            "CPU probe returned an invalid retired instruction count"
        );
        self.retired = instructions;
        Ok(CpuEvent {
            kind,
            access,
            address,
            word,
            instructions,
            pc,
            sp,
            registers,
        })
    }

    fn resolve_page(
        &mut self,
        vm: &AddressSpace<'_>,
        address: u64,
        access: u64,
    ) -> anyhow::Result<()> {
        let base = address & !(PAGE as u64 - 1);
        let required = match access {
            0 => READ,
            1 => WRITE,
            2 => EXECUTE,
            _ => bail!("Invalid CPU memory access type {access}"),
        };
        let permissions = vm
            .permissions(address)
            .with_context(|| format!("Unmapped guest address {address:#x}"))?;
        ensure!(
            permissions & required != 0,
            "Guest memory access denied at {address:#x}"
        );
        ensure!(
            !self.resident.contains(&base),
            "Unexpected fault in resident guest page {base:#x}"
        );
        self.request(b'M', &[base, permissions], &vm.materialize(base)?)?;
        self.resident.insert(base);
        Ok(())
    }

    fn until_syscall(&mut self, vm: &AddressSpace<'_>) -> anyhow::Result<CpuEvent> {
        let starting_count = self.retired;
        loop {
            let event = self.run()?;
            ensure!(
                event.instructions - starting_count <= MAX_INSTRUCTIONS_PER_SYSCALL,
                "Guest did not reach a syscall after {MAX_INSTRUCTIONS_PER_SYSCALL} instructions at PC {:#x}",
                event.pc
            );
            match event.kind {
                TRAP_BUDGET => continue,
                TRAP_SYSCALL => return Ok(event),
                TRAP_FAULT => self
                    .resolve_page(vm, event.address, event.access)
                    .with_context(|| format!("Resolving EL0 page fault at PC {:#x}", event.pc))?,
                _ => bail!(
                    "CPU stopped at PC {:#x} on instruction {:#010x} (event {})",
                    event.pc,
                    event.word,
                    event.kind
                ),
            }
        }
    }

    fn resident_page(&mut self, base: u64) -> anyhow::Result<[u8; PAGE]> {
        self.request(b'P', &[base], &[])?;
        let [present] = self.receive_words()?;
        ensure!(
            present == 1 && self.resident.contains(&base),
            "Missing resident guest page {base:#x}"
        );
        let mut bytes = [0; PAGE];
        self.output.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    fn page_for_read(
        &mut self,
        vm: &AddressSpace<'_>,
        base: u64,
    ) -> anyhow::Result<Option<[u8; PAGE]>> {
        if !vm.permissions(base).is_some_and(|prot| prot & READ != 0) {
            return Ok(None);
        }
        if self.resident.contains(&base) {
            return Ok(Some(self.resident_page(base)?));
        }
        Ok(Some(vm.materialize(base)?))
    }

    fn user_read(
        &mut self,
        vm: &AddressSpace<'_>,
        mut address: u64,
        count: usize,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let mut result = Vec::with_capacity(count);
        while result.len() < count {
            let base = address & !(PAGE as u64 - 1);
            let Some(page) = self.page_for_read(vm, base)? else {
                return Ok(None);
            };
            let tail = &page[(address - base) as usize..];
            let count = (count - result.len()).min(tail.len());
            result.extend_from_slice(&tail[..count]);
            address += count as u64;
        }
        Ok(Some(result))
    }

    fn user_c_string(&mut self, vm: &AddressSpace<'_>, address: u64) -> anyhow::Result<UserString> {
        self.user_string(vm, address, PAGE)
    }

    fn user_string(
        &mut self,
        vm: &AddressSpace<'_>,
        mut address: u64,
        limit: usize,
    ) -> anyhow::Result<UserString> {
        let mut result = Vec::new();
        while result.len() < limit {
            let base = address & !(PAGE as u64 - 1);
            let Some(page) = self.page_for_read(vm, base)? else {
                return Ok(UserString::Fault);
            };
            let tail = &page[(address - base) as usize..];
            let count = (limit - result.len()).min(tail.len());
            let bytes = &tail[..count];
            if let Some(end) = bytes.iter().position(|&byte| byte == 0) {
                result.extend_from_slice(&bytes[..end]);
                return Ok(UserString::Value(result));
            }
            result.extend_from_slice(bytes);
            address += count as u64;
        }
        Ok(UserString::TooLong)
    }

    fn user_write(
        &mut self,
        vm: &mut AddressSpace<'_>,
        mut address: u64,
        mut data: &[u8],
    ) -> anyhow::Result<usize> {
        while !data.is_empty() {
            let base = address & !(PAGE as u64 - 1);
            let offset = (address - base) as usize;
            let count = (PAGE - offset).min(data.len());
            if !vm.permissions(base).is_some_and(|prot| prot & WRITE != 0) {
                break;
            }
            if self.resident.contains(&base) {
                self.request(b'W', &[base, offset as u64, count as u64], &data[..count])?;
            } else if vm.write(address, &data[..count]) != 0 {
                break;
            }
            address += count as u64;
            data = &data[count..];
        }
        Ok(data.len())
    }

    fn invalidate_pages(&mut self, range: Range<u64>) -> anyhow::Result<()> {
        if self.resident.range(range.clone()).next().is_some() {
            self.request(b'U', &[range.start, range.end], &[])?;
            self.resident.retain(|page| !range.contains(page));
        }
        Ok(())
    }

    fn protect_pages(&mut self, range: Range<u64>, prot: u64) -> anyhow::Result<()> {
        if self.resident.range(range.clone()).next().is_some() {
            self.request(b'T', &[range.start, range.end, prot], &[])?;
        }
        Ok(())
    }

    fn syscall_result(&mut self, value: u64) -> anyhow::Result<()> {
        self.request(b'S', &[value], &[])
    }

    fn finish(mut self) -> anyhow::Result<()> {
        self.request(b'Q', &[], &[])?;
        #[cfg(test)]
        if let Some(child) = &mut self.child {
            let status = child.wait()?;
            ensure!(status.success(), "CPU helper exited with {status}");
        }
        Ok(())
    }
}

pub(crate) fn run_command(
    initrd: File,
    cpus: [CpuPipes; 2],
    argv: &[&[u8]],
    env: &[&[u8]],
    stdin: GuestInput,
) -> anyhow::Result<u8> {
    let initramfs::BootedRootfs {
        rootfs,
        mut memory,
        exec_workspace,
        init_task,
    } = initramfs::boot_rootfs(initrd, 2 * KERNEL_MEMORY)?;
    let child_base = exec_workspace.start + KERNEL_MEMORY;
    let parent_workspace = exec_workspace.start..child_base;
    let mut symbols = Symbols::default();
    let mut task =
        ElfLoader::in_workspace(&mut memory, &mut symbols, &rootfs, true, parent_workspace)?;
    let result = task.exec_command(
        &mut memory,
        &mut symbols,
        init_task,
        b"/init",
        argv,
        env,
        ExecEntry::Init,
    )?;
    ensure!(
        result == 0,
        "Linux could not load the guest init: {}",
        result as i32
    );
    let pc = read_u64(&memory, task.stack + PT_REGS_PC)?;
    let sp = read_u64(&memory, task.stack + PT_REGS_SP)?;
    let [mut cpu, mut child_cpu] = cpus.map(CpuProbe::new);
    cpu.boot(pc, sp)?;
    let mut kernel = SyscallContext::new(&mut task, &mut cpu, &mut memory, &mut symbols)?;
    kernel.stdin = Some(stdin);
    kernel.reserve_child_workspace(child_base..exec_workspace.end);
    for _ in 0..4096 {
        let event = kernel.cpu.until_syscall(&kernel.task.user)?;
        let status = match kernel.dispatch_svc(
            &mut memory,
            &symbols,
            &event.registers,
            event.pc,
            event.sp,
        ) {
            Ok(result) => {
                ensure!(
                    kernel.take_exec().is_none(),
                    "The initial task cannot replace its image"
                );
                if let Some((child, workspace)) = kernel.take_runnable_child() {
                    ensure!(
                        result == child.pid,
                        "Linux did not return the scheduled child PID"
                    );
                    let status =
                        run_child(&mut kernel, &mut memory, &mut child_cpu, child, workspace)?;
                    kernel.child_exited(&mut memory, child.pid, status)?;
                }
                match kernel.reported_status()? {
                    Some(status) => status,
                    None => {
                        kernel.cpu.syscall_result(result)?;
                        continue;
                    }
                }
            }
            Err(error) => match error.downcast::<GuestExit>() {
                Ok(GuestExit(status)) => status,
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!(
                            "Handling ARM64 syscall {} at guest PC {:#x} (args {:x?})",
                            event.syscall(),
                            event.pc,
                            &event.registers[..6],
                        )
                    });
                }
            },
        };
        drop(kernel);
        cpu.finish()?;
        child_cpu.finish()?;
        return Ok(status);
    }
    bail!("Guest exceeded its syscall budget")
}

enum ChildStop {
    Exec(ExecRequest),
    Exit(u8),
}

fn run_child(
    parent: &mut SyscallContext<'_, '_>,
    memory: &mut [u8],
    cpu: &mut CpuProbe,
    child: ChildStart,
    workspace: Range<usize>,
) -> anyhow::Result<u8> {
    parent.cpu.snapshot_memory(&mut parent.task.user)?;
    parent.cpu.fork_cpu(cpu, child.stack)?;
    let rootfs = parent.task.rootfs;
    let mut symbols = Symbols::default();
    memory[workspace.clone()].fill(0);
    let mut task = ElfLoader::in_workspace(memory, &mut symbols, rootfs, true, workspace.clone())?;
    ensure!(
        task.current_task == child.task,
        "Linux clone allocated a different child task"
    );
    task.pid = child.pid;
    task.user = parent.task.user.clone();
    task.executable_path
        .clone_from(&parent.task.executable_path);
    task.exec_finalized = true;
    let mut child_kernel = SyscallContext::new(&mut task, cpu, memory, &mut symbols)?;
    child_kernel.stdin = parent.stdin.clone();
    let stop = drive_child(&mut child_kernel, memory, &symbols)?;
    if child.vfork {
        child_kernel
            .cpu
            .snapshot_memory(&mut child_kernel.task.user)?;
        std::mem::swap(&mut parent.task.user, &mut child_kernel.task.user);
        parent.cpu.reset_residency()?;
    }
    drop(child_kernel);
    let request = match stop {
        ChildStop::Exec(request) => request,
        ChildStop::Exit(status) => return Ok(status),
    };

    memory[workspace.clone()].fill(0);
    let mut symbols = Symbols::default();
    let mut task = ElfLoader::in_workspace(memory, &mut symbols, rootfs, true, workspace)?;
    ensure!(
        task.current_task == child.task,
        "Linux exec changed the child task"
    );
    task.pid = child.pid;
    let argv: Vec<_> = request.argv.iter().map(Vec::as_slice).collect();
    let env: Vec<_> = request.env.iter().map(Vec::as_slice).collect();
    let result = task.exec_command(
        memory,
        &mut symbols,
        parent.task.current_task,
        &request.path,
        &argv,
        &env,
        ExecEntry::Child,
    )?;
    ensure!(
        result == 0,
        "Linux could not exec the guest child: {}",
        result as i32
    );
    let pc = read_u64(memory, task.stack + PT_REGS_PC)?;
    let sp = read_u64(memory, task.stack + PT_REGS_SP)?;
    cpu.boot(pc, sp)?;
    let mut kernel = SyscallContext::new(&mut task, cpu, memory, &mut symbols)?;
    kernel.stdin = parent.stdin.clone();
    let ChildStop::Exit(status) = drive_child(&mut kernel, memory, &symbols)? else {
        bail!("The guest child can replace its image once");
    };
    Ok(status)
}

fn drive_child(
    kernel: &mut SyscallContext<'_, '_>,
    memory: &mut [u8],
    symbols: &Symbols,
) -> anyhow::Result<ChildStop> {
    for _ in 0..4096 {
        let event = kernel.cpu.until_syscall(&kernel.task.user)?;
        match kernel.dispatch_svc(memory, symbols, &event.registers, event.pc, event.sp) {
            Ok(result) => {
                if let Some(request) = kernel.take_exec() {
                    return Ok(ChildStop::Exec(request));
                }
                kernel.cpu.syscall_result(result)?;
            }
            Err(error) => match error.downcast::<GuestExit>() {
                Ok(GuestExit(status)) => return Ok(ChildStop::Exit(status)),
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!(
                            "Handling child ARM64 syscall {} at guest PC {:#x} (args {:x?})",
                            event.syscall(),
                            event.pc,
                            &event.registers[..6],
                        )
                    });
                }
            },
        }
    }
    bail!("Guest child exceeded its syscall budget")
}

#[cfg(test)]
fn continue_dynamic_loader(
    kernel: &mut SyscallContext<'_, '_>,
    memory: &mut [u8],
    symbols: &Symbols,
    mut event: CpuEvent,
    library_fd: u64,
) -> anyhow::Result<()> {
    let mut library_mappings = 0;
    let mut library_closed = false;
    let mut library_header = None;
    let mut stack_limit_read = false;
    let mut python_entered = false;
    let mut clock_read = false;
    let libpython = kernel
        .task
        .rootfs
        .file(b"/usr/local/lib/libpython3.14.so.1.0")?;
    for _ in 0..1024 {
        let name = syscall::name_of(event.syscall())?;
        let [address, size, prot, flags, fd, offset] = event.registers[..6].try_into()?;
        let pathname = if matches!(
            name,
            "__arm64_sys_openat"
                | "__arm64_sys_faccessat"
                | "__arm64_sys_readlinkat"
                | "__arm64_sys_newfstatat"
        ) {
            match kernel.cpu.user_c_string(&kernel.task.user, size)? {
                UserString::Value(path) => Some(path),
                _ => None,
            }
        } else {
            None
        };
        let displayed_path = pathname
            .as_deref()
            .map(|path| format!(" {}", String::from_utf8_lossy(path)))
            .unwrap_or_default();
        let expected = if name == "__arm64_sys_mmap" && flags & MAP_ANONYMOUS == 0 {
            let source = kernel.file_from_fd(fd)?;
            source
                .get(usize::try_from(offset)?..)
                .and_then(|tail| tail.get(..16))
                .map(<[u8]>::to_vec)
        } else {
            None
        };
        if !matches!(
            name,
            "__arm64_sys_mmap"
                | "__arm64_sys_mprotect"
                | "__arm64_sys_munmap"
                | "__arm64_sys_close"
                | "__arm64_sys_openat"
                | "__arm64_sys_pread64"
                | "__arm64_sys_read"
                | "__arm64_sys_newfstat"
                | "__arm64_sys_newfstatat"
                | "__arm64_sys_faccessat"
                | "__arm64_sys_set_tid_address"
                | "__arm64_sys_set_robust_list"
                | "__arm64_sys_rseq"
                | "__arm64_sys_brk"
                | "__arm64_sys_prlimit64"
                | "__arm64_sys_getrandom"
                | "__arm64_sys_clock_gettime"
                | "__arm64_sys_clock_getres"
                | "__arm64_sys_getpid"
                | "__arm64_sys_gettid"
                | "__arm64_sys_getuid"
                | "__arm64_sys_geteuid"
                | "__arm64_sys_getgid"
                | "__arm64_sys_getegid"
                | "__arm64_sys_futex"
                | "__arm64_sys_readlinkat"
                | "__arm64_sys_getcwd"
                | "__arm64_sys_lseek"
                | "__arm64_sys_getdents64"
                | "__arm64_sys_fcntl"
                | "__arm64_sys_rt_sigaction"
                | "__arm64_sys_rt_sigprocmask"
                | "__arm64_sys_write"
                | "__arm64_sys_ioctl"
                | "__arm64_sys_exit"
                | "__arm64_sys_exit_group"
                | "__arm64_sys_socket"
        ) {
            ensure!(
                library_closed && library_mappings >= 2,
                "Dynamic loader stopped before mapping libpython's segments"
            );
            let (address, header): (u64, Vec<u8>) =
                library_header.context("Libpython's header was not mapped")?;
            assert_eq!(
                kernel
                    .cpu
                    .user_read(&kernel.task.user, address, header.len())?,
                Some(header)
            );
            ensure!(
                stack_limit_read,
                "The guest loader stopped before reading its stack limit"
            );
            ensure!(python_entered, "CPython's code did not reach getrandom");
            ensure!(clock_read, "CPython did not read the guest monotonic clock");
            bail!(
                "Stopped at {name} before Python exited, PC {:#x}, args {:x?}",
                event.pc,
                &event.registers[..6]
            );
        }
        let seek_before = if name == "__arm64_sys_lseek" && prot == 1 {
            kernel.file_position(memory, address).ok()
        } else {
            None
        };
        let result = kernel.dispatch_svc(memory, symbols, &event.registers, event.pc, event.sp);
        if let Err(error) = &result {
            if let Some(GuestExit(status)) = error.downcast_ref::<GuestExit>() {
                ensure!(
                    stack_limit_read && python_entered && clock_read,
                    "Guest exit preceded CPython startup"
                );
                assert_eq!(kernel.stdout, b"Kakuji OK\n");
                assert!(
                    kernel.stderr.is_empty(),
                    "Guest stderr: {}",
                    String::from_utf8_lossy(&kernel.stderr)
                );
                assert_eq!(*status, 7);
                println!(
                    "Guest stdout: {:?}",
                    String::from_utf8_lossy(&kernel.stdout)
                );
                println!(
                    "Guest exit code: {status} after {} AArch64 instructions.",
                    event.instructions
                );
                return Ok(());
            }
        }
        let result = result.with_context(|| format!("Handling {name} at PC {:#x}", event.pc))?;
        match name {
            "__arm64_sys_mmap" => {
                ensure!(
                    (result as i64) >= 0,
                    "mmap returned errno {}",
                    result as i64
                );
                assert_eq!(kernel.task.user.permissions(result), Some(prot & 7));
                if let Some(bytes) = expected {
                    assert_eq!(
                        &kernel.task.user.materialize(result)?[..16],
                        bytes.as_slice()
                    );
                    if fd == library_fd && !library_closed {
                        library_mappings += 1;
                        if offset == 0 && prot & READ != 0 && library_header.is_none() {
                            library_header = Some((result, bytes));
                        }
                    }
                }
                println!(
                    "mmap {result:#x} + {size:#x}, protection {prot:#x}, flags {flags:#x}, fd {}, offset {offset:#x}",
                    fd as i64
                );
            }
            "__arm64_sys_mprotect" => {
                assert_eq!(result as i64, 0);
                assert_eq!(kernel.task.user.permissions(address), Some(prot & 7));
                println!("mprotect {address:#x} + {size:#x}, protection {prot:#x}");
            }
            "__arm64_sys_munmap" => {
                assert_eq!(result as i64, 0);
                assert_eq!(kernel.task.user.permissions(address), None);
                println!("munmap {address:#x} + {size:#x}");
            }
            "__arm64_sys_close" if address == library_fd && !library_closed => {
                assert_eq!(result, 0);
                assert!(library_mappings >= 2);
                library_closed = true;
                println!("Closed the libpython fd with its mappings retained.");
            }
            "__arm64_sys_set_tid_address" => {
                assert_eq!(result, syscall::INITIAL_TID);
                assert_eq!(kernel.tid_address(memory)?, address);
                println!(
                    "Linux recorded the TID clear address {address:#x} for guest thread {result}."
                );
            }
            "__arm64_sys_set_robust_list" => {
                assert_eq!(result, 0);
                assert_eq!(kernel.robust_list(memory)?, address);
                println!("Linux recorded the guest robust futex list at {address:#x}.");
            }
            "__arm64_sys_prlimit64" if [address, size, prot] == [0, 3, 0] => {
                assert_eq!(result, 0);
                let bytes = kernel
                    .cpu
                    .user_read(&kernel.task.user, flags, 16)?
                    .context("Missing guest stack limit")?;
                assert_eq!(read_u64(&bytes, 0)?, USER_STACK_BYTES);
                assert_eq!(read_u64(&bytes, 8)?, u64::MAX);
                stack_limit_read = true;
                println!("Linux reported the guest stack limit as {USER_STACK_BYTES} bytes.");
            }
            "__arm64_sys_getrandom" => {
                assert_eq!(result, size);
                if let Some(offset) = kernel
                    .task
                    .user
                    .executable_file_offset(event.registers[30], libpython)
                {
                    python_entered = true;
                    println!(
                        "CPython called getrandom from libpython file offset {offset:#x} and received {result} bytes."
                    );
                }
            }
            "__arm64_sys_clock_gettime" if address == 1 && !clock_read => {
                assert_eq!(result, 0);
                let bytes = kernel
                    .cpu
                    .user_read(&kernel.task.user, size, 16)?
                    .context("Missing guest clock result")?;
                assert!(read_u64(&bytes, 8)? < 1_000_000_000);
                clock_read = true;
                println!("CPython read the guest monotonic clock.");
            }
            "__arm64_sys_getcwd" => {
                assert_eq!(result, 2);
                assert_eq!(
                    kernel
                        .cpu
                        .user_read(&kernel.task.user, address, 2)?
                        .as_deref(),
                    Some(b"/\0".as_slice())
                );
                println!("Linux returned / as the guest working directory.");
            }
            "__arm64_sys_newfstatat" if result == 0 => {
                let bytes = kernel
                    .cpu
                    .user_read(&kernel.task.user, prot, syscall::STAT_SIZE)?
                    .context("Missing guest pathname stat result")?;
                if let Some(path) = pathname
                    .as_deref()
                    .filter(|path| !path.is_empty() && *path != b"/proc/self/exe")
                {
                    let (metadata, _) = kernel
                        .task
                        .rootfs
                        .lookup_metadata(path, flags & 0x100 == 0)?;
                    assert_eq!(
                        read_u64(&bytes, syscall::STAT_FIELD_1 as u64)?,
                        metadata.inode
                    );
                    assert_eq!(
                        read_u32(&bytes, syscall::STAT_FIELD_2 as u64)?,
                        u64::from(metadata.mode)
                    );
                    assert_eq!(
                        read_u64(&bytes, syscall::STAT_FIELD_8 as u64)?,
                        metadata.size
                    );
                }
                println!("Linux returned stat data for{displayed_path}.");
            }
            "__arm64_sys_lseek" if (result as i64) >= 0 => {
                assert_eq!(kernel.file_position(memory, address)?, result);
                if let Some(before) = seek_before {
                    assert_eq!(before.checked_add_signed(size as i64), Some(result));
                }
                println!("Linux moved guest fd {address} to byte {result}.");
            }
            "__arm64_sys_getdents64" if (result as i64) > 0 => {
                let bytes = kernel
                    .cpu
                    .user_read(&kernel.task.user, size, usize::try_from(result)?)?
                    .context("Missing guest directory entries")?;
                let mut records = bytes.as_slice();
                let mut last_cookie = 0;
                while !records.is_empty() {
                    let length =
                        read_u16(records, syscall::LINUX_DIRENT64_FIELD_2 as u64)? as usize;
                    ensure!(
                        length > syscall::LINUX_DIRENT64_FIELD_4 && length.is_multiple_of(8),
                        "Invalid guest dirent64 length"
                    );
                    let (record, rest) = records
                        .split_at_checked(length)
                        .context("Truncated guest dirent64")?;
                    ensure!(
                        !read_c_string(record, syscall::LINUX_DIRENT64_FIELD_4 as u64)?.is_empty(),
                        "Empty guest directory entry"
                    );
                    let cookie = read_u64(record, syscall::LINUX_DIRENT64_FIELD_1 as u64)?;
                    ensure!(
                        cookie > last_cookie,
                        "Guest directory cookies failed to advance"
                    );
                    last_cookie = cookie;
                    records = rest;
                }
                assert_eq!(kernel.file_position(memory, address)?, last_cookie);
                println!(
                    "Linux wrote {result} bytes of directory entries through cookie {last_cookie}."
                );
            }
            _ => println!("{name}{displayed_path} returned {}", result as i64),
        }
        kernel.cpu.syscall_result(result)?;
        event = kernel.cpu.until_syscall(&kernel.task.user)?;
    }
    bail!("Guest exceeded 1024 startup syscalls")
}

#[test]
#[ignore = "requires the native kwemu CPU probe"]
fn resident_pages_follow_mapping_changes() -> anyhow::Result<()> {
    let helper = std::env::var_os("KAKUJI_CPU_HELPER").context("Missing KAKUJI_CPU_HELPER")?;
    let mut vm = AddressSpace::default();
    let code = 0x10000;
    let data = 0x20000;
    let page = data..data + PAGE as u64;
    let fixed = MAP_PRIVATE | MAP_FIXED;
    let words = [
        0xd2a0_0041u32, // mov x1, #0x20000
        0xf940_0020,    // ldr x0, [x1]
        0xd400_0001,    // svc #0
        0x17ff_fffe,    // b back to ldr
    ];
    let instructions: Vec<_> = words.into_iter().flat_map(u32::to_le_bytes).collect();
    vm.map(
        code,
        PAGE as u64,
        READ | EXECUTE,
        fixed,
        Some((&instructions, 0)),
    )?;
    vm.map(data, PAGE as u64, READ | WRITE, fixed, None)?;
    assert_eq!(vm.write(data, &42u64.to_le_bytes()), 0);
    let mut cpu = CpuProbe::start(Path::new(&helper), code, 0)?;
    assert_eq!(cpu.until_syscall(&vm)?.registers[0], 42);

    vm.protect(page.clone(), VM_MAY_ACCESS)?;
    cpu.protect_pages(page.clone(), 0)?;
    cpu.syscall_result(0)?;
    let fault = cpu.run()?;
    assert_eq!(
        (fault.kind, fault.address, fault.access),
        (TRAP_FAULT, data, 0)
    );

    vm.map(data, PAGE as u64, READ | WRITE, fixed, None)?;
    cpu.invalidate_pages(page.clone())?;
    assert_eq!(vm.write(data, &99u64.to_le_bytes()), 0);
    assert_eq!(cpu.until_syscall(&vm)?.registers[0], 99);

    vm.unmap(data, PAGE as u64)?;
    cpu.invalidate_pages(page)?;
    cpu.syscall_result(0)?;
    let fault = cpu.run()?;
    assert_eq!(
        (fault.kind, fault.address, fault.access),
        (TRAP_FAULT, data, 0)
    );
    cpu.finish()
}

#[test]
#[ignore = "requires the prepared Python initrd and native kwemu CPU probe"]
fn loaded_programs_resume_after_linux_syscalls() -> anyhow::Result<()> {
    let helper = std::env::var_os("KAKUJI_CPU_HELPER").context("Missing KAKUJI_CPU_HELPER")?;
    let rootfs = initramfs::python_rootfs()?;
    let programs: &[(&[u8], &[&[u8]])] = &[
        (
            b"/usr/local/bin/python3",
            &[
                b"python3",
                b"-c",
                b"print('Kakuji OK'); raise SystemExit(7)",
            ],
        ),
        (b"/init", &[b"/init"]),
    ];
    for &(path, args) in programs {
        let mut memory = vec![0; KERNEL_MEMORY];
        let mut symbols = Symbols::default();
        let mut loader = ElfLoader::new(&mut memory, &mut symbols, &rootfs, true)?;
        loader.prepare(&mut memory, path, args, &[])?;
        let bprm = loader.bprm;
        assert_eq!(
            load_elf_binary(&mut memory, &symbols, &mut loader, bprm)? as i32,
            0
        );
        let initial_pc = read_u64(&memory, loader.stack + PT_REGS_PC)?;
        let initial_sp = read_u64(&memory, loader.stack + PT_REGS_SP)?;
        let mut cpu = CpuProbe::start(Path::new(&helper), initial_pc, initial_sp)?;
        let event = cpu.until_syscall(&loader.user)?;
        assert!(event.instructions > 0);
        assert_eq!(
            loader.user.read(event.pc - 4, 4)?,
            0xd400_0001u32.to_le_bytes()
        );
        assert!(event.sp <= initial_sp && event.sp & 15 == 0);
        assert_eq!(event.syscall(), SYS_BRK);
        assert_eq!(event.registers[0], 0);
        let stack_base = initial_sp & !(PAGE as u64 - 1);
        let resident_stack = cpu.resident_page(stack_base)?;
        let argc = read_u64(&resident_stack, initial_sp - stack_base)?;
        assert_eq!(argc, args.len() as u64);
        let brk_field = loader.mm + super::ANON_12_FIELD_33 as u64;
        let initial_break = read_u64(&memory, brk_field)?;
        let mut kernel = SyscallContext::new(&mut loader, &mut cpu, &mut memory, &mut symbols)?;
        let result =
            kernel.dispatch_svc(&mut memory, &symbols, &event.registers, event.pc, event.sp)?;
        assert_eq!(result, initial_break);
        assert_ne!(result, 0);
        println!(
            "{} reached brk(0) at PC {:#x} after {} instructions and {} populated pages. Linux returned {result:#x}.",
            String::from_utf8_lossy(path),
            event.pc,
            event.instructions,
            kernel.cpu.resident.len()
        );
        kernel.cpu.syscall_result(result)?;
        let mut next = kernel.cpu.until_syscall(&kernel.task.user)?;
        assert!(next.instructions > event.instructions);
        if path == b"/init" {
            assert_eq!(next.syscall(), SYS_BRK);
            let requested = next.registers[0];
            assert!(requested > initial_break);
            let result =
                kernel.dispatch_svc(&mut memory, &symbols, &next.registers, next.pc, next.sp)?;
            assert_eq!(result, requested);
            assert_eq!(read_u64(&memory, brk_field)?, result);
            assert_eq!(kernel.task.user.permissions(result - 1), Some(READ | WRITE));
            assert_eq!(kernel.task.user.read(result - 4, 4)?, [0; 4]);
            println!("Linux extended /init's heap to {result:#x}.");
            kernel.cpu.syscall_result(result)?;
            next = kernel.cpu.until_syscall(&kernel.task.user)?;
            assert_eq!(
                syscall::name_of(next.syscall())?,
                "__arm64_sys_set_tid_address"
            );
        } else {
            assert_eq!(syscall::name_of(next.syscall())?, "__arm64_sys_readlinkat");
            assert_eq!(next.registers[0] as i32, -100);
            let UserString::Value(path) = kernel
                .cpu
                .user_c_string(&kernel.task.user, next.registers[1])?
            else {
                bail!("Python supplied an unreadable readlinkat path");
            };
            assert_eq!(path, b"/proc/self/exe");
            let expected = b"/usr/local/bin/python3.14";
            let buffer = next.registers[2];
            let guard = buffer + expected.len() as u64;
            let previous_byte = kernel.cpu.user_read(&kernel.task.user, guard, 1)?;
            let result =
                kernel.dispatch_svc(&mut memory, &symbols, &next.registers, next.pc, next.sp)?;
            assert_eq!(result, expected.len() as u64);
            assert_eq!(
                kernel
                    .cpu
                    .user_read(&kernel.task.user, buffer, expected.len())?
                    .as_deref(),
                Some(expected.as_slice())
            );
            assert_eq!(
                kernel.cpu.user_read(&kernel.task.user, guard, 1)?,
                previous_byte
            );
            println!(
                "Linux returned {} for Python's readlinkat on {}.",
                String::from_utf8_lossy(expected),
                String::from_utf8_lossy(&path)
            );
            kernel.cpu.syscall_result(result)?;
            next = kernel.cpu.until_syscall(&kernel.task.user)?;
            assert_eq!(syscall::name_of(next.syscall())?, "__arm64_sys_faccessat");
            let UserString::Value(path) = kernel
                .cpu
                .user_c_string(&kernel.task.user, next.registers[1])?
            else {
                bail!("Python supplied an unreadable faccessat path");
            };
            assert_eq!(path, b"/etc/ld.so.preload");
            let result =
                kernel.dispatch_svc(&mut memory, &symbols, &next.registers, next.pc, next.sp)?;
            assert_eq!(result as i64, -2);
            println!(
                "Linux checked for {} in the guest rootfs and returned ENOENT.",
                String::from_utf8_lossy(&path)
            );
            kernel.cpu.syscall_result(result)?;
            next = kernel.cpu.until_syscall(&kernel.task.user)?;
            assert_eq!(syscall::name_of(next.syscall())?, "__arm64_sys_openat");
            let UserString::Value(path) = kernel
                .cpu
                .user_c_string(&kernel.task.user, next.registers[1])?
            else {
                bail!("Python supplied an unreadable openat path");
            };
            let fd =
                kernel.dispatch_svc(&mut memory, &symbols, &next.registers, next.pc, next.sp)?;
            assert_eq!(
                fd,
                3,
                "Expected the first guest descriptor for {}",
                String::from_utf8_lossy(&path)
            );
            let library = rootfs.file(&path)?;
            assert_eq!(kernel.file_from_fd(fd)?, library);
            println!(
                "Linux opened {} as guest fd {fd}.",
                String::from_utf8_lossy(&path)
            );
            kernel.cpu.syscall_result(fd)?;
            next = kernel.cpu.until_syscall(&kernel.task.user)?;
            assert_eq!(syscall::name_of(next.syscall())?, "__arm64_sys_read");
            assert_eq!(next.registers[0], fd);
            let count = usize::try_from(next.registers[2])?.min(library.len());
            let address = next.registers[1];
            let result =
                kernel.dispatch_svc(&mut memory, &symbols, &next.registers, next.pc, next.sp)?;
            assert_eq!(result, count as u64);
            assert!(count >= 64 && library.starts_with(b"\x7fELF"));
            assert_eq!(
                kernel
                    .cpu
                    .user_read(&kernel.task.user, address, count)?
                    .as_deref(),
                Some(&library[..count])
            );
            assert_eq!(kernel.file_position(&memory, fd)?, result);
            println!("Linux read {count} bytes of the guest library into the loader's buffer.");
            kernel.cpu.syscall_result(result)?;
            next = kernel.cpu.until_syscall(&kernel.task.user)?;
            assert_eq!(syscall::name_of(next.syscall())?, "__arm64_sys_newfstat");
            assert_eq!(next.registers[0], fd);
            let address = next.registers[1];
            let result =
                kernel.dispatch_svc(&mut memory, &symbols, &next.registers, next.pc, next.sp)?;
            assert_eq!(result, 0);
            let bytes = kernel
                .cpu
                .user_read(&kernel.task.user, address, syscall::STAT_SIZE)?
                .context("Missing guest fstat output")?;
            let metadata = rootfs.file_metadata(&path)?;
            assert_eq!(
                read_u64(&bytes, syscall::STAT_FIELD_1 as u64)?,
                metadata.inode
            );
            assert_eq!(
                read_u64(&bytes, syscall::STAT_FIELD_8 as u64)?,
                library.len() as u64
            );
            println!(
                "Linux reported the guest library's size as {} bytes.",
                library.len()
            );
            kernel.cpu.syscall_result(result)?;
            next = kernel.cpu.until_syscall(&kernel.task.user)?;
            assert_eq!(syscall::name_of(next.syscall())?, "__arm64_sys_mmap");
            assert_eq!(next.registers[4] as i64, -1);
            assert_ne!(next.registers[3] & 0x20, 0);
            assert_eq!(next.registers[5], 0);
            println!(
                "Python requested an anonymous mmap: {:#x} bytes, prot {:#x}, flags {:#x}.",
                next.registers[1], next.registers[2], next.registers[3]
            );
            continue_dynamic_loader(&mut kernel, &mut memory, &symbols, next, fd)?;
            drop(kernel);
            cpu.finish()?;
            continue;
        }
        println!(
            "Stopped at {} (ARM64 syscall {}) after {} instructions, PC {:#x}, LR {:#x}, args {:x?}.",
            syscall::name_of(next.syscall())?,
            next.syscall(),
            next.instructions,
            next.pc,
            next.registers[30],
            &next.registers[..6]
        );
        drop(kernel);
        cpu.finish()?;
    }
    Ok(())
}
