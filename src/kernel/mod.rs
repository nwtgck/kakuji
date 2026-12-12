#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use crate::guest::memory::{read_byte, read_u32, read_u64, write_u32, write_u64};
use crate::image::FileData;
use anyhow::{Context as _, bail, ensure};
#[cfg(test)]
use object::{
    LittleEndian, Object as _,
    elf::{PF_R, PF_W, PF_X, PT_LOAD},
    read::elf::{ElfFile64, FileHeader as _, ProgramHeader as _},
};

#[path = "address_space.rs"]
mod address_space;
mod cpu;
mod credentials;
mod event_log;
mod futex_wait;
mod guest_bind;
#[path = "run.rs"]
mod run;
pub(crate) use run::{Observer, Profile, run_command};
#[path = "initramfs.rs"]
mod initramfs;
mod inotify;
mod job_control;
mod load;
mod pty;
mod record_locks;
mod sysv_shm;
mod timer;
mod tmpfs;

#[allow(dead_code)]
mod translated {
    crate::artifacts::source!("elf.rs");
}
#[allow(dead_code)]
mod translated_exec {
    crate::artifacts::source!("exec.rs");
}
#[allow(dead_code)]
mod translated_init {
    crate::artifacts::source!("init-process.rs");
}
#[path = "exec.rs"]
mod exec;

#[cfg(test)]
use address_space::PAGE;
use address_space::{
    AddressSpace, EXECUTE, MAP_FIXED_NOREPLACE, MAP_PRIVATE, READ, USER_END, VM_GROWSDOWN,
    VM_MAY_ACCESS, WRITE,
};
use initramfs::Rootfs;
use translated::*;

// New processes initially use Linux's traditional soft limit. A guest can
// raise it within this ceiling. Unused translated file slots stay untouched.
const DEFAULT_NOFILE: u32 = 1024;
const FILE_TABLE_SIZE: u32 = 4096;
// Each live descriptor may need its own translated struct file and inode.
// Leave room for the ELF loader and syscall metadata as well.
const FILE_SLOT_BYTES: usize = FILE_SIZE.next_multiple_of(16) + INODE_SIZE.next_multiple_of(16);
const KERNEL_MEMORY: usize = 256 * 1024 + FILE_TABLE_SIZE as usize * FILE_SLOT_BYTES;
// Guest tasks share one virtual CPU regardless of the host CPU count.
const GUEST_CPU_ID: u32 = 0;
const GUEST_CPU_MASK: u64 = 1 << GUEST_CPU_ID;
// Both CPU engines implement AArch64 FP, Advanced SIMD, and CRC32 instructions.
const ELF_HWCAP_BASE: u64 = (1 << 0) | (1 << 1) | (1 << 7);
const ELF_HWCAP_SHA2: u64 = 1 << 6;
const KERNEL_STACK: usize = 16 * 1024;
const USER_STACK_BYTES: u64 = 8 * 1024 * 1024;
const USER_STACK_BOTTOM: u64 = USER_END - USER_STACK_BYTES;
// AArch64 pt_regs slots used by start_thread in the pinned IR.
const PT_REGS_SP: u64 = 16296;
const PT_REGS_PC: u64 = 16304;
const ELF_STACK_EXEC: u64 = 2;
const TEST_RANDOM: &[u8; 16] = b"ELF probe random";

#[derive(Default)]
struct Symbols(BTreeMap<&'static str, u64>);

impl Symbols {
    fn address(&self, name: &str) -> anyhow::Result<u64> {
        self.0
            .get(name)
            .copied()
            .with_context(|| format!("Unresolved ELF loader symbol: {name}"))
    }
}

struct Arena {
    next: usize,
    end: usize,
}

impl Arena {
    fn allocate(&mut self, bytes: usize) -> anyhow::Result<u64> {
        self.allocate_aligned(bytes, 16)
    }

    fn allocate_aligned(&mut self, bytes: usize, alignment: usize) -> anyhow::Result<u64> {
        let address = self
            .next
            .checked_next_multiple_of(alignment)
            .context("Kernel metadata alignment overflow")?;
        let next = address
            .checked_add(bytes)
            .context("Kernel metadata size overflow")?;
        ensure!(
            next <= self.end,
            "ELF probe exhausted its kernel metadata arena"
        );
        self.next = next;
        Ok(address as u64)
    }
}

struct FileHandle<'a> {
    // Extra descriptors for the same translated file in this process.
    // Fork and exec rebuild this count from the inherited descriptor table.
    duplicates: u32,
    opener: Rc<()>,
    data: FileData<'a>,
    inode: u64,
    metadata: Option<initramfs::FileMetadata>,
    directory: Option<Vec<initramfs::DirectoryEntry<'a>>>,
    directory_path: Option<Vec<u8>>,
    binding: guest_bind::Binding,
    temporary: Option<Rc<tmpfs::TempNode>>,
    notify_open: Option<Rc<inotify::OpenFile>>,
}

#[derive(Clone)]
enum FileSource<'a> {
    Image(FileData<'a>),
    Temporary(Rc<tmpfs::TempNode>),
}

impl FileSource<'_> {
    fn len(&self) -> u64 {
        match self {
            Self::Image(data) => data.len(),
            Self::Temporary(node) => node.metadata().size,
        }
    }
}

impl<'a> FileHandle<'a> {
    fn source(&self) -> FileSource<'a> {
        match &self.temporary {
            Some(node) => FileSource::Temporary(node.clone()),
            None => FileSource::Image(self.data.clone()),
        }
    }
}

#[derive(Default)]
struct StackStrings {
    bytes: Vec<u8>,
    executable: usize,
}

impl StackStrings {
    #[cfg(test)]
    fn push(&mut self, value: &[u8]) -> anyhow::Result<()> {
        ensure!(!value.contains(&0), "Embedded NUL in guest stack string");
        self.bytes.extend_from_slice(value);
        self.bytes.push(0);
        Ok(())
    }
}

struct ElfLoader<'a> {
    credentials: credentials::TaskCredentials,
    rootfs: &'a Rootfs,
    executable_path: Vec<u8>,
    arena: Arena,
    allocations: BTreeSet<u64>,
    files: BTreeMap<u64, FileHandle<'a>>,
    // Recycle translated file and inode storage, not the data owned by a
    // closed handle. Opening a file should not scan every live descriptor.
    free_files: Vec<(u64, u64)>,
    user: AddressSpace<'a>,
    current_task: u64,
    pid: u64,
    file_ops: u64,
    bprm: u64,
    mm: u64,
    stack: u64,
    tcr_el1: u64,
    lse: bool,
    hwcap: u64,
    capabilities_ready: bool,
    exec_started: bool,
    exec_finalized: bool,
    stack_strings: StackStrings,
    stack_lock: bool,
    exec_locks: BTreeSet<u64>,
    exec_argument_pages: BTreeMap<u64, u64>,
}

fn compare_guest_strings(memory: &[u8], left: u64, right: u64, count: u64) -> anyhow::Result<u64> {
    for offset in 0..count {
        let a = read_byte(memory, left + offset)?;
        let b = read_byte(memory, right + offset)?;
        if a != b {
            return Ok(1);
        }
        if a == 0 {
            break;
        }
    }
    Ok(0)
}

fn destination(memory: &mut [u8], address: u64, count: usize) -> anyhow::Result<&mut [u8]> {
    memory
        .get_mut(usize::try_from(address)?..)
        .and_then(|tail| tail.get_mut(..count))
        .context("ELF write outside kernel memory")
}

impl<'a> ElfLoader<'a> {
    #[cfg(test)]
    fn new(
        memory: &mut [u8],
        symbols: &mut Symbols,
        rootfs: &'a Rootfs,
        lse: bool,
    ) -> anyhow::Result<Self> {
        Self::in_workspace(
            memory,
            symbols,
            rootfs,
            lse,
            ELF_HWCAP_BASE,
            16..KERNEL_MEMORY,
        )
    }

    fn in_workspace(
        memory: &mut [u8],
        symbols: &mut Symbols,
        rootfs: &'a Rootfs,
        lse: bool,
        hwcap: u64,
        workspace: std::ops::Range<usize>,
    ) -> anyhow::Result<Self> {
        ensure!(
            workspace.start > 0 && workspace.start < workspace.end && workspace.end <= memory.len(),
            "ELF workspace lies outside guest RAM"
        );
        let mut arena = Arena {
            next: workspace.start,
            end: workspace.end,
        };
        let current_task = arena.allocate(TASK_STRUCT_SIZE)?;
        let stack = arena.allocate(KERNEL_STACK)?;
        let mm = arena.allocate(ANON_12_SIZE)?;
        let bprm = arena.allocate(LINUX_BINPRM_SIZE)?;
        let file_ops = arena.allocate(FILE_OPERATIONS_SIZE)?;
        let cred = arena.allocate(CRED_SIZE)?;
        write_u64(memory, current_task + TASK_STRUCT_FIELD_3 as u64, stack)?;
        write_u64(memory, current_task + TASK_STRUCT_FIELD_42 as u64, mm)?;
        write_u64(memory, current_task + TASK_STRUCT_FIELD_86 as u64, cred)?;
        write_u64(memory, current_task, 1 << 22)?;
        write_u64(memory, file_ops + FILE_OPERATIONS_FIELD_12 as u64, file_ops)?;

        for (name, size) in [
            ("kmalloc_caches", 14 * 8),
            ("randomize_va_space", 4),
            ("signal_minsigstksz", 8),
            ("overflowuid", 4),
            ("overflowgid", 4),
            ("elf_format", 8),
            ("load_elf_binary.frame", LOAD_ELF_BINARY_FRAME_BYTES),
            ("load_elf_phdrs.frame", LOAD_ELF_PHDRS_FRAME_BYTES),
            (
                "parse_elf_properties.frame",
                PARSE_ELF_PROPERTIES_FRAME_BYTES,
            ),
            ("create_elf_tables.frame", CREATE_ELF_TABLES_FRAME_BYTES),
        ] {
            symbols.0.insert(name, arena.allocate(size)?);
        }
        for &(name, bytes) in ELF_LITERALS {
            let address = arena.allocate(bytes.len())?;
            destination(memory, address, bytes.len())?.copy_from_slice(bytes);
            symbols.0.insert(name, address);
        }
        Ok(Self {
            rootfs,
            credentials: credentials::TaskCredentials::default(),
            arena,
            current_task,
            stack,
            mm,
            bprm,
            file_ops,
            lse,
            hwcap,
            capabilities_ready: true,
            pid: 1,
            executable_path: Vec::new(),
            files: BTreeMap::new(),
            free_files: Vec::new(),
            allocations: BTreeSet::new(),
            user: AddressSpace::with_budget(rootfs.memory_budget.clone()),
            // The T0SZ field describes a 48-bit EL0 address space.
            tcr_el1: 16 << 16,
            exec_started: false,
            exec_finalized: false,
            stack_strings: StackStrings::default(),
            stack_lock: false,
            exec_locks: BTreeSet::new(),
            exec_argument_pages: BTreeMap::new(),
        })
    }

    fn open(&mut self, memory: &mut [u8], data: FileData<'a>) -> anyhow::Result<u64> {
        let (file, inode) = match self.free_files.pop() {
            Some(slot) => slot,
            None => (
                self.arena.allocate(FILE_SIZE)?,
                self.arena.allocate(INODE_SIZE)?,
            ),
        };
        destination(memory, file, FILE_SIZE)?.fill(0);
        destination(memory, inode, INODE_SIZE)?.fill(0);
        self.files.insert(
            file,
            FileHandle {
                duplicates: 0,
                opener: self.credentials.instance.clone(),
                data,
                inode,
                metadata: None,
                directory: None,
                directory_path: None,
                binding: guest_bind::Binding::default(),
                temporary: None,
                notify_open: None,
            },
        );
        write_u64(memory, file + FILE_FIELD_2 as u64, self.file_ops)?;
        write_u64(memory, file + FILE_FIELD_5 as u64, inode)?;
        write_u32(memory, inode + INODE_FIELD_38 as u64, (-1i32) as u32)?;
        Ok(file)
    }

    #[cfg(test)]
    fn prepare(
        &mut self,
        memory: &mut [u8],
        path: &[u8],
        argv: &[&[u8]],
        env: &[&[u8]],
    ) -> anyhow::Result<()> {
        self.executable_path = self
            .rootfs
            .executable(path, self.credentials.file_identity(false))
            .map_err(std::io::Error::from_raw_os_error)?
            .0;
        let bytes = self.rootfs.file(path)?;
        let file = self.open(memory, FileData::Bytes(bytes))?;
        write_u64(memory, self.bprm + LINUX_BINPRM_FIELD_11 as u64, file)?;
        let count = bytes.len().min(LINUX_BINPRM_SIZE - LINUX_BINPRM_FIELD_25);
        destination(memory, self.bprm + LINUX_BINPRM_FIELD_25 as u64, count)?
            .copy_from_slice(&bytes[..count]);
        write_u32(
            memory,
            self.bprm + LINUX_BINPRM_FIELD_15 as u64,
            u32::try_from(argv.len())?,
        )?;
        write_u32(
            memory,
            self.bprm + LINUX_BINPRM_FIELD_16 as u64,
            u32::try_from(env.len())?,
        )?;
        for value in argv.iter().chain(env) {
            self.stack_strings.push(value)?;
        }
        self.stack_strings.executable = self.stack_strings.bytes.len();
        self.stack_strings.push(path)?;
        Ok(())
    }

    fn executable_alias(&self, path: &[u8]) -> Option<&[u8]> {
        matches!(path, b"/proc/self/exe" | b"proc/self/exe")
            .then_some(self.executable_path.as_slice())
    }

    fn close_handle(&mut self, file: u64) -> anyhow::Result<()> {
        let handle = self
            .files
            .remove(&file)
            .context("Invalid guest file release")?;
        self.free_files.push((file, handle.inode));
        Ok(())
    }

    fn file(&self, file: u64) -> anyhow::Result<&FileHandle<'a>> {
        self.files
            .get(&file)
            .context("Invalid guest ELF file handle")
    }

    fn kernel_read(
        &self,
        memory: &mut [u8],
        file: u64,
        dest: u64,
        count: u64,
        pos: u64,
    ) -> anyhow::Result<u64> {
        let handle = self.file(file)?;
        let offset = read_u64(memory, pos)?;
        if (offset as i64) < 0 {
            return Ok(-22i64 as u64);
        }
        let len = match &handle.temporary {
            Some(node) => node.metadata().size,
            None => handle.data.len(),
        };
        let count = len.saturating_sub(offset).min(count);
        let output = destination(memory, dest, usize::try_from(count)?)?;
        let copied = if let Some(node) = &handle.temporary {
            match node.read_at(offset, output) {
                Ok(copied) => copied,
                Err(error) => return Ok(-i64::from(error) as u64),
            }
        } else {
            handle.data.read_at(offset, output)?
        };
        write_u64(memory, pos, offset + copied as u64)?;
        Ok(copied as u64)
    }

    fn call(&mut self, memory: &mut [u8], function: &str, args: &[u64]) -> anyhow::Result<u64> {
        match (function, args) {
            ("__kmalloc_noprof", &[size, _]) | ("__kmalloc_cache_noprof", &[_, _, size]) => {
                let address = self.arena.allocate(usize::try_from(size)?)?;
                self.allocations.insert(address);
                return Ok(address);
            }
            ("kfree", &[address]) => {
                ensure!(
                    address == 0 || self.allocations.remove(&address),
                    "Invalid ELF loader allocation"
                );
            }
            ("bprm_open_interpreter", &[bprm, address]) => {
                ensure!(bprm == self.bprm, "Unexpected ELF interpreter bprm");
                return self.open_exec_file(memory, address, false);
            }
            ("kernel_read", &[file, dest, count, pos]) => {
                return self.kernel_read(memory, file, dest, count, pos);
            }
            ("fput", &[file]) => {
                let inode = self.file(file)?.inode;
                ensure!(
                    read_u32(memory, inode + INODE_FIELD_38 as u64)? == 0,
                    "Interpreter was closed before restoring write access"
                );
                self.close_handle(file)?;
            }
            ("begin_new_exec", &[bprm]) => {
                ensure!(
                    bprm == self.bprm && !self.exec_started,
                    "Unexpected ELF exec transition"
                );
                self.commit_exec_credentials(memory)?;
                self.exec_started = true;
            }
            ("finalize_exec", &[bprm]) => {
                ensure!(
                    bprm == self.bprm && self.exec_started && !self.stack_lock,
                    "ELF exec was finalized before setup"
                );
                self.exec_finalized = true;
            }
            ("setup_new_exec", &[bprm]) => {
                ensure!(
                    bprm == self.bprm && self.exec_started,
                    "ELF exec setup precedes begin_new_exec"
                );
            }
            ("randomize_stack_top", &[top]) => return Ok(top),
            ("setup_arg_pages", &[bprm, top, executable]) => {
                ensure!(
                    bprm == self.bprm && top == USER_END,
                    "Unexpected guest stack position"
                );
                let prot = READ
                    | WRITE
                    | if executable == ELF_STACK_EXEC {
                        EXECUTE
                    } else {
                        0
                    };
                let stack = USER_STACK_BOTTOM..USER_END;
                if let Err(error) =
                    self.user
                        .install_mapping(stack, prot | VM_MAY_ACCESS | VM_GROWSDOWN, None)
                {
                    return Ok(error.errno());
                }
                if !self.exec_argument_pages.is_empty() {
                    self.move_exec_argument_pages(memory)?;
                    let start = read_u64(memory, bprm + LINUX_BINPRM_FIELD_6 as u64)?;
                    write_u64(memory, self.mm + ANON_12_FIELD_35 as u64, start)?;
                    return Ok(0);
                }
                let strings = &self.stack_strings;
                ensure!(
                    strings.bytes.len() as u64 <= USER_STACK_BYTES,
                    "Probe argument strings exceed the guest stack"
                );
                let start = top - strings.bytes.len() as u64;
                ensure!(
                    self.user.write(start, &strings.bytes) == 0,
                    "Could not copy guest stack strings"
                );
                write_u64(memory, bprm + LINUX_BINPRM_FIELD_6 as u64, start)?;
                write_u64(
                    memory,
                    bprm + LINUX_BINPRM_FIELD_23 as u64,
                    start + strings.executable as u64,
                )?;
                write_u64(memory, self.mm + ANON_12_FIELD_35 as u64, start)?;
            }
            ("arch_elf_adjust_prot", &[prot, _, _, _]) => return Ok(prot),
            ("vm_mmap", &[file, address, len, prot, flags, offset]) => {
                let backing = if file == 0 {
                    None
                } else {
                    Some((self.file(file)?.source(), offset))
                };
                return Ok(self
                    .user
                    .map(address, len, prot, flags, backing)
                    .unwrap_or_else(|error| error.errno()));
            }
            ("vm_munmap", &[address, len]) => {
                if let Err(error) = self.user.unmap(address, len) {
                    return Ok(error.errno());
                }
            }
            ("vm_brk_flags", &[address, len, executable]) => {
                if len == 0 {
                    return Ok(0);
                }
                let prot = READ | WRITE | if executable != 0 { EXECUTE } else { 0 };
                if let Err(error) =
                    self.user
                        .map(address, len, prot, MAP_PRIVATE | MAP_FIXED_NOREPLACE, None)
                {
                    return Ok(error.errno());
                }
            }
            ("__arch_clear_user", &[address, len]) => {
                return Ok(self.user.clear_user(address, len));
            }
            ("arch_align_stack", &[address]) => return Ok(address & !15),
            ("get_random_bytes", &[address, len]) => {
                ensure!(
                    len == TEST_RANDOM.len() as u64,
                    "Unexpected ELF AT_RANDOM size"
                );
                destination(memory, address, TEST_RANDOM.len())?.copy_from_slice(TEST_RANDOM);
            }
            ("__arch_copy_to_user", &[address, source, count]) => {
                let data = destination(memory, source, usize::try_from(count)?)?;
                return Ok(self.user.write(address, data));
            }
            ("strnlen_user", &[address, limit]) => {
                return Ok(self.user.strnlen_user(address, limit));
            }
            ("cpu_get_elf_hwcap", []) => return Ok(self.hwcap),
            ("cpu_get_elf_hwcap2" | "cpu_get_elf_hwcap3", []) => {}
            ("down_write_killable", &[lock]) => {
                ensure!(
                    lock == self.mm + ANON_12_FIELD_12 as u64 && !self.stack_lock,
                    "Unexpected guest mmap write lock"
                );
                self.stack_lock = true;
            }
            ("up_write", &[lock]) => {
                ensure!(
                    lock == self.mm + ANON_12_FIELD_12 as u64 && self.stack_lock,
                    "Unexpected guest mmap write unlock"
                );
                self.stack_lock = false;
            }
            ("find_extend_vma_locked", &[mm, address]) => {
                ensure!(
                    mm == self.mm && self.stack_lock,
                    "Guest stack check requires the mmap write lock"
                );
                let mapped = (USER_STACK_BOTTOM..USER_END).contains(&address)
                    && self
                        .user
                        .permissions(address)
                        .is_some_and(|prot| prot & WRITE != 0);
                return Ok(if mapped { mm } else { 0 });
            }
            ("would_dump", &[_, _])
            | ("bprm_drop_loader", &[_])
            | ("set_binfmt", &[_])
            | ("arch_setup_additional_pages", &[_, _])
            | ("spectre_v4_enable_task_mitigation", &[_])
            | ("_printk", &[_, _, _, _]) => {}
            _ => bail!("Unexpected ELF adapter call {function}({args:?})"),
        }
        Ok(0)
    }
}

#[cfg(test)]
fn check_load_segments(user: &AddressSpace<'_>, bytes: &[u8], base: u64) -> anyhow::Result<usize> {
    let elf = ElfFile64::<LittleEndian>::parse(bytes)?;
    assert_eq!(elf.architecture(), object::Architecture::Aarch64);
    let endian = elf.endian();
    let mut zero_bytes = 0;
    for header in elf
        .elf_program_headers()
        .iter()
        .filter(|header| header.p_type(endian) == PT_LOAD)
    {
        let address = base + header.p_vaddr(endian);
        let filesz = header.p_filesz(endian) as usize;
        let memsz = header.p_memsz(endian) as usize;
        let flags = header.p_flags(endian);
        let expected = u64::from(flags & PF_R != 0) * READ
            | u64::from(flags & PF_W != 0) * WRITE
            | u64::from(flags & PF_X != 0) * EXECUTE;
        let contents = header
            .data(endian, bytes)
            .map_err(|()| anyhow::anyhow!("ELF load segment exceeds file size"))?;
        assert!(
            user.read(address, filesz)? == contents,
            "File bytes differ at guest address {address:#x}"
        );
        if memsz > filesz {
            assert!(
                user.read(address + filesz as u64, memsz - filesz)?
                    .iter()
                    .all(|&byte| byte == 0)
            );
            zero_bytes += memsz - filesz;
        }
        let page_start = address & !(PAGE as u64 - 1);
        for page in (page_start..address + memsz as u64).step_by(PAGE) {
            assert_eq!(
                user.permissions(page),
                Some(expected),
                "Permissions differ for guest page {page:#x}"
            );
        }
    }
    Ok(zero_bytes)
}

#[cfg(test)]
fn read_stack_word(user: &AddressSpace<'_>, cursor: &mut u64) -> anyhow::Result<u64> {
    let value = u64::from_le_bytes(user.read(*cursor, 8)?.as_slice().try_into()?);
    *cursor += 8;
    Ok(value)
}

#[cfg(test)]
fn check_stack_string(
    user: &AddressSpace<'_>,
    address: u64,
    expected: &[u8],
) -> anyhow::Result<()> {
    let value = user.read(address, expected.len() + 1)?;
    assert_eq!(value.strip_suffix(&[0]), Some(expected));
    Ok(())
}

#[cfg(test)]
fn check_initial_stack(
    user: &AddressSpace<'_>,
    sp: u64,
    argv: &[&[u8]],
    env: &[&[u8]],
    executable: &[u8],
) -> anyhow::Result<BTreeMap<u64, u64>> {
    assert_eq!(sp % 16, 0);
    assert_eq!(user.permissions(sp), Some(READ | WRITE));
    let mut cursor = sp;
    assert_eq!(read_stack_word(user, &mut cursor)?, argv.len() as u64);
    for list in [argv, env] {
        for value in list {
            let address = read_stack_word(user, &mut cursor)?;
            check_stack_string(user, address, value)?;
        }
        assert_eq!(read_stack_word(user, &mut cursor)?, 0);
    }
    let mut auxv = BTreeMap::new();
    for _ in 0..27 {
        let kind = read_stack_word(user, &mut cursor)?;
        let value = read_stack_word(user, &mut cursor)?;
        if kind == 0 {
            assert_eq!(value, 0);
            assert_eq!(auxv[&6], PAGE as u64); // AT_PAGESZ
            check_stack_string(user, auxv[&15], b"aarch64")?; // AT_PLATFORM
            assert_eq!(user.read(auxv[&25], TEST_RANDOM.len())?, TEST_RANDOM); // AT_RANDOM
            check_stack_string(user, auxv[&31], executable)?; // AT_EXECFN
            return Ok(auxv);
        }
        assert!(
            auxv.insert(kind, value).is_none(),
            "Duplicate auxiliary vector tag {kind}"
        );
    }
    bail!("Missing AT_NULL terminator")
}

#[test]
#[ignore = "requires KAKUJI_TEST_IMAGE with a linux/arm64 Python image tar"]
fn loads_python_interpreter_and_init() -> anyhow::Result<()> {
    let rootfs = initramfs::python_rootfs()?;
    let python_path = b"/usr/local/bin/python3";
    let python = rootfs.file(python_path)?;
    let interpreter = rootfs.file(b"/lib/ld-linux-aarch64.so.1")?;
    let python_elf = ElfFile64::<LittleEndian>::parse(python)?;
    let interp_elf = ElfFile64::<LittleEndian>::parse(interpreter)?;
    let python_base = 187_649_984_473_770u64 & !(65_536 - 1);
    let argv: &[&[u8]] = &[b"python3", b"-c", b"print('kakuji')"];
    let env: &[&[u8]] = &[b"PATH=/usr/local/bin:/usr/bin:/bin", b"LANG=C.UTF-8"];

    for (lse, hwcap) in [
        (true, ELF_HWCAP_BASE),
        (false, ELF_HWCAP_BASE | ELF_HWCAP_SHA2),
    ] {
        let mut memory = vec![0; KERNEL_MEMORY];
        let mut symbols = Symbols::default();
        let mut loader = ElfLoader::new(&mut memory, &mut symbols, &rootfs, lse)?;
        loader.hwcap = hwcap;
        loader.prepare(&mut memory, python_path, argv, env)?;
        let bprm = loader.bprm;
        let status = load_elf_binary(&mut memory, &symbols, &mut loader, bprm)? as i32;
        assert_eq!(status, 0, "Linux exec loader returned errno {status}");
        assert!(loader.exec_finalized);
        assert!(loader.allocations.is_empty());
        assert_eq!(loader.files.len(), 1);
        assert_eq!(read_u64(&memory, loader.current_task)? & (1 << 22), 0);

        let pc = read_u64(&memory, loader.stack + PT_REGS_PC)?;
        let sp = read_u64(&memory, loader.stack + PT_REGS_SP)?;
        let auxv = check_initial_stack(&loader.user, sp, argv, env, python_path)?;
        let raw = python_elf.elf_header();
        let endian = python_elf.endian();
        assert_eq!(auxv[&3], python_base + raw.e_phoff(endian)); // AT_PHDR
        assert_eq!(auxv[&4], u64::from(raw.e_phentsize(endian))); // AT_PHENT
        assert_eq!(auxv[&5], u64::from(raw.e_phnum(endian))); // AT_PHNUM
        assert_eq!(auxv[&9], python_base + python_elf.entry()); // AT_ENTRY
        assert_eq!(auxv[&16], hwcap); // AT_HWCAP
        let interpreter_base = auxv[&7]; // AT_BASE
        assert!(interpreter_base < python_base && interpreter_base % PAGE as u64 == 0);
        assert_eq!(
            loader.user.permissions(python_base + 0x1000),
            None,
            "PIE reservation gap remains mapped"
        );
        assert!(check_load_segments(&loader.user, python, python_base)? > 0);
        assert!(check_load_segments(&loader.user, interpreter, interpreter_base)? > 0);

        assert_eq!(pc, interpreter_base + interp_elf.entry());
        assert_eq!(loader.user.permissions(pc), Some(READ | EXECUTE));
        let instruction = loader.user.read(pc, 4)?;
        assert_eq!(loader.user.write(pc, &[0; 4]), 4);
        assert_eq!(loader.user.read(pc, 4)?, instruction);
        assert_eq!(read_u64(&memory, loader.mm + ANON_12_FIELD_34 as u64)?, sp);
        println!(
            "Linux load_elf_binary: LSE={lse}, Python={python_base:#x}, ld.so={interpreter_base:#x}, EL0 PC={pc:#x}, SP={sp:#x}"
        );
    }

    let mut memory = vec![0; KERNEL_MEMORY];
    let mut symbols = Symbols::default();
    let mut loader = ElfLoader::new(&mut memory, &mut symbols, &rootfs, true)?;
    let init = rootfs.file(b"/init")?;
    let init_elf = ElfFile64::<LittleEndian>::parse(init)?;
    loader.prepare(&mut memory, b"/init", &[b"/init"], &[])?;
    let bprm = loader.bprm;
    assert_eq!(
        load_elf_binary(&mut memory, &symbols, &mut loader, bprm)? as i32,
        0
    );
    assert!(loader.exec_finalized);
    assert!(loader.allocations.is_empty());
    assert_eq!(loader.files.len(), 1);
    let pc = read_u64(&memory, loader.stack + PT_REGS_PC)?;
    let sp = read_u64(&memory, loader.stack + PT_REGS_SP)?;
    let auxv = check_initial_stack(&loader.user, sp, &[b"/init"], &[], b"/init")?;
    assert_eq!(auxv[&7], 0); // AT_BASE
    assert_eq!(auxv[&9], pc); // AT_ENTRY
    assert_eq!(loader.user.permissions(pc), Some(READ | EXECUTE));
    assert!(check_load_segments(&loader.user, init, pc - init_elf.entry())? > 0);
    println!("Linux load_elf_binary: static /init, EL0 PC={pc:#x}, SP={sp:#x}");
    Ok(())
}
