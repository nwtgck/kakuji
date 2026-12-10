use crate::guest::memory::{move_bytes, read_c_string, read_u64, write_u32, write_u64};
use anyhow::{Context as _, bail, ensure};

use super::address_space::PAGE;
use super::{
    ElfLoader, FileData, FileSource, Symbols, USER_END, USER_STACK_BOTTOM, USER_STACK_BYTES,
    destination, load_elf_binary, translated, translated_exec as exec, translated_init as init,
};

// The pinned ARM64 IR lowers page_address(page) to (page << 6) - this bias.
const ARM64_PAGE_ADDRESS_BIAS: u64 = 140668768878592;

pub(super) enum ExecEntry {
    Init,
    Child,
}

impl ElfLoader<'_> {
    pub(super) fn set_parent(&self, memory: &mut [u8], parent: u64) -> anyhow::Result<()> {
        Ok(write_u64(
            memory,
            self.current_task + exec::TASK_STRUCT_FIELD_59 as u64,
            parent,
        )?)
    }

    pub(super) fn exec_command(
        &mut self,
        memory: &mut [u8],
        symbols: &mut Symbols,
        parent: u64,
        path: &[u8],
        argv: &[&[u8]],
        env: &[&[u8]],
        entry: ExecEntry,
    ) -> anyhow::Result<u64> {
        ensure!(
            exec::TASK_STRUCT_SIZE == translated::TASK_STRUCT_SIZE
                && exec::LINUX_BINPRM_SIZE == translated::LINUX_BINPRM_SIZE,
            "Mismatched Linux exec and ELF loader layouts"
        );
        let task = self.current_task;
        let fs = self.arena.allocate(exec::FS_STRUCT_SIZE)?;
        let signal = self.arena.allocate(exec::SIGNAL_STRUCT_SIZE)?;
        write_u32(memory, fs, 1)?;
        write_u64(memory, task + exec::TASK_STRUCT_FIELD_90 as u64, fs)?;
        write_u64(memory, task + exec::TASK_STRUCT_FIELD_93 as u64, signal)?;
        self.set_parent(memory, parent)?;
        write_u64(memory, task + exec::TASK_STRUCT_FIELD_62 as u64, task)?;
        write_u64(memory, task + exec::THREAD_INFO_FIELD_1 as u64, 1 << 32)?;
        let thread_head = signal + exec::SIGNAL_STRUCT_FIELD_4 as u64;
        let thread_node = task + exec::TASK_STRUCT_FIELD_67 as u64;
        write_u64(memory, thread_node, thread_head)?;
        write_u64(memory, thread_head, thread_node)?;
        write_u64(
            memory,
            thread_node + exec::LIST_HEAD_FIELD_1 as u64,
            thread_head,
        )?;
        write_u64(
            memory,
            thread_head + exec::LIST_HEAD_FIELD_1 as u64,
            thread_node,
        )?;

        let formats = self.arena.allocate(exec::LIST_HEAD_SIZE)?;
        write_u64(memory, formats, formats)?;
        write_u64(memory, formats + exec::LIST_HEAD_FIELD_1 as u64, formats)?;
        let elf = self.arena.allocate(exec::LINUX_BINFMT_SIZE)?;
        let script = self.arena.allocate(exec::LINUX_BINFMT_SIZE)?;
        let load_binary = self.arena.allocate(8)?;
        let load_script = self.arena.allocate(8)?;
        write_u64(memory, elf + exec::LINUX_BINFMT_FIELD_2 as u64, load_binary)?;
        write_u64(
            memory,
            script + exec::LINUX_BINFMT_FIELD_2 as u64,
            load_script,
        )?;
        symbols.0.extend([
            ("formats", formats),
            ("binfmt_lock", self.arena.allocate(8)?),
            ("exec_load_binary", load_binary),
            ("exec_load_script", load_script),
            (
                "bprm_execve.frame",
                self.arena.allocate(exec::BPRM_EXECVE_FRAME_BYTES)?,
            ),
            (
                "exec_fs_lock",
                fs + (exec::FS_STRUCT_FIELD_1 + exec::SEQLOCK_FIELD_1) as u64,
            ),
            (
                "exec_cred_guard",
                signal + exec::SIGNAL_STRUCT_FIELD_59 as u64,
            ),
            ("exec_pid_ns", self.arena.allocate(8)?),
            ("exec_parent", parent),
        ]);
        exec::__register_binfmt(memory, symbols, self, elf, 0)?;
        exec::__register_binfmt(memory, symbols, self, script, 0)?;
        let path = self.write_exec_string(memory, path)?;
        symbols.0.insert("exec_name", path);
        let args = self.write_exec_vector(memory, argv)?;
        let env = self.write_exec_vector(memory, env)?;
        let result = match entry {
            ExecEntry::Child => exec::kernel_execve(memory, symbols, self, path, args, env)?,
            ExecEntry::Init => {
                symbols.0.insert("init::argv_init", args);
                symbols.0.insert("envp_init", env);
                for &(name, bytes) in init::INIT_LITERALS {
                    let address = self.arena.allocate(bytes.len())?;
                    destination(memory, address, bytes.len())?.copy_from_slice(bytes);
                    ensure!(
                        symbols.0.insert(name, address).is_none(),
                        "Duplicate guest init literal"
                    );
                }
                init::run_init_process(memory, symbols, self, path)?
            }
        };
        ensure!(
            self.exec_locks.is_empty(),
            "Linux exec returned while holding a guest lock"
        );
        Ok(result)
    }

    fn write_exec_vector(&mut self, memory: &mut [u8], values: &[&[u8]]) -> anyhow::Result<u64> {
        let slots = values
            .len()
            .checked_add(1)
            .and_then(|count| count.checked_mul(8))
            .context("Guest exec argument list is too large")?;
        let args = self.arena.allocate(slots)?;
        for (index, value) in values.iter().enumerate() {
            let pointer = self.write_exec_string(memory, value)?;
            write_u64(memory, args + index as u64 * 8, pointer)?;
        }
        write_u64(memory, args + values.len() as u64 * 8, 0)?;
        Ok(args)
    }

    pub(super) fn init_printk(
        &self,
        memory: &[u8],
        format: u64,
        arguments: &[u64],
    ) -> anyhow::Result<u64> {
        let format = read_c_string(memory, format)?;
        let format = match format {
            [1, b'0'..=b'7', message @ ..] => message,
            message => message,
        };
        let printed = match (format, arguments) {
            (format, &[argument]) => {
                let text = read_c_string(memory, argument)?;
                ensure!(
                    format.windows(2).filter(|pair| *pair == b"%s").count() == 1,
                    "Unexpected init printk string format"
                );
                format.len() - 2 + text.len()
            }
            (format, &[]) if !format.contains(&b'%') => format.len(),
            _ => bail!("Unsupported init printk arguments"),
        };
        Ok(printed as u64)
    }

    fn write_exec_string(&mut self, memory: &mut [u8], text: &[u8]) -> anyhow::Result<u64> {
        ensure!(!text.contains(&0), "Embedded NUL in guest exec string");
        let size = text
            .len()
            .checked_add(1)
            .context("Guest exec string is too large")?;
        let address = self.arena.allocate(size)?;
        let bytes = destination(memory, address, size)?;
        bytes[..text.len()].copy_from_slice(text);
        bytes[text.len()] = 0;
        Ok(address)
    }

    pub(super) fn move_exec_argument_pages(&mut self, memory: &mut [u8]) -> anyhow::Result<()> {
        for (address, page) in std::mem::take(&mut self.exec_argument_pages) {
            let bytes = destination(memory, page, PAGE)?;
            ensure!(
                self.user.write(address, bytes) == 0,
                "Linux exec argument page lies outside the guest stack"
            );
        }
        Ok(())
    }

    pub(super) fn load_binary(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        target: u64,
        bprm: u64,
    ) -> anyhow::Result<u64> {
        ensure!(bprm == self.bprm, "Invalid Linux binary format arguments");
        if target == symbols.address("exec_load_binary")? {
            return load_elf_binary(memory, symbols, self, bprm);
        }
        ensure!(
            target == symbols.address("exec_load_script")?,
            "Invalid Linux binary format callback"
        );
        exec::load_script(memory, symbols, self, bprm)
    }

    pub(super) fn open_exec_file(
        &mut self,
        memory: &mut [u8],
        name: u64,
        update_executable: bool,
    ) -> anyhow::Result<u64> {
        let path = read_c_string(memory, name)?;
        let (path, source) = match self
            .rootfs
            .executable(path, self.credentials.file_identity(false))
        {
            Ok(executable) => executable,
            Err(error) => return Ok(-i64::from(error) as u64),
        };
        if update_executable {
            self.executable_path = path;
        }
        match source {
            FileSource::Image(data) => self.open(memory, data),
            FileSource::Temporary(node) => {
                let file = self.open(memory, FileData::Bytes(b""))?;
                self.files
                    .get_mut(&file)
                    .context("Missing open file")?
                    .temporary = Some(node);
                Ok(file)
            }
        }
    }

    pub(super) fn commit_exec_credentials(&mut self, memory: &mut [u8]) -> anyhow::Result<()> {
        let field = self.bprm + exec::LINUX_BINPRM_FIELD_12 as u64;
        let cred = read_u64(memory, field)?;
        if cred != 0 {
            let signal = read_u64(
                memory,
                self.current_task + exec::TASK_STRUCT_FIELD_93 as u64,
            )?;
            let guard = signal + exec::SIGNAL_STRUCT_FIELD_59 as u64;
            ensure!(
                self.exec_locks.remove(&guard),
                "Linux installed credentials without its exec guard"
            );
            let fs = read_u64(
                memory,
                self.current_task + exec::TASK_STRUCT_FIELD_90 as u64,
            )?;
            write_u32(memory, fs + exec::FS_STRUCT_FIELD_3 as u64, 0)?;
            write_u64(
                memory,
                self.current_task + exec::TASK_STRUCT_FIELD_86 as u64,
                cred,
            )?;
            write_u64(
                memory,
                self.current_task + exec::TASK_STRUCT_FIELD_85 as u64,
                cred,
            )?;
            write_u64(memory, field, 0)?;
        }
        Ok(())
    }

    pub(super) fn exec_call(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        call: &str,
        args: &[u64],
    ) -> anyhow::Result<u64> {
        match (call, args) {
            (
                "mutex_lock_interruptible"
                | "_raw_spin_lock"
                | "_raw_read_lock"
                | "_raw_write_lock",
                &[lock],
            ) => {
                let expected = match call {
                    "mutex_lock_interruptible" => "exec_cred_guard",
                    "_raw_spin_lock" => "exec_fs_lock",
                    _ => "binfmt_lock",
                };
                ensure!(
                    lock == symbols.address(expected)? && self.exec_locks.insert(lock),
                    "Invalid Linux exec lock {expected}"
                );
            }
            (
                "mutex_unlock" | "_raw_spin_unlock" | "_raw_read_unlock" | "_raw_write_unlock",
                &[lock],
            ) => {
                ensure!(
                    self.exec_locks.remove(&lock),
                    "Linux exec released an unheld lock"
                );
            }
            ("prepare_exec_creds", &[]) => {
                ensure!(
                    self.exec_locks
                        .contains(&symbols.address("exec_cred_guard")?),
                    "Linux exec prepared unguarded credentials"
                );
                let current = read_u64(
                    memory,
                    self.current_task + exec::TASK_STRUCT_FIELD_86 as u64,
                )?;
                let candidate = self.arena.allocate(translated::CRED_SIZE)?;
                move_bytes(memory, candidate, current, translated::CRED_SIZE as u64)?;
                return Ok(candidate);
            }
            ("sched_exec", &[]) => {
                ensure!(
                    read_u64(
                        memory,
                        self.current_task + exec::TASK_STRUCT_FIELD_62 as u64
                    )? == self.current_task,
                    "The exec probe expects one runnable task"
                );
            }
            ("task_active_pid_ns", &[parent]) => {
                ensure!(
                    parent == symbols.address("exec_parent")?,
                    "Unexpected Linux exec parent task"
                );
                return symbols.address("exec_pid_ns");
            }
            ("__task_pid_nr_ns", &[task, 0, namespace]) => {
                ensure!(
                    task == self.current_task && namespace == symbols.address("exec_pid_ns")?,
                    "Unexpected exec PID lookup"
                );
                return Ok(self.pid);
            }
            ("getname_kernel", &[name]) | ("putname", &[name]) => {
                ensure!(
                    name == symbols.address("exec_name")?,
                    "Invalid guest exec filename"
                );
                return Ok(name);
            }
            ("alloc_bprm", &[fd, name, 0]) => {
                ensure!(
                    fd as i32 == -100 && name == symbols.address("exec_name")?,
                    "Invalid guest exec file lookup"
                );
                let file = self.open_exec_file(memory, name, true)?;
                if (file as i64) < 0 {
                    return Ok(file);
                }
                write_u64(memory, self.bprm + exec::LINUX_BINPRM_FIELD_11 as u64, file)?;
                write_u64(memory, self.bprm + exec::LINUX_BINPRM_FIELD_17 as u64, name)?;
                write_u64(memory, self.bprm + exec::LINUX_BINPRM_FIELD_18 as u64, name)?;
                write_u64(
                    memory,
                    self.bprm + exec::LINUX_BINPRM_FIELD_6 as u64,
                    USER_END,
                )?;
                write_u64(
                    memory,
                    self.bprm + exec::LINUX_BINPRM_FIELD_24 as u64,
                    USER_STACK_BYTES,
                )?;
                write_u64(
                    memory,
                    self.bprm + exec::LINUX_BINPRM_FIELD_24 as u64 + 8,
                    u64::MAX,
                )?;
                return Ok(self.bprm);
            }
            ("strnlen", &[start, limit]) => {
                let bytes = memory
                    .get(usize::try_from(start)?..)
                    .context("Invalid guest exec string pointer")?;
                let limit = usize::try_from(limit)?;
                return Ok(bytes
                    .iter()
                    .take(limit)
                    .position(|&byte| byte == 0)
                    .unwrap_or(limit) as u64);
            }
            ("open_exec", &[name]) => return self.open_exec_file(memory, name, true),
            ("kstrdup", &[start, _]) => {
                let len = read_c_string(memory, start)?.len() + 1;
                let copy = self.arena.allocate(len)?;
                move_bytes(memory, copy, start, len as u64)?;
                self.allocations.insert(copy);
                return Ok(copy);
            }
            ("strnchr", &[start, limit, needle]) => {
                for offset in 0..limit {
                    let byte = super::read_byte(memory, start + offset)?;
                    if byte == u64::from(needle as u8) {
                        return Ok(start + offset);
                    }
                    if byte == 0 {
                        break;
                    }
                }
                return Ok(0);
            }
            ("get_arg_page", &[bprm, address, write]) => {
                ensure!(
                    bprm == self.bprm,
                    "Unexpected Linux exec argument page request"
                );
                if !(USER_STACK_BOTTOM..USER_END).contains(&address) {
                    return Ok(0);
                }
                let base = address & !(PAGE as u64 - 1);
                let page = match self.exec_argument_pages.entry(base) {
                    std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        if write == 0 {
                            return Ok(0);
                        }
                        *entry.insert(self.arena.allocate_aligned(PAGE, PAGE)?)
                    }
                };
                return Ok((page + ARM64_PAGE_ADDRESS_BIAS) >> 6);
            }
            ("flush_dcache_page" | "put_arg_page", &[page]) => {
                let address = (page << 6).wrapping_sub(ARM64_PAGE_ADDRESS_BIAS);
                ensure!(
                    self.exec_argument_pages
                        .values()
                        .any(|&base| base == address),
                    "Invalid Linux exec argument page"
                );
            }
            ("free_bprm", &[bprm]) => {
                ensure!(bprm == self.bprm, "Unexpected Linux exec argument release");
                self.exec_locks.remove(&symbols.address("exec_cred_guard")?);
                let name = read_u64(memory, bprm + exec::LINUX_BINPRM_FIELD_17 as u64)?;
                let interp = read_u64(memory, bprm + exec::LINUX_BINPRM_FIELD_18 as u64)?;
                if interp != name {
                    self.call(memory, "kfree", &[interp])?;
                }
                let file = read_u64(memory, bprm + exec::LINUX_BINPRM_FIELD_11 as u64)?;
                self.files
                    .get_mut(&file)
                    .context("Unexpected Linux exec handle")?
                    .open = false;
            }
            ("do_close_execat", &[0]) => {}
            ("do_close_execat", &[file]) => {
                let handle = self
                    .files
                    .get_mut(&file)
                    .context("Unknown Linux exec file")?;
                ensure!(handle.open, "Linux exec tried to close a released file");
                handle.open = false;
            }
            _ => bail!("Unsupported Linux exec operation {call}({args:?})"),
        }
        Ok(0)
    }
}
