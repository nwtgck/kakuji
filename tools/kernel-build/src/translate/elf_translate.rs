use crate::error::{BuildError, BuildResult, bail, ensure};
use std::io::{BufRead, Write};
use std::path::Path;

use anyhow::Context as _;

use super::boot_translate::decode_c_bytes;
use super::ir::{
    Address, Arm64Capability, AtomicFetch, AtomicOp, Call, Instruction, Operand, Register, Width,
};
use super::layout::Layout;
use super::{Emission, FunctionSpec, emit_address, open_ir, translate_module};

pub(super) const STRUCTURES: &[&str] = &[
    "%struct.arch_elf_state",
    "%struct.linux_binprm",
    "%struct.file",
    "%struct.file_operations",
    "%struct.elf64_phdr",
    "%struct.elf64_hdr",
    "%struct.task_struct",
    "%struct.inode",
    "%struct.anon.12",
    "%union.anon.21",
    "%struct.elf64_note",
    "%struct.gnu_property",
    "%struct.cred",
    "%struct.mm_context_t",
];
pub(super) const EXEC_STRUCTURES: &[&str] = &[
    "%struct.task_struct",
    "%struct.thread_info",
    "%struct.signal_struct",
    "%struct.sigpending",
    "%struct.fs_struct",
    "%struct.seqlock",
    "%struct.linux_binprm",
    "%struct.linux_binfmt",
    "%struct.list_head",
];

const FUNCTIONS: &[FunctionSpec] = &[
    FunctionSpec {
        name: "load_elf_binary",
        returns: "i32",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "load_elf_phdrs",
        returns: "ptr",
        params: &["ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "parse_elf_properties",
        returns: "i32",
        params: &["ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "total_mapping_size",
        returns: "i64",
        params: &["ptr", "i32"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "maximum_alignment",
        returns: "i64",
        params: &["ptr", "i32"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "elf_load",
        returns: "i64",
        params: &["ptr", "i64", "ptr", "i32", "i32", "i64"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "load_elf_interp",
        returns: "i64",
        params: &["ptr", "ptr", "i64", "ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "create_elf_tables",
        returns: "i32",
        params: &["ptr", "ptr", "i64", "i64", "i64"],
        takes_memblock: false,
    },
];
const EXEC_FUNCTIONS: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__register_binfmt",
        returns: "void",
        params: &["ptr", "i32"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "kernel_execve",
        returns: "i32",
        params: &["ptr", "ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "count_strings_kernel",
        returns: "i32",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "bprm_stack_limits",
        returns: "i32",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "copy_strings_kernel",
        returns: "i32",
        params: &["i32", "ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "copy_string_kernel",
        returns: "i32",
        params: &["ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "bprm_execve",
        returns: "i32",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "bprm_change_interp",
        returns: "i32",
        params: &["ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "remove_arg_zero",
        returns: "i32",
        params: &["ptr"],
        takes_memblock: false,
    },
];
const SCRIPT_FUNCTIONS: &[FunctionSpec] = &[FunctionSpec {
    name: "load_script",
    returns: "i32",
    params: &["ptr"],
    takes_memblock: false,
}];
const INIT_FUNCTIONS: &[FunctionSpec] = &[FunctionSpec {
    name: "run_init_process",
    returns: "i32",
    params: &["ptr"],
    takes_memblock: false,
}];

pub(super) fn capability(capability: Arm64Capability) -> &'static str {
    match capability {
        Arm64Capability::Lse => "lse",
        Arm64Capability::SystemCapabilitiesReady => "capabilities_ready",
    }
}

pub(super) fn emit_arch_instruction(
    output: &mut impl Write,
    instruction: &Instruction,
    task: &str,
) -> BuildResult<()> {
    let operation = match instruction {
        Instruction::CompilerBarrier => {
            "std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::Release);".to_owned()
        }
        Instruction::ReadRegister(target, register) => {
            let value = match register {
                Register::TcrEl1 => "tcr_el1",
                Register::SpEl0 => "current_task",
            };
            format!("{target} = {task}.{value};")
        }
        Instruction::UntagAddress(target, address, mask) => {
            format!("{target} = {address} & !{mask};")
        }
        // The probe owns the kernel memory exclusively throughout exec.
        Instruction::Atomic(AtomicOp::Clear, Width::Quad, address, mask) => {
            format!("write_u64(memory, {address}, read_u64(memory, {address})? & !{mask})?;")
        }
        Instruction::Atomic(AtomicOp::Add, Width::Word, address, delta) => {
            format!(
                "write_u32(memory, {address}, (read_u32(memory, {address})? as u32).wrapping_add({delta} as u32))?;"
            )
        }
        Instruction::AtomicFetch(result, AtomicFetch::AddReturnPrevious, address, delta) => {
            format!(
                "{result} = read_u64(memory, {address})?; write_u64(memory, {address}, {result}.wrapping_add({delta}))?;"
            )
        }
        Instruction::AtomicFetch(result, AtomicFetch::AddReturnUpdated, address, delta) => {
            format!(
                "{result} = read_u64(memory, {address})?.wrapping_add({delta}); write_u64(memory, {address}, {result})?;"
            )
        }
        Instruction::AtomicFetch(result, AtomicFetch::SubtractReturnUpdated, address, delta) => {
            format!(
                "{result} = read_u64(memory, {address})?.wrapping_sub({delta}); write_u64(memory, {address}, {result})?;"
            )
        }
        Instruction::AtomicFetch(result, AtomicFetch::WordAddReturnPrevious, address, delta) => {
            format!(
                "{result} = read_u32(memory, {address})?; write_u32(memory, {address}, ({result} as u32).wrapping_add({delta} as u32))?;"
            )
        }
        Instruction::AtomicFetch(
            result,
            AtomicFetch::WordSubtractReturnPrevious,
            address,
            delta,
        ) => {
            format!(
                "{result} = read_u32(memory, {address})?; write_u32(memory, {address}, ({result} as u32).wrapping_sub({delta} as u32))?;"
            )
        }
        _ => bail!("Unsupported instruction in the ARM64 ELF loader"),
    };
    Ok(writeln!(output, "                {operation}")?)
}

pub(super) fn emit_call(output: &mut impl Write, caller: &str, call: &Call) -> BuildResult<()> {
    let target = call.target.as_str();
    let args = call.arguments.iter().map(emit_address).collect::<Vec<_>>();
    let expression = match (target, args.as_slice(), &call.result) {
        (_, [bprm], Some(_)) if call.indirect && caller == "bprm_execve" => {
            format!(
                "loader.load_binary(memory, symbols, {}, {bprm})?",
                call.target
            )
        }
        _ if call.indirect => bail!("Unexpected indirect call in {caller}: {target}"),
        ("llvm.lifetime.start.p0" | "llvm.lifetime.end.p0", [_, _], None) => return Ok(()),
        ("llvm.memset.p0.i64", [dst, value, size, _], None) => {
            ensure!(
                matches!(call.arguments[3], Address::Direct(Operand::Bits(0))),
                "Volatile memset is unsupported"
            );
            format!("fill_guest_bytes(memory, {dst}, {size}, {value} as u8)?")
        }
        ("llvm.memcpy.p0.p0.i64", [dst, source, size, _], None) => {
            ensure!(
                matches!(call.arguments[3], Address::Direct(Operand::Bits(0))),
                "Volatile memcpy is unsupported"
            );
            format!("move_bytes(memory, {dst}, {source}, {size})?")
        }
        ("bcmp", [left, right, size], Some(_)) => {
            format!("compare_guest_bytes(memory, {left}, {right}, {size})?")
        }
        ("strncmp", [left, right, size], Some(_)) => {
            format!("compare_guest_strings(memory, {left}, {right}, {size})?")
        }
        ("kernel_execve", [filename, argv, envp], Some(_)) if caller == "run_init_process" => {
            format!("kernel_execve(memory, symbols, loader, {filename}, {argv}, {envp})?")
        }
        ("_printk", [format, arguments @ ..], Some(_)) if caller == "run_init_process" => {
            format!(
                "loader.init_printk(memory, {format}, &[{}])?",
                arguments.join(", ")
            )
        }
        (
            "mutex_lock_interruptible"
            | "mutex_unlock"
            | "prepare_exec_creds"
            | "sched_exec"
            | "task_active_pid_ns"
            | "__task_pid_nr_ns"
            | "_raw_spin_lock"
            | "_raw_spin_unlock"
            | "_raw_read_lock"
            | "_raw_read_unlock"
            | "_raw_write_lock"
            | "_raw_write_unlock"
            | "preempt_schedule"
            | "do_close_execat"
            | "ptrace_notify"
            | "send_sig"
            | "force_fatal_sig"
            | "getname_kernel"
            | "alloc_bprm"
            | "free_bprm"
            | "putname"
            | "strnlen"
            | "strnchr"
            | "open_exec"
            | "kstrdup"
            | "get_arg_page"
            | "flush_dcache_page"
            | "put_arg_page",
            args,
            _,
        ) if EXEC_FUNCTIONS
            .iter()
            .chain(SCRIPT_FUNCTIONS)
            .any(|function| function.name == caller) =>
        {
            format!(
                "loader.exec_call(memory, symbols, {target:?}, &[{}])?",
                args.join(", ")
            )
        }
        _ if EXEC_FUNCTIONS.iter().any(|definition| {
            definition.name == target && definition.params.len() == args.len()
        }) =>
        {
            format!("{target}(memory, symbols, loader, {})?", args.join(", "))
        }
        _ if FUNCTIONS.iter().any(|definition| {
            definition.name == target && definition.params.len() == args.len()
        }) =>
        {
            format!("{target}(memory, symbols, loader, {})?", args.join(", "))
        }
        (
            "__arch_clear_user"
            | "__kmalloc_cache_noprof"
            | "__kmalloc_noprof"
            | "_printk"
            | "arch_elf_adjust_prot"
            | "arch_mmap_rnd"
            | "arch_randomize_brk"
            | "arch_setup_additional_pages"
            | "begin_new_exec"
            | "bprm_drop_loader"
            | "bprm_open_interpreter"
            | "finalize_exec"
            | "fput"
            | "kernel_read"
            | "kfree"
            | "mseal_mmap_page_zero"
            | "randomize_stack_top"
            | "set_binfmt"
            | "setup_arg_pages"
            | "setup_new_exec"
            | "spectre_v4_enable_task_mitigation"
            | "vm_brk_flags"
            | "vm_mmap"
            | "vm_munmap"
            | "would_dump"
            | "arch_align_stack"
            | "__arch_copy_to_user"
            | "get_random_bytes"
            | "cpu_get_elf_hwcap"
            | "cpu_get_elf_hwcap2"
            | "cpu_get_elf_hwcap3"
            | "down_write_killable"
            | "find_extend_vma_locked"
            | "__mm_reset_vma_seqcounts"
            | "up_write"
            | "strnlen_user",
            args,
            _,
        ) => {
            format!("loader.call(memory, {target:?}, &[{}])?", args.join(", "))
        }
        _ => bail!("Unsupported ELF loader call: {target}"),
    };
    match &call.result {
        Some(result) => writeln!(output, "                {result} = {expression};")?,
        None => writeln!(output, "                {expression};")?,
    }
    Ok(())
}

pub(super) fn translate_exec(
    path: &Path,
    script: &Path,
    layout: &Layout,
    output: &mut impl Write,
) -> BuildResult<()> {
    writeln!(
        output,
        "// Generated from Linux fs/exec.ll and fs/binfmt_script.ll."
    )?;
    writeln!(output, "use super::{{ElfLoader, Symbols}};")?;
    writeln!(
        output,
        "use crate::guest::memory::{{check_guest_frame, fill_guest_bytes, move_bytes, read_byte, read_u32, read_u64, write_byte, write_u32, write_u64}};"
    )?;
    layout.emit_constants(output)?;
    translate_module(
        open_ir(path)?,
        output,
        EXEC_FUNCTIONS,
        Some(layout),
        Emission::Elf,
    )?;
    translate_module(
        open_ir(script)?,
        output,
        SCRIPT_FUNCTIONS,
        Some(layout),
        Emission::Elf,
    )
}

pub(super) fn translate_init(path: &Path, output: &mut impl Write) -> BuildResult<()> {
    let (mut layout, _) = Layout::from_ir(open_ir(path)?, &[])?;
    layout.link_unit("init");
    writeln!(output, "// Generated from Linux init/main.ll.")?;
    writeln!(
        output,
        "use super::{{ElfLoader, Symbols, translated_exec::kernel_execve}};"
    )?;
    writeln!(output, "use crate::guest::memory::{{read_u64, write_u64}};")?;
    writeln!(output, "pub const INIT_LITERALS: &[(&str, &[u8])] = &[")?;
    for (name, declaration) in layout.private_globals() {
        if declaration.contains(" x i8] c\"") {
            let bytes = decode_c_bytes(declaration, name)?;
            let name = layout
                .qualified_symbol(name)
                .context("Missing init symbol namespace")
                .map_err(BuildError::Anyhow)?;
            writeln!(output, "    ({name:?}, &{bytes:?}),")?;
        }
    }
    writeln!(output, "];")?;
    translate_module(
        open_ir(path)?,
        output,
        INIT_FUNCTIONS,
        Some(&layout),
        Emission::Elf,
    )
}

pub(super) fn translate(path: &Path, layout: &Layout, output: &mut impl Write) -> BuildResult<()> {
    writeln!(output, "// Generated from Linux fs/binfmt_elf.ll.")?;
    writeln!(
        output,
        "use super::{{ElfLoader, Symbols, compare_guest_strings}};"
    )?;
    writeln!(
        output,
        "use crate::guest::memory::{{EarlyKernelError, check_guest_frame, compare_guest_bytes, fill_guest_bytes, read_byte, read_u16, read_u32, read_u64, write_u32, write_u64}};"
    )?;
    layout.emit_constants(output)?;
    writeln!(output, "pub const ELF_LITERALS: &[(&str, &[u8])] = &[")?;
    for line in open_ir(path)?.lines() {
        let line = line?;
        if line.starts_with("define ") {
            break;
        }
        if let Some((name, value)) = line
            .strip_prefix("@.str")
            .and_then(|line| line.split_once(" = "))
        {
            let name = format!(".str{name}");
            let bytes = decode_c_bytes(value, &name)
                .with_context(|| format!("Reading ELF literal {name}"))
                .map_err(BuildError::Anyhow)?;
            writeln!(output, "    ({name:?}, &{bytes:?}),")?;
        }
    }
    writeln!(output, "];")?;
    translate_module(
        open_ir(path)?,
        output,
        FUNCTIONS,
        Some(layout),
        Emission::Elf,
    )
}
