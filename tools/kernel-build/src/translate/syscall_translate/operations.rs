// The same list defines both the generated type and the calls that construct
// it. Adding a Linux helper requires an exhaustive match in the runtime.
use crate::error::{BuildResult, ensure};
use std::io::Write;

// Linux symbol, Rust variant, number of machine-word arguments.
const OPERATIONS: &[(&str, &str, usize)] = &[
    ("down_write_killable", "LockMmap", 1),
    ("up_write", "UnlockMmap", 1),
    ("__mm_reset_vma_seqcounts", "ResetVmaSeqcounts", 1),
    ("mas_find", "MasFind", 2),
    ("mas_prev", "MasPrev", 2),
    ("mas_pause", "MasPause", 1),
    ("do_vmi_align_munmap", "Unmap", 7),
    ("do_brk_flags", "GrowHeap", 5),
    ("__mm_populate", "Populate", 3),
    ("__get_unmapped_area", "FindArea", 6),
    ("mmap_region", "MapRegion", 6),
    ("mtree_load", "MtreeLoad", 2),
    ("mlock_future_ok", "MlockFutureOk", 3),
    ("may_expand_vm", "MayExpand", 3),
    ("vma_is_shmem", "VmaIsShmem", 1),
    ("mt_find", "MtFind", 3),
    ("can_do_mlock", "CanLock", 0),
    ("memfd_check_seals_mmap", "CheckSeals", 2),
    ("mprotect_fixup", "Protect", 7),
    ("vm_ops_mprotect", "ProtectCallback", 4),
    ("tlb_gather_mmu", "BeginTlbGather", 2),
    ("tlb_finish_mmu", "EndTlbGather", 1),
    ("capable", "Capable", 1),
    ("syscall_trace_enter", "TraceEnter", 1),
    ("syscall_trace_exit", "TraceExit", 1),
    ("__task_pid_nr_ns", "TaskPid", 3),
];

pub(super) fn declare(output: &mut impl Write) -> BuildResult<()> {
    writeln!(output, "pub(super) enum KernelOp {{")?;
    for (_, variant, count) in OPERATIONS {
        writeln!(output, "    {variant}([u64; {count}]),")?;
    }
    writeln!(output, "}}")?;
    Ok(())
}

pub(super) fn expression(symbol: &str, args: &[String]) -> BuildResult<Option<String>> {
    let Some(&(_, variant, count)) = OPERATIONS.iter().find(|op| op.0 == symbol) else {
        return Ok(None);
    };
    ensure!(
        args.len() == count,
        "Linux helper {symbol} expects {count} arguments, found {}",
        args.len()
    );
    Ok(Some(format!(
        "loader.kernel_call(memory, symbols, super::KernelOp::{variant}([{}]))?",
        args.join(", ")
    )))
}

#[cfg(test)]
mod test {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn operations_have_unique_names_and_checked_argument_counts() -> anyhow::Result<()> {
        let mut names = BTreeSet::new();
        let mut variants = BTreeSet::new();
        for &(name, variant, arity) in OPERATIONS {
            assert!(names.insert(name));
            assert!(variants.insert(variant));
            let mut args = vec!["0".to_owned(); arity];
            let call = expression(name, &args)?.expect("registered helper");
            assert!(call.contains(&format!("KernelOp::{variant}(")));
            args.push("1".to_owned());
            assert!(expression(name, &args).is_err());
        }
        Ok(())
    }
}
