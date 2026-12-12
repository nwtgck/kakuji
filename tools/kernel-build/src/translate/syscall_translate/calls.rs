use std::io::Write;

use anyhow::{Context as _, bail, ensure};

use super::super::emit_address;
use super::super::ir::{Address, Call, Operand};
use super::units::UNITS;

pub(in crate::translate) fn emit_call(
    output: &mut impl Write,
    caller: &str,
    call: &Call,
) -> anyhow::Result<()> {
    let callee = call.target.as_str();
    let args = call.arguments.iter().map(emit_address).collect::<Vec<_>>();
    let expression = match (callee, args.as_slice(), &call.result) {
        (_, [regs], Some(_)) if call.indirect && caller == "do_el0_svc" => {
            format!(
                "super::dispatch(memory, symbols, loader, {}, {regs})?",
                call.target
            )
        }
        (_, [file, buffer, count, pos], Some(_)) if call.indirect && caller == "vfs_read" => {
            format!(
                "loader.read_file(memory, {}, {file}, {buffer}, {count}, {pos})?",
                call.target
            )
        }
        (_, [file, buffer, count, pos], Some(_)) if call.indirect && caller == "vfs_write" => {
            format!(
                "loader.write_file({}, {file}, {buffer}, {count}, {pos})?",
                call.target
            )
        }
        (_, [_, _], Some(_)) if call.indirect && caller == "vfs_write" => {
            format!(
                "loader.io_call(memory, \"write_iter\", &[{}])?",
                args.join(", ")
            )
        }
        (_, [file, table], Some(_)) if call.indirect && caller == "do_sys_poll" => {
            format!(
                "loader.poll_file(memory, {}, {file}, {table})?",
                call.target
            )
        }
        (_, [_, _], Some(_)) if call.indirect && caller == "vfs_read" => {
            format!(
                "loader.io_call(memory, \"read_iter\", &[{}])?",
                args.join(", ")
            )
        }
        (_, [file, offset, whence], Some(_)) if call.indirect && caller == "__arm64_sys_lseek" => {
            format!(
                "loader.seek_file(memory, symbols, {}, {file}, {offset}, {whence})?",
                call.target
            )
        }
        (_, [_, _, _, _], Some(_)) if call.indirect && caller == "__arm64_sys_mprotect" => {
            format!(
                "loader.vm_call(memory, \"vm_ops_mprotect\", &[{}])?",
                args.join(", ")
            )
        }
        (_, [clock, output], Some(_))
            if call.indirect
                && matches!(
                    caller,
                    "__arm64_sys_clock_gettime" | "__arm64_sys_clock_getres"
                ) =>
        {
            let resolution = caller == "__arm64_sys_clock_getres";
            format!(
                "loader.clock_value(memory, {}, {clock}, {output}, {resolution})?",
                call.target
            )
        }
        (_, [_, _, _, _, _, _], Some(_)) if call.indirect && caller == "vfs_copy_file_range" => {
            // No guest filesystem advertises a private copy or remap method.
            r#"Err::<u64, _>(anyhow::anyhow!("Unexpected filesystem copy operation"))?"#.to_owned()
        }
        (
            "do_splice"
            | "pipe_clear_nowait"
            | "do_splice_direct"
            | "get_pipe_info"
            | "splice_file_to_pipe"
            | "send_sig",
            args,
            _,
        ) => {
            format!(
                "loader.transfer_call(memory, symbols, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        (_, _, _) if call.indirect => bail!("Unexpected syscall indirect call {callee}"),
        ("down_read" | "up_read" | "find_vma" | "vfs_fsync_range" | "fput", args, _)
            if caller == "__arm64_sys_msync" =>
        {
            format!(
                "loader.msync_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        ("mremap_to" | "mremap_at", [vrm], Some(_)) if caller == "__arm64_sys_mremap" => {
            format!("loader.remap(memory, {vrm})?")
        }
        ("mas_find", [iter, limit], Some(_)) if caller == "__arm64_sys_mremap" => {
            format!("loader.remap_next(memory, {iter}, {limit})?")
        }
        ("_printk", [_, _, _], Some(_)) if caller == "check_prep_vma" => {
            // The guest has no printk console. The warning does not affect errno.
            "0u64".to_owned()
        }
        ("vfs_statfs", [path, target], Some(_))
            if matches!(caller, "user_statfs" | "fd_statfs") =>
        {
            format!("loader.vfs_statfs(memory, {path}, {target})?")
        }
        ("getrusage", [task, who, result], None) if caller == "__arm64_sys_getrusage" => {
            format!("loader.getrusage(memory, {task}, {who}, {result})?")
        }
        ("ktime_get_real_ts64", [timespec], None) => {
            format!("loader.read_realtime(memory, {timespec})?")
        }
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
        (
            "down_write_killable"
            | "up_write"
            | "__mm_reset_vma_seqcounts"
            | "mas_find"
            | "mas_prev"
            | "do_vmi_align_munmap"
            | "do_brk_flags"
            | "__mm_populate"
            | "__get_unmapped_area"
            | "capable"
            | "syscall_trace_enter"
            | "syscall_trace_exit"
            | "__task_pid_nr_ns",
            args,
            _,
        ) => {
            format!(
                "loader.syscall_call(memory, symbols, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        (
            "mmap_region"
            | "mas_pause"
            | "mtree_load"
            | "mlock_future_ok"
            | "may_expand_vm"
            | "vma_is_shmem"
            | "mt_find"
            | "can_do_mlock"
            | "memfd_check_seals_mmap"
            | "mprotect_fixup"
            | "tlb_gather_mmu"
            | "tlb_finish_mmu",
            args,
            _,
        ) => {
            format!(
                "loader.vm_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        (
            "getname_flags"
            | "getname_uflags"
            | "__getname_maybe_null"
            | "filename_lookup"
            | "path_put"
            | "touch_atime"
            | "vfs_truncate"
            | "vfs_utimes"
            | "vfs_readlink"
            | "vfs_statx_path"
            | "putname",
            args,
            _,
        ) => {
            format!(
                "loader.path_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        (
            "prepare_creds"
            | "__put_cred"
            | "path_noexec"
            | "inode_permission"
            | "__mnt_is_readonly"
            | "get_unused_fd_flags"
            | "put_unused_fd"
            | "do_file_open"
            | "fd_install",
            args,
            _,
        ) => {
            format!(
                "loader.open_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        (
            "fdget_pos"
            | "fdget"
            | "fdget_raw"
            | "__f_unlock_pos"
            | "fput"
            | "vfs_getattr_nosec"
            | "file_seek_cur_needs_f_lock"
            | "__percpu_down_read"
            | "__percpu_up_read"
            | "percpu_counter_update"
            | "__arch_copy_to_user"
            | "__arch_clear_user"
            | "__arch_copy_from_user"
            | "fget"
            | "file_close_fd"
            | "filp_flush"
            | "fput_close_sync",
            args,
            _,
        ) => {
            format!(
                "loader.io_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        ("iterate_dir", [file, context], Some(_)) => {
            format!("loader.iterate_dir(memory, symbols, {file}, {context})?")
        }
        (
            "poll_select_set_timeout"
            | "set_user_sigmask"
            | "poll_select_finish"
            | "select_estimate_accuracy"
            | "schedule_hrtimeout_range"
            | "poll_freewait"
            | "__kmalloc_noprof"
            | "kfree",
            args,
            _,
        ) if matches!(caller, "__arm64_sys_ppoll" | "do_sys_poll") => {
            format!(
                "loader.poll_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        ("memchr", [address, byte, len], Some(_)) if caller == "filldir64" => {
            format!("loader.find_byte(memory, {address}, {byte}, {len})?")
        }
        (
            "dequeue_signal"
            | "schedule_hrtimeout_range"
            | "_raw_spin_lock_irq"
            | "_raw_spin_unlock_irq"
            | "do_send_specific"
            | "flush_sigqueue_mask"
            | "zap_other_threads"
            | "retarget_shared_pending"
            | "recalc_sigpending",
            args,
            _,
        ) => {
            format!(
                "loader.signal_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        (
            "posixtimer_get_unignore_target" | "posixtimer_queue_sigqueue" | "posixtimer_putref",
            args,
            _,
        ) if caller == "do_sigaction" => {
            format!(
                "loader.signal_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        ("do_exit", [code], None) => format!("loader.exit_task({code})?"),
        ("do_execveat_common", [fd, filename, argv, env, flags], Some(_))
            if caller == "__arm64_sys_execve" =>
        {
            format!("loader.request_exec(memory, {fd}, {filename}, {argv}, {env}, {flags})?")
        }
        ("check_zeroed_user", [address, len], Some(_)) if caller == "copy_clone_args_from_user" => {
            format!("loader.check_zeroed_user({address}, {len})?")
        }
        (
            "copy_process"
            | "add_device_randomness"
            | "get_task_pid"
            | "pid_vnr"
            | "__init_swait_queue_head"
            | "wake_up_new_task"
            | "ptrace_event_pid"
            | "wait_for_completion_state"
            | "task_active_pid_ns"
            | "pid_nr_ns"
            | "put_pid"
            | "_raw_spin_lock"
            | "_raw_spin_unlock"
            | "call_rcu"
            | "ptrace_notify",
            args,
            _,
        ) if caller == "kernel_clone" => {
            format!(
                "loader.process_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        (_, args, _)
            if matches!(
                (caller, callee),
                (
                    "kernel_wait4",
                    "find_get_pid" | "get_task_pid" | "do_wait" | "put_pid"
                ) | (
                    "kernel_waitid_prepare",
                    "find_get_pid" | "get_task_pid" | "pidfd_get_pid"
                ) | ("__arm64_sys_waitid", "do_wait" | "put_pid")
            ) =>
        {
            format!(
                "loader.process_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        (
            "find_task_by_vpid"
            | "_raw_spin_lock"
            | "_raw_spin_unlock"
            | "_raw_read_lock"
            | "_raw_read_unlock"
            | "ns_capable"
            | "preempt_schedule"
            | "refcount_warn_saturate"
            | "call_rcu"
            | "update_rlimit_cpu",
            args,
            _,
        ) => {
            format!("loader.limit_call({callee:?}, &[{}])?", args.join(", "))
        }
        ("wait_for_random_bytes" | "get_random_bytes_user", args, _) => {
            format!(
                "loader.random_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        (
            "futex_wait"
            | "futex_wake"
            | "futex_requeue"
            | "futex_wake_op"
            | "futex_lock_pi"
            | "futex_unlock_pi"
            | "futex_wait_requeue_pi"
            | "ktime_get"
            | "ktime_add_safe",
            args,
            _,
        ) => {
            format!(
                "loader.futex_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        ("__kmalloc_cache_noprof" | "kfree" | "prepend_path" | "prepend", args, _)
            if caller == "__arm64_sys_getcwd" =>
        {
            format!(
                "loader.cwd_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        _ => {
            let unit = UNITS
                .iter()
                .find(|unit| {
                    unit.functions
                        .iter()
                        .any(|spec| spec.name == callee && spec.params.len() == args.len())
                })
                .with_context(|| format!("Unsupported ARM64 syscall call: {callee}"))?;
            let arguments = if args.is_empty() {
                String::new()
            } else {
                format!(", {}", args.join(", "))
            };
            format!(
                "super::{}::{callee}(memory, symbols, loader{arguments})?",
                unit.name
            )
        }
    };
    match &call.result {
        Some(result) => writeln!(output, "                {result} = {expression};")?,
        None => writeln!(output, "                {expression};")?,
    }
    // Linux blocks inside do_wait. Our scheduler retries the syscall from
    // entry, so a suspended wait must not reach the user-space copyout yet.
    if callee == "do_wait" {
        writeln!(
            output,
            "                if loader.waiting {{ return Ok(0); }}"
        )?;
    }
    Ok(())
}
