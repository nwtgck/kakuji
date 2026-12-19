//! Optional read-only observation of Linux execution. This module never
//! chooses a task or modifies guest registers, RAM or device state.
use super::*;
use std::collections::BTreeMap;

impl Interpreter {
    pub(crate) fn trace(&mut self, symbols: &str, pid_off: u64, limit: u64) -> Stop {
        let mut names = BTreeMap::new();
        for row in symbols.lines() {
            let fields: Vec<_> = row.split_whitespace().collect();
            if fields.len() != 4 {
                continue;
            }
            if let Ok(addr) = u64::from_str_radix(fields[0], 16) {
                names.insert(addr, fields[3]);
            }
        }
        let describe = |pc: u64| {
            let va = if (ENTRY..ENTRY + 0x410000).contains(&pc) {
                pc - ENTRY + LINK
            } else {
                pc
            };
            if let Some((addr, name)) = names.range(..=va).next_back() {
                format!("{pc:#x} {name}+{:#x}", va - addr)
            } else {
                format!("{pc:#x}")
            }
        };
        let mut trace = BTreeMap::new();
        let mut hit = [false; 65536];
        for (&pc, &name) in &names {
            if name.starts_with("__arm64_sys_")
                || matches!(
                    name,
                    "con_init"
                        | "hvc_console_init"
                        | "kernel_power_off"
                        | "do_page_fault"
                        | "start_kernel"
                        | "rest_init"
                        | "kernel_clone"
                        | "cpu_switch_to"
                        | "schedule_tail"
                        | "ret_from_fork"
                        | "kernel_init"
                        | "kthreadd"
                        | "complete"
                        | "wait_for_completion"
                        | "populate_rootfs"
                        | "run_init_process"
                        | "panic"
                        | "do_exit"
                        | "do_one_initcall"
                        | "free_initmem"
                        | "console_on_rootfs"
                        | "wait_for_initramfs"
                        | "kernel_execve"
                        | "__schedule"
                        | "finish_task_switch"
                )
            {
                trace.insert(pc, name);
                hit[((pc >> 2) & 65535) as usize] = true;
            }
        }
        let mut steps = 0u64;
        let mut history = [0; 64];
        let stop = loop {
            if steps >= limit {
                break Stop::Budget;
            }
            let pc = self.regs.pc;
            history[(steps & 63) as usize] = pc;
            if hit[((pc >> 2) & 65535) as usize]
                && let Some(name) = trace.get(&pc)
            {
                let task = self.sys.sp_el0;
                let pid = self
                    .inspect(task.wrapping_add(pid_off), Access::Read)
                    .map_or(u64::MAX, |b| u32::from_le_bytes(b) as u64);
                eprintln!(
                    "event {steps} {name} pid={pid} task={task:x} x0={:x} x1={:x} x19={:x}",
                    self.regs.x[0], self.regs.x[1], self.regs.x[19]
                );
            }
            steps += 1;
            if let Err(e) = self.execute::<true>() {
                break e;
            }
        };
        eprintln!(
            "\nstop {stop} after {} pc {} insn {:08x} lr {} sp {:#x}",
            steps,
            describe(self.regs.pc),
            self.observed_instruction(),
            describe(self.regs.x[30]),
            self.regs.sp
        );
        eprintln!(
            "instructions compiled={} patched={} decoded_kernel={} user={}",
            self.counts[0], self.counts[3], self.counts[1], self.counts[2]
        );
        eprintln!(
            "sctlr={:#x} tcr={:#x} ttbr={:x?} elr={:#x} sp_el0={:#x} daif={:#x}",
            self.sys.sctlr,
            self.sys.tcr,
            self.sys.ttbr,
            self.sys.elr,
            self.sys.sp_el0,
            self.sys.daif
        );
        if let Some(disk) = &self.disk {
            eprintln!("disk reads={} bytes={}", disk.reads, disk.bytes);
        }
        eprintln!("x={:x?}", self.regs.x);
        if steps == 0 || matches!(stop, Stop::PowerOff) {
            return stop;
        }
        for i in 1..=64 {
            let p = history[((steps - 1 + i) & 63) as usize];
            if p != 0
                && (i == 1 || i == 64 || history[((steps + i) & 63) as usize] != p.wrapping_add(4))
            {
                eprintln!("  {}", describe(p));
            }
        }
        stop
    }
}
