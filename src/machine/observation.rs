//! Optional observation of the virtual CPU and console. No Linux decisions
//! depend on these readings. In particular, never walk a guest mapping mutably.
use super::{ALIGNMENT_FAULT, Access, Interpreter};
#[cfg(unix)]
use crate::control::bridge::EventChannel;
use crate::guest::diagnostic::JsonLines;
use crate::machine::console::Console;
use serde_json::json;
use std::fs::File;
use std::time::{Duration, Instant};

// The generated Linux layout supplies constants. Keep diagnostic writers and
// control channels out of its imports, and export only the data we consume.
mod layout {
    #![no_implicit_prelude]

    use ::core::prelude::rust_2024::*;
    include!(crate::artifacts::artifact_path!("observation.rs"));

    pub(super) const TASK_PID: u64 = PID;
    pub(super) const TASK_TGID: u64 = TGID;
    pub(super) const PT_REGS_SIZE: u64 = REGS_SIZE;
    pub(super) const PT_REGS_SYSCALL_NO: u64 = SYSCALL_NO;
    pub(super) const PT_REGS_ORIG_X0: u64 = ORIG_X0;
    pub(super) const PER_CPU_ENTRY_TASK: u64 = ENTRY_TASK;
    pub(super) const SYSCALL_NAMES: &[Option<&str>] = SYSCALLS;
}

pub(in crate::machine) struct Diagnostics {
    events: Option<JsonLines>,
    #[cfg(unix)]
    network: Option<File>,
    #[cfg(unix)]
    control: Option<EventChannel>,
    profile: Option<Box<Profile>>,
}

impl Diagnostics {
    #[cfg(unix)]
    pub(in crate::machine) fn new(
        events: Option<(File, crate::host::process::WorkerReady)>,
        profile: Option<File>,
        tty: bool,
        control: Option<File>,
        network: Option<File>,
    ) -> Self {
        let control = control.map(EventChannel::new);
        let start = (events.is_some() || profile.is_some() || control.is_some()).then(Instant::now);
        Self {
            events: start
                .filter(|_| events.is_some() || control.is_some())
                .map(|start| {
                    JsonLines::events(
                        events,
                        control.as_ref().map(|channel| channel.observer.clone()),
                        start,
                    )
                }),
            control,
            network,
            profile: profile
                .zip(start)
                .map(|(file, start)| Box::new(Profile::new(file, start, tty))),
        }
    }

    #[cfg(windows)]
    pub(in crate::machine) fn local(events: Option<File>, profile: Option<File>) -> Self {
        let start = Instant::now();
        Self {
            events: events.map(|file| JsonLines::new(file, "event log", start)),
            profile: profile.map(|file| Box::new(Profile::new(file, start, false))),
        }
    }

    #[cfg(unix)]
    pub(in crate::machine) fn profiling(&self) -> bool {
        self.profile.is_some()
    }

    #[cfg(host_hvf)]
    pub(in crate::machine) fn selected_cpu(&self, cpu: &'static str) {
        if let Some(log) = &self.events {
            log.record_local(|| {
                json!({
                    "event": "host.cpu", "elapsed_us": log.start.elapsed().as_micros(),
                    "pid": null, "tid": null, "cpu": cpu,
                })
            });
        }
    }

    pub(in crate::machine) fn enabled(&self) -> bool {
        // Network-only subscriptions are serviced at I/O boundaries. They
        // must not turn on per-instruction CPU observation.
        self.events.as_ref().is_some_and(|log| {
            log.enabled_for("syscall.unsupported") || log.enabled_for("cpu.exception")
        }) || self.profile.is_some()
    }

    #[cfg(unix)]
    pub(super) fn poll_control(&self) -> Option<rustix::event::PollFd<'_>> {
        self.control.as_ref().map(EventChannel::poll_fd)
    }

    #[cfg(unix)]
    pub(in crate::machine) fn service_control(&mut self) -> bool {
        if let (Some(source), Some(log)) = (&self.network, &self.events)
            && log.enabled_for("network.denied")
        {
            crate::host::egress::record_denials(source, log);
        }
        let Some(channel) = &mut self.control else {
            return false;
        };
        if channel.service().is_err() {
            // A lost event stream must never interrupt execution or the file log.
            channel.observer.disconnect();
            self.control = None;
        }
        true
    }

    pub(super) fn ready(&mut self) {
        if let Some(p) = &mut self.profile {
            p.setup = p.log.start.elapsed();
            p.log
                .record(json!({"event":"profile.ready","elapsed_us":p.setup.as_micros()}));
            p.since = Instant::now();
        }
    }

    pub(super) fn steps(&mut self, cpu: &Interpreter, user: bool, count: u64) {
        if let Some(p) = &mut self.profile {
            p.steps(cpu, user, count);
        }
        if user == cpu.sys.user {
            return;
        }
        let Some(log) = &self.events else { return };
        // Only publish guest events after validating the image, even if
        // a future initramfs reaches user space before probing virtio.
        #[cfg(unix)]
        if cpu.pending.is_some() {
            return;
        }
        if user {
            if cpu.regs.pc == cpu.sys.vbar.wrapping_add(0x400) && log.enabled_for("cpu.exception") {
                record_exception(cpu, log);
            }
        } else if let Some(event) = unsupported(cpu, log) {
            log.record(event);
        }
    }

    pub(super) fn before_poll(&mut self, console: &Console) {
        if let Some(p) = &mut self.profile {
            p.charge();
            let (input, outputs) = console.stream_positions();
            p.inputs = input;
            if outputs.is_some_and(|positions| positions != p.outputs) && p.await_output {
                let now = p.log.start.elapsed().as_micros();
                p.stream("stdio.output", now, p.input_us.map(|i| now - i));
                p.await_output = false;
            }
            p.outputs = outputs.unwrap_or_default();
            p.since = Instant::now();
        }
    }

    pub(super) fn after_poll(&mut self, console: &Console, wait: bool) {
        if let Some(p) = &mut self.profile {
            if wait {
                p.idle += p.since.elapsed();
            }
            let input = console.stream_positions().0;
            // Only poll can deliver new input. Ignore queue resets between polls.
            if p.inputs != input {
                let now = p.log.start.elapsed().as_micros();
                p.stream("stdio.input", now, None);
                p.input_us = Some(now);
                p.await_output = true;
            }
            if p.last_sample.elapsed() >= Duration::from_secs(1) {
                p.report("profile.sample", None);
            }
            p.since = Instant::now();
        }
    }

    pub(in crate::machine) fn finish(&mut self, exit: Option<u8>) {
        if let Some(p) = &mut self.profile {
            p.report("profile.finish", exit);
        }
    }
}

// A sleeping syscall can resume after many other threads. Read the returning
// task's own pt_regs and per-CPU entry pointer, never the most recent SVC.
fn unsupported(cpu: &Interpreter, log: &JsonLines) -> Option<serde_json::Value> {
    // Linux arm64 return values, independent of the host's errno numbers.
    const ENOSYS: i64 = -38;
    const ENOPROTOOPT: i64 = -92;
    const EAFNOSUPPORT: i64 = -97;
    let result = cpu.regs.x[0] as i64;
    let event = match result {
        ENOSYS => "syscall.unsupported",
        EAFNOSUPPORT => "socket.unsupported_family",
        ENOPROTOOPT => "socket.unsupported_option",
        _ => return None,
    };
    if !log.enabled_for(event) {
        return None;
    }
    let regs = cpu.sys.sp_el1.checked_sub(layout::PT_REGS_SIZE)?;
    let syscall = regs.checked_add(layout::PT_REGS_SYSCALL_NO)?;
    let nr = u32::from_le_bytes(cpu.inspect_as(syscall, Access::Read, false)?);
    if nr == u32::MAX {
        // NO_SYSCALL on interrupt and fault returns.
        return None;
    }
    let name = layout::SYSCALL_NAMES.get(nr as usize).copied().flatten();
    let (pid, tid) = current_task(cpu)?;
    let elapsed = log.start.elapsed().as_micros();
    match (result, name) {
        (ENOSYS, _) => Some(json!({
            "event":event, "elapsed_us":elapsed, "pid":pid, "tid":tid,
            "number":nr, "name":name, "errno":"ENOSYS",
        })),
        (EAFNOSUPPORT, Some("socket")) => {
            // Linux replaced x0 with the result, but restored x1 and x2.
            let orig_x0 = regs.checked_add(layout::PT_REGS_ORIG_X0)?;
            let family = u64::from_le_bytes(cpu.inspect_as(orig_x0, Access::Read, false)?) as i32;
            Some(json!({
                "event":event, "elapsed_us":elapsed, "pid":pid, "tid":tid,
                "family":family, "socket_type":cpu.regs.x[1] as i32,
                "protocol":cpu.regs.x[2] as i32, "errno":"EAFNOSUPPORT",
            }))
        }
        (ENOPROTOOPT, Some("getsockopt" | "setsockopt")) => {
            // Neither the descriptor nor the option level identifies the
            // socket protocol. Never follow the caller's option buffer.
            Some(json!({
                "event":event, "elapsed_us":elapsed, "pid":pid, "tid":tid,
                "name":name, "level":cpu.regs.x[1] as i32, "option":cpu.regs.x[2] as i32,
                "errno":"ENOPROTOOPT",
            }))
        }
        _ => None,
    }
}

fn current_task(cpu: &Interpreter) -> Option<(u32, u32)> {
    let read32 = |va: u64| {
        cpu.inspect_as(va, Access::Read, false)
            .map(u32::from_le_bytes)
    };
    let entry = layout::PER_CPU_ENTRY_TASK.wrapping_add(cpu.sys.tpidr);
    let task = u64::from_le_bytes(cpu.inspect_as(entry, Access::Read, false)?);
    let tid = read32(task.checked_add(layout::TASK_PID)?)?;
    let pid = read32(task.checked_add(layout::TASK_TGID)?)?;
    (pid > 0 && tid > 0).then_some((pid, tid))
}

// Observe the hardware exception before Linux handles it. Other data and
// instruction aborts include ordinary demand paging and copy-on-write.
fn record_exception(cpu: &Interpreter, log: &JsonLines) {
    let esr = cpu.sys.esr;
    let (kind, access) = match esr >> 26 {
        0 => ("undefined_instruction", None),
        0x3c => ("breakpoint", None),
        0x22 => ("pc_alignment", Some("execute")),
        0x24 if esr & 0x3f == u64::from(ALIGNMENT_FAULT) => {
            let access = if esr & (1 << 6) != 0 { "write" } else { "read" };
            ("data_alignment", Some(access))
        }
        _ => return,
    };
    let Some((pid, tid)) = current_task(cpu) else {
        return;
    };
    let pc = cpu.sys.elr;
    let instruction = if pc & 3 == 0 {
        cpu.inspect_as(pc, Access::Execute, true)
            .map(|bytes| format!("{:#010x}", u32::from_le_bytes(bytes)))
    } else {
        None
    };
    log.record(json!({
        "event":"cpu.exception", "elapsed_us":log.start.elapsed().as_micros(),
        "pid":pid, "tid":tid, "kind":kind, "pc":format!("{pc:#x}"),
        "instruction":instruction, "access":access,
        "address":access.map(|_| format!("{:#x}", cpu.sys.far)),
    }));
}

#[derive(Default, Clone)]
struct Calls {
    count: u64,
    duration: Duration,
}

enum Mode {
    User,
    Kernel,
    Abort,
    Syscall(usize),
}

struct Profile {
    log: JsonLines,
    since: Instant,
    last_sample: Instant,
    setup: Duration,
    idle: Duration,
    user: Duration,
    kernel: Duration,
    abort: Duration,
    syscall: Duration,
    mode: Mode,
    steps: u64,
    user_steps: u64,
    faults: u64,
    calls: Vec<Calls>,
    inputs: u16,
    outputs: [u16; 3],
    input_us: Option<u128>,
    await_output: bool,
}

impl Profile {
    fn new(file: File, start: Instant, tty: bool) -> Self {
        let log = JsonLines::new(file, "profile", start);
        log.record(json!({"event":"profile.start","elapsed_us":0,"tty":tty}));
        Self {
            log,
            since: start,
            last_sample: start,
            setup: Duration::ZERO,
            idle: Duration::ZERO,
            user: Duration::ZERO,
            kernel: Duration::ZERO,
            abort: Duration::ZERO,
            syscall: Duration::ZERO,
            mode: Mode::Kernel,
            steps: 0,
            user_steps: 0,
            faults: 0,
            calls: vec![Calls::default(); layout::SYSCALL_NAMES.len() + 1],
            inputs: 0,
            outputs: [0; 3],
            input_us: None,
            await_output: true,
        }
    }

    // Time between exception entry and the next EL0 return is CPU attribution,
    // not the latency of a specific task. Scheduling may change the task.
    fn charge(&mut self) {
        let now = Instant::now();
        let delta = now - self.since;
        self.since = now;
        match self.mode {
            Mode::User => self.user += delta,
            Mode::Kernel => self.kernel += delta,
            Mode::Abort => self.abort += delta,
            Mode::Syscall(i) => {
                self.syscall += delta;
                self.calls[i].duration += delta;
            }
        }
    }

    fn steps(&mut self, cpu: &Interpreter, user: bool, count: u64) {
        self.steps += count;
        if user {
            self.user_steps += count;
        }
        if user == cpu.sys.user {
            return;
        }
        self.charge();
        self.mode = if cpu.sys.user {
            Mode::User
        } else if cpu.regs.pc != cpu.sys.vbar.wrapping_add(0x400) {
            Mode::Kernel
        } else {
            match cpu.sys.esr >> 26 {
                0x15 => {
                    let nr = cpu.regs.x[8] as u32 as usize;
                    let index = nr.min(layout::SYSCALL_NAMES.len());
                    self.calls[index].count += 1;
                    Mode::Syscall(index)
                }
                0x20 | 0x24 => {
                    self.faults += 1;
                    Mode::Abort
                }
                _ => Mode::Kernel,
            }
        };
    }

    fn stream(&self, event: &str, now: u128, since_input: Option<u128>) {
        self.log.record(json!({
            "event":event, "elapsed_us":now, "since_input_us":since_input,
            "user_us":self.user.as_micros(),
            "kernel_us":(self.kernel+self.abort+self.syscall).as_micros(),
            "page_faults":self.faults, "page_fault_us":self.abort.as_micros(),
            "syscall_us":self.syscall.as_micros(), "idle_us":self.idle.as_micros(),
        }));
    }

    fn report(&mut self, event: &str, exit: Option<u8>) {
        self.last_sample = Instant::now();
        let elapsed = self.last_sample - self.log.start;
        let cpu = self.user + self.kernel + self.abort;
        let other = elapsed.saturating_sub(self.setup + cpu + self.syscall + self.idle);
        let calls: Vec<_> = self
            .calls
            .iter()
            .enumerate()
            .filter(|(_, c)| c.count != 0)
            .map(|(i, c)| {
                json!({
                    "number":(i < layout::SYSCALL_NAMES.len()).then_some(i), "name":layout::SYSCALL_NAMES.get(i),
                    "calls":c.count, "time_us":c.duration.as_micros(),
                })
            })
            .collect();
        self.log.record(json!({
            "event":event, "elapsed_us":elapsed.as_micros(), "exit_code":exit,
            "setup_us":self.setup.as_micros(), "cpu_us":cpu.as_micros(),
            "user_us":self.user.as_micros(), "kernel_us":(self.kernel+self.abort+self.syscall).as_micros(),
            "syscall_us":self.syscall.as_micros(), "page_fault_us":self.abort.as_micros(),
            "idle_us":self.idle.as_micros(), "other_us":other.as_micros(),
            "instructions":self.steps, "user_instructions":self.user_steps,
            "page_faults":self.faults, "syscalls":calls,
        }));
    }
}

#[cfg(unix)]
#[test]
fn control_switches_observation_only_after_explicit_subscription() -> std::io::Result<()> {
    use std::io::{Read as _, Write as _};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    let mut plain = Diagnostics::new(None, None, false, None, None);
    assert!(!plain.enabled() && !plain.service_control());
    assert!(plain.poll_control().is_none());
    let (mut controller, worker) = UnixStream::pair()?;
    worker.set_nonblocking(true)?;
    controller.set_read_timeout(Some(Duration::from_secs(1)))?;
    let mut diagnostics = Diagnostics::new(
        None,
        None,
        false,
        Some(File::from(OwnedFd::from(worker))),
        None,
    );
    assert!(!diagnostics.enabled());
    assert!(diagnostics.service_control());
    assert!(!diagnostics.enabled());
    for (generation, mask) in [(1u64, 1), (2, 0), (3, 2), (4, 3), (5, 4), (6, 0), (7, 7)] {
        // One framed filter change, followed by its reliable acknowledgement.
        controller.write_all(&[10, 0, 9])?;
        controller.write_all(&generation.to_le_bytes())?;
        controller.write_all(&[mask])?;
        assert!(diagnostics.service_control());
        // A network-only filter keeps the CPU observation loop disabled.
        assert_eq!(diagnostics.enabled(), mask & 5 != 0);
        let log = diagnostics.events.as_ref().unwrap();
        assert_eq!(log.enabled_for("network.denied"), mask & 2 != 0);
        assert!(!log.enabled_for("socket.unsupported_family"));
        assert!(!log.enabled_for("socket.unsupported_option"));
        let mut ack = [0; 11];
        controller.read_exact(&mut ack)?;
        assert_eq!(&ack[..3], &[9, 0, 12]);
        assert_eq!(&ack[3..], &generation.to_le_bytes());
    }
    drop(controller);
    assert!(diagnostics.service_control());
    assert!(!diagnostics.enabled() && diagnostics.poll_control().is_none());
    Ok(())
}
