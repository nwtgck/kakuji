use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::json;

use crate::guest::diagnostic::JsonLines;

use super::syscall;

const PERIOD: Duration = Duration::from_secs(1);

// Launch selects the specialization once. In the ordinary scheduler the
// compiler can discard timing, stream classification and aggregation together.
pub(crate) trait Observer {
    fn profile(&mut self) -> Option<&mut Profile>;

    #[inline]
    fn page_fault<T>(&mut self, resolve: impl FnOnce() -> T) -> T {
        let Some(profile) = self.profile() else {
            return resolve();
        };
        let start = Instant::now();
        let result = resolve();
        profile.page_fault_time += start.elapsed();
        profile.page_faults += 1;
        result
    }
}

impl Observer for () {
    #[inline(always)]
    fn profile(&mut self) -> Option<&mut Profile> {
        None
    }
}

impl Observer for Profile {
    #[inline(always)]
    fn profile(&mut self) -> Option<&mut Profile> {
        Some(self)
    }
}

#[derive(Default)]
struct Counters {
    calls: u64,
    retries: u64,
    time: Duration,
}

#[derive(Serialize)]
struct Syscall {
    number: Option<u32>,
    name: Option<&'static str>,
    calls: u64,
    retries: u64,
    time_us: u64,
}

fn micros(value: Duration) -> u64 {
    value.as_micros() as u64
}

pub(crate) struct Profile {
    log: JsonLines,
    next: Instant,
    image: Option<Duration>,
    setup: Option<Duration>,
    cpu: Duration,
    instructions: u64,
    parallel_attempts: u64,
    parallel_commits: u64,
    page_faults: u64,
    page_fault_time: Duration,
    idle: Duration,
    syscall: Duration,
    // Only numbers in the Linux table get their own row. Unknown numbers
    // share a bucket so the guest cannot grow this map without bound.
    calls: BTreeMap<Option<u32>, Counters>,
    input: Option<Duration>,
    wrote: bool,
}

impl Profile {
    pub(crate) fn new(log: JsonLines, tty: bool) -> Self {
        let next = log.start + PERIOD;
        log.record(json!({"event": "profile.start", "elapsed_us": 0, "tty": tty}));
        Self {
            log,
            next,
            image: None,
            setup: None,
            cpu: Duration::ZERO,
            instructions: 0,
            parallel_attempts: 0,
            parallel_commits: 0,
            page_faults: 0,
            page_fault_time: Duration::ZERO,
            idle: Duration::ZERO,
            syscall: Duration::ZERO,
            calls: BTreeMap::new(),
            input: None,
            wrote: false,
        }
    }

    pub(crate) fn image_loaded(&mut self) {
        self.image = Some(self.log.start.elapsed());
    }

    pub(super) fn ready(&mut self) {
        let elapsed = self.log.start.elapsed();
        self.setup = Some(elapsed);
        self.log.record(json!({
            "event": "profile.ready", "elapsed_us": micros(elapsed),
            "image_us": self.image.map(micros),
            "boot_us": self.image.map(|image| micros(elapsed) - micros(image)),
        }));
        self.next = Instant::now() + PERIOD;
    }

    pub(super) fn cpu(&mut self, elapsed: Duration, instructions: u64) {
        self.cpu += elapsed;
        self.instructions += instructions;
    }

    pub(super) fn parallel(
        &mut self,
        elapsed: Duration,
        instructions: u64,
        attempts: u64,
        commits: u64,
    ) {
        // Count wall time once for all overlapping work. Discarded attempts
        // consume time but do not retire any guest instructions.
        self.cpu(elapsed, instructions);
        self.parallel_attempts += attempts;
        self.parallel_commits += commits;
    }

    pub(super) fn idle(&mut self, elapsed: Duration) {
        self.idle += elapsed;
    }

    pub(super) fn syscall(&mut self, number: u32, retry: bool, elapsed: Duration) {
        self.syscall += elapsed;
        let key = (number < syscall::table_size()).then_some(number);
        let counter = self.calls.entry(key).or_default();
        counter.calls += u64::from(!retry);
        counter.retries += u64::from(retry);
        counter.time += elapsed;
    }

    // Observe successful guest stream transfers, not PTY traffic echoed by
    // the host line discipline. Never inspect command text or stream data.
    pub(super) fn input(&mut self, pid: u64) {
        let elapsed = self.log.start.elapsed();
        self.input = Some(elapsed);
        self.log
            .record(json!({"event":"stdio.input", "elapsed_us":micros(elapsed), "pid":pid}));
    }

    pub(super) fn output(&mut self, pid: u64) {
        if self.wrote && self.input.is_none() {
            return;
        }
        self.wrote = true;
        let elapsed = self.log.start.elapsed();
        self.log.record(json!({
            "event":"stdio.output", "elapsed_us":micros(elapsed), "pid":pid,
            "since_input_us":self.input.take().map(|input| micros(elapsed) - micros(input)),
        }));
    }

    pub(super) fn deadline(&self) -> Instant {
        self.next
    }

    pub(super) fn sample_if_due(&mut self) {
        if Instant::now() >= self.next {
            self.snapshot("profile.sample", None);
            self.next = Instant::now() + PERIOD;
        }
    }

    pub(crate) fn finish(&self, status: Option<u8>) {
        self.snapshot("profile.finish", status);
    }

    fn snapshot(&self, event: &'static str, status: Option<u8>) {
        let elapsed = self.log.start.elapsed();
        let setup = self.setup.unwrap_or(elapsed);
        let other = elapsed.saturating_sub(setup + self.cpu + self.syscall + self.idle);
        let syscalls: Vec<_> = self
            .calls
            .iter()
            .map(|(&number, counter)| Syscall {
                number,
                name: number.and_then(syscall::short_name),
                calls: counter.calls,
                retries: counter.retries,
                time_us: micros(counter.time),
            })
            .collect();
        self.log.record(json!({
            "event":event, "elapsed_us":micros(elapsed), "exit_code":status,
            "setup_us":micros(setup), "cpu_us":micros(self.cpu),
            "parallel_attempts":self.parallel_attempts, "parallel_commits":self.parallel_commits,
            "instructions":self.instructions, "page_faults":self.page_faults,
            "page_fault_us":micros(self.page_fault_time),
            "syscall_us":micros(self.syscall), "idle_us":micros(self.idle),
            "other_us":micros(other), "syscalls":syscalls,
        }));
    }
}
