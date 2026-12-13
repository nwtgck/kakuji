//! Process-owned POSIX timers and their reserved pending signals.
use std::collections::BTreeMap;
use std::time::Instant;

use super::{
    EAGAIN, JobControl, PendingSignal, ProcessGroup, SignalInfo, SignalOrigin, signal_bit,
};
use crate::kernel::timer::IntervalTimer;

#[derive(Clone, Copy)]
pub(in crate::kernel) struct Notification {
    // Zero selects the shared process queue.
    pub(in crate::kernel) tid: u64,
    pub(in crate::kernel) number: u8,
    // A null sigevent supplies the timer ID as its value.
    pub(in crate::kernel) value: Option<u64>,
}

#[derive(Clone, Copy)]
enum Expiration {
    Idle,
    Pending(u64),
    // Linux retains ignored periodic timers without issuing more wakeups.
    Ignored(u64),
}

pub(in crate::kernel) struct Timer {
    pub(in crate::kernel) clock: u64,
    notify: Option<Notification>,
    schedule: IntervalTimer,
    expiration: Expiration,
    pub(in crate::kernel) overrun: u32,
}

impl Timer {
    pub(in crate::kernel) fn value(&self, now: Instant) -> [u8; 32] {
        // SIGEV_NONE and timers awaiting delivery do not wake the scheduler.
        // Query a copy so a read cannot consume any of their expirations.
        let mut timer = self.schedule;
        timer.expire(now);
        timer.itimerspec(now)
    }

    fn discard(&mut self, ignored: bool) {
        self.expiration = match self.expiration {
            Expiration::Pending(ticks) | Expiration::Ignored(ticks)
                if ignored && !self.schedule.interval.is_zero() =>
            {
                Expiration::Ignored(ticks)
            }
            _ => Expiration::Idle,
        };
    }

    fn deliver(&mut self, now: Instant) -> u32 {
        let Expiration::Pending(ticks) = self.expiration else {
            return 0;
        };
        self.expiration = Expiration::Idle;
        let ticks = ticks.saturating_add(self.schedule.expire(now));
        self.overrun = ticks.saturating_sub(1).min(i32::MAX as u64) as u32;
        self.overrun
    }
}

#[derive(Default)]
pub(super) struct PosixTimers {
    entries: BTreeMap<u32, Timer>,
    next_id: u32,
    deadline: Option<Instant>,
}

impl PosixTimers {
    pub(super) fn len(&self) -> u64 {
        self.entries.len() as u64
    }

    fn reschedule(&mut self) {
        self.deadline = self
            .entries
            .values()
            .filter(|t| t.notify.is_some() && matches!(t.expiration, Expiration::Idle))
            .filter_map(|t| t.schedule.deadline)
            .min();
    }

    pub(super) fn discard(&mut self, mask: u64, ignored: bool) {
        for timer in self.entries.values_mut() {
            if timer
                .notify
                .is_some_and(|n| signal_bit(n.number) & mask != 0)
            {
                timer.discard(ignored);
            }
        }
        self.reschedule();
    }

    pub(super) fn drop_thread(&mut self, tid: u64) {
        for timer in self.entries.values_mut() {
            if timer.notify.is_some_and(|n| n.tid == tid) {
                timer.notify = None;
                timer.expiration = Expiration::Idle;
            }
        }
        self.reschedule();
    }
}

impl PendingSignal {
    // Reprogramming a timer invalidates only its own signal. Other timers
    // may target the same signal number, including standard signals.
    fn remove_timer(&mut self, id: Option<u32>) -> bool {
        let keep = |info: &SignalInfo| {
            !matches!(info.origin, SignalOrigin::Timer { id: queued, .. }
                if id.is_none_or(|id| id == queued))
        };
        self.more.retain(keep);
        if !keep(&self.first) {
            let Some(next) = self.more.pop_front() else {
                return false;
            };
            self.first = next;
        }
        true
    }
}

impl ProcessGroup {
    pub(super) fn clear_timers(&mut self) {
        if !self.timers.entries.is_empty() {
            self.pending.retain(|_, q| q.remove_timer(None));
            self.timers = PosixTimers::default();
        }
    }

    fn queue_expiration(&mut self, id: u32, ticks: u64) {
        let Some(timer) = self.timers.entries.get_mut(&id) else {
            return;
        };
        let Some(notify) = timer.notify else { return };
        timer.expiration = Expiration::Pending(ticks);
        let info = SignalInfo {
            number: notify.number,
            code: -2, // SI_TIMER
            origin: SignalOrigin::Timer {
                id,
                overrun: 0,
                value: notify.value.unwrap_or(u64::from(id)),
            },
        };
        self.queue_for(notify.tid, info, true);
    }
}

impl JobControl {
    pub(in crate::kernel) fn create_timer(
        &mut self,
        pid: u64,
        clock: u64,
        notify: Option<Notification>,
    ) -> Result<u32, i32> {
        if self.queue_full(pid) {
            return Err(EAGAIN);
        }
        let timers = &mut self.processes.get_mut(&pid).ok_or(EAGAIN)?.timers;
        let id = loop {
            let id = timers.next_id;
            timers.next_id = id.wrapping_add(1) & i32::MAX as u32;
            if !timers.entries.contains_key(&id) {
                break id;
            }
        };
        timers.entries.insert(
            id,
            Timer {
                clock,
                notify,
                schedule: IntervalTimer::default(),
                expiration: Expiration::Idle,
                overrun: 0,
            },
        );
        Ok(id)
    }

    pub(in crate::kernel) fn timer(&self, pid: u64, id: u32) -> Option<&Timer> {
        self.processes.get(&pid)?.timers.entries.get(&id)
    }

    pub(in crate::kernel) fn delete_timer(&mut self, pid: u64, id: u32) -> Option<bool> {
        let p = self.processes.get_mut(&pid)?;
        if matches!(
            p.timers.entries.remove(&id)?.expiration,
            Expiration::Pending(_)
        ) {
            p.pending.retain(|_, q| q.remove_timer(Some(id)));
        }
        p.timers.reschedule();
        Some(!p.timers.entries.is_empty())
    }

    pub(in crate::kernel) fn set_timer(
        &mut self,
        pid: u64,
        id: u32,
        schedule: IntervalTimer,
        ticks: u64,
    ) {
        let Some(p) = self.processes.get_mut(&pid) else {
            return;
        };
        let Some(t) = p.timers.entries.get_mut(&id) else {
            return;
        };
        if matches!(t.expiration, Expiration::Pending(_)) {
            p.pending.retain(|_, q| q.remove_timer(Some(id)));
        }
        t.schedule = schedule;
        t.expiration = Expiration::Idle;
        t.overrun = 0;
        if ticks != 0 {
            p.queue_expiration(id, ticks);
        }
        p.timers.reschedule();
    }

    pub(in crate::kernel) fn finish_timer_signal(
        &mut self,
        pid: u64,
        info: &mut SignalInfo,
        ignored: bool,
    ) {
        let SignalOrigin::Timer {
            id,
            ref mut overrun,
            ..
        } = info.origin
        else {
            return;
        };
        let Some(p) = self.processes.get_mut(&pid) else {
            return;
        };
        let Some(t) = p.timers.entries.get_mut(&id) else {
            return;
        };
        if ignored {
            t.discard(true);
        } else {
            *overrun = t.deliver(Instant::now());
        }
        p.timers.reschedule();
    }

    pub(in crate::kernel) fn resume_timer_signals(&mut self, pid: u64, number: u8) {
        let Some(p) = self.processes.get_mut(&pid) else {
            return;
        };
        let ignored: Vec<_> = p
            .timers
            .entries
            .iter()
            .filter_map(|(&id, t)| {
                let Expiration::Ignored(ticks) = t.expiration else {
                    return None;
                };
                (t.notify?.number == number).then_some((id, ticks))
            })
            .collect();
        for (id, ticks) in ignored {
            p.queue_expiration(id, ticks);
        }
    }

    pub(in crate::kernel) fn timer_deadline(&self, pid: u64) -> Option<Instant> {
        self.processes.get(&pid)?.timers.deadline
    }

    pub(in crate::kernel) fn expire_timers(&mut self, pid: u64, now: Instant) {
        let Some(p) = self.processes.get_mut(&pid) else {
            return;
        };
        if p.timers.deadline.is_none_or(|end| end > now) {
            return;
        }
        // Queue at most one notification per timer. Periodic expirations
        // accumulate until the signal is dequeued by any of the consumers.
        let mut due = Vec::new();
        for (&id, t) in &mut p.timers.entries {
            if t.notify.is_some() && matches!(t.expiration, Expiration::Idle) {
                let ticks = t.schedule.expire(now);
                if ticks != 0 {
                    due.push((id, ticks));
                }
            }
        }
        for (id, ticks) in due {
            p.queue_expiration(id, ticks);
        }
        p.timers.reschedule();
    }
}

#[cfg(test)]
mod test {
    use std::time::Duration;

    use super::*;
    use crate::kernel::credentials::{Ids, TaskCredentials};
    use crate::kernel::job_control::ExitStatus;

    fn notification() -> Notification {
        Notification {
            tid: 0,
            number: 14,
            value: None,
        }
    }

    #[test]
    fn a_pending_periodic_signal_stops_waking_until_delivery() {
        let now = Instant::now();
        let second = Duration::from_secs(1);
        let (schedule, ticks) = IntervalTimer::arm(now, Duration::ZERO, second, second);
        let mut jobs = JobControl::default();
        jobs.start(2, &TaskCredentials::default(), false);
        let id = jobs.create_timer(2, 1, Some(notification())).unwrap();
        jobs.set_timer(2, id, schedule, ticks);
        assert_eq!(jobs.timer_deadline(2), Some(now + second));
        jobs.expire_timers(2, now + second * 5);
        assert_eq!(jobs.timer_deadline(2), None);
        let mask = signal_bit(14);
        jobs.discard_signals(2, mask);
        assert!(!jobs.signals(2, 2).has(mask));
        jobs.resume_timer_signals(2, 14);
        let info = jobs
            .take_pending_signal(2, 2, mask, &mut Default::default())
            .unwrap();
        assert!(matches!(
            info.origin,
            SignalOrigin::Timer { overrun: 4, .. }
        ));
        assert_eq!(jobs.timer_deadline(2), Some(now + second * 6));
        assert!(!jobs.signals(2, 2).has(mask));
    }

    #[test]
    fn rearming_or_deleting_one_timer_keeps_other_queued_signals() {
        let mut jobs = JobControl::default();
        jobs.start(2, &TaskCredentials::default(), false);
        let a = jobs.create_timer(2, 1, Some(notification())).unwrap();
        let b = jobs.create_timer(2, 1, Some(notification())).unwrap();
        let mask = signal_bit(14);
        for delete in [false, true] {
            jobs.set_timer(2, a, IntervalTimer::default(), 1);
            jobs.set_timer(2, b, IntervalTimer::default(), 1);
            if delete {
                assert_eq!(jobs.delete_timer(2, a), Some(true));
            } else {
                jobs.set_timer(2, a, IntervalTimer::default(), 0);
            }
            let info = jobs
                .take_pending_signal(2, 2, mask, &mut Default::default())
                .unwrap();
            assert!(matches!(info.origin, SignalOrigin::Timer {id, value, ..}
                if id == b && value == u64::from(b)));
            assert!(!jobs.signals(2, 2).has(mask));
        }
    }

    #[test]
    fn timer_reservations_follow_the_process_and_real_uid() -> anyhow::Result<()> {
        let mut jobs = JobControl::default();
        let credentials = TaskCredentials {
            user: Ids::all(17),
            ..Default::default()
        };
        jobs.start(2, &credentials, false);
        jobs.update_signal_limits(2, &credentials, 2);
        let id = jobs.create_timer(2, 1, Some(notification())).unwrap();
        jobs.set_timer(2, id, IntervalTimer::default(), 1);
        jobs.fork(2, 3, 17)?;
        assert!(jobs.timer(3, id).is_none());
        let child = jobs.create_timer(3, 1, None).unwrap();
        assert_eq!(jobs.create_timer(2, 1, None), Err(EAGAIN));
        jobs.mark_exited(3, ExitStatus::Exited(0), Default::default())?;
        assert!(jobs.timer(3, child).is_none());
        assert!(jobs.create_timer(2, 1, None).is_ok());
        jobs.exec(2, 2)?;
        assert!(jobs.timer(2, id).is_none());
        assert_eq!(jobs.signals(2, 2).mask(), 0);
        assert!(jobs.create_timer(2, 1, None).is_ok());
        Ok(())
    }
}
