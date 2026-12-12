use std::cell::Cell;
use std::time::Duration;

pub(super) const INTERVAL: Duration = Duration::from_secs(5);

// Linux reports 1, 5 and 15 minute averages. Keep the scheduler's 11-bit
// fractional units until a reader asks for sysinfo or /proc/loadavg.
const ONE: u64 = 1 << 11;
const DECAY: [u64; 3] = [1884, 2014, 2037];

#[derive(Default)]
pub(super) struct LoadAverage(Cell<[u64; 3]>);

impl LoadAverage {
    pub(super) fn sample(&self, running: usize, intervals: u64) {
        let target = running as u64 * ONE;
        let mut loads = self.0.get();
        for (load, decay) in loads.iter_mut().zip(DECAY) {
            // Move towards the sampled queue depth, rounding towards it.
            // Long idle waits converge to zero without a timer wakeup.
            for _ in 0..intervals {
                if *load == target {
                    break;
                }
                let change = (load.abs_diff(target) * (ONE - decay)).div_ceil(ONE);
                if target > *load {
                    *load += change;
                } else {
                    *load -= change;
                }
            }
        }
        self.0.set(loads);
    }

    pub(super) fn sysinfo(&self) -> [u64; 3] {
        self.0.get().map(|value| value << (16 - 11))
    }

    pub(super) fn hundredths(&self) -> [u64; 3] {
        self.0.get().map(|value| (value + ONE / 200) * 100 / ONE)
    }
}

#[test]
fn load_uses_guest_tasks_and_decays_over_idle_intervals() {
    let load = LoadAverage::default();
    load.sample(1, 1);
    assert_eq!(load.hundredths(), [8, 2, 1]);
    assert_eq!(load.sysinfo(), [164 << 5, 34 << 5, 11 << 5]);
    load.sample(2, 10_000);
    assert_eq!(load.hundredths(), [200; 3]);
    load.sample(0, 1);
    assert_eq!(load.sysinfo(), DECAY.map(|decay| decay << 6));
    load.sample(0, u64::MAX);
    assert_eq!(load.hundredths(), [0; 3]);
}
