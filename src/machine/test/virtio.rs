use super::{Memory, Queue, Ram, Transport};

// Split a request at the point where a device is processing its descriptor.
// Linux can change VRING_AVAIL_F_NO_INTERRUPT and recheck used.idx meanwhile.
fn check_notification(mut ram: Ram, mut driver_write: impl FnMut(&mut Ram, u16)) {
    let mut bus = Transport {
        status: 4,
        queues: [Queue {
            size: 1,
            ready: true,
            avail: 0,
            used: 16,
            ..Queue::default()
        }],
        ..Transport::default()
    };
    let mut mem = Memory {
        base: 0,
        data: &mut ram,
    };
    for (seen, before, after, notify) in [(0u16, 1, 0, true), (1, 0, 1, false)] {
        driver_write(mem.data, before);
        mem.data.write(2, &(seen + 1).to_le_bytes()).unwrap();
        let request = bus.pending(&mem, 0).unwrap().unwrap();
        driver_write(mem.data, after);
        assert_eq!(u16::from_le_bytes(mem.read(18).unwrap()), seen);
        bus.finish(&mut mem, 0, request, 0).unwrap();
        assert_eq!(u16::from_le_bytes(mem.read(18).unwrap()), seen + 1);
        assert_eq!(bus.irq, notify);
        bus.irq = false;
    }
}

#[test]
fn completion_uses_current_interrupt_suppression() {
    check_notification(Ram::new(32), |ram, flags| {
        ram.write(0, &flags.to_le_bytes()).unwrap();
    });
}

#[cfg(host_kvm)]
#[test]
fn completion_observes_driver_updates_through_shared_ram() -> std::io::Result<()> {
    use rustix::fs::{MemfdFlags, memfd_create};
    use std::fs::File;
    use std::os::unix::fs::FileExt as _;

    let cpu = File::from(memfd_create("virtqueue", MemfdFlags::CLOEXEC)?);
    cpu.set_len(4096)?;
    check_notification(Ram::shared(cpu.try_clone()?, 4096), |_, flags| {
        cpu.write_all_at(&flags.to_le_bytes(), 0).unwrap();
    });
    Ok(())
}
