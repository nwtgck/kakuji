use super::*;

#[test]
fn pending_records_are_whole_padded_and_coalesced() -> Result<(), i32> {
    let hub = Notifications::default();
    let watch = hub.create(true)?;
    let wd = watch.add(1, CREATE | DELETE)?;
    for mask in [CREATE, CREATE, DELETE] {
        hub.send(1, mask, 0, b"item", false);
    }
    assert_eq!(watch.bytes(), 64);
    assert_eq!(watch.read(31), Err(22));
    let event = watch.read(63)?;
    assert_eq!(event.len(), 32);
    assert_eq!(event[..4], wd.to_le_bytes());
    assert_eq!(event[4..8], CREATE.to_le_bytes());
    assert_eq!(event[12..16], 16u32.to_le_bytes());
    assert_eq!(&event[16..20], b"item");
    assert_eq!(event[20..], [0; 12]);
    assert_eq!(watch.read(32)?[4..8], DELETE.to_le_bytes());
    assert_eq!(watch.read(32), Err(11));
    Ok(())
}

#[test]
fn watch_updates_and_removal_are_per_open_description() -> Result<(), i32> {
    let hub = Notifications::default();
    let a = hub.create(true)?;
    let b = hub.create(true)?;
    let wd = a.add(8, OPEN)?;
    b.add(8, OPEN | EXCL_UNLINK)?;
    assert_eq!(a.add(8, MASK_CREATE | MODIFY), Err(17));
    assert_eq!(a.add(8, MASK_ADD | DELETE | ONESHOT)?, wd);
    hub.send(8, OPEN, 0, b"gone", true);
    assert_eq!(b.bytes(), 0);
    assert_eq!(a.read(32)?[4..8], OPEN.to_le_bytes());
    assert_eq!(a.read(16)?[4..8], IGNORED.to_le_bytes());
    assert_eq!(a.remove(wd), Err(22));
    hub.send(8, DELETE_SELF, 0, b"", false);
    assert_eq!(b.read(16)?[4..8], IGNORED.to_le_bytes());
    assert!(!hub.active());
    Ok(())
}

#[test]
fn overflow_is_reported_once_and_space_is_reusable() -> Result<(), i32> {
    let hub = Notifications::default();
    let instance = hub.create(false)?;
    instance.add(1, CREATE)?;
    for n in 0..5000u32 {
        hub.send(1, CREATE, 0, &n.to_le_bytes(), false);
    }
    assert_eq!(instance.bytes(), MAX_QUEUE_BYTES + HEADER);
    let records = instance.read(u64::MAX)?;
    assert_eq!(
        &records[MAX_QUEUE_BYTES..MAX_QUEUE_BYTES + 4],
        &u32::MAX.to_le_bytes()
    );
    assert_eq!(
        &records[MAX_QUEUE_BYTES + 4..MAX_QUEUE_BYTES + 8],
        &OVERFLOW.to_le_bytes()
    );
    hub.send(1, CREATE, 0, b"next", false);
    assert_eq!(instance.bytes(), 32);
    drop(instance);
    assert!(!hub.active());
    Ok(())
}

#[test]
fn guest_limits_are_independent_and_released_on_last_close() -> Result<(), i32> {
    let hub = Notifications::default();
    let mut instances = (0..MAX_INSTANCES)
        .map(|_| hub.create(false))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(matches!(hub.create(false), Err(24)));
    for i in 0..MAX_WATCHES {
        instances[0].add(i as u64, MODIFY)?;
    }
    assert_eq!(instances[1].add(1, OPEN), Err(28));
    let other = Notifications::default();
    let separate = other.create(true)?;
    separate.add(1, MODIFY)?;
    hub.send(1, MODIFY, 0, &[], false);
    assert_eq!(separate.bytes(), 0);
    instances.remove(0);
    hub.create(false)?.add(1, MODIFY)?;
    assert!(!hub.active());
    Ok(())
}
