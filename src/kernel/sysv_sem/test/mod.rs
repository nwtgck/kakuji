use super::*;

const ROOT: FileIdentity<'static> = FileIdentity::ROOT;

fn op(index: u16, delta: i16, flags: u16) -> Op {
    Op {
        index,
        delta,
        flags,
    }
}

#[test]
fn batches_commit_together_and_undo_only_after_the_last_sharing_task_exits() {
    let sets = RefCell::new(Sets::default());
    let storage = Rc::<Storage>::default();
    let id = sets.borrow_mut().get(0, 2, 0o600, ROOT, &storage).unwrap();
    let parent = Owner::new(&sets, 2);
    let child = parent.share(3);
    {
        let mut sets = sets.borrow_mut();
        let set = sets.lookup(id).unwrap();
        set.set(0, 3, 2).unwrap();
        let failed = Box::new([op(0, -1, SEM_UNDO), op(1, -1, IPC_NOWAIT as u16)]);
        assert!(matches!(
            set.operate(failed, 2, Some(parent.id()), None, ROOT),
            Err(11)
        ));
        assert_eq!(set.get(0, false), Ok(3));
        let accepted = Box::new([op(0, -2, SEM_UNDO), op(0, 1, SEM_UNDO), op(1, 1, SEM_UNDO)]);
        assert!(
            set.operate(accepted, 2, Some(parent.id()), None, ROOT)
                .unwrap()
                .is_none()
        );
        set.set(1, 5, 3).unwrap();
    }
    drop(parent);
    assert_eq!(sets.borrow_mut().lookup(id).unwrap().get(0, false), Ok(2));
    drop(child);
    {
        let mut sets = sets.borrow_mut();
        let set = sets.lookup(id).unwrap();
        assert_eq!(set.get(0, false), Ok(3));
        assert_eq!(set.get(0, true), Ok(3));
        assert_eq!(set.get(1, false), Ok(5));
    }
    sets.borrow_mut().remove(id, 0).unwrap();
    assert_eq!(storage.used(), 0);
}

#[test]
fn waiting_batches_commit_before_the_waker_can_consume_the_value() {
    let mut sets = Sets::default();
    let storage = Rc::<Storage>::default();
    let id = sets.get(0, 2, 0o600, ROOT, &storage).unwrap();
    let set = sets.lookup(id).unwrap();
    let mut wait = |pid| {
        set.operate(
            Box::new([op(0, -1, 0), op(1, -1, 0)]),
            pid,
            None,
            None,
            ROOT,
        )
        .unwrap()
        .unwrap()
    };
    let cancelled = wait(1);
    let first = wait(2);
    let second = wait(3);
    drop(cancelled);
    assert_eq!(set.waiting(0, false), Ok(2));
    set.set(0, 1, 4).unwrap();
    assert_eq!(set.get(0, false), Ok(1));
    assert_eq!(set.waiting(1, false), Ok(2));
    set.set(1, 1, 4).unwrap();
    assert_eq!(first.result(), Some(Ok(())));
    assert_eq!(second.result(), None);
    assert_eq!(set.get(0, false), Ok(0));
    assert_eq!(set.get(0, true), Ok(2));
    assert_eq!(set.waiting(0, false), Ok(1));
    sets.remove(id, 0).unwrap();
    assert_eq!(second.result(), Some(Err(43)));
    drop((first, second));
    assert_eq!(storage.used(), 0);
}

#[test]
fn ids_and_storage_are_scoped_to_a_guest() {
    let mut sets = Sets::default();
    let budget = crate::guest::memory_budget::MemoryBudget::new(32 * 4096);
    let storage = Rc::new(Storage::new(budget.clone()));
    let id = sets
        .get(321, 2, IPC_CREATE | 0o600, ROOT, &storage)
        .unwrap();
    assert_eq!(Sets::default().get(321, 0, 0, ROOT, &storage), Err(2));
    assert_eq!(sets.get(0, MAX_PER_SET, 0, ROOT, &storage), Err(12));
    assert_eq!(sets.get(0, MAX_PER_SET + 1, 0, ROOT, &storage), Err(22));
    let (_, info) = sets.info(true);
    assert_eq!(info[28..32], 1_u32.to_le_bytes());
    assert_eq!(info[36..40], 2_u32.to_le_bytes());
    sets.remove(id, 0).unwrap();
    assert_eq!(budget.used(), 0);
    sets.next = MAX_SETS as u32;
    let fresh = sets
        .get(321, 2, IPC_CREATE | 0o600, ROOT, &storage)
        .unwrap();
    assert_ne!(fresh, id);
    assert!(matches!(sets.lookup(id), Err(22)));
    assert_eq!(sets.stat(id, true, true, ROOT).unwrap().0, fresh);
}

#[test]
fn deadlines_do_not_consume_values_after_expiry() {
    let mut sets = Sets::default();
    let storage = Rc::<Storage>::default();
    let id = sets.get(0, 1, 0o600, ROOT, &storage).unwrap();
    let set = sets.lookup(id).unwrap();
    let ops = || Box::new([op(0, -1, 0)]);
    assert!(matches!(
        set.operate(ops(), 1, None, Some(Instant::now()), ROOT),
        Err(11)
    ));
    assert_eq!(set.waiting(0, false), Ok(0));
    set.set(0, 1, 1).unwrap();
    assert!(
        set.operate(ops(), 1, None, Some(Instant::now()), ROOT)
            .unwrap()
            .is_none()
    );
    assert_eq!(set.get(0, false), Ok(0));
}
