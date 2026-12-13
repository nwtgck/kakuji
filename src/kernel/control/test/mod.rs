use super::*;
use std::rc::Rc;

#[test]
fn failed_setup_returns_the_slot_before_and_after_claim() -> anyhow::Result<()> {
    use crate::kernel::{KERNEL_MEMORY, TASK_STRUCT_SIZE, cpu::CpuProbe};

    let rootfs = Rootfs::default();
    let mut memory = vec![0; KERNEL_MEMORY];
    let mut task = None;
    let mut cpu = Some(CpuProbe::rust(KERNEL_MEMORY as u64, rootfs.monotonic));
    let mut slot = Some(Spare::Fresh(&mut task, &mut cpu));
    let mut symbols = Symbols::default();
    // No room beyond the task header. The slot must remain unclaimed.
    assert!(
        Spare::claim(
            &mut slot,
            &mut memory,
            &mut symbols,
            &rootfs,
            0,
            16..16 + TASK_STRUCT_SIZE
        )
        .is_err()
    );
    assert!(slot.is_some());
    let (task, cpu) = Spare::claim(
        &mut slot,
        &mut memory,
        &mut symbols,
        &rootfs,
        0,
        16..KERNEL_MEMORY,
    )?;
    assert!(slot.is_none());
    // Context installation is deliberately attempted before guest exec.
    let Err(failure) = SyscallContext::try_new(task, cpu, &mut memory, &mut symbols) else {
        panic!("Unexpected context for an uninitialized guest");
    };
    assert!(failure.error.to_string().contains("Guest exec must finish"));
    slot = Some(Spare::recycle(failure.task, failure.cpu));
    let (task, _) = Spare::claim(
        &mut slot,
        &mut memory,
        &mut symbols,
        &rootfs,
        0,
        16..KERNEL_MEMORY,
    )?;
    assert!(!task.exec_finalized);
    assert!(slot.is_none());
    Ok(())
}

#[test]
fn primary_waits_for_last_output_acknowledgement() -> anyhow::Result<()> {
    let jobs = Rc::new(RefCell::new(JobControl::default()));
    let (io, _ends) = ControlIo::pipes();
    let mut session = Session::new(0, 1, io);
    session.status = Some(ExitStatus::Exited(23));
    session.credit -= 1;

    // Even a writer inherited by an idle child cannot suppress either EOF.
    for stderr in [false, true] {
        assert_eq!(
            session.service(&jobs, true)?.0,
            Some(Event::Eof { stream: 0, stderr })
        );
    }
    assert_eq!(session.service(&jobs, true)?, (None, false));
    session.accept(
        Command::Credit {
            stream: 0,
            bytes: 1,
        },
        &jobs,
    )?;
    assert_eq!(
        session.service(&jobs, true)?.0,
        Some(Event::Exit {
            stream: 0,
            code: 23,
            signal: None
        })
    );
    Ok(())
}

#[test]
fn cancellation_works_without_output_credit_and_waits_for_descendants() -> anyhow::Result<()> {
    let jobs = Rc::new(RefCell::new(JobControl::default()));
    let (io, _ends) = ControlIo::pipes();
    let mut session = Session::new(7, 3, io);
    session.credit = 0;
    session.accept(
        Command::Data {
            stream: 7,
            bytes: vec![1; CHUNK],
        },
        &jobs,
    )?;
    session.accept(Command::Cancel { stream: 7 }, &jobs)?;
    assert!(session.input.is_empty());
    session.status = Some(ExitStatus::Signaled(9));
    for stderr in [false, true] {
        assert_eq!(
            session.service(&jobs, false)?.0,
            Some(Event::Eof { stream: 7, stderr })
        );
    }
    assert_eq!(session.service(&jobs, false)?, (None, false));
    assert_eq!(
        session.service(&jobs, true)?.0,
        Some(Event::Exit {
            stream: 7,
            code: 137,
            signal: Some(9)
        })
    );
    Ok(())
}
