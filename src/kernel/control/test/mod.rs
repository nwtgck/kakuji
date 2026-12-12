use super::*;
use std::rc::Rc;

#[test]
fn primary_waits_for_last_output_acknowledgement() -> anyhow::Result<()> {
    let jobs = Rc::new(RefCell::new(JobControl::default()));
    let (io, _ends) = ControlIo::open(None, &jobs, 0).unwrap();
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
    let (io, _ends) = ControlIo::open(None, &jobs, 0).unwrap();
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
