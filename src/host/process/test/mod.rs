use super::*;
use std::io::Write as _;

#[test]
fn worker_acceleration_is_opt_in() {
    assert_eq!(CpuMode::Software.worker_arg(), None);
    assert_eq!(CpuMode::GuestKvm.worker_arg(), Some("--kvm"));
    assert_eq!(CpuMode::HostKvm.worker_arg(), Some("--host-kvm"));
    assert_eq!(CpuMode::HostHvf.worker_arg(), Some("--host-hvf"));
}

#[test]
fn worker_reports_each_host_protection_only_to_the_event_file() -> anyhow::Result<()> {
    use crate::guest::diagnostic::JsonLines;
    assert!(!crate::control::wire::EVENT_NAMES.contains(&"host.sandbox"));

    for (byte, landlock, seccomp) in [
        (b'0', "unavailable", "unavailable"),
        (b'1', "applied", "unavailable"),
        (b'2', "unavailable", "applied"),
        (b'3', "applied", "applied"),
    ] {
        let file = tempfile::NamedTempFile::new()?;
        let report = WorkerReady::parse(byte)?;
        JsonLines::events(Some((file.reopen()?, report)), None, Instant::now());
        let record: serde_json::Value = serde_json::from_slice(&std::fs::read(file.path())?)?;
        assert_eq!(
            record,
            serde_json::json!({
                "event": "host.sandbox", "elapsed_us": 0, "pid": null, "tid": null,
                "landlock": landlock, "seccomp": seccomp, "cpu": "software",
            })
        );
    }
    let file = tempfile::NamedTempFile::new()?;
    JsonLines::events(
        Some((file.reopen()?, WorkerReady::parse(b'K')?)),
        None,
        Instant::now(),
    );
    assert_eq!(file.as_file().metadata()?.len(), 0);
    Ok(())
}

#[test]
fn readiness_distinguishes_a_timeout_a_closed_peer_and_an_invalid_reply() -> io::Result<()> {
    let (mut parent, mut worker) = UnixStream::pair()?;
    assert_eq!(
        readiness_byte(&mut parent, Duration::ZERO)
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    worker.write_all(b"?K")?;
    assert_eq!(
        ready(&mut parent).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    ready(&mut parent)?;
    drop(worker);
    assert_eq!(
        ready(&mut parent).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    Ok(())
}

#[test]
fn image_open_keeps_the_path_and_errno() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("missing.tar");
    let error = open_image(&path).unwrap_err();
    let HostError::Context { context, source } = error else {
        panic!("Missing image opening context");
    };
    assert_eq!(context.to_string(), format!("Opening {}", path.display()));
    assert!(matches!(*source, HostError::Os(Errno::NOENT)));
    Ok(())
}

#[test]
fn staging_cleanup_only_shrinks_the_owned_spool() -> io::Result<()> {
    use std::os::unix::fs::FileExt as _;
    let mut file = tempfile::tempfile()?;
    file.write_all(b"valid")?;
    file.write_all_at(b"unused", 1024)?;
    discard_staging_tail(file.try_clone()?)?;
    assert_eq!(file.metadata()?.len(), 5);
    let mut valid = [0; 5];
    file.read_exact_at(&mut valid, 0)?;
    assert_eq!(&valid, b"valid");
    file.seek(io::SeekFrom::Start(1024))?;
    discard_staging_tail(file.try_clone()?)?;
    assert_eq!(file.metadata()?.len(), 5);
    Ok(())
}

#[cfg(host_kvm)]
#[test]
fn kvm_and_device_sandbox_reports_are_independent() -> anyhow::Result<()> {
    use crate::guest::diagnostic::JsonLines;
    let file = tempfile::NamedTempFile::new()?;
    let report = WorkerReady {
        worker: b'2',
        kvm: Some(b'1'),
    };
    JsonLines::events(Some((file.reopen()?, report)), None, Instant::now());
    let record: serde_json::Value = serde_json::from_slice(&std::fs::read(file.path())?)?;
    assert_eq!(record["cpu"], "kvm");
    assert_eq!(record["landlock"], "unavailable");
    assert_eq!(record["seccomp"], "applied");
    assert_eq!(record["kvm"]["landlock"], "applied");
    assert_eq!(record["kvm"]["seccomp"], "unavailable");
    Ok(())
}
