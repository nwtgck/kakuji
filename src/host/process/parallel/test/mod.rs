use std::io::{Read as _, Write as _};
use std::time::Duration;

use super::*;

#[test]
fn the_main_worker_counts_towards_both_limits() -> io::Result<()> {
    let (main, pending) = channels(1, 24)?;
    assert!(main.is_empty() && pending.is_empty());
    assert_eq!(additional_workers(2, 24), 1);
    assert_eq!(additional_workers(usize::MAX, 24), 23);
    let (main, pending) = channels(usize::MAX, 3)?;
    assert_eq!(main.len(), 2);
    assert_eq!(pending.len(), 2);
    Ok(())
}

#[test]
fn only_a_request_requires_the_worker_executable() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("missing");
    let (_idle, pending) = channels(3, 8)?;
    assert_eq!(supervise(&missing, pending, || Ok(37))?, 37);

    let (mut main, pending) = channels(2, 8)?;
    let mut channel = UnixStream::from(OwnedFd::from(main.remove(0)));
    channel.set_read_timeout(Some(Duration::from_secs(5)))?;
    let error = supervise(&missing, pending, || {
        channel.write_all(b"work")?;
        // A failed launch must wake the main worker waiting for a reply.
        match channel.read(&mut [0]) {
            Ok(0) => {}
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
            other => panic!("Expected a closed channel, got {other:?}"),
        }
        Ok(0)
    })
    .unwrap_err();
    assert!(matches!(error, HostError::StartWorker(e) if e.kind() == io::ErrorKind::NotFound));
    Ok(())
}
