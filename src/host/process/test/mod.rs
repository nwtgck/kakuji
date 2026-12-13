use super::*;
use std::io::Write as _;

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
