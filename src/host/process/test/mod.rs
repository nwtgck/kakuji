use super::*;
use crate::host::policy::storage::EventLogHostPolicy;
use std::io::Write as _;

#[test]
fn worker_preserves_the_cpu_selected_by_the_launcher() {
    assert_eq!(
        CpuMode::Software.worker_arg(),
        cfg!(host_hvf).then_some("--no-host-hvf")
    );
    assert_eq!(CpuMode::GuestKvm.worker_arg(), Some("--kvm"));
    assert_eq!(CpuMode::HostKvm.worker_arg(), Some("--host-kvm"));
    assert_eq!(
        CpuMode::HostHvf(HvfHostPolicy::Required).worker_arg(),
        Some("--host-hvf")
    );
    assert_eq!(
        CpuMode::HostHvf(HvfHostPolicy::IfAvailable).worker_arg(),
        None
    );
}

#[test]
fn storage_selection_detects_clashing_names_without_resolving_paths() -> anyhow::Result<()> {
    let output = PathBuf::from("missing-dir/log");
    let alias = PathBuf::from("./missing-dir/./log");
    assert!(
        StorageHostPolicy::new(
            None,
            None,
            None,
            false,
            Some(output.clone()),
            Some(alias.clone())
        )
        .is_err()
    );
    assert!(
        StorageHostPolicy::new(None, None, Some(output.clone()), false, None, Some(alias)).is_err()
    );
    let storage = StorageHostPolicy::new(
        None,
        None,
        None,
        false,
        Some("/dev/stderr".into()),
        Some(output),
    )?;
    assert!(matches!(storage.events, Some(EventLogHostPolicy::Stderr)));
    Ok(())
}

#[test]
fn storage_rejects_directory_spellings_during_selection() {
    for spelling in ["missing/output/", "missing/output/.", "missing/..", ""] {
        let path = || Some(PathBuf::from(spelling));
        for (disk, log, profile, context) in [
            (path(), None, None, "Opening guest disk"),
            (None, path(), None, "Creating guest event log"),
            (None, None, path(), "Creating guest profile"),
        ] {
            let Err(HostError::Context {
                context: message,
                source,
            }) = StorageHostPolicy::new(None, None, disk, false, log, profile)
            else {
                panic!("Expected invalid {context} path {spelling:?}");
            };
            assert!(message.to_string().starts_with(context));
            assert!(matches!(*source, HostError::Io(e) if e.kind() == io::ErrorKind::InvalidInput));
        }
    }
}

#[test]
fn diagnostics_stay_bound_to_the_same_directory_and_create_only_once() -> anyhow::Result<()> {
    use std::fs;
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir()?;
    let first = root.path().join("first");
    let second = root.path().join("second");
    let alias = root.path().join("alias");
    fs::create_dir(&first)?;
    fs::create_dir(&second)?;
    symlink(&first, &alias)?;

    let host_policy = StorageHostPolicy::new(
        None,
        Some(UpperFs::Tmpfs),
        None,
        false,
        Some(alias.join("events")),
        Some(alias.join("profile")),
    )?;
    let storage = prepare_storage(host_policy)?;
    assert_eq!(fs::read_dir(&first)?.count(), 0);
    let clash = StorageHostPolicy::new(
        None,
        None,
        Some(first.join("events")),
        false,
        Some(alias.join("events")),
        None,
    )?;
    assert!(prepare_storage(clash).is_err());
    let clash = StorageHostPolicy::new(
        None,
        None,
        None,
        false,
        Some(alias.join("events")),
        Some(first.join("events")),
    )?;
    assert!(prepare_storage(clash).is_err());

    fs::remove_file(&alias)?;
    symlink(&second, &alias)?;
    let opened = storage
        .bind(RunImage::Empty)?
        .open(Path::new("unused"), false)?;
    for file in [&opened.event_log, &opened.profile] {
        let flags = rustix::fs::fcntl_getfl(file.as_ref().unwrap())?;
        assert_eq!(flags & OFlags::ACCMODE, OFlags::WRONLY);
        assert!(flags.contains(OFlags::APPEND));
    }
    opened.event_log.unwrap().write_all(b"event")?;
    opened.profile.unwrap().write_all(b"profile")?;
    assert_eq!(fs::read(first.join("events"))?, b"event");
    assert_eq!(fs::read(first.join("profile"))?, b"profile");
    assert_eq!(fs::read_dir(&second)?.count(), 0);

    let host_policy = StorageHostPolicy::new(
        None,
        Some(UpperFs::Tmpfs),
        None,
        false,
        Some(alias.join("log")),
        None,
    )?;
    let storage = prepare_storage(host_policy)?;
    fs::write(second.join("log"), b"other")?;
    assert!(
        storage
            .bind(RunImage::Empty)?
            .open(Path::new("unused"), false)
            .is_err()
    );
    assert_eq!(fs::read(second.join("log"))?, b"other");
    Ok(())
}

#[test]
fn stored_images_are_consumed_by_handle_and_cannot_be_modified_in_place() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let name = dir.path().join("image");
    std::fs::write(&name, b"original")?;
    let stored = File::open(&name)?;
    let host_policy = StorageHostPolicy::new(None, None, None, true, None, None)?;
    let in_place = prepare_storage(host_policy)?;
    assert!(
        in_place
            .bind(RunImage::Stored(stored.try_clone()?))
            .is_err()
    );
    let host_policy = StorageHostPolicy::new(None, Some(UpperFs::Tmpfs), None, false, None, None)?;
    let storage = prepare_storage(host_policy)?;
    std::fs::remove_file(&name)?;
    std::fs::write(&name, b"replacement")?;
    let opened = storage
        .bind(RunImage::Stored(stored))?
        .open(Path::new("unused"), false)?;
    assert_eq!(io::read_to_string(opened.image.unwrap())?, "original");
    assert_eq!(std::fs::read(&name)?, b"replacement");
    Ok(())
}

#[test]
fn only_in_place_opens_the_selected_image_for_writing() -> anyhow::Result<()> {
    use rustix::fs::{OFlags, fcntl_getfl};
    let root = tempfile::tempdir()?;
    let source = root.path().join("base");
    let disk = root.path().join("changes");
    let size = Some(64 << 20);
    let host_policy = StorageHostPolicy::new(size, None, Some(source.clone()), false, None, None)?;
    prepare_storage(host_policy)?
        .bind(RunImage::Empty)?
        .open(Path::new("unused"), false)?;
    let open = |host_policy: StorageHostPolicy| {
        let image = host_policy.local_image(source.clone());
        prepare_storage(host_policy)?
            .bind(RunImage::Local(image))?
            .open(Path::new("unused"), false)
    };
    let mode = |file: &File| fcntl_getfl(file).map(|flags| flags & OFlags::ACCMODE);
    let temporary = open(StorageHostPolicy::default())?;
    assert_eq!(mode(temporary.image.as_ref().unwrap())?, OFlags::RDONLY);
    assert!(temporary.mode == DiskMode::Temporary);
    drop(temporary);
    let overlay = open(StorageHostPolicy::new(
        size,
        None,
        Some(disk),
        false,
        None,
        None,
    )?)?;
    assert_eq!(mode(overlay.image.as_ref().unwrap())?, OFlags::RDONLY);
    assert_eq!(mode(overlay.writable_disk.as_ref().unwrap())?, OFlags::RDWR);
    assert!(overlay.mode == DiskMode::Persistent);
    drop(overlay);
    let in_place = open(StorageHostPolicy::new(None, None, None, true, None, None)?)?;
    assert_eq!(mode(in_place.image.as_ref().unwrap())?, OFlags::RDWR);
    assert!(in_place.mode == DiskMode::InPlace);
    assert!(in_place.writable_disk.is_none());
    Ok(())
}

#[test]
fn mismatched_local_image_permissions_fail_before_opening_the_image() -> anyhow::Result<()> {
    let input = PathBuf::from("missing/never-open-this");
    let ordinary = StorageHostPolicy::default();
    let in_place = StorageHostPolicy::new(None, None, None, true, None, None)?;
    let read = ordinary.local_image(input.clone());
    let update = in_place.local_image(input);
    for (host_policy, image) in [(ordinary, update), (in_place, read)] {
        // The path does not exist. A file open would report an OS error.
        let result = prepare_storage(host_policy)?.bind(RunImage::Local(image));
        assert!(matches!(result, Err(HostError::Diagnostic(_))));
    }
    Ok(())
}

#[test]
fn replacement_stays_in_the_directory_checked_before_staging() -> anyhow::Result<()> {
    use std::fs;
    let root = tempfile::tempdir()?;
    let selected = root.path().join("output");
    let moved = root.path().join("moved");
    fs::create_dir(&selected)?;
    let path = selected.join("image");
    let host_policy = FileReplaceHostPolicy::new(path.clone())?;
    let target = files::bind_replacement(host_policy)?;
    assert!(target.stat()?.is_none());

    // Staging may happen much later, after reading the complete input.
    fs::rename(&selected, &moved)?;
    fs::create_dir(&selected)?;
    fs::write(&path, b"other")?;
    assert!(target.stat()?.is_none());
    let mut staged = target.stage()?;
    staged.file().write_all(b"prepared")?;
    staged.publish()?;
    assert_eq!(fs::read(moved.join("image"))?, b"prepared");
    assert_eq!(fs::read(path)?, b"other");
    Ok(())
}

#[test]
fn prepare_rejects_an_alias_of_its_input_before_starting_a_worker() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("image");
    let other = dir.path().join("alias");
    std::fs::write(&path, b"preserve")?;
    std::fs::hard_link(&path, &other)?;
    let error = prepare_worker(
        Path::new("unused"),
        PrepareSource::Stored(File::open(&path)?),
        PrepareOutput::Path(FileReplaceHostPolicy::new(other.clone())?),
    )
    .unwrap_err();
    assert!(error.to_string().contains("different file"));
    assert_eq!(std::fs::read(other)?, b"preserve");
    assert_eq!(std::fs::read_dir(dir.path())?.count(), 2);
    Ok(())
}

#[test]
fn prepare_worker_requires_matching_role_count_and_handle_types() -> anyhow::Result<()> {
    let (launcher, worker) = UnixStream::pair()?;
    let input = tempfile::tempfile()?;
    let output = tempfile::tempfile()?;
    let files = [input.as_fd(), output.as_fd()];
    send_files(&launcher, PrepareRole::Stored as u8, &files)?;
    assert!(PrepareRole::Unpack.receive::<2>(&worker).is_err());
    send_files(&launcher, PrepareRole::Stored as u8, &files[..1])?;
    assert!(matches!(
        PrepareRole::Stored.receive::<2>(&worker),
        Err(HostError::DescriptorCount)
    ));
    send_files(
        &launcher,
        PrepareRole::Stream as u8,
        &[input.as_fd(), output.as_fd(), output.as_fd()],
    )?;
    assert!(PrepareRole::Stream.receive::<3>(&worker).is_err());

    let (mut reader, writer) = UnixStream::pair()?;
    send_files(
        &launcher,
        PrepareRole::Stream as u8,
        &[input.as_fd(), output.as_fd(), writer.as_fd()],
    )?;
    let [_, _, mut received] = PrepareRole::Stream.receive(&worker)?;
    received.write_all(b"ok")?;
    let mut bytes = [0; 2];
    reader.read_exact(&mut bytes)?;
    assert_eq!(&bytes, b"ok");
    Ok(())
}

#[test]
fn worker_reports_each_host_protection_only_to_the_event_file() -> anyhow::Result<()> {
    use crate::guest::diagnostic::JsonLines;
    assert!(!crate::control::wire::EVENT_NAMES.contains(&"host.sandbox"));
    assert!(!crate::control::wire::EVENT_NAMES.contains(&"host.cpu"));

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
    let host_policy = crate::host::policy::FileReadHostPolicy::new(path.clone());
    let error = files::open_image(host_policy).unwrap_err();
    let HostError::Context { context, source } = error else {
        panic!("Missing image opening context");
    };
    assert_eq!(context.to_string(), format!("Opening {}", path.display()));
    assert!(matches!(*source, HostError::Os(Errno::NOENT)));
    Ok(())
}

#[test]
fn staging_cleanup_only_shrinks_the_owned_spool() -> anyhow::Result<()> {
    use std::os::unix::fs::FileExt as _;
    for has_tail in [true, false] {
        let spool = RootfsSpool::new()?;
        let mut writer = File::from(spool.as_fd().try_clone_to_owned()?);
        writer.write_all(b"valid")?;
        if has_tail {
            writer.write_all_at(b"unused", 1024)?;
        } else {
            writer.seek(io::SeekFrom::Start(1024))?;
        }
        spool.discard_staging_tail()?;
        assert_eq!(writer.metadata()?.len(), 5);
        let mut valid = [0; 5];
        writer.read_exact_at(&mut valid, 0)?;
        assert_eq!(&valid, b"valid");
    }
    Ok(())
}

#[test]
fn staging_tail_is_kept_until_the_run_worker_acknowledges_the_disk() -> anyhow::Result<()> {
    use std::os::unix::fs::FileExt as _;
    for (reply, expected_len) in [(b"K".as_slice(), 5), (b"?", 1030), (b"", 1030)] {
        let spool = RootfsSpool::new()?;
        let mut writer = File::from(spool.as_fd().try_clone_to_owned()?);
        writer.write_all(b"valid")?;
        writer.write_all_at(b"unused", 1024)?;
        let (notice, mut worker) = UnixStream::pair()?;
        worker.write_all(reply)?;
        drop(worker);
        let startup = Startup {
            notice,
            loader: None,
            staged_spool: Some(spool),
        };
        assert_eq!(startup.validated()?, reply == b"K");
        assert_eq!(writer.metadata()?.len(), expected_len);
    }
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
