use super::*;
use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::Path;

fn sources(path: &Path) -> crate::host::HostResult<Sources> {
    prepare(SharesHostPolicy::new(vec![ShareRouteHostPolicy::new(
        SharedPathHostPolicy::new(path, ShareModeHostPolicy::ReadOnly)?,
        GuestMountTarget::new(Path::new("/app"))?,
    )])?)
}

fn node(path: &Path) -> io::Result<u64> {
    Ok((1 << 62) | (fs::symlink_metadata(path)?.ino() & INODE_MASK))
}

#[test]
fn pinning_an_inode_rejects_symlinks_and_stale_names() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("root");
    fs::create_dir(&root)?;
    fs::write(tmp.path().join("outside"), b"")?;
    let link = root.join("link");
    symlink(tmp.path().join("outside"), &link)?;
    let sources = sources(&root)?;
    let mut watches = Watches::default();
    let src = &sources.0[0];
    assert!(
        watches
            .add(src, 0, node(&link)?, WatchToken::from_raw(1), b"link")
            .is_err()
    );
    assert!(
        watches
            .add(src, 0, node(&root)?, WatchToken::from_raw(2), b"../outside")
            .is_err()
    );
    assert!(
        watches
            .add(src, 0, node(&link)?, WatchToken::from_raw(3), b"")
            .is_err()
    );
    assert!(watches.queue.upgrade().is_none());
    Ok(())
}

#[test]
fn moved_directory_does_not_leak_later_host_names() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("root");
    let child = root.join("child");
    fs::create_dir_all(&child)?;
    let sources = sources(&root)?;
    let mut watches = Watches::default();
    watches.add(
        &sources.0[0],
        0,
        node(&child)?,
        WatchToken::from_raw(1),
        b"child",
    )?;
    let outside = tmp.path().join("outside");
    fs::rename(&child, &outside)?;
    symlink(&outside, &child)?;
    fs::write(outside.join("private"), b"")?;
    watches.harvest(&sources, None);
    assert!(watches.pending.iter().all(|record| record[24] == 0));
    assert!(watches.queue.upgrade().is_none());
    Ok(())
}

#[test]
fn removing_an_old_token_does_not_cancel_its_replacement() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let id = node(root)?;
    let sources = sources(root)?;
    let mut watches = Watches::default();
    watches.add(&sources.0[0], 0, id, WatchToken::from_raw(1), b"")?;
    fs::write(root.join("old"), b"")?;
    watches.remove(0, id, WatchToken::from_raw(1));
    assert!(watches.queue.upgrade().is_none());
    watches.add(&sources.0[0], 0, id, WatchToken::from_raw(2), b"")?;
    watches.remove(0, id, WatchToken::from_raw(1));
    fs::write(root.join("new"), b"abc")?;
    watches.harvest(&sources, None);
    assert!(
        watches
            .pending
            .iter()
            .any(|record| &record[24..28] == b"new\0")
    );
    assert!(
        watches
            .pending
            .iter()
            .all(|record| record[8..16] == 2u64.to_le_bytes())
    );
    watches.remove(0, id, WatchToken::from_raw(2));
    assert!(watches.queue.upgrade().is_none() && watches.pending.is_empty());
    Ok(())
}

#[test]
fn moving_a_directory_back_does_not_expose_intermediate_names() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("root");
    let child = root.join("child");
    fs::create_dir_all(&child)?;
    let sources = sources(&root)?;
    let mut watches = Watches::default();
    watches.add(
        &sources.0[0],
        0,
        node(&child)?,
        WatchToken::from_raw(1),
        b"child",
    )?;
    let outside = tmp.path().join("outside");
    fs::rename(&child, &outside)?;
    fs::write(outside.join("private"), b"")?;
    fs::rename(&outside, &child)?;
    watches.harvest(&sources, None);
    assert!(watches.pending.iter().all(|record| record[24] == 0));
    assert!(watches.queue.upgrade().is_none());
    Ok(())
}

#[test]
fn a_full_queue_ends_the_watch_and_releases_the_descriptor() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let sources = sources(root)?;
    let mut watches = Watches::default();
    watches.add(&sources.0[0], 0, node(root)?, WatchToken::from_raw(1), b"")?;
    watches.pending.resize(LIMIT * 2, [0; WATCH_RECORD_SIZE]);
    fs::write(root.join("new"), b"abc")?;
    watches.harvest(&sources, None);
    assert!(watches.queue.upgrade().is_none());
    assert_eq!(watches.path_storage, 0);
    assert!(watches.by_node.is_empty());
    assert_eq!(watches.pending.len(), 1);
    assert_eq!(
        watches.pending[0][16..20],
        ReadFlags::IGNORED.bits().to_le_bytes()
    );
    Ok(())
}

#[test]
fn path_storage_tracks_shared_descriptors_and_releases_on_close() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("dir/file");
    fs::create_dir(path.parent().unwrap())?;
    fs::write(&path, b"")?;
    let src = sources(tmp.path())?;
    let mut watches = Watches::default();
    let id = node(&path)?;
    let other = id | 1 << 56;
    watches.add(&src.0[0], 0, id, WatchToken::from_raw(1), b"dir/file")?;
    let first = watches.path_storage;
    assert!(first > 255);
    watches.add(&src.0[0], 1, other, WatchToken::from_raw(2), b"dir/file")?;
    assert_eq!(watches.path_storage, first * 2);
    assert_eq!(watches.marks.len(), 1);
    watches.remove(0, id, WatchToken::from_raw(1));
    assert_eq!(watches.path_storage, first);
    assert!(watches.by_node.contains_key(&other));
    watches.remove(1, other, WatchToken::from_raw(2));
    assert_eq!(watches.path_storage, 0);
    assert!(watches.by_node.is_empty());
    assert!(watches.queue.upgrade().is_none());

    watches.path_storage = MAX_PATH_STORAGE;
    let error = watches
        .add(&src.0[0], 0, id, WatchToken::from_raw(3), b"dir/file")
        .unwrap_err();
    assert_eq!(errno(error), Errno::NOSPC.raw_os_error());
    assert!(watches.by_node.is_empty());
    assert!(watches.queue.upgrade().is_none());
    Ok(())
}

#[test]
fn ancestor_move_out_and_back_retires_only_the_dependent_marks() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("root");
    let child = root.join("a/b/c");
    fs::create_dir_all(&child)?;
    let other = root.join("other");
    fs::create_dir(&other)?;
    let sources = sources(&root)?;
    let mut watches = Watches::default();
    let id = node(&other)?;
    watches.add(
        &sources.0[0],
        0,
        node(&child)?,
        WatchToken::from_raw(1),
        b"a/b/c",
    )?;
    watches.add(&sources.0[0], 0, id, WatchToken::from_raw(2), b"other")?;
    let outside = tmp.path().join("outside");
    fs::rename(root.join("a"), &outside)?;
    fs::write(outside.join("b/c/private"), b"")?;
    fs::rename(&outside, root.join("a"))?;
    fs::write(other.join("visible"), b"")?;
    watches.harvest(&sources, None);
    assert_eq!(watches.by_node.len(), 1);
    assert!(
        watches
            .pending
            .iter()
            .any(|record| record[8..16] == 1u64.to_le_bytes()
                && record[16..20] == ReadFlags::IGNORED.bits().to_le_bytes())
    );
    assert!(
        watches
            .pending
            .iter()
            .all(|record| record[24] == 0 || &record[24..32] == b"visible\0")
    );
    assert!(
        watches
            .pending
            .iter()
            .any(|record| &record[24..32] == b"visible\0")
    );
    watches.remove(0, id, WatchToken::from_raw(2));
    assert!(watches.queue.upgrade().is_none());
    Ok(())
}

#[test]
fn shared_parent_registration_preserves_both_masks() -> anyhow::Result<()> {
    for parent_first in [true, false] {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let child = root.join("a/b");
        fs::create_dir_all(&child)?;
        let sources = sources(&root)?;
        let mut watches = Watches::default();
        let parent_id = node(&root.join("a"))?;
        let child_id = node(&child)?;
        for parent in [parent_first, !parent_first] {
            if parent {
                watches.add(&sources.0[0], 0, parent_id, WatchToken::from_raw(1), b"a")?;
            } else {
                watches.add(&sources.0[0], 0, child_id, WatchToken::from_raw(2), b"a/b")?;
            }
        }
        assert_eq!(watches.descriptors.len(), 2);
        fs::write(root.join("a/visible"), b"x")?;
        watches.harvest(&sources, None);
        assert!(
            watches
                .pending
                .iter()
                .any(|r| &r[24..32] == b"visible\0" && r[8..16] == 1u64.to_le_bytes())
        );
        watches.remove(0, parent_id, WatchToken::from_raw(1));
        assert!(watches.pending.is_empty());
        let outside = tmp.path().join("outside");
        fs::rename(root.join("a"), &outside)?;
        fs::write(outside.join("b/private"), b"")?;
        fs::rename(outside, root.join("a"))?;
        watches.harvest(&sources, None);
        assert_eq!(watches.pending.len(), 1);
        assert_eq!(
            watches.pending[0][16..20],
            ReadFlags::IGNORED.bits().to_le_bytes()
        );
        assert!(watches.queue.upgrade().is_none());
    }
    Ok(())
}

#[test]
fn failed_nested_registration_releases_new_ancestors() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    fs::create_dir_all(root.join("a/b"))?;
    let sources = sources(root)?;
    let mut watches = Watches::default();
    assert!(
        watches
            .add(
                &sources.0[0],
                0,
                node(root)?,
                WatchToken::from_raw(1),
                b"a/b/missing"
            )
            .is_err()
    );
    assert!(watches.queue.upgrade().is_none());
    assert!(watches.descriptors.values().all(|d| d.strong_count() == 0));
    Ok(())
}

// Make the request socket readable so an unexpectedly lost wakeup fails
// the nonblocking read instead of hanging the test.
fn active_socket() -> io::Result<UnixStream> {
    let (socket, mut peer) = UnixStream::pair()?;
    peer.write_all(&[1])?;
    Ok(socket)
}

#[test]
fn each_remaining_batch_gets_another_wakeup() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let id = node(root)?.to_le_bytes();
    let sources = sources(root)?;
    let mut watches = Watches::default();
    let socket = active_socket()?;
    let (_, fd) = watches.dispatch(&sources, 0, WATCH_ADD, 1, b"", &id)?;
    let mut signal = fd.expect("first mark attaches the signal");
    for index in 0..(BATCH * 2 + 1) {
        fs::create_dir(root.join(format!("item-{index}")))?;
    }
    let mut names = Vec::new();
    for count in [BATCH, BATCH, 1] {
        watches.wait(&socket)?;
        let mut word = [0; 8];
        signal.read_exact(&mut word)?;
        assert_eq!(u64::from_ne_bytes(word), 1);
        let (bytes, _) = watches.dispatch(&sources, 0, WATCH_READ, 0, b"", &[])?;
        assert_eq!(bytes.len(), count * WATCH_RECORD_SIZE);
        for record in bytes.chunks_exact(WATCH_RECORD_SIZE) {
            let name = std::ffi::CStr::from_bytes_until_nul(&record[24..])?;
            names.push(name.to_str()?.to_owned());
        }
    }
    assert_eq!(
        names,
        (0..(BATCH * 2 + 1))
            .map(|i| format!("item-{i}"))
            .collect::<Vec<_>>()
    );
    assert!(watches.pending.is_empty() && !watches.notified);
    Ok(())
}

#[test]
fn closing_with_unread_notifications_does_not_disarm_the_next_watch() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let id = node(root)?.to_le_bytes();
    let sources = sources(root)?;
    let mut watches = Watches::default();
    let socket = active_socket()?;
    let (_, first) = watches.dispatch(&sources, 0, WATCH_ADD, 1, b"", &id)?;
    fs::create_dir(root.join("old"))?;
    watches.wait(&socket)?;
    assert!(watches.notified);
    // Leave both the old eventfd and its inotify queue unread.
    watches.dispatch(&sources, 0, WATCH_DEL, 1, b"", &id)?;
    assert!(watches.signal.is_none() && !watches.notified);
    let (_, second) = watches.dispatch(&sources, 0, WATCH_ADD, 2, b"", &id)?;
    let mut second = second.expect("reopened watch attaches a fresh signal");
    let mut word = [0; 8];
    assert_eq!(
        second.read(&mut word).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    fs::create_dir(root.join("new"))?;
    watches.wait(&socket)?;
    second.read_exact(&mut word)?;
    assert_eq!(u64::from_ne_bytes(word), 1);
    let (bytes, _) = watches.dispatch(&sources, 0, WATCH_READ, 0, b"", &[])?;
    assert_eq!(bytes.len(), WATCH_RECORD_SIZE);
    assert_eq!(&bytes[..8], &id);
    assert_eq!(&bytes[8..16], &2u64.to_le_bytes());
    assert_eq!(&bytes[24..28], b"new\0");
    first
        .expect("first signal still held")
        .read_exact(&mut word)?;
    assert_eq!(u64::from_ne_bytes(word), 1);
    Ok(())
}
