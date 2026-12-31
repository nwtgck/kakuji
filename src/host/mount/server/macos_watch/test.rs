use super::*;
use std::fs as host;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::Path;

fn source(path: &Path, mode: ShareModeHostPolicy) -> crate::host::HostResult<Sources> {
    prepare(SharesHostPolicy::new(vec![ShareRouteHostPolicy::new(
        SharedPathHostPolicy::new(path, mode)?,
        GuestMountTarget::new(Path::new("/work"))?,
    )])?)
}

fn node(path: &Path) -> io::Result<u64> {
    Ok((1 << 62) | (host::symlink_metadata(path)?.ino() & INODE_MASK))
}

fn add(
    watches: &mut Watches,
    sources: &Sources,
    node: u64,
    token: u64,
    path: &[u8],
) -> io::Result<Option<File>> {
    let (reply, file) =
        watches.dispatch(sources, 0, WATCH_ADD, token, path, &node.to_le_bytes())?;
    assert_eq!(reply == [1], file.is_some());
    Ok(file)
}

#[test]
fn failed_registration_releases_descriptors() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let sources = source(root, ShareModeHostPolicy::ReadOnly)?;
    let mut watches = Watches::default();
    watches.budget(256, 0);
    let link = root.join("link");
    symlink(root, &link)?;
    assert!(add(&mut watches, &sources, node(&link)?, 1, b"link").is_err());
    assert!(add(&mut watches, &sources, node(root)?, 2, b"../other").is_err());
    let stale = add(&mut watches, &sources, node(root)? ^ 1, 3, b"").unwrap_err();
    assert_eq!(stale.raw_os_error(), Some(Errno::STALE.raw_os_error()));
    #[cfg(target_os = "macos")]
    assert_eq!(errno(stale), 116);
    assert_eq!(watches.descriptors(), 0);
    Ok(())
}

// Linux CI can drive the same path resolution, descriptor ownership,
// mutation barriers and Linux notification encoding using synthetic flags.
// On Darwin the tests below the unit driver exercise real kqueue events.
#[cfg(target_os = "linux")]
mod flags {
    use super::*;
    use std::io::Read as _;

    fn event(watches: &mut Watches, mark: u64, slot: usize, flags: u32) -> usize {
        let a = watches.active.as_mut().unwrap();
        let tag = a.marks[&mark].tags().nth(slot).unwrap().0;
        a.changes.insert(tag, flags);
        tag
    }

    type Event = (u64, u32, Vec<u8>);
    fn read(w: &mut Watches, s: &Sources) -> io::Result<Vec<Event>> {
        let (bytes, fd) = w.dispatch(s, 0, WATCH_READ, 0, b"", b"")?;
        assert!(fd.is_none());
        assert_eq!(bytes.len() % WATCH_RECORD_SIZE, 0);
        assert!(bytes.len() <= BATCH * WATCH_RECORD_SIZE);
        Ok(bytes
            .chunks_exact(WATCH_RECORD_SIZE)
            .map(|r| {
                assert_eq!(r[20..24], [0; 4]); // kqueue has no rename cookie.
                let token = u64::from_le_bytes(r[8..16].try_into().unwrap());
                let flags = u32::from_le_bytes(r[16..20].try_into().unwrap());
                let name = r[24..].split(|c| *c == 0).next().unwrap();
                (token, flags, name.to_vec())
            })
            .collect())
    }

    fn remove(w: &mut Watches, s: &Sources, node: u64, token: u64) -> io::Result<()> {
        w.dispatch(s, 0, WATCH_DEL, token, b"", &node.to_le_bytes())?;
        Ok(())
    }

    #[test]
    fn a_read_only_watch_follows_replacement_by_name_but_not_by_inode() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("page");
        host::write(&path, "one")?;
        let s = source(tmp.path(), ShareModeHostPolicy::ReadOnly)?;
        let mut w = Watches::default();
        // Exactly enough room for the directory and one regular file.
        w.budget(8, 0);
        let (dir, file) = (node(tmp.path())?, node(&path)?);
        let mut signal = add(&mut w, &s, dir, 1, b"")?.unwrap();
        assert!(add(&mut w, &s, file, 2, b"page")?.is_none());
        assert_eq!(w.descriptors(), 4); // parent, child, queue and wakeup socket.
        assert_eq!(
            w.dispatch(&s, 0, WATCH_BARRIER, 0, b"page", b"")
                .unwrap_err()
                .raw_os_error(),
            Some(Errno::ROFS.raw_os_error())
        );
        host::write(&path, "two")?;
        let stale_tag = event(&mut w, file, 0, MODIFY);
        let (socket, _peer) = UnixStream::pair()?;
        w.wait(&socket)?;
        w.wait(&socket)?;
        let mut word = [0; 8];
        signal.read_exact(&mut word)?;
        assert_eq!(u64::from_ne_bytes(word), 1);
        assert_eq!(
            signal.read(&mut word).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let mut rows = read(&mut w, &s)?;
        rows.sort();
        assert_eq!(
            rows,
            vec![(1, MODIFY, b"page".to_vec()), (2, MODIFY, vec![])]
        );
        host::write(tmp.path().join("temp"), "three")?;
        host::rename(tmp.path().join("temp"), &path)?;
        event(&mut w, dir, 0, MODIFY);
        event(&mut w, file, 0, DELETE_SELF | MODIFY);
        let mut rows = read(&mut w, &s)?;
        rows.sort();
        assert_eq!(
            rows,
            vec![(1, MOVED_TO, b"page".to_vec()), (2, DELETE_SELF, vec![])]
        );
        remove(&mut w, &s, file, 2)?;
        let new = node(&path)?;
        add(&mut w, &s, new, 3, b"page")?;
        w.active.as_mut().unwrap().changes.insert(stale_tag, MODIFY);
        assert!(read(&mut w, &s)?.is_empty());
        host::write(&path, "four")?;
        event(&mut w, new, 0, MODIFY);
        let mut rows = read(&mut w, &s)?;
        rows.sort();
        assert_eq!(
            rows,
            vec![(1, MODIFY, b"page".to_vec()), (3, MODIFY, vec![])]
        );
        remove(&mut w, &s, dir, 1)?;
        remove(&mut w, &s, new, 2)?; // Stale removal must not cancel a new token.
        assert_eq!(w.descriptors(), 3);
        remove(&mut w, &s, new, 3)?;
        assert_eq!(w.descriptors(), 0);
        assert!(add(&mut w, &s, new, 4, b"page")?.is_some());
        w.dispatch(&s, 0, WATCH_RESET, 0, b"", b"")?;
        assert_eq!(w.descriptors(), 0);
        Ok(())
    }

    #[test]
    fn replacing_an_unwatched_child_reuses_its_slot() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("shared");
        host::create_dir(&root)?;
        let file = root.join("entry");
        host::write(&file, b"old")?;
        let dir = node(&root)?;
        let s = source(&root, ShareModeHostPolicy::ReadOnly)?;
        let mut w = Watches::default();
        w.budget(8, 0);
        let _signal = add(&mut w, &s, dir, 1, b"")?;
        let staging = tmp.path().join("staging");
        host::write(&staging, b"new")?;
        host::rename(staging, &file)?;
        event(&mut w, dir, 0, MODIFY);
        assert_eq!(read(&mut w, &s)?, vec![(1, MOVED_TO, b"entry".to_vec())]);
        assert_eq!(w.descriptors(), 4);
        host::write(&file, b"updated")?;
        event(&mut w, dir, 1, MODIFY);
        assert_eq!(read(&mut w, &s)?, vec![(1, MODIFY, b"entry".to_vec())]);
        // Replacing the child with a link must never watch its target.
        let outside = tmp.path().join("outside");
        host::write(&outside, b"")?;
        host::remove_file(&file)?;
        symlink(&outside, &file)?;
        event(&mut w, dir, 0, MODIFY);
        assert_eq!(read(&mut w, &s)?, vec![(1, MOVED_TO, b"entry".to_vec())]);
        assert_eq!(w.descriptors(), 3);
        Ok(())
    }

    #[test]
    fn guest_barriers_leave_unrelated_host_events_intact() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        let path = root.join("before");
        host::write(&path, "initial")?;
        host::write(root.join("other"), "initial")?;
        let s = source(root, ShareModeHostPolicy::ReadWrite)?;
        let mut w = Watches::default();
        w.budget(100, 0);
        let (dir, file, other) = (node(root)?, node(&path)?, node(&root.join("other"))?);
        let _signal = add(&mut w, &s, dir, 1, b"")?;
        add(&mut w, &s, file, 2, b"before")?;
        add(&mut w, &s, other, 3, b"other")?;
        event(&mut w, other, 0, MODIFY);
        w.dispatch(&s, 0, WATCH_BARRIER, 0, b"before", b"")?;
        host::write(&path, "guest write")?;
        event(&mut w, file, 0, MODIFY);
        w.dispatch(&s, 0, WATCH_BARRIER, MODIFY.into(), b"before", b"")?;
        let mut rows = read(&mut w, &s)?;
        rows.sort();
        assert_eq!(
            rows,
            vec![(1, MODIFY, b"other".to_vec()), (3, MODIFY, vec![])]
        );
        host::rename(&path, root.join("after"))?;
        event(&mut w, dir, 0, MODIFY);
        event(&mut w, file, 0, MOVE_SELF);
        w.dispatch(&s, 0, WATCH_BARRIER, MOVE_SELF.into(), b"before", b"after")?;
        assert!(read(&mut w, &s)?.is_empty());
        host::write(root.join("after"), "host write")?;
        event(&mut w, file, 0, MODIFY);
        let mut rows = read(&mut w, &s)?;
        rows.sort();
        assert_eq!(
            rows,
            vec![(1, MODIFY, b"after".to_vec()), (2, MODIFY, vec![])]
        );
        Ok(())
    }

    #[test]
    fn a_moved_ancestor_cancels_names_even_after_it_returns() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("shared");
        let parent = root.join("parent");
        let dir = parent.join("child");
        host::create_dir_all(&dir)?;
        let s = source(&root, ShareModeHostPolicy::ReadOnly)?;
        let mut w = Watches::default();
        w.budget(100, 0);
        let target = node(&dir)?;
        let _signal = add(&mut w, &s, target, 1, b"parent/child")?;
        host::rename(&parent, tmp.path().join("away"))?;
        host::write(tmp.path().join("away/child/private"), b"")?;
        host::rename(tmp.path().join("away"), &parent)?;
        // The initial scan has already staged an event when the move
        // reaches the queue. Rechecking the path alone would succeed.
        let a = w.active.as_mut().unwrap();
        a.pending
            .push_back(a.marks[&target].record(CREATE_NAME, b"private"));
        event(&mut w, target, 1, MOVE_SELF);
        w.active.as_mut().unwrap().check_moves();
        assert_eq!(read(&mut w, &s)?, vec![(1, IGNORED, vec![])]);
        assert_eq!(w.descriptors(), 2); // Wait for final guest acknowledgement.
        remove(&mut w, &s, target, 1)?;
        assert_eq!(w.descriptors(), 0);
        Ok(())
    }

    #[test]
    fn growth_and_initial_registration_are_bounded_to_the_watch_budget() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        let dir = root.join("tree");
        host::create_dir_all(dir.join("nested"))?;
        host::write(dir.join("nested/deep"), b"")?;
        symlink(root.join("outside"), dir.join("link"))?;
        host::write(root.join("ordinary"), b"")?;
        let s = source(root, ShareModeHostPolicy::ReadOnly)?;
        let mut w = Watches::default();
        // Two separate vnodes plus the queue and wakeup socket.
        w.budget(8, 0);
        let ordinary = node(&root.join("ordinary"))?;
        let watched = node(&dir)?;
        let _signal = add(&mut w, &s, ordinary, 1, b"ordinary")?;
        add(&mut w, &s, watched, 2, b"tree")?;
        assert_eq!(w.descriptors(), 4);
        host::write(dir.join("new"), "hello")?;
        event(&mut w, watched, 0, MODIFY);
        assert_eq!(read(&mut w, &s)?, vec![(2, IGNORED, vec![])]);
        remove(&mut w, &s, watched, 2)?;
        assert_eq!(w.descriptors(), 3);
        assert_eq!(
            add(&mut w, &s, watched, 3, b"tree")
                .unwrap_err()
                .raw_os_error(),
            Some(Errno::NOSPC.raw_os_error())
        );
        assert_eq!(w.descriptors(), 3);
        event(&mut w, ordinary, 0, MODIFY);
        assert_eq!(read(&mut w, &s)?, vec![(1, MODIFY, vec![])]);
        remove(&mut w, &s, ordinary, 1)?;
        assert_eq!(w.descriptors(), 0);
        assert_eq!(host::read(dir.join("new"))?, b"hello");
        w.budget(8, 6); // Ordinary operations have already used six slots.
        assert!(add(&mut w, &s, ordinary, 4, b"ordinary").is_err());
        assert_eq!(w.descriptors(), 0);
        Ok(())
    }

    #[test]
    fn multi_batch_delivery_and_overflow_preserve_final_removals() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        let s = source(root, ShareModeHostPolicy::ReadOnly)?;
        let mut w = Watches::default();
        w.budget(100, 0);
        let dir = node(root)?;
        let _signal = add(&mut w, &s, dir, 1, b"")?;
        for n in 0..BATCH + 2 {
            host::write(root.join(n.to_string()), b"")?;
        }
        event(&mut w, dir, 0, MODIFY);
        assert_eq!(read(&mut w, &s)?.len(), BATCH);
        assert_eq!(read(&mut w, &s)?.len(), 2);
        let active = w.active.as_mut().unwrap();
        let record = active.marks[&dir].record(MODIFY, b"test");
        active.pending.resize(MAX_PENDING - 1, record);
        active.invalidate();
        assert_eq!(read(&mut w, &s)?, vec![(1, IGNORED, vec![])]);
        remove(&mut w, &s, dir, 1)?;
        assert_eq!(w.descriptors(), 0);
        Ok(())
    }
}

#[cfg(target_os = "macos")]
#[test]
fn kqueue_receives_vnode_and_control_readiness() -> anyhow::Result<()> {
    use std::io::Write as _;
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("source");
    host::write(&path, "first")?;
    let file = File::open(&path)?;
    let queue = Queue::new()?;
    queue.register(&file, 57)?;
    let (socket, mut peer) = UnixStream::pair()?;
    let mut changes = Changes::new();
    peer.write_all(b"wake")?;
    queue.read(Some(&socket), &mut changes)?;
    assert!(changes.is_empty());
    host::write(&path, "second")?;
    let start = std::time::Instant::now();
    loop {
        queue.read(None, &mut changes)?;
        if changes.get(&57).is_some_and(|flags| flags & MODIFY != 0) {
            break;
        }
        anyhow::ensure!(start.elapsed().as_secs() < 3, "No vnode write notification");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Ok(())
}
