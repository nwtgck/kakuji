use super::*;

fn open(path: &Path, size: Option<u64>, fs: Option<DiskFs>) -> io::Result<(File, DiskFs)> {
    super::open(&Destination::bind(path.to_owned())?, size, fs)
}

#[test]
fn default_capacity_is_sparse_and_does_not_expose_probe_data() -> io::Result<()> {
    for fs in [DiskFs::Ext4, DiskFs::Btrfs] {
        let file = create(DEFAULT_DISK, fs)?;
        let metadata = file.metadata()?;
        assert_eq!(metadata.len(), 64 << 30);
        // Allow for allocation granularity and bookkeeping on the host.
        assert!(metadata.blocks() * 512 < 1 << 20, "{fs:?}");
        let mut byte = [1];
        file.read_exact_at(&mut byte, (8 << 20) - 1)?;
        assert_eq!(byte, [0]);
    }
    Ok(())
}

#[test]
fn each_guest_disk_gets_its_own_filesystem_id() -> io::Result<()> {
    for (fs, offset) in [(DiskFs::Ext4, 1024 + 104), (DiskFs::Btrfs, 65536 + 32)] {
        let a = create(64 << 20, fs)?;
        let b = create(64 << 20, fs)?;
        let mut first = [0; 16];
        let mut second = [0; 16];
        a.read_exact_at(&mut first, offset)?;
        b.read_exact_at(&mut second, offset)?;
        assert_ne!(first, second, "{fs:?}");
    }
    Ok(())
}

#[test]
fn rejects_invalid_sizes_before_creating_a_disk() {
    for bytes in [0, (64 << 20) - 4096, DEFAULT_DISK + 1, (1 << 40) + 4096] {
        assert_eq!(
            create(bytes, DiskFs::Ext4).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

#[test]
fn new_disk_file_uses_the_same_sparse_defaults_as_a_temporary_disk() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("changes");
    let (file, fs) = open(&path, None, None)?;
    assert_eq!(fs, DiskFs::Ext4);
    let metadata = file.metadata()?;
    assert_eq!(metadata.len(), DEFAULT_DISK);
    // Some hosts allocate the gaps between adjacent metadata blocks
    // when the finished filesystem is synced before publication.
    assert!(metadata.blocks() * 512 < 16 << 20);
    assert_eq!(metadata.mode() & 0o777, 0o600);
    Ok(())
}

#[test]
fn reuse_detects_size_and_filesystem_and_never_reformats_on_mismatch() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    for (fs, other) in [(DiskFs::Ext4, DiskFs::Btrfs), (DiskFs::Btrfs, DiskFs::Ext4)] {
        let path = dir.path().join(format!("{fs:?}.tar"));
        let size = 128 << 20;
        let (file, actual) = open(&path, Some(size), Some(fs))?;
        assert_eq!(actual, fs);
        // The first 512 bytes are outside both superblocks.
        file.write_all_at(b"keep", 0)?;
        drop(file);
        assert!(open(&path, Some(64 << 20), None).is_err());
        assert!(open(&path, None, Some(other)).is_err());
        assert_eq!(open(&path, Some(size), Some(fs))?.1, fs);
        let (file, actual) = open(&path, None, None)?;
        assert_eq!(actual, fs);
        assert_eq!(file.metadata()?.len(), size);
        let mut saved = [0; 4];
        file.read_exact_at(&mut saved, 0)?;
        assert_eq!(saved, *b"keep");
        drop(file);
        // A changes disk is still an ordinary raw filesystem when
        // explicitly selected as a read-only source.
        assert_eq!(probe(&File::open(&path)?)?, Some(fs));
    }
    Ok(())
}

#[test]
fn shared_sources_and_exclusive_writers_lock_the_inode() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("guest");
    let alias = dir.path().join("alias");
    let (writer, fs) = open(&path, Some(64 << 20), None)?;
    std::fs::hard_link(&path, &alias)?;
    let worker = writer.try_clone()?;
    drop(writer);
    let busy = io::ErrorKind::WouldBlock;
    assert_eq!(open(&alias, None, None).unwrap_err().kind(), busy);
    assert_eq!(probe(&File::open(&alias)?).unwrap_err().kind(), busy);
    drop(worker);
    let source = File::open(&path)?;
    let second = File::open(&alias)?;
    assert_eq!(probe(&source)?, Some(fs));
    assert_eq!(probe(&second)?, Some(fs));
    drop(source);
    assert_eq!(open(&path, None, None).unwrap_err().kind(), busy);
    drop(second);
    assert_eq!(open(&alias, None, None)?.1, fs);
    Ok(())
}

#[test]
fn reject_invalid_disks_and_leave_unrelated_files_unlocked() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("other.img");
    let file = File::create_new(&path)?;
    assert!(open(&path, None, None).is_err());
    assert_eq!(file.metadata()?.len(), 0);
    file.set_len(64 << 20)?;
    file.write_all_at(b"unrelated", 0)?;
    file.write_all_at(&0xef53_u16.to_le_bytes(), 1024 + 56)?;
    file.write_all_at(b"_BHRfS_M", (64 << 10) + 64)?;
    let source = File::open(&path)?;
    assert_eq!(probe(&source)?, None);
    assert_eq!(
        open(&path, None, None).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    file.try_lock().map_err(lock_error)?;
    let mut saved = [0; 9];
    source.read_exact_at(&mut saved, 0)?;
    assert_eq!(saved, *b"unrelated");
    Ok(())
}

#[test]
fn refuse_truncated_filesystems_even_at_valid_disk_capacities() -> io::Result<()> {
    for fs in [DiskFs::Ext4, DiskFs::Btrfs] {
        let file = create(128 << 20, fs)?;
        file.set_len(64 << 20)?;
        assert_eq!(probe(&file)?, None);
    }
    Ok(())
}

#[test]
fn publishing_a_new_disk_never_overwrites_another_file() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("destination");
    std::fs::write(&path, b"existing")?;
    assert_eq!(
        create_persistent(&Destination::bind(path.clone())?, 64 << 20, DiskFs::Ext4)
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(std::fs::read(&path)?, b"existing");
    assert_eq!(dir.path().read_dir()?.count(), 1);
    Ok(())
}

#[test]
fn existing_and_new_disks_are_bound_to_the_same_directory() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let selected = dir.path().join("selected");
    let moved = dir.path().join("moved");
    std::fs::create_dir(&selected)?;
    let path = Destination::bind(selected.join("changes"))?;
    std::fs::rename(&selected, &moved)?;
    std::fs::create_dir(&selected)?;
    std::fs::write(selected.join("changes"), b"unrelated")?;
    let (file, fs) = super::open(&path, Some(64 << 20), Some(DiskFs::Ext4))?;
    assert_eq!(fs, DiskFs::Ext4);
    let same = moved.join("changes");
    assert_eq!(file.metadata()?.ino(), same.metadata()?.ino());
    drop(file);
    assert_eq!(
        super::open(&path, None, None)?.0.metadata()?.ino(),
        same.metadata()?.ino()
    );
    assert_eq!(std::fs::read(selected.join("changes"))?, b"unrelated");
    Ok(())
}
