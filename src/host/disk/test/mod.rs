use super::*;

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
